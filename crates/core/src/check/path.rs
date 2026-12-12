//! Path selection invariant checker. Convergence and black-hole checks are
//! evaluated by the harness in quiescent states using [`World`].

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use crate::node::path::{Key, Remote, Token, Why};
use crate::time::Instant;

/// Maximum remote address changes per side allowed within [`RATE_WINDOW`],
/// even under link flapping (also catches roaming oscillation).
pub const MAX_CHANGES: usize = 6;
pub const RATE_WINDOW: Duration = Duration::from_secs(60);

pub const SIDES: [usize; 2] = [0, 1];

pub fn other(x: usize) -> usize {
    1 - x
}

/// Ground-truth network state known to the test harness but not the nodes.
pub trait World {
    /// True path preference key for side `x`'s remote `r`, or `None` if no
    /// path exists.
    fn key(&self, x: usize, r: Remote) -> Option<Key>;
    /// Returns true if the network between side `x` and its remote `r`
    /// currently delivers packets both ways.
    fn delivers(&self, x: usize, r: Remote) -> bool;
    /// Returns false while side `x`'s peer cannot answer its probes however
    /// well the network delivers, for a cause the harness itself knows: the
    /// peer was reloaded or restarted and no longer has the session `x`
    /// seals them on, until `x` moves to one they share. Not for sessions
    /// that differ by any cause the harness cannot name.
    fn answers(&self, x: usize) -> bool;
}

/// Controls which checks apply to a transition (e.g., adversarial peers or
/// packet loss may legitimately trigger a path death).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Judge {
    /// Enforce that remote changes are justified by observed facts.
    pub potential: bool,
    /// Enforce that a working path is not declared dead during a clean challenge.
    pub false_death: bool,
    pub rate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Violation {
    /// Data was sent to a path that never answered a probe token and was
    /// never seen as the source of a handshake or authenticated packet.
    Unproven {
        side: usize,
        to: Remote,
    },
    /// A remote change was not justified by observed facts.
    Potential {
        side: usize,
        from: Remote,
        to: Remote,
        why: Why,
    },
    /// A path that delivered bidirectionally throughout its challenge, to a
    /// peer that had the session throughout, was declared dead.
    FalseDeath {
        side: usize,
        remote: Remote,
    },
    Rate {
        side: usize,
        changes: usize,
    },
}

impl Violation {
    pub fn property(&self) -> &'static str {
        match self {
            Violation::Unproven { .. } => "known remotes",
            Violation::Potential { .. } | Violation::Rate { .. } => "potential",
            Violation::FalseDeath { .. } => "no false death",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Facts {
    sent_tokens: BTreeSet<(Token, Remote)>,
    answered: BTreeSet<Remote>,
    handshakes: BTreeSet<Remote>,
    /// Sources of authenticated non-probe packets.
    seen: BTreeSet<Remote>,
    challenging: bool,
    /// True while a challenge is running and the path has delivered both
    /// ways since it started ([`World::delivers`]).
    carried: bool,
    /// [`Facts::carried`], the peer also able to answer since the challenge
    /// started ([`World::answers`]).
    clean: bool,
    changes: VecDeque<Instant>,
}

/// The deaths judged for [`Violation::FalseDeath`], by the fact that
/// acquits each: witnesses that the check is reached, and of what it rests
/// on. A judged death that neither acquits is a violation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Deaths {
    /// Declared with [`Judge::false_death`] set.
    pub judged: u32,
    /// Of them, the network failed the remote during its challenge (or no
    /// challenge of it was seen running).
    pub undelivered: u32,
    /// Of them, the network delivered throughout the challenge, to a peer
    /// that had lost the session ([`World::answers`]).
    pub unanswered: u32,
}

impl Deaths {
    pub fn add(&mut self, o: Deaths) {
        self.judged += o.judged;
        self.undelivered += o.undelivered;
        self.unanswered += o.unanswered;
    }
}

/// Path invariant checker for a single tunnel between sides 0 and 1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PathCheck {
    sides: [Facts; 2],
    pub violation: Option<Violation>,
    pub deaths: Deaths,
}

impl PathCheck {
    /// Records that side `x` brought its tunnel up on `r` from a handshake.
    pub fn start(&mut self, x: usize, r: Remote) {
        if r != Remote::None {
            self.sides[x].handshakes.insert(r);
        }
    }

    fn violate(&mut self, v: Violation) {
        self.violation.get_or_insert(v);
    }

    pub fn probe_sent(&mut self, x: usize, token: Token, to: Remote) {
        self.sides[x].sent_tokens.insert((token, to));
    }

    /// Marks `from` as proven only if `token` was previously sent to `from`.
    pub fn reply(&mut self, x: usize, token: Token, from: Remote) {
        let f = &mut self.sides[x];
        if f.sent_tokens.contains(&(token, from)) {
            f.answered.insert(from);
        }
    }

    pub fn handshake(&mut self, x: usize, from: Remote) {
        self.sides[x].handshakes.insert(from);
    }

    pub fn authenticated(&mut self, x: usize, from: Remote) {
        self.sides[x].seen.insert(from);
    }

    /// Verifies that tunnel data only targets a proven or previously
    /// authenticated path.
    pub fn data(&mut self, x: usize, to: Remote) {
        if to == Remote::None {
            return;
        }
        let f = &self.sides[x];
        let ok = f.answered.contains(&to) || f.seen.contains(&to) || f.handshakes.contains(&to);
        if !ok {
            self.violate(Violation::Unproven { side: x, to });
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remote_changed(
        &mut self,
        now: Instant,
        x: usize,
        from: Remote,
        to: Remote,
        why: Why,
        judge: Judge,
        w: &impl World,
    ) {
        let ok = self.justified(x, from, to, why, judge, w);
        if judge.potential && !ok {
            self.violate(Violation::Potential {
                side: x,
                from,
                to,
                why,
            });
        }
        let f = &mut self.sides[x];
        f.challenging = false;
        f.carried = false;
        f.clean = false;
        if !judge.rate {
            return;
        }
        while f.changes.front().is_some_and(|t| *t + RATE_WINDOW <= now) {
            f.changes.pop_front();
        }
        f.changes.push_back(now);
        let n = f.changes.len();
        if n > MAX_CHANGES {
            self.violate(Violation::Rate {
                side: x,
                changes: n,
            });
        }
    }

    fn justified(
        &mut self,
        x: usize,
        from: Remote,
        to: Remote,
        why: Why,
        judge: Judge,
        w: &impl World,
    ) -> bool {
        let f = &self.sides[x];
        let known = to == Remote::None
            || f.answered.contains(&to)
            || f.seen.contains(&to)
            || f.handshakes.contains(&to);
        match why {
            Why::Up => f.answered.contains(&to) && w.key(x, to) > w.key(x, from),
            Why::Roam => f.seen.contains(&to),
            Why::Revert => known,
            Why::Death => {
                if judge.false_death {
                    let (carried, clean) = (f.carried, f.clean);
                    let delivers = w.delivers(x, from);
                    self.deaths.judged += 1;
                    if clean && delivers && w.answers(x) {
                        let v = Violation::FalseDeath {
                            side: x,
                            remote: from,
                        };
                        self.violate(v);
                    } else if carried && delivers {
                        self.deaths.unanswered += 1;
                    } else {
                        self.deaths.undelivered += 1;
                    }
                }
                to == Remote::None || self.sides[x].answered.contains(&to)
            }
            Why::Handshake => to == Remote::None || f.handshakes.contains(&to),
        }
    }

    /// Updates challenge cleanliness after each transition.
    pub fn step(&mut self, challenging: [bool; 2], remotes: [Remote; 2], w: &impl World) {
        for x in SIDES {
            let delivering = w.delivers(x, remotes[x]);
            let answering = w.answers(x);
            let f = &mut self.sides[x];
            let (carried, clean) = (f.carried, f.clean);
            f.carried = challenging[x] && delivering && (!f.challenging || carried);
            f.clean = challenging[x] && delivering && answering && (!f.challenging || clean);
            f.challenging = challenging[x];
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const R: Remote = Remote::Relay(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    /// A world of one remote, its network and its peer's sessions switched
    /// by the test.
    struct Toy {
        delivers: Cell<bool>,
        answers: Cell<bool>,
    }

    impl World for Toy {
        fn key(&self, _: usize, _: Remote) -> Option<Key> {
            None
        }

        fn delivers(&self, _: usize, r: Remote) -> bool {
            r == R && self.delivers.get()
        }

        fn answers(&self, _: usize) -> bool {
            self.answers.get()
        }
    }

    /// Side 0 challenges `R` over `steps` observations, each with the
    /// world's `(delivers, answers)` as given (the last also holding as the
    /// remote dies), and declares it dead.
    fn death(steps: &[(bool, bool)], false_death: bool) -> PathCheck {
        let w = Toy {
            delivers: Cell::new(true),
            answers: Cell::new(true),
        };
        let mut c = PathCheck::default();
        c.step([false; 2], [R, Remote::None], &w);
        for &(delivers, answers) in steps {
            w.delivers.set(delivers);
            w.answers.set(answers);
            c.step([true, false], [R, Remote::None], &w);
        }
        let judge = Judge {
            potential: true,
            false_death,
            rate: false,
        };
        let now = Instant::now();
        c.remote_changed(now, 0, R, Remote::None, Why::Death, judge, &w);
        c
    }

    fn tally(judged: u32, undelivered: u32, unanswered: u32) -> Deaths {
        Deaths {
            judged,
            undelivered,
            unanswered,
        }
    }

    #[test]
    fn a_clean_challenge_dying_is_a_false_death() {
        let c = death(&[(true, true); 3], true);
        let v = Violation::FalseDeath { side: 0, remote: R };
        assert_eq!(c.violation, Some(v));
        assert_eq!(c.deaths, tally(1, 0, 0));
        // Not judged, not counted.
        let c = death(&[(true, true); 3], false);
        assert_eq!((c.violation, c.deaths), (None, Deaths::default()));
    }

    #[test]
    fn a_peer_without_the_session_acquits_a_death() {
        // At any one observation of the challenge, the last included.
        for at in 0..3 {
            let mut steps = [(true, true); 3];
            steps[at].1 = false;
            let c = death(&steps, true);
            assert_eq!(c.violation, None, "unanswerable at {at}");
            // Only on the last is the peer still unable as the remote dies.
            assert_eq!(c.deaths, tally(1, 0, 1), "unanswerable at {at}");
        }
    }

    #[test]
    fn a_failing_network_acquits_a_death() {
        for at in 0..3 {
            let mut steps = [(true, true); 3];
            steps[at].0 = false;
            let c = death(&steps, true);
            assert_eq!(c.violation, None, "undelivered at {at}");
            assert_eq!(c.deaths, tally(1, 1, 0), "undelivered at {at}");
        }
        // Both at once: the network's failure is the one counted.
        let c = death(&[(true, true), (false, false), (true, true)], true);
        assert_eq!((c.violation, c.deaths), (None, tally(1, 1, 0)));
        // No challenge seen running.
        let c = death(&[], true);
        assert_eq!((c.violation, c.deaths), (None, tally(1, 1, 0)));
    }

    #[test]
    fn each_challenge_is_judged_on_its_own() {
        // An unanswerable challenge that ended does not acquit the next.
        let w = Toy {
            delivers: Cell::new(true),
            answers: Cell::new(false),
        };
        let mut c = PathCheck::default();
        c.step([true, false], [R, Remote::None], &w);
        c.step([false; 2], [R, Remote::None], &w);
        w.answers.set(true);
        c.step([true, false], [R, Remote::None], &w);
        let judge = Judge {
            potential: true,
            false_death: true,
            rate: false,
        };
        let now = Instant::now();
        c.remote_changed(now, 0, R, Remote::None, Why::Death, judge, &w);
        let v = Violation::FalseDeath { side: 0, remote: R };
        assert_eq!((c.violation, c.deaths), (Some(v), tally(1, 0, 0)));
    }
}
