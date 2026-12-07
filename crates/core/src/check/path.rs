//! Path selection invariant checker. Convergence and black-hole checks are
//! evaluated by the harness in quiescent states using [`World`].

use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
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
    /// Returns true if side `x`'s remote `r` currently delivers packets both ways.
    fn delivers(&self, x: usize, r: Remote) -> bool;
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
    /// Data was sent to a direct address that never answered a probe token and
    /// was never seen as the source of a handshake or authenticated packet.
    Unproven {
        side: usize,
        to: SocketAddr,
    },
    /// A remote change was not justified by observed facts.
    Potential {
        side: usize,
        from: Remote,
        to: Remote,
        why: Why,
    },
    /// A path that delivered bidirectionally throughout its challenge was
    /// declared dead.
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
    sent_tokens: BTreeSet<(Token, SocketAddr)>,
    answered: BTreeSet<SocketAddr>,
    handshakes: BTreeSet<SocketAddr>,
    /// Sources of authenticated non-probe packets.
    seen: BTreeSet<SocketAddr>,
    /// True while a challenge is running and the path has delivered both ways since it started.
    challenging: bool,
    clean: bool,
    changes: VecDeque<Instant>,
}

/// Path invariant checker for a single tunnel between sides 0 and 1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PathCheck {
    sides: [Facts; 2],
    pub violation: Option<Violation>,
}

impl PathCheck {
    /// Records that side `x` brought its tunnel up on `r` from a handshake.
    pub fn start(&mut self, x: usize, r: Remote) {
        let f = &mut self.sides[x];
        if let Remote::Direct(a) = r {
            f.handshakes.insert(a);
        }
    }

    fn violate(&mut self, v: Violation) {
        self.violation.get_or_insert(v);
    }

    pub fn probe_sent(&mut self, x: usize, token: Token, to: SocketAddr) {
        self.sides[x].sent_tokens.insert((token, to));
    }

    /// Marks `from` as proven only if `token` was previously sent to `from`.
    pub fn reply(&mut self, x: usize, token: Token, from: SocketAddr) {
        let f = &mut self.sides[x];
        if f.sent_tokens.contains(&(token, from)) {
            f.answered.insert(from);
        }
    }

    pub fn handshake(&mut self, x: usize, from: SocketAddr) {
        self.sides[x].handshakes.insert(from);
    }

    pub fn authenticated(&mut self, x: usize, from: SocketAddr) {
        self.sides[x].seen.insert(from);
    }

    /// Verifies that tunnel data to a direct remote only targets a proven or
    /// previously authenticated address.
    pub fn data(&mut self, x: usize, r: Remote) {
        let Remote::Direct(to) = r else { return };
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
        let direct_in = |set: &BTreeSet<SocketAddr>| match to {
            Remote::Direct(a) => set.contains(&a),
            _ => false,
        };
        match why {
            Why::Up => direct_in(&f.answered) && w.key(x, to) > w.key(x, from),
            Why::Roam => !matches!(to, Remote::Direct(_)) || direct_in(&f.seen),
            Why::Death => {
                if judge.false_death && f.clean && w.delivers(x, from) {
                    let v = Violation::FalseDeath {
                        side: x,
                        remote: from,
                    };
                    self.violate(v);
                }
                match to {
                    Remote::Direct(a) => self.sides[x].answered.contains(&a),
                    _ => true,
                }
            }
            Why::Handshake => !matches!(to, Remote::Direct(_)) || direct_in(&f.handshakes),
        }
    }

    /// Updates challenge cleanliness after each transition.
    pub fn step(&mut self, challenging: [bool; 2], remotes: [Remote; 2], w: &impl World) {
        for x in SIDES {
            let delivering = w.delivers(x, remotes[x]);
            let f = &mut self.sides[x];
            f.clean = challenging[x] && delivering && (!f.challenging || f.clean);
            f.challenging = challenging[x];
        }
    }
}
