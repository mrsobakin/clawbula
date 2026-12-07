//! Unit tests for individual [`PeerPath`] rules.

use alloc::vec;
use alloc::vec::Vec;
use core::net::SocketAddr;
use std::cell::Cell;

use ipnet::IpNet;

use super::*;
use crate::Instant;

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

const R: &str = "198.51.100.1:4242";
const X: &str = "198.51.100.2:4242";
const Y: &str = "198.51.100.3:4242";
const Z: &str = "198.51.100.4:4242";

fn c(moves: u16, echo: u16) -> Clock {
    Clock {
        moves,
        echo,
        follows: false,
    }
}

fn f(moves: u16, echo: u16) -> Clock {
    Clock {
        follows: true,
        ..c(moves, echo)
    }
}

struct World {
    hub: bool,
    leads: bool,
    relay: bool,
    /// Local networks: addresses in them are on-link.
    local: Vec<IpNet>,
    candidates: Vec<SocketAddr>,
    dead_since: Cell<Option<Instant>>,
    last_peer_data: Cell<Option<Instant>>,
    last_rx: Cell<Option<Instant>>,
    last_tx: Cell<Option<Instant>>,
    /// Nothing is allowed direct (below `Level::Direct`).
    isolated: bool,
}

impl World {
    fn snap(&self) -> Snapshot<'_> {
        Snapshot {
            hub: self.hub,
            leads: self.leads && !self.hub,
            relay: self.relay,
            candidates: Addrs::of(self.candidates.iter().copied()),
            dead_since: self.dead_since.get(),
            last_peer_data: self.last_peer_data.get(),
            last_tx: self.last_tx.get(),
            last_rx: self.last_rx.get(),
            local: &self.local,
            allow: if self.isolated {
                Allow::Nothing
            } else {
                Allow::Any
            },
        }
    }

    fn on_link(&mut self, a: &str) {
        self.local.push(IpNet::from(sa(a).ip()));
    }
}

#[derive(Default)]
struct Rng(u8);

impl Random for Rng {
    fn token(&mut self) -> Token {
        self.0 = self.0.wrapping_add(1);
        [self.0; PROBE_TOKEN_LEN]
    }
    fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
        (lo + hi) / 2
    }
}

/// Test harness initialized on a proven direct remote `R`.
struct T {
    m: PeerPath,
    w: World,
    rng: Rng,
    t0: Instant,
    now: Instant,
    out: Vec<Action>,
}

impl T {
    fn new() -> T {
        let t0 = Instant::now();
        let mut t = T {
            m: PeerPath::new(t0),
            w: World {
                hub: false,
                leads: true,
                relay: false,
                local: Vec::new(),
                candidates: Vec::new(),
                dead_since: Cell::new(None),
                last_peer_data: Cell::new(None),
                last_rx: Cell::new(None),
                last_tx: Cell::new(None),
                isolated: false,
            },
            rng: Rng::default(),
            t0,
            now: t0,
            out: Vec::new(),
        };
        let mut out = Vec::new();
        t.m.start(t0, Some(sa(R)), &t.w.snap(), &mut out);
        t.ev(Event::Probe {
            from: Some(sa(R)),
            token: [0xee; PROBE_TOKEN_LEN],
        });
        let p = t.m.core.paths_mut().entry(sa(R));
        p.proven_at = Some(t0);
        t.m.core.set_rounds(false, None);
        *t.m.core.probes_mut() = Default::default();
        t.out.clear();
        t
    }

    fn at(&mut self, ms: u64) {
        self.now = self.t0 + Duration::from_millis(ms);
    }

    fn ev(&mut self, e: Event) -> Vec<Action> {
        let mut out = Vec::new();
        self.m
            .handle(self.now, e, &self.w.snap(), &mut self.rng, &mut out);
        self.m.check_invariants().unwrap();
        self.out.extend(out.iter().cloned());
        out
    }

    /// Advances time to `ms`, firing every scheduled `Tick` along the way.
    fn run_to(&mut self, ms: u64) {
        let end = self.t0 + Duration::from_millis(ms);
        while let Some(w) = self.m.next_wake().filter(|w| *w <= end) {
            self.now = w.max(self.now);
            self.ev(Event::Tick);
        }
        self.now = end;
    }

    fn rx(&mut self, from: &str) -> Vec<Action> {
        let echo = self.m.clock().moves;
        self.rx_clock(from, c(0, echo))
    }

    fn rx_clock(&mut self, from: &str, clock: Clock) -> Vec<Action> {
        self.w.last_rx.set(Some(self.now));
        self.ev(Event::Rx {
            from: Some(sa(from)),
            clock,
        })
    }

    fn token(&self, to: &str) -> Token {
        self.out
            .iter()
            .rev()
            .find_map(|a| match a {
                Action::Probe { to: t, token, .. } if *t == sa(to) => Some(*token),
                _ => None,
            })
            .expect("probed")
    }

    fn answer(&mut self, to: &str) -> Vec<Action> {
        let token = self.token(to);
        self.ev(Event::Reply {
            from: Some(sa(to)),
            token,
        })
    }

    fn remote(&self) -> Remote {
        self.m.remote()
    }

    fn moved(&self, why: Why) -> bool {
        self.out
            .iter()
            .any(|a| matches!(a, Action::Note(Note::Moved { why: w, .. }) if *w == why))
    }

    fn decided(&self) -> bool {
        self.w.leads && self.m.clock().moves != 0
    }

    fn suspect(&mut self) {
        self.w.dead_since.set(Some(self.t0));
        self.w.last_tx.set(Some(self.t0));
        self.ev(Event::Tick);
        assert!(self.m.challenging());
    }
}

#[test]
fn the_follower_follows_the_leaders_packets() {
    let mut t = T::new();
    t.w.leads = false;
    t.at(1000);
    t.rx_clock(X, c(5, 0));
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert!(t.moved(Why::Roam));
    assert_eq!(t.m.clock(), f(1, 5));
}

#[test]
fn a_follow_with_our_data_unanswered_asks() {
    for unanswered in [false, true] {
        let mut t = T::new();
        t.w.leads = false;
        t.w.dead_since.set(unanswered.then_some(t.t0));
        t.at(1000);
        let out = t.rx_clock(X, c(5, 0));
        assert_eq!(t.remote(), Remote::Direct(sa(X)));
        assert_eq!(out.contains(&Action::Keepalive), unanswered);
    }
}

#[test]
fn the_follower_follows_the_leader_to_the_relay() {
    let mut t = T::new();
    t.w.leads = false;
    t.at(1000);
    t.ev(Event::Rx {
        from: None,
        clock: c(1, 0),
    });
    assert_eq!(t.remote(), Remote::Relay);
    assert_eq!(t.m.clock().echo, 1, "the echo");
}

#[test]
fn an_up_move_is_a_move() {
    let mut t = T::new();
    t.w.on_link(X);
    t.w.candidates = vec![sa(X)];
    t.at(1000);
    t.m.probe(t.now, sa(X), &t.w.snap(), &mut t.rng, &mut Vec::new());
    t.out.push(Action::Probe {
        to: sa(X),
        token: token_bytes(t.m.core.probes().iter().last().unwrap().1.token),
    });
    t.at(1050);
    t.answer(X);
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert!(t.moved(Why::Up));
    assert_eq!(t.m.clock().moves, 1);
    assert!(t.out.contains(&Action::Keepalive), "a packet the new way");
    // Packet from R predates our move: do not roam back.
    t.at(1060);
    t.rx_clock(R, c(0, 0));
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    // Follower echoes our move, then moves itself.
    t.at(1070);
    t.out.clear();
    t.rx_clock(Y, c(1, 1));
    assert_eq!(t.remote(), Remote::Direct(sa(Y)));
    assert_eq!(t.m.clock().moves, 2, "following a decision is a move");
    assert!(
        !t.out.contains(&Action::Keepalive),
        "following sends nothing"
    );
    // Packet from X predates our follow: do not roam back.
    t.at(1075);
    t.rx_clock(X, c(2, 1));
    assert_eq!(t.remote(), Remote::Direct(sa(Y)));
    // Source change to Z and back to Y under the same peer clock.
    t.at(1080);
    t.rx_clock(Z, c(1, 1));
    assert_eq!(t.remote(), Remote::Direct(sa(Z)));
    t.rx_clock(Y, c(1, 1));
    assert_eq!(t.remote(), Remote::Direct(sa(Y)));
    assert_eq!(t.m.clock().moves, 4, "there and back, two moves");
}

#[test]
fn following_the_peer_down_asks_for_a_round() {
    let mut t = T::new();
    t.w.on_link(X);
    t.w.candidates = vec![sa(X)];
    let p = t.m.core.paths_mut().entry(sa(X));
    p.proven_at = Some(t.t0);
    let mut out = Vec::new();
    t.m.set_remote(t.now, Remote::Direct(sa(X)), Why::Up, &mut out);
    t.at(1000);
    t.rx(R);
    assert_eq!(t.remote(), Remote::Direct(sa(R)));
    assert!(t.moved(Why::Roam));
    assert!(!t.moved(Why::Up), "no climb on a proof from before");
    t.run_to(1200);
    t.answer(X);
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert!(t.moved(Why::Up));
}

#[test]
fn no_up_move_past_the_rate_bound() {
    let mut t = T::new();
    for _ in 0..MAX_MOVES {
        t.m.heur.limits.moves.push(t.t0);
    }
    t.w.on_link(X);
    let p = t.m.core.paths_mut().entry(sa(X));
    p.proven_at = Some(t.t0);
    t.at(1000);
    t.ev(Event::TrafficCheck);
    t.m.climb(t.now, &t.w.snap(), &mut Vec::new());
    assert_eq!(t.remote(), Remote::Direct(sa(R)));
    t.m.heur.limits.moves = Default::default();
    let mut out = Vec::new();
    t.m.climb(t.now, &t.w.snap(), &mut out);
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
}

#[test]
fn following_never_waits() {
    let mut t = T::new();
    for _ in 0..MAX_MOVES {
        t.m.heur.limits.moves.push(t.t0);
    }
    t.at(1000);
    t.rx_clock(X, c(4, 0));
    assert_eq!(t.remote(), Remote::Direct(sa(X)), "a new move");
    t.rx_clock(Y, c(4, 0));
    assert_eq!(t.remote(), Remote::Direct(sa(Y)), "its source moved");
    assert_eq!(t.m.heur.limits.moves.iter().count(), MAX_MOVES);
}

#[test]
fn a_follow_of_our_follow_is_a_reflection() {
    let mut t = T::new();
    t.at(1000);
    t.rx_clock(X, c(1, 0));
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert_eq!(t.m.clock(), f(1, 1));
    let back = f(2, 1);
    t.out.clear();
    t.rx_clock(Y, back);
    assert_eq!(t.remote(), Remote::Direct(sa(X)), "a reflection");
    assert!(t.out.is_empty());
    assert!(!t.m.gates().rx_needed(Some(sa(Y)), true, back));
    assert!(t.m.gates().rx_needed(Some(sa(Z)), true, back));
    t.rx_clock(Z, back);
    assert_eq!(t.remote(), Remote::Direct(sa(Z)), "its source moved");
    assert_eq!(t.m.clock(), c(2, 2), "no follow of a move");

    let mut t = T::new();
    t.w.leads = false;
    t.at(1000);
    t.rx_clock(X, c(1, 0));
    t.rx_clock(Y, f(2, 1));
    assert_eq!(t.remote(), Remote::Direct(sa(Y)), "the follower follows");
}

#[test]
fn a_follow_of_our_decision_is_followed() {
    let mut t = T::new();
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    t.run_to(6100);
    t.answer(X);
    let deadline = t.m.core.challenge().unwrap().deadline;
    t.run_to(deadline.duration_since(t.t0).as_millis() as u64);
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert_eq!(t.m.clock(), c(1, 0), "a decision");
    t.rx_clock(Y, f(1, 1));
    assert_eq!(t.remote(), Remote::Direct(sa(Y)));
    assert_eq!(t.m.clock(), f(2, 1));
    t.rx_clock(Z, f(2, 2));
    assert_eq!(t.remote(), Remote::Direct(sa(Y)), "a reflection");
}

#[test]
fn a_leader_with_no_remote_follows_any_packet() {
    let mut t = T::new();
    let mut out = Vec::new();
    t.m.set_remote(t.now, Remote::None, Why::Death, &mut out);
    t.at(1000);
    let echo = t.m.clock().moves.wrapping_add(1);
    t.rx_clock(X, c(3, echo));
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert_eq!(t.m.heur.limits.moves.iter().count(), 0);
}

#[test]
fn a_death_decides_unless_no_path_is_left() {
    let mut t = T::new();
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    t.run_to(6100);
    t.answer(X);
    let deadline = t.m.core.challenge().unwrap().deadline;
    t.run_to(deadline.duration_since(t.t0).as_millis() as u64);
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert!(t.moved(Why::Death));
    assert!(t.decided());

    let mut t = T::new();
    t.at(5000);
    t.suspect();
    t.run_to(20_000);
    assert_eq!(t.remote(), Remote::None);
    assert!(t.out.contains(&Action::Rehandshake));
    assert!(!t.decided());
}

#[test]
fn a_death_resets_the_backoffs() {
    let mut t = T::new();
    t.w.relay = true;
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    t.run_to(6100);
    let deadline = t.m.core.challenge().unwrap().deadline;
    t.run_to(deadline.duration_since(t.t0).as_millis() as u64);
    assert_eq!(t.remote(), Remote::Relay);
    assert!(t.moved(Why::Death));
    let p = t.m.core.paths().get(&sa(X)).expect("X");
    assert_eq!((p.failures, p.retry_at), (0, None));
}

#[test]
fn a_followers_death_moves_on() {
    let mut t = T::new();
    t.w.leads = false;
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    t.run_to(6100);
    t.answer(X);
    let deadline = t.m.core.challenge().unwrap().deadline;
    t.run_to(deadline.duration_since(t.t0).as_millis() as u64);
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    assert!(t.moved(Why::Death));
    assert!(t.out.contains(&Action::Keepalive));
    assert!(!t.out.contains(&Action::Rehandshake));
    assert_eq!(t.m.clock().moves, 1);
}

#[test]
fn our_network_change_sends_a_keepalive() {
    let mut t = T::new();
    t.w.last_rx.set(Some(t.t0));
    t.at(1000);
    t.ev(Event::NetworkChange);
    assert_eq!(t.remote(), Remote::Direct(sa(R)));
    assert!(!t.decided());
    assert!(!t.out.contains(&Action::Keepalive));
    t.at(1020);
    let out = t.ev(Event::Probe {
        from: Some(sa(R)),
        token: [0xef; PROBE_TOKEN_LEN],
    });
    assert!(out.contains(&Action::Keepalive), "the peer punched");
    t.at(1040);
    assert!(t.answer(R).contains(&Action::Keepalive));
    // Once `moved` is cleared, further probes do not trigger keepalives.
    t.at(1060);
    let out = t.ev(Event::Probe {
        from: Some(sa(R)),
        token: [0xf0; PROBE_TOKEN_LEN],
    });
    assert!(!out.contains(&Action::Keepalive));
}

#[test]
fn a_probe_from_the_remote_during_a_challenge_gets_a_keepalive() {
    let mut t = T::new();
    t.w.last_rx.set(Some(t.t0));
    t.at(1000);
    t.ev(Event::NetworkChange);
    t.at(2000);
    t.suspect();
    t.at(2200);
    let out = t.ev(Event::Probe {
        from: Some(sa(R)),
        token: [0xef; PROBE_TOKEN_LEN],
    });
    assert!(out.contains(&Action::Keepalive));
}

#[test]
fn a_reply_to_another_probe_of_the_remote_ends_its_challenge() {
    for (to, from, ends) in [(R, R, true), (R, X, true), (X, X, false)] {
        let mut t = T::new();
        t.w.last_rx.set(Some(t.t0));
        t.w.candidates = vec![sa(X)];
        t.at(1000);
        t.suspect();
        let challenge = t.token(R);
        t.at(1200);
        t.ev(Event::NetworkChange);
        let token = t.token(to);
        assert_ne!(token, challenge);
        let sent = t.m.sent(&token).expect("ours");
        assert_eq!(
            (sent.to, sent.challenge),
            (sa(to), ends),
            "{to} from {from}"
        );
        t.at(1220);
        t.ev(Event::Reply {
            from: Some(sa(from)),
            token,
        });
        assert_eq!(t.m.challenging(), !ends, "{to} from {from}");
        if ends {
            assert!(t.m.sent(&challenge).is_none(), "the challenge's own");
        }
    }
}

#[test]
fn a_reply_from_before_our_network_change_does_not_end_the_keepalives() {
    let mut t = T::new();
    t.w.last_rx.set(Some(t.t0));
    t.at(1500);
    t.suspect();
    let old = t.token(R);
    t.at(2000);
    t.ev(Event::NetworkChange);
    t.at(2020);
    let out = t.ev(Event::Reply {
        from: Some(sa(R)),
        token: old,
    });
    assert!(!out.contains(&Action::Keepalive));
    t.at(2040);
    let out = t.ev(Event::Probe {
        from: Some(sa(R)),
        token: [0xef; PROBE_TOKEN_LEN],
    });
    assert!(out.contains(&Action::Keepalive));
}

#[test]
fn followers_do_not_climb() {
    for hub in [false, true] {
        let mut t = T::new();
        t.w.hub = hub;
        t.w.leads = false;
        t.w.on_link(X);
        let p = t.m.core.paths_mut().entry(sa(X));
        p.proven_at = Some(t.t0);
        t.at(1000);
        t.m.climb(t.now, &t.w.snap(), &mut t.out);
        assert_eq!(t.remote(), Remote::Direct(sa(R)), "hub {hub}");
        assert!(!t.decided());
    }
}

#[test]
fn a_probe_from_elsewhere_moves_nothing() {
    let mut t = T::new();
    t.at(1000);
    let out = t.ev(Event::Probe {
        from: Some(sa(X)),
        token: [0xaa; PROBE_TOKEN_LEN],
    });
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::ProbeReply { to, .. } if *to == sa(X)))
    );
    assert_eq!(t.remote(), Remote::Direct(sa(R)));
    assert!(!t.m.challenging());
}

#[test]
fn a_punch_request_probes_its_candidates() {
    let mut t = T::new();
    t.at(1000);
    let cands = Candidates::new(&[sa(X), sa(R)]);
    let out = t.ev(Event::PunchRequest { cands });
    for a in [sa(X), sa(R)] {
        let n = out
            .iter()
            .filter(|o| matches!(o, Action::Probe { to, .. } if *to == a))
            .count();
        assert_eq!(n, 1, "{a}");
    }
    assert!(t.m.candidates(&t.w.snap()).contains(sa(X)));
    assert_eq!(t.remote(), Remote::Direct(sa(R)));
    for _ in 1..MAX_PUNCHES {
        t.ev(Event::PunchRequest { cands });
    }
    let out = t.ev(Event::PunchRequest { cands });
    assert!(out.contains(&Action::Note(Note::Ignored)));
    t.at(1000 + PUNCH_WINDOW.as_millis() as u64);
    let out = t.ev(Event::PunchRequest { cands });
    assert!(!out.contains(&Action::Note(Note::Ignored)));
}

#[test]
fn leaving_no_path_resets_the_backoffs() {
    let mut t = T::new();
    let mut out = Vec::new();
    t.m.set_remote(t.now, Remote::None, Why::Death, &mut out);
    let p = t.m.core.paths_mut().entry(sa(Y));
    p.failures = 3;
    p.retry_at = Some(t.t0 + Duration::from_secs(60));
    t.at(1000);
    t.ev(Event::Handshake {
        from: Some(sa(X)),
        message2: false,
        cands: Default::default(),
        dead: false,
    });
    assert_eq!(t.remote(), Remote::Direct(sa(X)));
    let p = t.m.core.paths().get(&sa(Y)).expect("Y");
    assert_eq!((p.failures, p.retry_at), (0, None));
}

#[test]
fn a_handshake_after_the_peer_was_dead_resets_the_backoffs() {
    for dead in [false, true] {
        let mut t = T::new();
        t.w.relay = true;
        let mut out = Vec::new();
        t.m.set_remote(t.now, Remote::Relay, Why::Death, &mut out);
        let p = t.m.core.paths_mut().entry(sa(Y));
        p.failures = 3;
        p.retry_at = Some(t.t0 + Duration::from_secs(60));
        t.at(1000);
        t.ev(Event::Handshake {
            from: None,
            message2: false,
            cands: Default::default(),
            dead,
        });
        assert_eq!(t.remote(), Remote::Relay);
        let p = t.m.core.paths().get(&sa(Y)).expect("Y");
        assert_eq!((p.failures, p.retry_at) == (0, None), dead);
        assert_eq!(t.m.core.want_round(), dead);
    }
}

#[test]
fn a_handshake_from_elsewhere_challenges_the_remote() {
    for (from, challenged) in [(None, true), (Some(sa(X)), true), (Some(sa(R)), false)] {
        let mut t = T::new();
        t.w.relay = true;
        t.at(1000);
        t.ev(Event::Handshake {
            from,
            message2: false,
            cands: Default::default(),
            dead: false,
        });
        assert_eq!(t.remote(), Remote::Direct(sa(R)));
        assert_eq!(t.m.challenging(), challenged, "{from:?}");
    }
}

#[test]
fn a_probe_from_a_better_path_triggers_a_check() {
    let mut t = T::new();
    t.w.on_link(X);
    t.at(1000);
    let out = t.ev(Event::Probe {
        from: Some(sa(X)),
        token: [0xaa; PROBE_TOKEN_LEN],
    });
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Probe { to, .. } if *to == sa(X)))
    );
}

#[test]
fn a_message_2_from_a_better_path_is_probed() {
    let mut t = T::new();
    t.w.on_link(X);
    t.at(1000);
    let out = t.ev(Event::Handshake {
        from: Some(sa(X)),
        message2: true,
        cands: Default::default(),
        dead: false,
    });
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Probe { to, .. } if *to == sa(X)))
    );
}

#[test]
fn an_on_link_remote_dies_with_its_network() {
    let mut t = T::new();
    t.m.core.set_class(Some(Class::OnLink));
    t.w.last_rx.set(Some(t.t0));
    t.at(1000);
    t.ev(Event::NetworkChange);
    assert_eq!(t.remote(), Remote::None);
}

#[test]
fn a_quiet_peer_is_suspected_later() {
    let mut t = T::new();
    t.at(5000);
    t.suspect();
    t.at(5050);
    t.answer(R);
    assert!(!t.m.challenging());
    t.w.dead_since.set(Some(t.now));
    let due = 5050 + 1000 + QUIET.as_millis() as u64;
    t.run_to(due - 100);
    assert!(!t.m.challenging(), "within the quiet grace");
    t.run_to(due + 100);
    assert!(t.m.challenging());
    // Peer data clears quiet grace, restoring normal 3-RTT suspicion.
    t.at(due + 200);
    t.w.last_peer_data.set(Some(t.now));
    t.answer(R);
    t.w.dead_since.set(Some(t.now));
    t.ev(Event::Tick);
    t.run_to(due + 200 + 1100);
    assert!(t.m.challenging());
}

#[test]
fn a_probe_from_a_probed_address_restarts_ours() {
    let mut t = T::new();
    t.w.on_link(X);
    t.at(1000);
    t.m.probe(t.now, sa(X), &t.w.snap(), &mut t.rng, &mut Vec::new());
    t.m.core.probes_mut().set_tries(sa(X), PROBE_TRIES);
    t.at(1010);
    t.ev(Event::Probe {
        from: Some(sa(X)),
        token: [0xab; PROBE_TOKEN_LEN],
    });
    let (_, p) =
        t.m.core
            .probes()
            .iter()
            .find(|(to, _)| *to == sa(X))
            .unwrap();
    assert_eq!(p.tries, 1);
    t.m.core.probes_mut().set_tries(sa(X), PROBE_TRIES);
    t.at(1020);
    t.ev(Event::Probe {
        from: Some(sa(X)),
        token: [0xac; PROBE_TOKEN_LEN],
    });
    let (_, p) =
        t.m.core
            .probes()
            .iter()
            .find(|(to, _)| *to == sa(X))
            .unwrap();
    assert_eq!(p.tries, PROBE_TRIES, "not twice");
}

#[test]
fn the_path_table_stays_bounded() {
    let mut t = T::new();
    let addr = |net: u8, i: u32| SocketAddr::from(([198, net, (i >> 8) as u8, i as u8], 4242));
    for i in 0..300u32 {
        t.at(1000 + u64::from(i) * 1000);
        t.ev(Event::Probe {
            from: Some(addr(18, i)),
            token: [i as u8; PROBE_TOKEN_LEN],
        });
        t.ev(Event::PunchRequest {
            cands: Candidates::new(&[addr(19, i)]),
        });
        t.ev(Event::Tick);
        assert!(t.m.core.paths().len() <= MAX_PATHS, "{i}");
    }
    assert!(t.m.core.paths().contains_key(&sa(R)));
    assert!(t.m.core.paths().contains_key(&addr(18, 299)));
}

fn probes_to(out: &[Action], to: &str) -> usize {
    (out.iter())
        .filter(|a| matches!(a, Action::Probe { to: t, .. } if *t == sa(to)))
        .count()
}

/// Checks that only actions the data path can execute directly are emitted.
fn sends_nothing(out: &[Action]) -> bool {
    (out.iter()).all(|a| matches!(a, Action::Punch(_) | Action::Wake | Action::Note(_)))
}

#[test]
fn a_network_change_waits_for_the_next_use() {
    for used in [Event::TrafficCheck, Event::IdleResume, Event::Tick] {
        let mut t = T::new();
        t.w.candidates = vec![sa(X)];
        t.at(30_000);
        let out = t.ev(Event::NetworkChange);
        assert!(out.iter().all(|a| matches!(a, Action::Note(_))), "{out:?}");
        assert_eq!(t.m.change(), Change::Kept);
        t.at(60_000);
        t.ev(Event::Tick);
        assert_eq!(t.m.change(), Change::Kept, "a tick on an idle tunnel");
        if used != Event::Tick {
            let out = t.ev(used);
            assert!(sends_nothing(&out), "{used:?}: {out:?}");
            assert!(out.contains(&Action::Wake), "{used:?}");
            assert_eq!(t.m.change(), Change::Due);
        }
        t.w.last_tx.set(Some(t.now));
        let mut out = t.out.clone();
        out.extend(t.ev(Event::Tick));
        assert_eq!(t.m.change(), Change::No, "{used:?}");
        assert!(t.m.moved(), "{used:?}");
        assert!(probes_to(&out, X) == 1, "{used:?}: {out:?}");
        assert_eq!(
            (out.iter())
                .filter(|a| matches!(a, Action::Punch(_)))
                .collect::<Vec<_>>(),
            [&Action::Punch(PunchReason::NetworkChange)],
            "{used:?}: one punch request"
        );
    }
}

#[test]
fn an_idle_on_link_remote_dies_at_the_next_use() {
    let mut t = T::new();
    t.m.core.set_class(Some(Class::OnLink));
    t.at(30_000);
    t.ev(Event::NetworkChange);
    assert_eq!(t.remote(), Remote::Direct(sa(R)));
    t.at(60_000);
    t.ev(Event::IdleResume);
    assert_eq!(t.remote(), Remote::Direct(sa(R)));
    t.ev(Event::Tick);
    assert_eq!(t.remote(), Remote::None);
    assert!(t.out.contains(&Action::Rehandshake));
    assert!(!t.m.challenging());
}

#[test]
fn an_idle_resume_challenges_the_remote() {
    for change in [false, true] {
        let mut t = T::new();
        t.w.candidates = vec![sa(X)];
        t.at(30_000);
        if change {
            t.ev(Event::NetworkChange);
        }
        t.at(60_000);
        let out = t.ev(Event::IdleResume);
        assert!(sends_nothing(&out), "change {change}: {out:?}");
        assert!(t.m.resumed());
        t.ev(Event::Tick);
        assert!(!t.m.resumed());
        assert!(t.m.challenging(), "change {change}");
        assert_eq!(probes_to(&t.out, R), 1, "change {change}: {:?}", t.out);
        assert_eq!(t.m.challenge().unwrap().after_move, change);
        let punches = t.out.iter().filter(|a| matches!(a, Action::Punch(_)));
        assert_eq!(punches.count(), 1, "change {change}");
        t.at(60_050);
        t.answer(R);
        assert!(!t.m.challenging());
        assert!(t.m.answered().is_some());
    }
}

/// Isolation, witnessed: with nothing allowed, no event probes, replies, or
/// adopts a direct remote, though the same events do all of that when allowed.
#[test]
fn nothing_allowed_goes_nowhere_direct() {
    for isolated in [false, true] {
        let mut m = PeerPath::new(Instant::from_nanos(1 << 40));
        let mut t = T::new();
        t.w.isolated = isolated;
        t.w.relay = true;
        t.w.candidates = vec![sa(X)];
        let mut out = Vec::new();
        m.start(t.now, None, &t.w.snap(), &mut out);
        let events = [
            Event::Handshake {
                from: Some(sa(Y)),
                message2: true,
                cands: Candidates::new(&[sa(X)]),
                dead: false,
            },
            Event::Probe {
                from: Some(sa(X)),
                token: [7; PROBE_TOKEN_LEN],
            },
            Event::PunchRequest {
                cands: Candidates::new(&[sa(Z)]),
            },
            Event::TrafficCheck,
            Event::Tick,
            Event::Rx {
                from: Some(sa(X)),
                clock: c(1, 0),
            },
        ];
        for (i, e) in events.into_iter().enumerate() {
            t.at(1000 * (i as u64 + 1));
            m.handle(t.now, e, &t.w.snap(), &mut t.rng, &mut out);
            m.check_invariants().unwrap();
        }
        let direct = out
            .iter()
            .filter(|a| matches!(a, Action::Probe { .. } | Action::ProbeReply { .. }))
            .count();
        assert_eq!(direct == 0, isolated, "{out:?}");
        assert_eq!(matches!(m.remote(), Remote::Direct(_)), !isolated);
    }
}

/// A relay-started peer knows no address of its peer, yet may ask it to
/// punch (the policy allows direct paths); with nothing allowed it never
/// does, so no candidate is disclosed.
#[test]
fn a_relayed_peer_punches_unless_isolated() {
    for isolated in [false, true] {
        let mut m = PeerPath::new(Instant::from_nanos(1 << 40));
        let mut t = T::new();
        t.w.isolated = isolated;
        t.w.relay = true;
        let mut out = Vec::new();
        m.start(t.now, None, &t.w.snap(), &mut out);
        assert_eq!(m.remote(), Remote::Relay);
        t.at(1000);
        m.handle(t.now, Event::IdleResume, &t.w.snap(), &mut t.rng, &mut out);
        m.check_invariants().unwrap();
        let punches = out
            .iter()
            .filter(|a| matches!(a, Action::Punch(_)))
            .collect::<Vec<_>>();
        if isolated {
            assert_eq!(punches, [] as [&Action; 0], "{out:?}");
        } else {
            assert_eq!(
                punches,
                [&Action::Punch(PunchReason::IdleResume)],
                "{out:?}"
            );
        }
    }
}

/// Rules allowing some network vouch for a punch request; rules allowing
/// nothing (or no rules) do not.
#[test]
fn the_rules_vouch_for_a_punch_only_if_they_allow_something() {
    let allow: IpNet = "10.0.0.0/8".parse().unwrap();
    let deny: IpNet = "0.0.0.0/0".parse().unwrap();
    let rules = [(allow, true), (deny, false)];
    let w = Allow::Rules(&rules).witness().unwrap();
    assert!(Allow::Rules(&rules).allows(w));
    assert_eq!(Allow::Rules(&[(deny, false)]).witness(), None);
    assert_eq!(Allow::Rules(&[]).witness(), None);
    assert_eq!(Allow::Nothing.witness(), None);
    assert!(Allow::Any.witness().is_some_and(|ip| Allow::Any.allows(ip)));

    // Longer nested deny rules that shadow an allow rule's network address.
    for case in [
        vec![
            ("10.0.0.0/24".parse().unwrap(), false),
            ("10.0.0.0/8".parse().unwrap(), true),
        ],
        vec![
            ("0.0.0.0/8".parse().unwrap(), false),
            ("0.0.0.0/0".parse().unwrap(), true),
        ],
        vec![
            ("192.168.0.0/24".parse().unwrap(), false),
            ("192.168.0.0/16".parse().unwrap(), true),
            ("0.0.0.0/0".parse().unwrap(), false),
        ],
        vec![
            ("2001:db8::/64".parse().unwrap(), false),
            ("2001:db8::/32".parse().unwrap(), true),
        ],
    ] {
        let a = Allow::Rules(&case);
        let w = a.witness().expect("nested deny leaves allowed addresses");
        assert!(a.allows(w), "witness {w} must be allowed");
    }

    // Two halves covering the entire allow rule leave no allowed address.
    let covered = [
        ("10.0.0.0/25".parse().unwrap(), false),
        ("10.0.0.128/25".parse().unwrap(), false),
        ("10.0.0.0/24".parse().unwrap(), true),
    ];
    assert_eq!(Allow::Rules(&covered).witness(), None);
}
