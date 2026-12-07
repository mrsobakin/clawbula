//! Unit tests for individual [`PeerPath`] rules (decision-epoch roaming,
//! liveness, relays as paths, and discovery).

use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use std::cell::Cell;

use ipnet::IpNet;

use super::gates::HALF;
use super::*;
use crate::Instant;

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn d(s: &str) -> Remote {
    Remote::Direct(sa(s))
}

const R: &str = "198.51.100.1:4242";
const X: &str = "198.51.100.2:4242";
const Y: &str = "198.51.100.3:4242";
const Z: &str = "198.51.100.4:4242";
const RELAY: &str = "192.0.2.10";
const RELAY2: &str = "192.0.2.11";

fn relay() -> Remote {
    Remote::Relay(RELAY.parse().unwrap())
}

fn tag(epoch: u16) -> RouteTag {
    RouteTag {
        epoch,
        followed: false,
        poll: false,
    }
}

fn followed(epoch: u16) -> RouteTag {
    RouteTag {
        followed: true,
        ..tag(epoch)
    }
}

struct World {
    hub: bool,
    leads: bool,
    relays: Vec<IpAddr>,
    /// Local networks: addresses in them are on-link.
    local: Vec<IpNet>,
    candidates: Vec<SocketAddr>,
    dead_since: Cell<Option<Instant>>,
    last_peer_data: Cell<Option<Instant>>,
    big: u16,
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
            relays: &self.relays,
            candidates: Addrs::of(self.candidates.iter().copied()),
            dead_since: self.dead_since.get(),
            last_peer_data: self.last_peer_data.get(),
            big: self.big,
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

    fn with_relay(&mut self) {
        self.relays = vec![RELAY.parse().unwrap()];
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

/// Test harness initialized on a direct remote `R` proven at full size, at
/// epoch 0, as the leader.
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
        let t0 = Instant::from_nanos(1 << 40);
        let mut t = T {
            m: PeerPath::new(t0),
            w: World {
                hub: false,
                leads: true,
                relays: Vec::new(),
                local: Vec::new(),
                candidates: Vec::new(),
                dead_since: Cell::new(None),
                last_peer_data: Cell::new(None),
                big: 0,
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
        t.m.start(t0, d(R), 0, &t.w.snap(), &mut out);
        t.prove(R, FULL_MIN);
        t.m.core.set_rounds(false, None);
        *t.m.core.probes_mut() = Default::default();
        t.out.clear();
        t
    }

    /// Stages a proof of `a` at `size`.
    fn prove(&mut self, a: &str, size: u16) {
        let p = self.m.core.paths_mut().entry(sa(a));
        p.proven_at = Some(self.now);
        p.size = size;
    }

    fn at(&mut self, ms: u64) {
        self.now = self.t0 + Duration::from_millis(ms);
    }

    fn ms(&self, i: Instant) -> u64 {
        i.duration_since(self.t0).as_millis() as u64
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
        let mut ticks = 0;
        while let Some(w) = self.m.next_wake().filter(|w| *w <= end) {
            self.now = w.max(self.now);
            self.ev(Event::Tick);
            ticks += 1;
            assert!(ticks < 10_000, "a timer a tick never clears: {:?}", self.m);
        }
        self.now = end;
    }

    /// A roaming packet from `from` with route word `tag`.
    fn rx_at(&mut self, from: Remote, tag: RouteTag, first_ack: bool) -> Vec<Action> {
        self.w.last_rx.set(Some(self.now));
        self.ev(Event::Rx {
            from,
            tag,
            first_ack,
        })
    }

    fn rx(&mut self, from: &str, tag: RouteTag) -> Vec<Action> {
        self.rx_at(d(from), tag, false)
    }

    /// A roaming packet at our own epoch.
    fn rx_ours(&mut self, from: &str) -> Vec<Action> {
        let e = self.m.epoch();
        self.rx(from, tag(e))
    }

    fn probe_from(&mut self, from: Remote, token: u8, size: u16) -> Vec<Action> {
        self.ev(Event::Probe {
            from,
            token: [token; PROBE_TOKEN_LEN],
            size,
        })
    }

    fn token_to(&self, to: Remote) -> (Token, u16) {
        self.out
            .iter()
            .rev()
            .find_map(|a| match a {
                Action::Probe { to: t, token, size } if *t == to => Some((*token, *size)),
                _ => None,
            })
            .expect("probed")
    }

    fn token(&self, to: &str) -> Token {
        self.token_to(d(to)).0
    }

    /// Answers the latest probe of `to` at its own size.
    fn answer_to(&mut self, to: Remote) -> Vec<Action> {
        let (token, size) = self.token_to(to);
        self.ev(Event::Reply {
            from: to,
            token,
            size,
        })
    }

    fn answer(&mut self, to: &str) -> Vec<Action> {
        self.answer_to(d(to))
    }

    fn remote(&self) -> Remote {
        self.m.remote()
    }

    fn moved(&self, why: Why) -> bool {
        self.out
            .iter()
            .any(|a| matches!(a, Action::Note(Note::Moved { why: w, .. }) if *w == why))
    }

    fn moves(&self) -> usize {
        (self.out.iter())
            .filter(|a| matches!(a, Action::Note(Note::Moved { .. })))
            .count()
    }

    fn suspect(&mut self) {
        self.w.dead_since.set(Some(self.t0));
        self.w.last_tx.set(Some(self.t0));
        self.ev(Event::Tick);
        assert!(self.m.challenging());
    }

    /// Ticks until a probe of `to` goes out, then answers it: a path is
    /// proven only by a reply to a probe in flight.
    fn race(&mut self, to: Remote) {
        let mut ticks = 0;
        while probes_to(&self.out, to) == 0 {
            ticks += 1;
            assert!(ticks < 10_000, "never probed: {:?}", self.m);
            let w = self.m.next_wake().expect("a timer");
            self.now = w.max(self.now);
            self.ev(Event::Tick);
        }
        self.answer_to(to);
    }

    /// Promotes to on-link `a` (proven at full size): a decision of ours.
    fn climb_to(&mut self, a: &str) {
        self.w.on_link(a);
        self.prove(a, FULL_MIN);
        self.m
            .climb(self.now, &self.w.snap(), &mut self.rng, &mut self.out);
        assert_eq!(self.remote(), d(a));
        assert!(self.m.mine());
    }

    /// Runs to the running challenge's deadline.
    fn expire(&mut self) {
        let deadline = self.m.core.challenge().unwrap().deadline;
        self.run_to(self.ms(deadline));
    }
}

fn probes_to(out: &[Action], to: Remote) -> usize {
    (out.iter())
        .filter(|a| matches!(a, Action::Probe { to: t, .. } if *t == to))
        .count()
}

/// Checks that only actions the data path can execute directly are emitted.
fn sends_nothing(out: &[Action]) -> bool {
    (out.iter()).all(|a| matches!(a, Action::Punch(_) | Action::Wake | Action::Note(_)))
}

// ---- Decision-epoch roaming ---------------------------------------------

/// `Roam0RTT`: an oblivious NAT rebind (a new source at our epoch) is
/// followed on its first packet, as a move of the peer's (not ours, marked
/// until acknowledged), without minting an epoch.
#[test]
fn a_rebind_is_followed_on_its_first_packet() {
    for leads in [false, true] {
        let mut t = T::new();
        t.w.leads = leads;
        t.at(1000);
        let out = t.rx(X, tag(0));
        assert_eq!(t.remote(), d(X), "leads {leads}");
        assert!(t.moved(Why::Roam));
        assert_eq!(t.m.epoch(), 0, "a follow mints nothing");
        assert!(!t.m.mine() && t.m.marked() && !t.m.confirmed());
        assert!(t.m.tag().followed && t.m.tag().poll);
        assert!(!out.contains(&Action::Keepalive), "following sends nothing");
        assert_eq!(t.m.fallback(), d(R), "the left remote, while unconfirmed");
        // The first acknowledgement of a packet sent the new way confirms it.
        t.at(1050);
        t.rx_at(d(X), tag(0), true);
        assert!(!t.m.marked() && t.m.confirmed());
        assert_eq!(t.m.fallback(), Remote::None);
        assert!(!t.m.tag().followed && !t.m.tag().poll);
    }
}

/// Only a confirmed direct remote is remembered for its address family
/// (and probed as a candidate since): a raced copy from a spoofed address
/// of the other family, followed for one packet, never is, while a
/// genuine move there is once acknowledged.
#[test]
fn a_raced_copy_from_the_other_family_is_never_remembered() {
    const S6: &str = "[2001:db8::66]:31337";
    const Y6: &str = "[2001:db8::7]:4242";
    let mut t = T::new();
    t.w.candidates = vec![sa(X)];
    t.w.on_link(X);
    assert_eq!(t.m.remembered(), [Some(sa(R)), None]);
    // On IPv4 R, a raced copy from IPv6 S6 moves the remote; the genuine
    // source's next packet takes it back, and acknowledges it.
    t.at(1000);
    t.rx(S6, tag(0));
    assert_eq!(t.remote(), d(S6), "the raced copy moved it");
    assert!(!t.m.confirmed());
    assert_eq!(t.m.remembered(), [Some(sa(R)), None], "S6 unconfirmed");
    t.at(1010);
    t.rx(R, tag(0));
    assert_eq!(t.remote(), d(R));
    t.at(1050);
    t.rx_at(d(R), tag(0), true);
    assert!(t.m.confirmed());
    assert_eq!(t.m.remembered(), [Some(sa(R)), None]);
    // Rounds never probe it (they do probe the view's X: non-vacuous).
    t.w.last_tx.set(Some(t.now));
    t.ev(Event::TrafficCheck);
    t.run_to(60_000);
    assert!(probes_to(&t.out, d(X)) > 0, "{:?}", t.out);
    assert_eq!(probes_to(&t.out, d(S6)), 0, "{:?}", t.out);
    // A genuine move to IPv6 Y6 is remembered once acknowledged.
    t.at(61_000);
    t.rx(Y6, tag(0));
    assert_eq!(t.remote(), d(Y6));
    assert_eq!(t.m.remembered(), [Some(sa(R)), None]);
    t.at(61_050);
    t.rx_at(d(Y6), tag(0), true);
    assert!(t.m.confirmed());
    assert_eq!(t.m.remembered(), [Some(sa(R)), Some(sa(Y6))]);
}

#[test]
fn a_follow_with_our_data_unanswered_asks() {
    for unanswered in [false, true] {
        let mut t = T::new();
        t.w.dead_since.set(unanswered.then_some(t.t0));
        t.at(1000);
        let out = t.rx(X, tag(0));
        assert_eq!(t.remote(), d(X));
        assert_eq!(out.contains(&Action::Keepalive), unanswered);
    }
}

/// Relays are paths: a packet through a relay at our epoch is a rebind
/// like any other.
#[test]
fn a_relayed_packet_is_followed_like_a_rebind() {
    let mut t = T::new();
    t.w.with_relay();
    t.at(1000);
    t.rx_at(relay(), tag(0), false);
    assert_eq!(t.remote(), relay());
    assert_eq!(t.m.heard(), relay());
}

/// `NoYank`: a packet from before our own decision (an older epoch) never
/// moves the remote, the epoch, or the last source acted on.
#[test]
fn an_older_epoch_never_yanks() {
    let mut t = T::new();
    t.m.core.set_epoch(9);
    t.at(1000);
    for e in [8, 0, 9 + HALF, 4095] {
        let out = t.rx(X, tag(e));
        assert_eq!(t.remote(), d(R), "epoch {e}");
        assert_eq!(t.m.epoch(), 9);
        assert_eq!(t.m.heard(), d(R));
        assert!(
            !out.iter()
                .any(|a| matches!(a, Action::Note(Note::Moved { .. })))
        );
    }
}

/// `FollowEpoch`: a newer epoch is a newer deliberate decision of the peer:
/// adopt it with its source (only the epoch if it comes from the remote).
#[test]
fn a_newer_epoch_is_adopted() {
    let mut t = T::new();
    t.at(1000);
    t.rx(R, tag(3));
    assert_eq!((t.remote(), t.m.epoch()), (d(R), 3), "from the remote");
    t.rx(X, tag(5));
    assert_eq!((t.remote(), t.m.epoch()), (d(X), 5), "from elsewhere");
    assert!(!t.m.mine());
    // Epochs wrap: 4095 is older than 5, 4 is older, 6 newer.
    t.rx(Y, tag(4095));
    assert_eq!(t.remote(), d(X));
    t.rx(Y, tag(6));
    assert_eq!((t.remote(), t.m.epoch()), (d(Y), 6));
}

/// `LooseNatStops`: behind loose per-destination NATs both sides follow each
/// other; the second hop (the first acknowledgement of our follow, itself a
/// follow of ours) is reflected: we stay, and poll the remote.
#[test]
fn a_follow_of_our_follow_is_reflected() {
    let mut t = T::new();
    t.at(1000);
    t.rx(X, tag(0));
    assert_eq!(t.remote(), d(X));
    t.out.clear();
    let out = t.rx_at(d(Y), followed(0), true);
    assert_eq!(t.remote(), d(X), "a reflection");
    assert!(out.contains(&Action::Keepalive), "ask the remote to answer");
    assert!(t.m.tag().poll);
    assert_eq!(t.m.heard(), d(Y));
    // The poll ends with the first acknowledgement of a packet sent since
    // the reflection, from the reflected source too (not only from the
    // remote, whose every packet ends it).
    t.at(1100);
    t.rx_at(d(Y), followed(0), false);
    assert!(t.m.tag().poll, "no acknowledgement of a packet since");
    t.rx_at(d(Y), followed(0), true);
    assert!(!t.m.tag().poll, "the reflection's poll is answered");
    assert_eq!(t.remote(), d(X), "and the remote stays");
    // Not the second hop (no `F`, or not acknowledging our follow): follow.
    let mut t = T::new();
    t.at(1000);
    t.rx(X, tag(0));
    t.rx_at(d(Y), followed(0), false);
    assert_eq!(t.remote(), d(Y), "no acknowledgement");
    let mut t = T::new();
    t.at(1000);
    t.rx(X, tag(0));
    t.rx_at(d(Y), tag(0), true);
    assert_eq!(t.remote(), d(Y), "not a follow of ours");
}

/// A reflection's keepalive is paced with a follow's (one per
/// [`REPLY_GAP`]): a racer alternating copies that are followed and copies
/// that are reflected cannot multiply them.
#[test]
fn reflections_and_follows_share_the_keepalive_pace() {
    let mut t = T::new();
    t.w.dead_since.set(Some(t.t0));
    let gap = REPLY_GAP / 1_000_000;
    let src = |i: u64| format!("198.51.100.{}:4242", 10 + i);
    let mut keepalives = Vec::new();
    let mut reflections = 0;
    for i in 0..8u64 {
        // Every 20 ms: a copy followed, then one reflected.
        let ms = 1000 + 20 * i;
        t.at(ms);
        let before = t.remote();
        let out = if i % 2 == 0 {
            t.rx(&src(i), tag(0))
        } else {
            t.rx_at(d(&src(i)), followed(0), true)
        };
        if i % 2 == 1 {
            assert_eq!(t.remote(), before, "reflected {i}");
            assert!(t.m.tag().poll);
            reflections += 1;
        }
        if out.contains(&Action::Keepalive) {
            keepalives.push(ms);
        }
    }
    assert_eq!(reflections, 4);
    assert_eq!(keepalives, [1000], "one per gap ({gap} ms)");
    // Once the gap has passed, a reflection's keepalive goes out again.
    t.at(1000 + gap - 5);
    assert!(!t.rx(&src(8), tag(0)).contains(&Action::Keepalive));
    t.at(1000 + gap);
    let out = t.rx_at(d(&src(9)), followed(0), true);
    assert_eq!(t.remote(), d(&src(8)), "reflected");
    assert!(out.contains(&Action::Keepalive));
}

/// A decision of ours is never reflected: the peer following it to a new
/// source is a rebind.
#[test]
fn a_follow_of_our_decision_is_followed() {
    let mut t = T::new();
    t.w.on_link(X);
    t.prove(X, FULL_MIN);
    t.at(1000);
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(t.remote(), d(X));
    assert!(t.m.mine());
    let e = t.m.epoch();
    t.rx_at(d(Y), followed(e), true);
    assert_eq!(t.remote(), d(Y));
}

/// No follow is ever deferred: a burst of rebinds is tracked packet by
/// packet, a path on hold for flapping is followed too (holds steer only
/// our own choices), and the keepalives the follows send with data
/// unanswered are spaced by [`REPLY_GAP`].
#[test]
fn every_follow_is_taken_at_once() {
    let mut t = T::new();
    t.w.dead_since.set(Some(t.t0));
    t.m.strike(t.now, d(Y));
    let gap = REPLY_GAP / 1_000_000;
    let hops = [X, Y, Z, R, X, Y, Z, R];
    let mut keepalives = Vec::new();
    for (i, a) in hops.iter().enumerate() {
        // Every 40 ms: past any rate a bucket would allow.
        let ms = 1000 + 40 * i as u64;
        t.at(ms);
        if *a == Y {
            assert!(t.m.held(d(Y), t.now), "Y on hold, followed anyway");
        }
        if t.rx_ours(a).contains(&Action::Keepalive) {
            keepalives.push(ms);
        }
        assert_eq!(t.remote(), d(a), "follow {i}, at once");
        assert_eq!(t.m.heard(), d(a));
    }
    assert_eq!(t.moves(), hops.len());
    // One keepalive per `REPLY_GAP`, the first at once.
    assert_eq!(keepalives[0], 1000);
    assert!(keepalives.len() >= 2, "{keepalives:?}");
    for w in keepalives.windows(2) {
        assert!(w[1] - w[0] >= gap, "{keepalives:?}");
    }
    assert!(
        keepalives.len() <= 1 + (40 * 7) as usize / gap as usize,
        "{keepalives:?}"
    );
}

/// A leader without a path adopts the first packet's source.
#[test]
fn no_path_adopts_any_packet() {
    let mut t = T::new();
    let mut out = Vec::new();
    t.m.set_remote(t.now, Remote::None, Why::Death, &mut out);
    t.at(1000);
    t.rx(X, tag(7));
    assert_eq!(t.remote(), d(X));
    assert_eq!(t.m.epoch(), 7);
    assert!(t.m.marked() && !t.m.mine());
}

// ---- promotion: make-before-break ---------------------------------------

/// A promotion mints a newer epoch of ours (odd while we lead) and sends a
/// packet the new way; packets from before it no longer yank us back, and
/// the peer following it to a new source is a rebind. A discovered path is
/// first proven small, then at full size (make-before-break).
#[test]
fn an_up_move_mints_an_epoch() {
    let mut t = T::new();
    t.w.on_link(X);
    t.at(1000);
    t.m.probe(t.now, d(X), &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(t.token_to(d(X)).1, PROBE_SMALL);
    t.at(1050);
    t.answer(X);
    assert_eq!(t.remote(), d(R), "proven small");
    assert_eq!(t.token_to(d(X)).1, FULL_MIN, "step two");
    t.at(1100);
    t.answer(X);
    assert_eq!(t.remote(), d(X));
    assert!(t.moved(Why::Up));
    let e = t.m.epoch();
    assert!(serial_gt(e, 0) && e % 2 == 1, "{e}");
    assert!(t.m.mine() && t.m.marked());
    assert!(t.out.contains(&Action::Keepalive), "a packet the new way");
    t.at(1160);
    t.rx(R, tag(0));
    assert_eq!(t.remote(), d(X), "from before our decision");
    t.at(1170);
    t.rx(Y, tag(e));
    assert_eq!(t.remote(), d(Y), "the peer rebound after following us");
}

/// Make-before-break: a path proven only by a small probe is first probed
/// at the size traffic needs; only a full-size reply promotes it.
#[test]
fn a_small_proof_is_probed_at_full_size_before_a_promotion() {
    let mut t = T::new();
    t.w.on_link(X);
    t.w.big = 1400;
    t.prove(R, 1400);
    t.prove(X, PROBE_SMALL);
    t.at(1000);
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(t.remote(), d(R), "not on a small proof");
    let (_, size) = t.token_to(d(X));
    assert_eq!(size, 1400, "step two probes at full size");
    t.at(1050);
    t.answer(X);
    assert_eq!(t.remote(), d(X));
    assert!(t.moved(Why::Up));
}

/// A reply proves a path at the smaller of the probe's and the reply's size
/// (a path that truncates large packets is not promoted to).
#[test]
fn a_short_reply_proves_only_its_size() {
    let mut t = T::new();
    t.w.on_link(X);
    t.w.big = 1400;
    t.prove(R, 1400);
    t.prove(X, PROBE_SMALL);
    t.at(1000);
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
    let (token, _) = t.token_to(d(X));
    t.at(1050);
    t.ev(Event::Reply {
        from: d(X),
        token,
        size: 600,
    });
    assert_eq!(t.remote(), d(R));
    assert_eq!(t.m.core.paths().get(&sa(X)).unwrap().size, 600);
}

/// A direct small proof older than [`FLOW_WARM`] is renewed small before a
/// full-size probe; a relay's hop stays warm regardless of proof age.
#[test]
fn a_cold_small_proof_is_renewed_small() {
    let warm = FLOW_WARM.as_millis() as u64;
    for (age, size) in [(warm - 1, 1400), (warm, PROBE_SMALL)] {
        let mut t = T::new();
        t.w.big = 1400;
        t.prove(X, PROBE_SMALL);
        t.at(age);
        t.m.probe(t.now, d(X), &t.w.snap(), &mut t.rng, &mut t.out);
        assert_eq!(t.token_to(d(X)).1, size, "proven {age} ms ago");
    }
    let mut t = T::new();
    t.w.with_relay();
    t.w.big = 1400;
    t.m.probe(t.now, relay(), &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(t.token_to(relay()).1, PROBE_SMALL, "discovery");
    t.answer_to(relay());
    t.at(warm * 2);
    t.m.probe(t.now, relay(), &t.w.snap(), &mut t.rng, &mut t.out);
    // At a relay's full size: the relay's own header must fit the hop.
    assert_eq!(
        t.token_to(relay()).1,
        RELAY_FULL,
        "a relay's flow stays warm"
    );
}

/// The peer deciding to go down (a newer epoch from a lower path) is
/// followed, and asks for a round to find the way back up.
#[test]
fn following_the_peer_down_asks_for_a_round() {
    let mut t = T::new();
    t.w.candidates = vec![sa(X)];
    t.climb_to(X);
    let e = t.m.epoch();
    t.out.clear();
    t.at(1000);
    let out = t.rx(R, tag(e + 1));
    assert_eq!((t.remote(), t.m.epoch()), (d(R), e + 1));
    assert!(t.moved(Why::Roam));
    assert!(out.contains(&Action::Wake), "a round");
    assert!(!t.moved(Why::Up), "no climb on a proof from before");
    t.race(d(X));
    t.at(t.ms(t.now) + 50);
    t.answer(X);
    assert_eq!(t.remote(), d(X));
    assert!(t.moved(Why::Up));
}

#[test]
fn no_up_move_past_the_rate_bound() {
    let mut t = T::new();
    for _ in 0..MAX_MOVES {
        t.m.heur.limits.moves.push(t.t0);
    }
    t.w.on_link(X);
    t.prove(X, FULL_MIN);
    t.at(1000);
    t.ev(Event::TrafficCheck);
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut Vec::new());
    assert_eq!(t.remote(), d(R));
    t.m.heur.limits.moves = Default::default();
    let mut out = Vec::new();
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut out);
    assert_eq!(t.remote(), d(X));
}

/// A climb moves to the best path proven at full size even past a
/// higher-class path proven only small, which it probes at full size from
/// there (step two only above both the remote and the best full path).
#[test]
fn a_climb_takes_the_best_full_size_path_first() {
    let mut t = T::new();
    t.w.with_relay();
    t.w.big = 1400;
    let mut out = Vec::new();
    t.m.set_remote(t.now, relay(), Why::Death, &mut out);
    t.at(1000);
    t.w.on_link(Y);
    t.prove(Y, PROBE_SMALL);
    t.prove(X, 1400);
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(t.remote(), d(X), "the full-size path, not a probe of Y");
    assert_eq!(probes_to(&t.out, d(Y)), 0);
    // With no full-size path above the remote, step two probes Y.
    let mut t = T::new();
    t.w.with_relay();
    t.w.big = 1400;
    let mut out = Vec::new();
    t.m.set_remote(t.now, relay(), Why::Death, &mut out);
    t.at(1000);
    t.w.on_link(Y);
    t.prove(Y, PROBE_SMALL);
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(t.remote(), relay());
    assert_eq!(t.token_to(d(Y)).1, 1400, "step two toward Y");
}

/// Among paths of one class, the lowest measured RTT wins (not the path
/// order).
#[test]
fn a_climb_breaks_class_ties_by_rtt() {
    for (x_ms, y_ms, best) in [(80, 20, Y), (20, 80, X)] {
        let mut t = T::new();
        t.w.with_relay();
        t.w.big = 1400;
        t.prove(R, 1400);
        // Proofs at full size, with measured round trips (on R, of the
        // same class, so no reply promotes).
        for (a, ms) in [(X, x_ms), (Y, y_ms)] {
            t.prove(a, PROBE_SMALL);
            let start = t.ms(t.now);
            t.m.probe(t.now, d(a), &t.w.snap(), &mut t.rng, &mut t.out);
            assert_eq!(t.token_to(d(a)).1, 1400);
            t.at(start + ms);
            t.answer(a);
            assert_eq!(t.m.rtt_of(d(a)), Some(Duration::from_millis(ms)));
        }
        assert_eq!(t.remote(), d(R));
        // A move forgets the proofs (not the samples): restage them.
        let mut out = Vec::new();
        t.m.set_remote(t.now, relay(), Why::Death, &mut out);
        t.prove(X, 1400);
        t.prove(Y, 1400);
        t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
        assert_eq!(t.remote(), d(best), "rtts X {x_ms} ms, Y {y_ms} ms");
    }
}

#[test]
fn followers_do_not_climb() {
    for hub in [false, true] {
        let mut t = T::new();
        t.w.hub = hub;
        t.w.leads = false;
        t.w.on_link(X);
        t.prove(X, FULL_MIN);
        t.at(1000);
        t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
        assert_eq!(t.remote(), d(R), "hub {hub}");
        assert!(!t.m.mine());
    }
}

/// Even when the largest recent packet is small (`0 < big < FULL_MIN`), full
/// size is floored at `FULL_MIN`: a path proven only at `big` is not promoted
/// and instead triggers a step-two probe at `FULL_MIN`.
#[test]
fn full_size_has_a_floor_of_full_min() {
    let mut t = T::new();
    t.w.big = 200;
    t.w.on_link(X);
    t.prove(X, 200);
    t.at(1000);
    t.m.climb(t.now, &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(t.remote(), d(R), "200 B proof is below FULL_MIN");
    let sizes: Vec<u16> = t
        .out
        .iter()
        .filter_map(|a| match a {
            Action::Probe { to, size, .. } if *to == d(X) => Some(*size),
            _ => None,
        })
        .collect();
    assert_eq!(sizes, [FULL_MIN], "step-two probe uses FULL_MIN");
    t.at(1050);
    t.answer(X);
    assert_eq!(t.remote(), d(X));
}

// ---- liveness ----------------------------------------------------------

#[test]
fn a_death_decides_unless_no_path_is_left() {
    let mut t = T::new();
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    // Cold X answers the race small, then its full-size probe (step two).
    t.race(d(X));
    t.at(t.ms(t.now) + 50);
    t.answer(X);
    t.expire();
    assert_eq!(t.remote(), d(X));
    assert!(t.moved(Why::Death));
    assert!(t.m.mine() && serial_gt(t.m.epoch(), 0));

    let mut t = T::new();
    t.w.candidates = vec![sa(X)];
    t.prove(X, FULL_MIN);
    t.at(5000);
    t.suspect();
    t.run_to(20_000);
    assert_eq!(t.remote(), Remote::None, "a proof from before the race");
    assert!(t.out.contains(&Action::Rehandshake));
}

/// A failover race probes at full size only on a warm flow (relays, or
/// direct paths answered within [`FLOW_WARM`]); cold addresses probe small
/// first, then at full size once they answer.
#[test]
fn a_race_probes_cold_addresses_small() {
    let sizes = |out: &[Action], to: Remote| -> Vec<u16> {
        (out.iter())
            .filter_map(|a| match a {
                Action::Probe { to: t, size, .. } if *t == to => Some(*size),
                _ => None,
            })
            .collect()
    };
    let mut t = T::new();
    t.w.big = 1400;
    t.w.with_relay();
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    // A punch target named during the challenge, cold: small.
    t.ev(Event::PunchRequest {
        cands: Candidates::new(&[sa(Y)]),
    });
    assert_eq!(sizes(&t.out, d(Y)), [PROBE_SMALL], "cold punch target");
    // The recovery race: cold X small, then at full size once it answered;
    // the relay at its full size at once.
    t.race(d(X));
    assert_eq!(
        sizes(&t.out, d(X)),
        [PROBE_SMALL, 1400],
        "cold X, then warm"
    );
    assert_eq!(sizes(&t.out, relay()), [RELAY_FULL], "a relay is warm");
    // A path proven since the challenge began is warm: full size.
    t.prove(Z, PROBE_SMALL);
    t.m.probe(t.now, d(Z), &t.w.snap(), &mut t.rng, &mut t.out);
    assert_eq!(sizes(&t.out, d(Z)), [1400], "warm Z");
    // X answers at full size: the death fails over to it.
    t.at(t.ms(t.now) + 50);
    t.answer(X);
    assert_eq!(t.m.core.paths().get(&sa(X)).unwrap().size, 1400);
    t.expire();
    assert_eq!(t.remote(), d(X));
    assert!(t.moved(Why::Death));
}

/// A failover must carry the traffic: a path proven only small is no
/// failover target (no path rather than a black hole).
#[test]
fn a_death_skips_small_proofs() {
    let mut t = T::new();
    t.w.big = 1400;
    t.prove(R, 1400);
    t.prove(X, PROBE_SMALL);
    t.at(5000);
    t.suspect();
    // The challenge races X; it stays silent.
    t.expire();
    assert_eq!(t.remote(), Remote::None);
}

/// A dead remote fails over to a proven relay (relays are probed with the
/// challenge's first retry), resetting the candidates' backoffs.
#[test]
fn a_death_fails_over_to_a_proven_relay() {
    let mut t = T::new();
    t.w.with_relay();
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    t.race(relay());
    t.expire();
    assert_eq!(t.remote(), relay());
    assert!(t.moved(Why::Death));
    let p = t.m.core.paths().get(&sa(X)).expect("X");
    assert_eq!((p.failures, p.retry_at), (0, None));
}

/// A failover ranks only paths proven at full size: a higher path proven
/// small never hides a full-size relay behind it (no path at all).
#[test]
fn a_death_fails_over_past_a_small_proof_to_a_full_relay() {
    for leads in [false, true] {
        let mut t = T::new();
        t.w.leads = leads;
        t.w.big = 1400;
        t.w.with_relay();
        t.prove(R, 1400);
        t.at(5000);
        t.suspect();
        // Proven small since the challenge began (fresh through the death),
        // and outranking the relay.
        t.prove(X, PROBE_SMALL);
        t.race(relay());
        assert_eq!(t.token_to(relay()).1, RELAY_FULL, "a relay's full size");
        // X is still proven small, and fresh, at the deadline.
        let deadline = t.m.core.challenge().unwrap().deadline;
        let x = t.m.core.paths().get(&sa(X)).unwrap();
        assert_eq!(x.size, PROBE_SMALL);
        assert!(discovery::fresh(deadline, x.proven_at.unwrap()), "X ranks");
        t.expire();
        assert_eq!(t.remote(), relay(), "leads {leads}");
        assert!(t.moved(Why::Death));
    }
}

#[test]
fn a_followers_death_moves_on() {
    let mut t = T::new();
    t.w.leads = false;
    t.w.candidates = vec![sa(X)];
    t.at(5000);
    t.suspect();
    // Cold X answers the race small, then its full-size probe (step two).
    t.race(d(X));
    t.at(t.ms(t.now) + 50);
    t.answer(X);
    t.expire();
    assert_eq!(t.remote(), d(X));
    assert!(t.moved(Why::Death));
    assert!(t.out.contains(&Action::Keepalive));
    assert!(!t.out.contains(&Action::Rehandshake));
}

/// While the remote ignores our challenge but the peer is audibly alive
/// elsewhere (still sending from before our decision, so held), we go back
/// to the fallback, else to where the peer is heard.
#[test]
fn a_silent_remote_reverts_to_where_the_peer_is_heard() {
    for fallback in [false, true] {
        let mut t = T::new();
        t.at(1000);
        t.climb_to(X);
        assert_eq!(t.m.fallback(), Remote::None, "a proven path needs none");
        if fallback {
            t.m.core.set_fallback(Some(Addr::of_remote(d(Y)).unwrap()));
        }
        let back = if fallback { d(Y) } else { d(R) };
        t.at(5000);
        t.suspect();
        // The peer keeps talking from R at the old epoch, never following.
        for ms in (5100..9000).step_by(100) {
            t.at(ms);
            t.rx(R, tag(0));
            assert_eq!(t.m.heard(), d(R), "held, not acted on");
            t.ev(Event::Tick);
            if t.remote() != d(X) {
                break;
            }
        }
        assert_eq!(t.remote(), back, "fallback {fallback}");
        assert!(t.moved(Why::Revert));
        assert!(t.ms(t.now) < 8300, "before the challenge's deadline");
    }
}

/// Flap memory: each strike doubles a path's hold up to [`HOLD_MAX`];
/// strikes are forgotten [`FORGET`] after a hold ends, and a proof since
/// the last strike lifts the hold.
#[test]
fn flap_strikes_escalate_and_are_forgotten() {
    let mut t = T::new();
    let at = |t: &T, ms: u64| t.t0 + Duration::from_millis(ms);
    let base = HOLD_BASE.as_millis() as u64;
    let max = HOLD_MAX.as_millis() as u64;
    let forget = FORGET.as_millis() as u64;
    // Each strike while remembered doubles the hold, up to the cap.
    let mut ms = 1000;
    let mut until = 0;
    for hold in [base, 2 * base, max, max] {
        t.at(ms);
        t.m.strike(t.now, d(X));
        until = ms + hold;
        assert!(t.m.held(d(X), at(&t, until - 1)), "held {hold} ms");
        assert!(!t.m.held(d(X), at(&t, until)), "for {hold} ms only");
        ms = until + forget;
    }
    assert_eq!(ms, until + forget);
    // Past the forget time, a strike starts over.
    t.at(until + forget + 1);
    t.m.strike(t.now, d(X));
    let again = until + forget + 1 + base;
    assert!(t.m.held(d(X), at(&t, again - 1)));
    assert!(
        !t.m.held(d(X), at(&t, again)),
        "forgotten: one strike's hold"
    );
    // A proof since the strike lifts the hold.
    t.at(again - 2000);
    t.prove(X, FULL_MIN);
    assert!(!t.m.held(d(X), t.now), "answered since its strike");
}

#[test]
fn our_network_change_sends_a_keepalive() {
    let mut t = T::new();
    t.w.last_rx.set(Some(t.t0));
    t.at(1000);
    t.ev(Event::NetworkChange);
    assert_eq!(t.remote(), d(R));
    assert!(!t.out.contains(&Action::Keepalive));
    t.at(1020);
    let out = t.probe_from(d(R), 0xef, 64);
    assert!(out.contains(&Action::Keepalive), "the peer punched");
    t.at(1040);
    assert!(t.answer(R).contains(&Action::Keepalive));
    // Once `moved` is cleared, further probes do not trigger keepalives.
    t.at(1300);
    let out = t.probe_from(d(R), 0xf0, 64);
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
    let out = t.probe_from(d(R), 0xef, 64);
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
        let (token, size) = t.token_to(d(to));
        assert_ne!(token, challenge);
        let sent = t.m.sent(&token).expect("ours");
        assert_eq!((sent.to, sent.challenge), (d(to), ends), "{to} from {from}");
        t.at(1220);
        t.ev(Event::Reply {
            from: d(from),
            token,
            size,
        });
        assert_eq!(t.m.challenging(), !ends, "{to} from {from}");
        if ends {
            assert!(t.m.sent(&challenge).is_none(), "the challenge's own");
        }
    }
}

/// Anti-amplification: a remote that has not answered since we moved to it
/// may be a victim's address: its challenge probes small; a confirmed one's
/// probes at the size traffic needs.
#[test]
fn an_unconfirmed_remote_is_challenged_small() {
    for confirmed in [false, true] {
        let mut t = T::new();
        t.w.big = 1400;
        t.prove(R, 1400);
        t.at(1000);
        t.rx(X, tag(0));
        assert!(!t.m.confirmed());
        if confirmed {
            t.rx_at(d(X), tag(0), true);
            assert!(t.m.confirmed());
        }
        t.out.clear();
        t.at(5000);
        t.suspect();
        let want = if confirmed {
            1400
        } else {
            UNCONFIRMED_MAX as u16
        };
        assert_eq!(t.token_to(d(X)).1, want, "confirmed {confirmed}");
    }
}

/// A relayed remote is challenged like a direct one, and a reply through
/// the relay answers it.
#[test]
fn a_relayed_remote_is_challenged() {
    let mut t = T::new();
    t.w.with_relay();
    let mut out = Vec::new();
    t.m.set_remote(t.now, relay(), Why::Death, &mut out);
    t.at(5000);
    t.suspect();
    assert_eq!(probes_to(&t.out, relay()), 1);
    t.at(5050);
    t.answer_to(relay());
    assert!(!t.m.challenging());
    assert_eq!(t.remote(), relay());
}

#[test]
fn a_reply_from_before_our_network_change_does_not_end_the_keepalives() {
    let mut t = T::new();
    t.w.last_rx.set(Some(t.t0));
    t.at(1500);
    t.suspect();
    let (old, size) = t.token_to(d(R));
    t.at(2000);
    t.ev(Event::NetworkChange);
    t.at(2020);
    let out = t.ev(Event::Reply {
        from: d(R),
        token: old,
        size,
    });
    assert!(!out.contains(&Action::Keepalive));
    t.at(2040);
    let out = t.probe_from(d(R), 0xef, 64);
    assert!(out.contains(&Action::Keepalive));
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
fn an_idle_on_link_remote_dies_at_the_next_use() {
    let mut t = T::new();
    t.m.core.set_class(Some(Class::OnLink));
    t.at(30_000);
    t.ev(Event::NetworkChange);
    assert_eq!(t.remote(), d(R));
    t.at(60_000);
    t.ev(Event::IdleResume);
    assert_eq!(t.remote(), d(R));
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
        assert_eq!(probes_to(&t.out, d(R)), 1, "change {change}: {:?}", t.out);
        assert_eq!(t.m.challenge().unwrap().after_move, change);
        let punches = t.out.iter().filter(|a| matches!(a, Action::Punch(_)));
        assert_eq!(punches.count(), 1, "change {change}");
        t.at(60_050);
        t.answer(R);
        assert!(!t.m.challenging());
    }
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
        assert!(probes_to(&out, d(X)) == 1, "{used:?}: {out:?}");
        assert_eq!(
            (out.iter())
                .filter(|a| matches!(a, Action::Punch(_)))
                .collect::<Vec<_>>(),
            [&Action::Punch(PunchReason::NetworkChange)],
            "{used:?}: one punch request"
        );
    }
}

// ---- probes and replies (the side lane) ----------------------------------

/// `SideLaneIsolation`: a probe from elsewhere is answered (mirroring its
/// size: no amplification) and moves nothing.
#[test]
fn a_probe_from_elsewhere_moves_nothing() {
    let mut t = T::new();
    t.at(1000);
    let out = t.probe_from(d(X), 0xaa, 1200);
    assert!(out.iter().any(|a| matches!(
        a,
        Action::ProbeReply { to, size: 1200, .. } if *to == d(X)
    )));
    assert_eq!(t.remote(), d(R));
    assert_eq!(t.m.heard(), d(R));
    assert!(!t.m.challenging());
}

/// Answer spacing: answers to one path are spaced by [`REPLY_GAP`] per size
/// class (at most [`PROBE_SMALL`], or larger), so a replayed or raced probe
/// flood earns at most one answer per gap and class, while a climb's
/// full-size step two right after its small step one is answered.
#[test]
fn answers_to_a_path_are_spaced() {
    let mut t = T::new();
    let gap = REPLY_GAP / 1_000_000;
    let big = PROBE_SMALL + 1;
    // (ms, path, probe size, answered, why)
    let steps = [
        (1000, X, PROBE_SMALL, true, "first small"),
        (1000, X, big, true, "first big: another class"),
        (1000, X, 1400, false, "big within the gap"),
        (1000, X, 1, false, "small within the gap"),
        (1000 + gap - 1, X, 32, false, "small within the gap"),
        (1000 + gap - 1, X, 1400, false, "big within the gap"),
        (1000 + gap - 1, Y, 1400, true, "another path"),
        (1000 + gap - 1, Y, 32, true, "another path"),
        (1000 + gap, X, 1400, true, "big past the gap"),
        (1000 + gap, X, big, false, "big gap again"),
        (1000 + gap + 1, X, 32, true, "small past the gap"),
        (1000 + gap + 1, X, 1, false, "small gap again"),
    ];
    for (i, (ms, a, size, answered, why)) in steps.into_iter().enumerate() {
        t.at(ms);
        let replies: Vec<u16> = (t.probe_from(d(a), i as u8, size).iter())
            .filter_map(|x| match x {
                Action::ProbeReply { to, size, .. } if *to == d(a) => Some(*size),
                _ => None,
            })
            .collect();
        let want: &[u16] = if answered { &[size] } else { &[] };
        assert_eq!(replies, want, "{why} ({ms} ms, {a}, {size} B)");
    }
}

#[test]
fn a_probe_from_a_better_path_triggers_a_check() {
    let mut t = T::new();
    t.w.on_link(X);
    t.at(1000);
    let out = t.probe_from(d(X), 0xaa, 64);
    assert_eq!(probes_to(&out, d(X)), 1);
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
    // The quiet window replaces the 3-RTT one (not added to it).
    let due = 5050 + QUIET_SUSPECT.as_millis() as u64;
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
    t.m.probe(t.now, d(X), &t.w.snap(), &mut t.rng, &mut Vec::new());
    t.m.core.probes_mut().set_tries(sa(X), PROBE_TRIES);
    t.at(1010);
    t.probe_from(d(X), 0xab, 64);
    let (_, p) = (t.m.core.probes().iter())
        .find(|(to, _)| *to == sa(X))
        .unwrap();
    assert_eq!(p.tries, 1);
    t.m.core.probes_mut().set_tries(sa(X), PROBE_TRIES);
    t.at(1200);
    t.probe_from(d(X), 0xac, 64);
    let (_, p) = (t.m.core.probes().iter())
        .find(|(to, _)| *to == sa(X))
        .unwrap();
    assert_eq!(p.tries, PROBE_TRIES, "not twice");
}

#[test]
fn a_punch_request_probes_its_candidates() {
    let mut t = T::new();
    t.at(1000);
    let cands = Candidates::new(&[sa(X), sa(R)]);
    let out = t.ev(Event::PunchRequest { cands });
    for a in [X, R] {
        assert_eq!(probes_to(&out, d(a)), 1, "{a}");
    }
    assert!(t.m.candidates(&t.w.snap()).contains(sa(X)));
    assert_eq!(t.remote(), d(R));
    for _ in 1..MAX_PUNCHES {
        t.ev(Event::PunchRequest { cands });
    }
    let out = t.ev(Event::PunchRequest { cands });
    assert!(out.contains(&Action::Note(Note::Ignored)));
    t.at(1000 + PUNCH_WINDOW.as_millis() as u64);
    let out = t.ev(Event::PunchRequest { cands });
    assert!(!out.contains(&Action::Note(Note::Ignored)));
}

/// Handshakes from loopback or link-local sources start a path (unspecified,
/// multicast, and broadcast do not), while peer-advertised candidates must
/// pass the stricter [`usable_candidate`] filter.
#[test]
fn a_loopback_or_link_local_source_is_a_path() {
    let cases = [
        ("127.0.0.1", true),
        ("169.254.1.2", true),
        ("fe80::1", true),
        ("::1", true),
        ("0.0.0.0", false),
        ("224.0.0.1", false),
        ("255.255.255.255", false),
        ("ff02::1", false),
    ];
    for (ip, path) in cases {
        let ip: IpAddr = ip.parse().unwrap();
        assert!(!usable_candidate(ip), "{ip}");
        let mut t = T::new();
        let from = Remote::Direct(SocketAddr::new(ip, 4242));
        t.m = PeerPath::new(t.now);
        let mut out = Vec::new();
        t.m.start(t.now, from, 0, &t.w.snap(), &mut out);
        let want = if path { from } else { Remote::None };
        assert_eq!(t.m.remote(), want, "{ip}");
    }
    // Peer-advertised unusable candidates are never probed (punch or race);
    // the usable candidate `X` named alongside is probed (non-vacuous).
    let named: Vec<SocketAddr> = [
        "127.0.0.1:53",
        "169.254.169.254:80",
        "[::1]:22",
        "[fe80::1]:4242",
    ]
    .into_iter()
    .map(sa)
    .collect();
    let mut all = named.clone();
    all.push(sa(X));
    let none_named =
        |out: &[Action]| (named.iter()).all(|&a| probes_to(out, Remote::Direct(a)) == 0);
    let mut t = T::new();
    t.at(1000);
    t.ev(Event::PunchRequest {
        cands: Candidates::new(&all),
    });
    assert!(probes_to(&t.out, d(X)) > 0, "{:?}", t.out);
    assert!(none_named(&t.out), "punch request: {:?}", t.out);
    let mut t = T::new();
    t.w.candidates = all.clone();
    t.ev(Event::Handshake {
        from: d(R),
        message2: true,
        cands: Candidates::new(&all),
        dead: false,
        epoch: 0,
    });
    t.at(5000);
    t.suspect();
    // The race probes X (`race` waits for that), and none of the others.
    t.race(d(X));
    t.expire();
    assert!(none_named(&t.out), "recovery race: {:?}", t.out);
}

/// With no path, a round probes every relay (as well as the candidates).
#[test]
fn a_pathless_round_probes_the_relays() {
    let mut t = T::new();
    t.w.relays = vec![RELAY.parse().unwrap(), RELAY2.parse().unwrap()];
    t.w.candidates = vec![sa(X)];
    t.m = PeerPath::new(t.now);
    let mut out = Vec::new();
    t.m.start(t.now, Remote::None, 0, &t.w.snap(), &mut out);
    t.out.extend(out);
    t.at(1000);
    // Traffic with no path asks for a round (the data path ticks on `Wake`).
    assert!(t.ev(Event::TrafficCheck).contains(&Action::Wake));
    t.ev(Event::Tick);
    t.run_to(2000);
    assert!(probes_to(&t.out, relay()) > 0, "{:?}", t.out);
    assert!(probes_to(&t.out, Remote::Relay(RELAY2.parse().unwrap())) > 0);
    assert!(probes_to(&t.out, d(X)) > 0);
    // The first path proven at full size is adopted.
    t.at(2050);
    t.answer_to(relay());
    assert_eq!(t.remote(), Remote::None, "proven small");
    assert_eq!(t.token_to(relay()).1, FULL_MIN, "step two");
    t.at(2100);
    t.answer_to(relay());
    assert_eq!(t.remote(), relay());
}

#[test]
fn the_path_table_stays_bounded() {
    let mut t = T::new();
    let addr = |net: u8, i: u32| SocketAddr::from(([198, net, (i >> 8) as u8, i as u8], 4242));
    for i in 0..300u32 {
        t.at(1000 + u64::from(i) * 1000);
        t.probe_from(Remote::Direct(addr(18, i)), i as u8, 64);
        t.ev(Event::PunchRequest {
            cands: Candidates::new(&[addr(19, i)]),
        });
        t.ev(Event::Tick);
        assert!(t.m.core.paths().len() <= MAX_PATHS, "{i}");
    }
    assert!(t.m.core.paths().contains_key(&sa(R)));
    assert!(t.m.core.paths().contains_key(&addr(18, 299)));
}

// ---- handshakes ----------------------------------------------------------

fn handshake(from: Remote, message2: bool, dead: bool, epoch: u16) -> Event {
    Event::Handshake {
        from,
        message2,
        cands: Default::default(),
        dead,
        epoch,
    }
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
    t.ev(handshake(d(X), false, false, 0));
    assert_eq!(t.remote(), d(X));
    let p = t.m.core.paths().get(&sa(Y)).expect("Y");
    assert_eq!((p.failures, p.retry_at), (0, None));
}

#[test]
fn a_handshake_after_the_peer_was_dead_resets_the_backoffs() {
    for dead in [false, true] {
        let mut t = T::new();
        t.w.with_relay();
        let mut out = Vec::new();
        t.m.set_remote(t.now, relay(), Why::Death, &mut out);
        let p = t.m.core.paths_mut().entry(sa(Y));
        p.failures = 3;
        p.retry_at = Some(t.t0 + Duration::from_secs(60));
        t.at(1000);
        t.ev(handshake(relay(), false, dead, 0));
        assert_eq!(t.remote(), relay());
        let p = t.m.core.paths().get(&sa(Y)).expect("Y");
        assert_eq!((p.failures, p.retry_at) == (0, None), dead);
        assert_eq!(t.m.core.want_round(), dead);
    }
}

#[test]
fn a_handshake_from_elsewhere_challenges_the_remote() {
    for (from, challenged) in [(relay(), true), (d(X), true), (d(R), false)] {
        let mut t = T::new();
        t.w.with_relay();
        t.at(1000);
        t.ev(handshake(from, false, false, 0));
        assert_eq!(t.remote(), d(R));
        assert_eq!(t.m.challenging(), challenged, "{from}");
    }
}

/// Epoch sync: the epoch persists across rekeys and is synced from
/// handshakes: a newer one is adopted, an older one ignored (and with no
/// path, any).
#[test]
fn a_handshake_syncs_the_epoch() {
    let mut t = T::new();
    t.m.core.set_epoch(10);
    t.at(1000);
    t.ev(handshake(d(R), false, false, 8));
    assert_eq!(t.m.epoch(), 10, "older");
    t.ev(handshake(d(R), false, false, 12));
    assert_eq!(t.m.epoch(), 12, "newer");
    let mut out = Vec::new();
    t.m.set_remote(t.now, Remote::None, Why::Death, &mut out);
    t.ev(handshake(d(X), false, false, 3));
    assert_eq!((t.remote(), t.m.epoch()), (d(X), 3), "a fresh start");
}

#[test]
fn a_message_2_from_a_better_path_is_probed() {
    let mut t = T::new();
    t.w.on_link(X);
    t.at(1000);
    let out = t.ev(handshake(d(X), true, false, 0));
    assert_eq!(probes_to(&out, d(X)), 1);
}

// ---- isolation -----------------------------------------------------------

/// Isolation, witnessed: with no direct address allowed, no event probes,
/// replies to, or adopts a direct address, though the same events do all
/// of that when allowed; relays stay paths either way.
#[test]
fn nothing_allowed_goes_nowhere_direct() {
    for isolated in [false, true] {
        let mut m = PeerPath::new(Instant::from_nanos(1 << 40));
        let mut t = T::new();
        t.w.isolated = isolated;
        t.w.with_relay();
        t.w.candidates = vec![sa(X)];
        let mut out = Vec::new();
        m.start(t.now, relay(), 0, &t.w.snap(), &mut out);
        assert_eq!(m.remote(), relay());
        let events = [
            Event::Handshake {
                from: d(Y),
                message2: true,
                cands: Candidates::new(&[sa(X)]),
                dead: false,
                epoch: 0,
            },
            Event::Probe {
                from: d(X),
                token: [7; PROBE_TOKEN_LEN],
                size: 64,
            },
            Event::PunchRequest {
                cands: Candidates::new(&[sa(Z)]),
            },
            Event::TrafficCheck,
            Event::Tick,
            Event::Rx {
                from: d(X),
                tag: tag(0),
                first_ack: false,
            },
        ];
        for (i, e) in events.into_iter().enumerate() {
            t.at(1000 * (i as u64 + 1));
            m.handle(t.now, e, &t.w.snap(), &mut t.rng, &mut out);
            m.check_invariants().unwrap();
        }
        let direct = out
            .iter()
            .filter(|a| {
                matches!(
                    a,
                    Action::Probe {
                        to: Remote::Direct(_),
                        ..
                    } | Action::ProbeReply {
                        to: Remote::Direct(_),
                        ..
                    } | Action::Punch(_)
                )
            })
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
        t.w.with_relay();
        let mut out = Vec::new();
        m.start(t.now, relay(), 0, &t.w.snap(), &mut out);
        assert_eq!(m.remote(), relay());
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
        assert!(usable_candidate(w), "witness {w} must be usable");
    }

    // A witness may be a path: past an unspecified or loopback network
    // address, and none where the policy allows only unusable addresses.
    let any = Allow::Any.witness().unwrap();
    assert!(usable_candidate(any), "{any}");
    let v6: IpNet = "::/0".parse().unwrap();
    let w = Allow::Rules(&[(v6, true)]).witness().unwrap();
    assert!(usable_candidate(w), "{w}");
    for unusable in ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "fe80::/10"] {
        let net: IpNet = unusable.parse().unwrap();
        assert_eq!(Allow::Rules(&[(net, true)]).witness(), None, "{unusable}");
    }

    // Two halves covering the entire allow rule leave no allowed address.
    let covered = [
        ("10.0.0.0/25".parse().unwrap(), false),
        ("10.0.0.128/25".parse().unwrap(), false),
        ("10.0.0.0/24".parse().unwrap(), true),
    ];
    assert_eq!(Allow::Rules(&covered).witness(), None);
}
