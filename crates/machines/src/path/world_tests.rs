//! Breadth-first exploration of two-peer path worlds: every interleaving
//! (with bounded packet loss) of a scripted scenario is checked once traffic
//! settles for convergence, reachability, and bounded path switches.
//!
//! Models the node's data path: replay filtering, `roams` (newest counter,
//! clearing quiet grace), `first_ack` (per-generation move mark), lock-free
//! [`Gates::rx_needed`] gating, [`POLL_GAP`]-paced `P` answers, and either
//! endpoint-independent or per-destination ("loose") NATs.

use alloc::collections::{BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::hash::{Hash, Hasher};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::collections::HashSet;
use std::hash::DefaultHasher;

use ipnet::IpNet;

use super::*;
use crate::Instant;

const A: usize = 0;
const B: usize = 1;

fn other(n: usize) -> usize {
    1 - n
}

/// The gap between answers to `P` (the receiver's rate limit).
const POLL_GAP: Duration = Duration::from_millis(150);

const R1: Remote = Remote::Relay(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
const R2: Remote = Remote::Relay(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)));

fn ip_of(r: Remote) -> IpAddr {
    match r {
        Remote::Relay(ip) => ip,
        _ => unreachable!("a relay"),
    }
}

const LOCAL: [IpNet; 1] = [IpNet::new_assert(
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
    24,
)];

/// Where spoofed packets claim to come from (nobody is there).
const SPOOF: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));

fn lan(n: usize) -> SocketAddr {
    SocketAddr::from(([192, 168, 1, 1 + n as u8], 4242))
}

fn public_ip(n: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1 + n as u8))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Net {
    /// Per-destination ("loose") NAT, else endpoint independent.
    loose: [bool; 2],
    port: [u16; 2],
    /// An endpoint-independent side's public mapping.
    wan: [SocketAddr; 2],
    /// A loose side's mappings: (destination, external address).
    map: [Vec<(SocketAddr, SocketAddr)>; 2],
    /// A loose side's open external addresses.
    open: [Vec<SocketAddr>; 2],
    /// The LAN delivers towards each side.
    lan_up: [bool; 2],
}

impl Net {
    fn new(loose: [bool; 2]) -> Net {
        let wan = [
            SocketAddr::new(public_ip(A), 5000),
            SocketAddr::new(public_ip(B), 6000),
        ];
        let mut net = Net {
            loose,
            port: [5000, 6000],
            wan,
            map: Default::default(),
            open: Default::default(),
            lan_up: [true; 2],
        };
        for n in [A, B] {
            if loose[n] {
                net.map[n].push((wan[other(n)], wan[n]));
                net.open[n].push(wan[n]);
            }
        }
        net
    }

    fn rebind(&mut self, n: usize) {
        if self.loose[n] {
            self.map[n].clear();
            self.open[n].clear();
        } else {
            self.port[n] += 1;
            self.wan[n] = SocketAddr::new(public_ip(n), self.port[n]);
        }
    }

    /// Where `sender`'s packet to `dst` comes from as its receiver sees it,
    /// if anyone receives it.
    fn src_for(&mut self, sender: usize, dst: Remote) -> Option<Remote> {
        match dst {
            Remote::None => None,
            Remote::Relay(_) => Some(dst),
            Remote::Direct(a) if a == lan(other(sender)) => Some(Remote::Direct(lan(sender))),
            Remote::Direct(a) if a.ip() == public_ip(other(sender)) => {
                if !self.loose[sender] {
                    return Some(Remote::Direct(self.wan[sender]));
                }
                let ext = match self.map[sender].iter().find(|(d, _)| *d == a) {
                    Some(&(_, ext)) => ext,
                    None => {
                        self.port[sender] += 1;
                        let ext = SocketAddr::new(public_ip(sender), self.port[sender]);
                        self.map[sender].push((a, ext));
                        self.open[sender].push(ext);
                        ext
                    }
                };
                Some(Remote::Direct(ext))
            }
            // Nobody there (a spoofed address).
            Remote::Direct(_) => None,
        }
    }

    fn accepts(&self, target: usize, dst: Remote) -> bool {
        match dst {
            Remote::None => false,
            Remote::Relay(_) => true,
            Remote::Direct(a) if a == lan(target) => self.lan_up[target],
            Remote::Direct(a) if self.loose[target] => self.open[target].contains(&a),
            Remote::Direct(a) => a == self.wan[target],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Data { ctr: u64, ack: u64, tag: RouteTag },
    Probe { token: Token, size: u16 },
    Reply { token: Token, size: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Pkt {
    to: usize,
    /// The source the receiver sees.
    src: Remote,
    dst: Remote,
    kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Peer {
    m: PeerPath,
    leads: bool,
    relays: Vec<IpAddr>,
    /// The next counter to send.
    tx: u64,
    /// The newest counter received plus one (the ack sent).
    rx: u64,
    /// Counters received (the replay window).
    seen: BTreeSet<u64>,
    /// The counter of our first packet under the path's current retarget
    /// generation (`generation`): the session's move mark.
    mark: Option<u64>,
    generation: u32,
    dead_since: Option<Instant>,
    last_rx: Option<Instant>,
    /// The newest data packet's arrival (quiet grace ends).
    last_peer_data: Option<Instant>,
    last_tx: Option<Instant>,
    polled_at: Option<Instant>,
    drawn: u32,
    /// Path switches (`Moved` notes).
    moves: usize,
    /// Data packets delivered to us.
    delivered: usize,
    /// Witness: a reflection left the last source acted on elsewhere than
    /// the remote.
    reflected: bool,
}

impl Peer {
    fn snap(&self) -> Snapshot<'_> {
        Snapshot {
            hub: false,
            leads: self.leads,
            relays: &self.relays,
            candidates: Addrs::default(),
            dead_since: self.dead_since,
            last_peer_data: self.last_peer_data,
            big: 0,
            last_tx: self.last_tx,
            last_rx: self.last_rx,
            local: &LOCAL,
            allow: Allow::Any,
        }
    }
}

/// Deterministic tokens: the peer, then a counter.
struct Draw<'a>(u8, &'a mut u32);

impl Random for Draw<'_> {
    fn token(&mut self) -> Token {
        *self.1 += 1;
        let mut t = [self.0; PROBE_TOKEN_LEN];
        t[1..5].copy_from_slice(&self.1.to_le_bytes());
        t
    }
    fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
        (lo + hi) / 2
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct World {
    net: Net,
    p: [Peer; 2],
    flight: Vec<Pkt>,
    now: Instant,
    /// Facts a step recorded mid-script, before the leaf settles (what
    /// the very next packet did, say), for the hunt's check.
    facts: Vec<(&'static str, bool)>,
}

#[derive(Clone, Copy)]
struct Setup {
    loose: [bool; 2],
    relays: &'static [Remote],
    start: Start,
    epoch: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    Wan,
    Relay,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup {
            loose: [false; 2],
            relays: &[R1, R2],
            start: Start::Wan,
            epoch: 0,
        }
    }
}

impl World {
    fn new(s: Setup) -> World {
        let now = Instant::from_nanos(1 << 40);
        let net = Net::new(s.loose);
        let peer = |n: usize| {
            let mut m = PeerPath::new(now);
            let p = Peer {
                m: m.clone(),
                leads: n == A,
                relays: s.relays.iter().map(|r| ip_of(*r)).collect(),
                tx: 0,
                rx: 0,
                seen: BTreeSet::new(),
                mark: None,
                generation: 0,
                dead_since: None,
                last_rx: None,
                last_peer_data: None,
                last_tx: None,
                polled_at: None,
                drawn: 0,
                moves: 0,
                delivered: 0,
                reflected: false,
            };
            let start = match s.start {
                Start::Wan => Remote::Direct(net.wan[other(n)]),
                Start::Relay => R1,
            };
            m.start(now, start, s.epoch, &p.snap(), &mut Vec::new());
            Peer {
                generation: m.generation(),
                m,
                ..p
            }
        };
        let mut w = World {
            p: [peer(A), peer(B)],
            net,
            flight: Vec::new(),
            now,
            facts: Vec::new(),
        };
        // One clean exchange syncs the acks.
        w.send(A);
        w.pump(80);
        w.send(B);
        w.pump(80);
        for n in [A, B] {
            w.p[n].moves = 0;
        }
        w
    }

    /// Records the witnesses of `n`'s path state.
    fn witness(&mut self, n: usize) {
        let p = &mut self.p[n];
        let (remote, heard) = (p.m.remote(), p.m.heard());
        p.reflected |= remote != Remote::None && heard != Remote::None && heard != remote;
    }

    /// Records the fact `name` as it stands now.
    fn note(&mut self, name: &'static str, holds: bool) {
        self.facts.push((name, holds));
    }

    /// Whether every recorded fact `name` held (false if none was).
    fn always(&self, name: &str) -> bool {
        let mut it = self.facts.iter().filter(|(n, _)| *n == name).peekable();
        it.peek().is_some() && it.all(|(_, holds)| *holds)
    }

    /// Whether some recorded fact `name` held.
    fn ever(&self, name: &str) -> bool {
        self.facts.iter().any(|(n, holds)| *n == name && *holds)
    }

    fn at(&mut self, ms: u64) {
        self.now += Duration::from_millis(ms);
    }

    fn handle(&mut self, n: usize, e: Event) {
        let mut out = Vec::new();
        let p = &mut self.p[n];
        let v = p.snap();
        let mut m = p.m.clone();
        let mut drawn = p.drawn;
        m.handle(self.now, e, &v, &mut Draw(n as u8, &mut drawn), &mut out);
        m.check_invariants().unwrap();
        p.m = m;
        p.drawn = drawn;
        self.witness(n);
        self.act(n, out);
    }

    fn act(&mut self, n: usize, out: Vec<Action>) {
        for a in out {
            match a {
                Action::Probe { to, token, size } => self.emit(n, to, Kind::Probe { token, size }),
                Action::ProbeReply { to, token, size } => {
                    self.emit(n, to, Kind::Reply { token, size })
                }
                Action::Keepalive => self.send(n),
                Action::Note(Note::Moved { .. }) => self.p[n].moves += 1,
                _ => {}
            }
        }
    }

    fn emit(&mut self, n: usize, dst: Remote, kind: Kind) {
        if let Some(src) = self.net.src_for(n, dst) {
            self.flight.push(Pkt {
                to: other(n),
                src,
                dst,
                kind,
            });
        }
    }

    /// A data packet (or keepalive) on `n`'s remote.
    fn send(&mut self, n: usize) {
        let now = self.now;
        let p = &mut self.p[n];
        let dst = p.m.remote();
        if dst == Remote::None {
            return;
        }
        if p.m.generation() != p.generation {
            p.generation = p.m.generation();
            p.mark = Some(p.tx);
        }
        let kind = Kind::Data {
            ctr: p.tx,
            ack: p.rx,
            tag: p.m.tag(),
        };
        p.tx += 1;
        p.last_tx = Some(now);
        p.dead_since.get_or_insert(now);
        self.emit(n, dst, kind);
    }

    fn deliver(&mut self, i: usize) {
        let pkt = self.flight.remove(i);
        self.at(1);
        if !self.net.accepts(pkt.to, pkt.dst) {
            return;
        }
        let n = pkt.to;
        let from = pkt.src;
        match pkt.kind {
            Kind::Data { ctr, ack, tag } => {
                let now = self.now;
                let p = &mut self.p[n];
                if !p.seen.insert(ctr) {
                    return;
                }
                let roams = ctr + 1 > p.rx;
                if roams {
                    p.last_peer_data = Some(now);
                }
                p.rx = p.rx.max(ctr + 1);
                p.delivered += 1;
                p.last_rx = Some(now);
                p.dead_since = None;
                let first_ack = p.mark.is_some_and(|m| ack > m);
                if p.m.gates().rx_needed(from, roams, tag, first_ack) {
                    self.handle(
                        n,
                        Event::Rx {
                            from,
                            tag,
                            first_ack,
                        },
                    );
                }
                let p = &mut self.p[n];
                if tag.poll && p.polled_at.is_none_or(|t| now >= t + POLL_GAP) {
                    p.polled_at = Some(now);
                    self.send(n);
                }
            }
            Kind::Probe { token, size } => self.handle(n, Event::Probe { from, token, size }),
            Kind::Reply { token, size } => self.handle(n, Event::Reply { from, token, size }),
        }
    }

    /// Delivers everything in flight in order (at most `limit`); returns how
    /// many were delivered.
    fn pump(&mut self, limit: usize) -> usize {
        let mut k = 0;
        while !self.flight.is_empty() && k < limit {
            self.deliver(0);
            k += 1;
        }
        k
    }

    fn decide(&mut self, n: usize, to: Remote, why: Why) {
        let mut out = Vec::new();
        let p = &mut self.p[n];
        let v = p.snap();
        let mut m = p.m.clone();
        let mut drawn = p.drawn;
        m.decide(
            self.now,
            to,
            why,
            &v,
            &mut Draw(n as u8, &mut drawn),
            &mut out,
        );
        m.check_invariants().unwrap();
        p.m = m;
        p.drawn = drawn;
        self.witness(n);
        self.act(n, out);
    }

    /// Lets traffic flow both ways; false on a livelock. No timers fire (a
    /// leaf checks the scenario's own decisions, not the leader's later
    /// climbs).
    fn settle(&mut self, rounds: usize) -> bool {
        for _ in 0..rounds {
            self.at(120);
            self.send(A);
            self.send(B);
            if self.pump(80) >= 80 {
                return false;
            }
        }
        true
    }

    /// Delivers everything in flight in order (a step's barrier: the hunt
    /// explores the orders of one step's packets, not every step's).
    fn barrier(&mut self) {
        self.pump(80);
    }

    fn reachable(&mut self) -> bool {
        let before = [self.p[A].delivered, self.p[B].delivered];
        self.at(120);
        self.send(A);
        self.send(B);
        self.pump(80);
        self.p[A].delivered > before[A] && self.p[B].delivered > before[B]
    }

    /// The path class of `n`'s remote: none, the LAN, the WAN, or a relay.
    fn class(&self, n: usize) -> String {
        match self.p[n].m.remote() {
            Remote::None => "none".into(),
            Remote::Relay(ip) => format!("relay {ip}"),
            Remote::Direct(a) if LOCAL[0].contains(&a.ip()) => "lan".into(),
            Remote::Direct(_) => "wan".into(),
        }
    }

    fn switches(&self) -> usize {
        self.p[A].moves + self.p[B].moves
    }

    fn converged(&mut self, max_switches: usize) -> Option<String> {
        let (a, b) = (self.class(A), self.class(B));
        if a != b {
            return Some(format!("split: A {a}, B {b}"));
        }
        if !self.reachable() {
            return Some(format!(
                "unreachable: A {:?}, B {:?}",
                self.p[A].m.remote(),
                self.p[B].m.remote()
            ));
        }
        if self.switches() > max_switches {
            return Some(format!(
                "ping-pong: {} and {} switches",
                self.p[A].moves, self.p[B].moves
            ));
        }
        None
    }
}

type Act = fn(&mut World);

struct Hunt {
    leaves: usize,
    fails: usize,
    states: usize,
    truncated: bool,
    example: Option<(String, Vec<String>)>,
}

impl Hunt {
    fn ok(&self, name: &str) {
        std::eprintln!("{name}: {} leaves, {} states", self.leaves, self.states);
        assert!(
            !self.truncated,
            "{name}: truncated at {} states",
            self.states
        );
        assert!(self.leaves > 0, "{name}: no leaf reached");
        if let Some((err, trace)) = &self.example {
            panic!(
                "{name}: {}/{} leaves fail: {err}\n{}",
                self.fails,
                self.leaves,
                trace.join("\n")
            );
        }
    }
}

fn key(w: &World, si: usize, lost: usize) -> u64 {
    let mut h = DefaultHasher::new();
    (w, si, lost).hash(&mut h);
    h.finish()
}

/// Explores every order of delivering (and up to `max_loss` losses of) the
/// packets in flight between the script's steps; each leaf (script done,
/// nothing in flight) settles and is checked.
fn hunt(
    root: World,
    script: &[(&str, Act)],
    check: impl Fn(&mut World) -> Option<String>,
    max_loss: usize,
    cap: usize,
) -> Hunt {
    let mut seen = HashSet::new();
    seen.insert(key(&root, 0, 0));
    let mut q = VecDeque::from([(root, 0usize, 0usize, Vec::<String>::new())]);
    let mut h = Hunt {
        leaves: 0,
        fails: 0,
        states: 0,
        truncated: false,
        example: None,
    };
    let mut push = |q: &mut VecDeque<_>, w: World, si: usize, lost: usize, trace: Vec<String>| {
        if seen.insert(key(&w, si, lost)) {
            q.push_back((w, si, lost, trace));
        }
    };
    while let Some((w, si, lost, trace)) = q.pop_front() {
        h.states += 1;
        if h.states >= cap {
            h.truncated = true;
            break;
        }
        if si >= script.len() && w.flight.is_empty() {
            h.leaves += 1;
            let mut w = w;
            let err = if w.settle(6) {
                check(&mut w)
            } else {
                Some("livelock while settling".into())
            };
            if let Some(err) = err {
                h.fails += 1;
                h.example.get_or_insert((err, trace));
            }
            continue;
        }
        if let Some((label, f)) = script.get(si) {
            let mut w2 = w.clone();
            f(&mut w2);
            let mut t = trace.clone();
            t.push(format!("act {label}"));
            push(&mut q, w2, si + 1, lost, t);
        }
        let mut tried = Vec::new();
        for (i, pkt) in w.flight.iter().enumerate() {
            if tried.contains(pkt) {
                continue;
            }
            tried.push(*pkt);
            let mut w2 = w.clone();
            w2.deliver(i);
            let mut t = trace.clone();
            t.push(format!("deliver {pkt:?}"));
            push(&mut q, w2, si, lost, t);
            if lost < max_loss {
                let mut w3 = w.clone();
                w3.flight.remove(i);
                let mut t = trace.clone();
                t.push(format!("lose {pkt:?}"));
                push(&mut q, w3, si, lost + 1, t);
            }
        }
    }
    h
}

fn lan_b() -> Remote {
    Remote::Direct(lan(B))
}

// ---- promotion ----------------------------------------------------------

/// Make-before-break on a fast path (1 ms a hop): the leader, on a relay,
/// learns the follower's LAN from a punch request and proves it small, then
/// at full size. Answers are spaced per size class, so the step-two probe
/// right after step one is answered on its first attempt and the leader
/// promotes within a few ms, with no probe retry.
#[test]
fn a_fast_path_promotes_without_a_probe_retry() {
    let mut w = World::new(Setup {
        start: Start::Relay,
        ..Setup::default()
    });
    let t0 = w.now;
    w.handle(
        A,
        Event::PunchRequest {
            cands: Candidates::new(&[lan(B)]),
        },
    );
    let (mut probes, mut replies) = (Vec::new(), Vec::new());
    while w.p[A].m.remote() != lan_b() && !w.flight.is_empty() {
        let p = w.flight[0];
        match p.kind {
            Kind::Probe { size, .. } if p.to == B && p.dst == lan_b() => probes.push(size),
            Kind::Reply { size, .. } if p.to == A && p.src == lan_b() => replies.push(size),
            _ => {}
        }
        w.deliver(0);
    }
    assert_eq!(w.p[A].m.remote(), lan_b(), "promoted");
    assert_eq!(probes, [PROBE_SMALL, FULL_MIN], "no retry");
    assert_eq!(replies, [PROBE_SMALL, FULL_MIN], "step two answered");
    let took = w.now.duration_since(t0);
    assert!(took < Duration::from_millis(10), "{took:?}");
}

// ---- roaming, reflection, and crossing scenarios ------------------------

/// The leader's NAT rebinds while the follower fails over to a relay.
#[test]
fn a_rebind_crossing_a_failover_converges() {
    let script: [(&str, Act); 6] = [
        ("rebind A", |w| w.net.rebind(A)),
        ("send A", |w| w.send(A)),
        ("B decides R1", |w| w.decide(B, R1, Why::Death)),
        ("send B", |w| w.send(B)),
        ("send A", |w| w.send(A)),
        ("send B", |w| w.send(B)),
    ];
    hunt(
        World::new(Setup::default()),
        &script,
        |w| w.converged(6),
        0,
        40_000,
    )
    .ok("a rebind crossing a failover converges");
}

/// The leader promotes from a relay to the follower's WAN; the follower
/// follows it (its `F` bit set) and then rebinds: the leader must follow the
/// rebind (a follow of our decision is no reflection).
#[test]
fn a_rebind_after_following_a_promotion_is_followed() {
    let script: [(&str, Act); 3] = [
        ("A promotes to B's WAN; B follows; B rebinds", |w| {
            let wan = Remote::Direct(w.net.wan[B]);
            w.decide(A, wan, Why::Up);
            let i = w.flight.iter().position(|p| p.to == B).unwrap();
            w.deliver(i);
            assert_eq!(w.p[B].m.remote(), Remote::Direct(w.net.wan[A]));
            assert!(w.p[B].m.tag().followed, "non-vacuous: B follows");
            w.flight.clear();
            w.net.rebind(B);
            w.send(B);
        }),
        ("send B", |w| w.send(B)),
        ("send A", |w| w.send(A)),
    ];
    let setup = Setup {
        start: Start::Relay,
        ..Setup::default()
    };
    let check = |w: &mut World| {
        if !w.reachable() {
            return Some(format!("unreachable: A {:?}", w.p[A].m.remote()));
        }
        let wan = Remote::Direct(w.net.wan[B]);
        (w.p[A].m.remote() != wan).then(|| format!("stuck: A {:?}", w.p[A].m.remote()))
    };
    hunt(World::new(setup), &script, check, 0, 20_000)
        .ok("a rebind after following a promotion is followed");
}

/// The follower follows the leader to the LAN, then decides on the WAN:
/// its newer decision wins on both sides.
#[test]
fn a_later_decision_wins() {
    let script: [(&str, Act); 4] = [
        ("A promotes to the LAN", |w| w.decide(A, lan_b(), Why::Up)),
        ("B follows, then decides on A's WAN", |w| {
            let mut i = 0;
            while i < w.flight.len() {
                if w.flight[i].to == B {
                    w.deliver(i);
                } else {
                    i += 1;
                }
            }
            let wan = Remote::Direct(w.net.wan[A]);
            w.decide(B, wan, Why::Death);
        }),
        ("send B", |w| w.send(B)),
        ("send A", |w| w.send(A)),
    ];
    let check = |w: &mut World| {
        let (a, b) = (w.class(A), w.class(B));
        if a != b || a != "wan" {
            return Some(format!("A {a}, B {b}"));
        }
        None
    };
    hunt(World::new(Setup::default()), &script, check, 0, 40_000).ok("a later decision wins");
}

/// Crossing decisions (the leader on the LAN, the follower on a relay)
/// with the follower's LAN packets lost: both end on the relay (the newer
/// decision), and a packet from before it never yanks the follower.
#[test]
fn crossing_decisions_settle_on_the_newer() {
    let script: [(&str, Act); 3] = [
        ("cross: A to the LAN, B to R1", |w| {
            w.decide(A, lan_b(), Why::Up);
            w.decide(B, R1, Why::Death);
            if let Some(i) = w.flight.iter().position(|p| p.to == A && p.src == R1) {
                w.deliver(i);
            }
            if let Some(i) =
                (w.flight.iter()).position(|p| p.to == B && p.src == Remote::Direct(lan(A)))
            {
                w.deliver(i);
            }
            w.flight
                .retain(|p| !(p.to == A && p.src == Remote::Direct(lan(B))));
            w.decide(B, R1, Why::Death);
        }),
        ("send B", |w| w.send(B)),
        ("send A", |w| w.send(A)),
    ];
    let check = |w: &mut World| {
        let (a, b) = (w.class(A), w.class(B));
        let r1 = format!("relay {}", ip_of(R1));
        (a != b || a != r1).then(|| format!("A {a}, B {b}"))
    };
    hunt(World::new(Setup::default()), &script, check, 0, 20_000)
        .ok("crossing decisions settle on the newer");
}

/// Crossing failovers to two different relays, one loss.
#[test]
fn crossing_relays_converge() {
    let script: [(&str, Act); 4] = [
        ("A decides R1", |w| w.decide(A, R1, Why::Death)),
        ("B decides R2", |w| w.decide(B, R2, Why::Death)),
        ("send A", |w| w.send(A)),
        ("send B", |w| w.send(B)),
    ];
    hunt(
        World::new(Setup::default()),
        &script,
        |w| w.converged(6),
        1,
        40_000,
    )
    .ok("crossing relays converge");
}

/// A promotion to the LAN crossing a failover to a relay, two losses.
#[test]
fn crossing_lan_and_relay_converge() {
    let script: [(&str, Act); 4] = [
        ("A promotes to the LAN", |w| w.decide(A, lan_b(), Why::Up)),
        ("B decides R1", |w| w.decide(B, R1, Why::Death)),
        ("send A", |w| w.send(A)),
        ("send B", |w| w.send(B)),
    ];
    hunt(
        World::new(Setup::default()),
        &script,
        |w| w.converged(6),
        2,
        60_000,
    )
    .ok("crossing LAN and relay converge");
}

/// Counts the leaves of a hunt where `seen` holds (a witness that the
/// interesting case is reached, not just possible).
struct Seen(core::cell::Cell<usize>);

impl Seen {
    fn new() -> Seen {
        Seen(core::cell::Cell::new(0))
    }

    fn mark(&self, seen: bool) {
        self.0.set(self.0.get() + usize::from(seen));
    }

    fn ok(&self, name: &str, what: &str) {
        std::eprintln!("{name}: {what} in {} leaves", self.0.get());
        assert!(self.0.get() > 0, "{name}: no leaf where {what}");
    }
}

/// `LooseNatStops`: behind per-destination NATs on both sides a rebind
/// is followed, the follow of the follow reflected, and the chase stops,
/// whatever the order of each exchange's packets.
#[test]
fn loose_nats_stop_chasing() {
    fn exchange(w: &mut World) {
        w.barrier();
        w.at(200);
        w.send(B);
        w.send(A);
    }
    let script: [(&str, Act); 4] = [
        ("rebind B, send B", |w| {
            w.net.rebind(B);
            w.send(B);
        }),
        ("exchange", exchange),
        ("exchange", exchange),
        ("exchange", exchange),
    ];
    let setup = Setup {
        loose: [true; 2],
        ..Setup::default()
    };
    let reflected = Seen::new();
    let check = |w: &mut World| {
        reflected.mark(w.p[A].reflected || w.p[B].reflected);
        if w.switches() > 4 {
            return Some(format!("chase: {} and {}", w.p[A].moves, w.p[B].moves));
        }
        (!w.reachable()).then(|| "unreachable".into())
    };
    hunt(World::new(setup), &script, check, 0, 60_000).ok("loose NATs stop chasing");
    reflected.ok("loose NATs stop chasing", "a reflection");
    // In order: the rebind is followed, the second hop reflected (the
    // leader stays on its remote, the last source acted on elsewhere), and
    // the reflection's poll answered.
    let mut w = World::new(setup);
    for (_, f) in &script {
        f(&mut w);
    }
    w.barrier();
    assert!(w.p[A].moves + w.p[B].moves >= 2, "followed");
    assert!(w.p[A].reflected, "reflected");
    let a = &w.p[A].m;
    assert_ne!(a.heard(), a.remote(), "the last source acted on elsewhere");
    assert!(!a.tag().poll, "the reflection's poll is answered");
    assert!(w.reachable());
}

/// Four spoofed replays of the follower's packets, each racing the
/// genuine one (in either order), hijack the leader at most until the
/// follower's very next packet, which takes the tunnel back at once (0
/// RTT: no deferral, no timers).
#[test]
fn spoofed_replays_cannot_hijack_for_good() {
    fn spoofed(w: &mut World) {
        w.barrier();
        w.at(20);
        w.send(B);
        let mut pkt = *w.flight.last().unwrap();
        let port = 6666 + w.p[B].tx as u16;
        pkt.src = Remote::Direct(SocketAddr::new(SPOOF, port));
        w.flight.push(pkt);
    }
    let script: [(&str, Act); 5] = [
        ("B sends, spoofed", spoofed),
        ("B sends, spoofed", spoofed),
        ("B sends, spoofed", spoofed),
        ("B sends, spoofed", spoofed),
        ("B's next packet", |w| {
            w.barrier();
            let spoofed = matches!(w.p[A].m.remote(), Remote::Direct(a) if a.ip() == SPOOF);
            w.note("hijacked", spoofed);
            w.at(20);
            w.send(B);
            w.barrier();
            let back = w.p[A].m.remote() == Remote::Direct(w.net.wan[B]);
            w.note("back", back);
        }),
    ];
    let hijacked = Seen::new();
    let check = |w: &mut World| {
        hijacked.mark(w.ever("hijacked"));
        if !w.always("back") {
            return Some("B's next packet left A hijacked".into());
        }
        let wan = Remote::Direct(w.net.wan[B]);
        (w.p[A].m.remote() != wan).then(|| format!("hijacked: A {:?}", w.p[A].m.remote()))
    };
    hunt(World::new(Setup::default()), &script, check, 0, 60_000)
        .ok("spoofed replays cannot hijack for good");
    hijacked.ok(
        "spoofed replays cannot hijack for good",
        "a spoof held A until B's next packet",
    );
}

/// Five rebinds 40 ms apart, each delivered in any order with the
/// next: every newest packet is followed on arrival, so once they are all
/// in the leader is on the follower's current mapping at once (0 RTT), and
/// in order every rebind is a move.
#[test]
fn a_rebind_burst_is_followed_at_once() {
    let rebind: (&str, Act) = ("rebind B", |w| {
        w.at(40);
        w.net.rebind(B);
        w.send(B);
    });
    let script: [(&str, Act); 6] = [
        rebind,
        rebind,
        rebind,
        rebind,
        rebind,
        ("all in", |w| {
            w.barrier();
            let current = w.p[A].m.remote() == Remote::Direct(w.net.wan[B]);
            w.note("current", current);
            let each = w.p[A].moves;
            w.note("each", each == 5);
        }),
    ];
    let setup = Setup {
        relays: &[],
        ..Setup::default()
    };
    let each = Seen::new();
    let check = |w: &mut World| {
        each.mark(w.ever("each"));
        if !w.always("current") {
            return Some("not on B's current mapping at once".into());
        }
        let wan = Remote::Direct(w.net.wan[B]);
        (w.p[A].m.remote() != wan).then(|| format!("blind: A {:?}", w.p[A].m.remote()))
    };
    hunt(World::new(setup), &script, check, 0, 60_000).ok("a rebind burst is followed at once");
    each.ok(
        "a rebind burst is followed at once",
        "every rebind was a move",
    );
}

/// A follow onto a relay on hold (flap memory) is taken on the
/// packet that brings it, whatever the order of delivery: holds steer only
/// our own choices.
#[test]
fn a_held_relay_is_followed_at_once() {
    let script: [(&str, Act); 4] = [
        ("strike R1 at A, B decides R1", |w| {
            let now = w.now;
            w.p[A].m.strike(now, R1);
            assert!(w.p[A].m.held(R1, now), "held");
            w.decide(B, R1, Why::Death);
        }),
        ("send B", |w| {
            w.at(100);
            w.send(B);
        }),
        ("send A", |w| {
            w.at(100);
            w.send(A);
        }),
        ("all in", |w| {
            w.barrier();
            let now = w.now;
            let held = w.p[A].m.held(R1, now);
            w.note("held", held);
            let followed = w.p[A].m.remote() == R1;
            w.note("followed", followed);
        }),
    ];
    let held = Seen::new();
    let check = |w: &mut World| {
        held.mark(w.ever("held"));
        if !w.always("followed") {
            return Some(format!("not followed at once: A {:?}", w.p[A].m.remote()));
        }
        w.converged(4)
    };
    hunt(World::new(Setup::default()), &script, check, 0, 60_000)
        .ok("a held relay is followed at once");
    held.ok(
        "a held relay is followed at once",
        "R1 was on hold as A followed it",
    );
}

// ---- loss, epoch-wrap, and multi-decision races -------------------------

/// Crossing decisions with the follower's NAT rebinding, two losses.
#[test]
fn crossing_with_a_rebind_converges() {
    let script: [(&str, Act); 5] = [
        ("A promotes to the LAN", |w| w.decide(A, lan_b(), Why::Up)),
        ("rebind B", |w| w.net.rebind(B)),
        ("B decides R1", |w| w.decide(B, R1, Why::Death)),
        ("send A", |w| w.send(A)),
        ("send B", |w| w.send(B)),
    ];
    hunt(
        World::new(Setup::default()),
        &script,
        |w| w.converged(8),
        2,
        200_000,
    )
    .ok("crossing with a rebind converges");
}

/// Crossing failovers to two relays, two losses.
#[test]
fn crossing_relays_with_two_losses_converge() {
    let script: [(&str, Act); 4] = [
        ("A decides R1", |w| w.decide(A, R1, Why::Death)),
        ("B decides R2", |w| w.decide(B, R2, Why::Death)),
        ("send A", |w| w.send(A)),
        ("send B", |w| w.send(B)),
    ];
    hunt(
        World::new(Setup::default()),
        &script,
        |w| w.converged(8),
        2,
        100_000,
    )
    .ok("crossing relays with two losses converge");
}

/// Behind per-destination NATs, the leader promotes from a relay to the
/// follower's WAN (a decision of ours is never reflected), one loss.
#[test]
fn a_promotion_behind_loose_nats_stays_reachable() {
    let script: [(&str, Act); 3] = [
        ("A promotes to B's WAN", |w| {
            let wan = Remote::Direct(w.net.wan[B]);
            w.decide(A, wan, Why::Up);
        }),
        ("send A", |w| w.send(A)),
        ("send B", |w| w.send(B)),
    ];
    let setup = Setup {
        loose: [true; 2],
        start: Start::Relay,
        ..Setup::default()
    };
    let check = |w: &mut World| {
        if !w.reachable() {
            return Some(format!(
                "unreachable: A {:?}, B {:?}",
                w.p[A].m.remote(),
                w.p[B].m.remote()
            ));
        }
        (w.switches() > 4).then(|| format!("{} and {} switches", w.p[A].moves, w.p[B].moves))
    };
    hunt(World::new(setup), &script, check, 1, 40_000)
        .ok("a promotion behind loose NATs stays reachable");
}

fn crossing_from(epoch: u16, losses: usize, name: &str) {
    let script: [(&str, Act); 4] = [
        ("A promotes to the LAN", |w| w.decide(A, lan_b(), Why::Up)),
        ("B decides R1", |w| w.decide(B, R1, Why::Death)),
        ("send A", |w| w.send(A)),
        ("send B", |w| w.send(B)),
    ];
    let setup = Setup {
        epoch,
        ..Setup::default()
    };
    hunt(
        World::new(setup),
        &script,
        |w| w.converged(8),
        losses,
        100_000,
    )
    .ok(name);
}

/// Crossing decisions from an odd epoch (the leader's mint now beats
/// the follower's), two losses.
#[test]
fn crossing_from_an_odd_epoch_converges() {
    crossing_from(1, 2, "crossing from an odd epoch converges");
}

fn three_way(epoch: u16, name: &str) {
    let script: [(&str, Act); 3] = [
        ("A promotes to the LAN", |w| w.decide(A, lan_b(), Why::Up)),
        ("B decides R1", |w| w.decide(B, R1, Why::Death)),
        ("A decides R2", |w| w.decide(A, R2, Why::Death)),
    ];
    let setup = Setup {
        epoch,
        ..Setup::default()
    };
    hunt(World::new(setup), &script, |w| w.converged(10), 0, 60_000).ok(name);
}

/// Three decisions racing.
#[test]
fn three_racing_decisions_converge() {
    three_way(0, "three racing decisions converge");
}

/// The same race across the epoch wrap (4094, 4095, 0, 1).
#[test]
fn racing_decisions_across_the_epoch_wrap_converge() {
    three_way(
        EPOCHS - 2,
        "racing decisions across the epoch wrap converge",
    );
    crossing_from(
        EPOCHS - 1,
        1,
        "crossing decisions across the epoch wrap converge",
    );
}

/// The hunts' world is faithful: a decision moves the decider and, once
/// delivered, its peer (`FollowEpoch`), and a lost packet is recovered by
/// later traffic.
#[test]
fn the_world_follows_decisions() {
    let mut w = World::new(Setup::default());
    assert_eq!(w.p[A].m.remote(), Remote::Direct(w.net.wan[B]));
    assert_eq!(w.p[B].m.remote(), Remote::Direct(w.net.wan[A]));
    assert!(w.p[A].m.confirmed() && w.p[B].m.confirmed());
    w.decide(B, R1, Why::Death);
    assert_eq!(w.p[B].m.remote(), R1);
    w.flight.clear();
    assert_eq!(w.p[A].m.remote(), Remote::Direct(w.net.wan[B]), "lost");
    assert!(w.settle(2));
    assert_eq!(w.p[A].m.remote(), R1);
    assert_eq!(w.p[A].m.epoch(), w.p[B].m.epoch());
    assert!(w.reachable());
    assert_eq!(w.converged(2), None);
}
