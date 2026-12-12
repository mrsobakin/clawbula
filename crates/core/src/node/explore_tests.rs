//! Seeded randomized path scenarios on the simulator: two peers `a` and `b`
//! with a relaying lighthouse, up to three paths between them, a turbulent
//! phase (path opens/closes, loss, latency, NAT moves, lighthouse faults),
//! and a calm settle phase. Checkers in `crate::check` verify path, session,
//! and relay invariants throughout. At the end:
//!
//! 1. Convergence: both peers agree on the same path, and no working known path
//!    has a higher [`path::Key`] after 45 s (or within [`SILENT_OPENING`] for a
//!    better path that reopened without a visible event).
//! 2. Down only on death: once settled, neither peer downgrades to a lower key
//!    while its current path is delivering.
//! 3. Delivery: during a 1 s calm window at the end, every packet sent arrives
//!    either directly or via the relay.
//!
//! Run more seeds in release via `cargo xtask explore --seeds N` (`EXPLORE_SEEDS`).

use std::cell::RefCell;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::path::{self, Key, RELAY_KEY, Remote, RolePreference};
use super::sim::{Ca, Datagram, Sim, node_cfg, udp_packet};
use crate::check::path::{Deaths, Judge, PathCheck, World};
use crate::check::relay::RelayCheck;
use crate::check::session::{CALM_HANDSHAKES, SessionCheck};
use crate::time::Instant;
use crate::wiretap::{self, PathObs, RelayObs, SessionId, SessionObs};

mod outage;

const A: &str = "10.0.0.1";
const B: &str = "10.0.0.2";
const LH: &str = "10.0.0.100";
const LH_NODE: usize = 0;

const TRAFFIC: Duration = Duration::from_millis(100);

/// The local indexes a run draws from (see [`Run::new`]).
const INDEX_SPACE: u32 = 8;
const NAT_TIMEOUT: Duration = Duration::from_secs(30);

/// Max jittered probe backoff plus one check and round.
const SILENT_OPENING: Duration = Duration::from_secs(path::BACKOFF_MAX.as_secs() * 6 / 5 + 10);

/// Regression: crossing rehandshakes evicting each other's sessions.
const CROSSING_STORM: [u64; 1] = [46801];

/// Regression: path decisions after settle (death followed by promotions) without storming.
const SETTLED_DECISIONS: [u64; 2] = [1703, 14341];

/// Regression: crossing relay requests after simultaneous direct-path loss.
const RELAY_CROSSING: [u64; 7] = [350, 472, 502, 538, 749, 991, 994];

/// Regression: relay fallback right after a NAT move.
const RELAY_LOST_ANSWER: [u64; 1] = [30470];

/// Regression: failed paths reopening silently should climb cleanly.
const SILENT_REOPENING: [u64; 2] = [40, 7710];

/// Regression: crossing or out-of-order path decisions.
const CROSSED_DECISIONS: [u64; 9] = [26, 6499, 17738, 17984, 18110, 20552, 20907, 21577, 28431];

/// Regression: follower death under bidirectional traffic chasing packets across paths.
const FOLLOWER_DEATH: [u64; 1] = [479];

/// Regression: leader moves to a newly dead path while follower packets arrive elsewhere.
const UNECHOED_MOVE: [u64; 2] = [3077, 3486];

/// Regression ([`Scenario::with_lighthouse`]): path keys taken once settled
/// while a side has no tunnel (its sessions removed, the next handshake
/// under way), so neither the leader nor its classes can be read from one.
const TUNNELLESS_KEYS: [u64; 2] = [1192, 1580];

/// Regression: a reloaded peer, its sessions gone and the relay of no help
/// in reaching the other side again, cannot answer a challenge on a path
/// that delivers (the first with [`Scenario::with_lighthouse`], the rest
/// without).
const RELOADED_PEER: [u64; 1] = [191];
const RELOADED_PEER_BASE: [u64; 3] = [3166, 7565, 8487];

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    External,
    Lan,
    /// Routed private path (not on-link).
    Static,
}

const PATHS: [Path; 3] = [Path::External, Path::Lan, Path::Static];

fn lan_addr(x: usize) -> SocketAddr {
    SocketAddr::new(IpAddr::from([172, 16, 0, 1 + x as u8]), 4242)
}

fn static_addr(x: usize) -> SocketAddr {
    SocketAddr::new(IpAddr::from([10, 99, 0, 1 + x as u8]), 4242)
}

#[derive(Debug, Clone)]
enum Event {
    Open(Path),
    Close(Path),
    /// Peer NAT rebinds to a new public address and the peer is notified.
    Move(usize),
    /// Packet loss percentage on direct paths between `a` and `b`.
    Loss(u32),
    /// Per-path one-way latency in milliseconds.
    Latency([u64; 3]),
    /// Lighthouse restarts without state, dropping tunnels unannounced.
    LighthouseCrash,
    /// Lighthouse reloads config, closing existing tunnels.
    LighthouseReload,
    LighthouseLoss(u32),
}

#[derive(Debug, Clone)]
struct Scenario {
    nat: [bool; 2],
    /// Per-destination symmetric NAT (used by `outage`).
    symmetric: [bool; 2],
    /// LAN prefix length: 24 (on-link tier) or 32 (routed private).
    lan_prefix: u8,
    extra: [String; 2],
    up: [bool; 3],
    events: Vec<(Duration, Event)>,
    turbulence: Duration,
    final_up: [bool; 3],
    final_latency: [u64; 3],
    settle: Duration,
}

impl Scenario {
    fn from_seed(seed: u64) -> Scenario {
        let mut r = StdRng::seed_from_u64(seed);
        let nat = [r.random_bool(0.6), r.random_bool(0.6)];
        // Keep historical RNG draw so existing regression seeds stay stable.
        let _ = r.random_bool(0.4);
        let lan_prefix = if r.random_bool(0.6) { 24 } else { 32 };
        let mut extra = [String::new(), String::new()];
        for (x, e) in extra.iter_mut().enumerate() {
            let other = 1 - x;
            if r.random_bool(0.4) {
                let vpn = [A, B][other];
                write!(
                    e,
                    "[static_host_map]\n\"{vpn}\" = [\"{}\"]\n",
                    static_addr(other)
                )
                .unwrap();
            }
        }
        let up = [true, r.random_bool(0.5), r.random_bool(0.5)];
        let turbulence = ms(r.random_range(5_000..40_000));
        let mut events = Vec::new();
        for _ in 0..r.random_range(0..8) {
            let at = ms(r.random_range(0..turbulence.as_millis() as u64));
            let e = match r.random_range(0..10) {
                0..=2 => Event::Open(PATHS[r.random_range(0..3)]),
                3..=5 => Event::Close(PATHS[r.random_range(0..3)]),
                6 => Event::Move(r.random_range(0..2)),
                7 => Event::Loss(r.random_range(0..30)),
                _ => Event::Latency([
                    r.random_range(1..150),
                    r.random_range(1..40),
                    r.random_range(1..100),
                ]),
            };
            events.push((at, e));
        }
        events.sort_by_key(|e| e.0);
        let final_up = [r.random_bool(0.7), r.random_bool(0.6), r.random_bool(0.5)];
        let final_latency = [
            r.random_range(1..60),
            r.random_range(1..5),
            r.random_range(1..30),
        ];
        Scenario {
            nat,
            symmetric: [false; 2],
            lan_prefix,
            extra,
            up,
            events,
            turbulence,
            final_up,
            final_latency,
            settle: Duration::from_secs(45),
        }
    }

    /// Member `x`'s path-leadership preference for the other, as its config
    /// has it: neither is a hub, and a static address for the peer asks to
    /// lead (`path::role_preference`).
    fn role(&self, x: usize) -> RolePreference {
        if self.extra[x].is_empty() {
            RolePreference::Either
        } else {
            RolePreference::Lead
        }
    }

    /// Extends [`Scenario::from_seed`] with 1 to 3 lighthouse faults from a
    /// separate RNG stream so base draws stay unchanged.
    fn with_lighthouse(seed: u64) -> Scenario {
        let mut s = Scenario::from_seed(seed);
        let mut r = StdRng::seed_from_u64(seed ^ 0x0001_1647_4053);
        for _ in 0..r.random_range(1..4) {
            let at = ms(r.random_range(0..s.turbulence.as_millis() as u64));
            let e = match r.random_range(0..3) {
                0 => Event::LighthouseCrash,
                1 => Event::LighthouseReload,
                _ => Event::LighthouseLoss(r.random_range(10..80)),
            };
            s.events.push((at, e));
        }
        s.events.sort_by_key(|e| e.0);
        s
    }
}

struct Wire {
    up: [bool; 3],
    up_since: [Instant; 3],
    loss: u32,
    latency: [u64; 3],
    ext: [Vec<SocketAddr>; 2],
    rng: StdRng,
    lh: SocketAddr,
    lh_loss: u32,
    /// Outage fault state: global blackout, lighthouse-only blackout, global loss %.
    blackout_until: Instant,
    lh_down_until: Instant,
    all_loss: u32,
    /// Per-member access-link loss %, one-way lighthouse/external latency in ms
    /// (with up to 25% jitter; 0 uses scenario latency), and local/roamed LANs.
    end_loss: [u32; 2],
    lh_latency: [u64; 2],
    ext_latency: u64,
    local: [Vec<SocketAddr>; 2],
    /// Late copies of datagrams (until the run settles): a copy of one in
    /// ten arrives again up to 30 s later as a batch held since the
    /// original arrived ([`super::sim::Seams`]), its own RNG keeping the
    /// scenario's draws as they were.
    dup: Option<StdRng>,
    /// The copies on their way (dropped when the run settles): when due,
    /// when held since, and the datagram.
    copies: Vec<(Instant, Instant, Datagram)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hop {
    Path(Path),
    /// Destination subnet unreachable from sender's current network.
    Nowhere,
}

/// Isolated `/24` LAN assigned when member `x` roams (`172.17.k.0/24`).
fn roamed_lan(x: usize, k: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::from([172, 17, k, 1 + x as u8]), 4242)
}

impl Wire {
    fn path(&self, d: &Datagram) -> Option<Hop> {
        let on = |net: &[u8], a: SocketAddr| match a.ip() {
            IpAddr::V4(v) => v.octets()[..net.len()] == *net,
            _ => false,
        };
        // A member that roamed off a LAN or routed subnet can no longer reach it.
        for (net, p) in [([172, 16, 0], Path::Lan), ([10, 99, 0], Path::Static)] {
            if on(&net, d.dst) {
                let off = !on(&net, d.src) && self.member(d.src).is_some();
                return Some(if off { Hop::Nowhere } else { Hop::Path(p) });
            }
        }
        if on(&[172, 17], d.dst) {
            return Some(Hop::Nowhere);
        }
        let (a, b) = (self.member(d.src), self.member(d.dst));
        (a.is_some() && b.is_some() && a != b).then_some(Hop::Path(Path::External))
    }

    /// Identifies the member owning `a`, falling back to a unique IP match for
    /// symmetric NAT ephemeral ports.
    fn member(&self, a: SocketAddr) -> Option<usize> {
        if let Some(x) = (0..2).find(|&x| self.ext[x].contains(&a) || self.local[x].contains(&a)) {
            return Some(x);
        }
        let on: Vec<usize> = (0..2)
            .filter(|&x| self.ext[x].iter().any(|e| e.ip() == a.ip()))
            .collect();
        (on.len() == 1).then(|| on[0])
    }
}

impl World for Run {
    fn key(&self, x: usize, r: Remote) -> Option<Key> {
        match r {
            Remote::None => None,
            Remote::Relay(_) => Some(RELAY_KEY),
            Remote::Direct(a) => self.path_of(x, Some(a)).map(|p| self.key(Some(p))),
        }
    }

    /// A reload drops every session ([`Run::reload`]), and probes are
    /// sealed on the sender's primary: while `x`'s primary is one its peer
    /// dropped, no probe of `x`'s can be answered.
    fn answers(&self, x: usize) -> bool {
        let primary = self.sim.primary(self.ab[x], self.ab[1 - x]);
        !primary.is_some_and(|s| self.dropped[1 - x].contains(&s))
    }

    fn delivers(&self, x: usize, r: Remote) -> bool {
        match r {
            Remote::None => false,
            // A stateless relay forwards only over sessions it has: the
            // relay path delivers while the lighthouse loses nothing and has
            // a tunnel to both sides (none right after a crash or reload,
            // until each side handshakes it again).
            Remote::Relay(_) => {
                self.relay
                    && self.wire.borrow().lh_loss == 0
                    && self.ab.iter().all(|&i| self.sim.tunnel(LH_NODE, i))
            }
            Remote::Direct(a) => {
                self.wire.borrow().loss == 0
                    && self
                        .path_of(x, Some(a))
                        .is_some_and(|p| Run::delivers(self, Some(p)))
            }
        }
    }
}

/// What a run reached of the cases its checks rest on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Witness {
    /// The leader ([`Run::lead`]) and each side's role for the other.
    lead: usize,
    roles: [RolePreference; 2],
    /// Steps at which each side's machine confirmed the leader and its
    /// path classes ([`Run::cross_check`]).
    led: [u64; 2],
    /// Path keys taken while a side had no tunnel to confirm them by.
    tunnelless_keys: u64,
    deaths: Deaths,
}

#[derive(Default)]
struct Log {
    lines: String,
    violations: Vec<String>,
}

impl Log {
    fn note(&mut self, checker: &str, v: Option<String>, at: Option<Duration>) {
        let Some(v) = v else { return };
        if self.violations.iter().any(|l| l.starts_with(checker)) {
            return;
        }
        let at = at.map(|t| format!(" at {t:?}")).unwrap_or_default();
        self.violations.push(format!("{checker}: {v}{at}"));
    }
}

struct Run {
    sim: Sim,
    ab: [usize; 2],
    wire: Rc<RefCell<Wire>>,
    delayed: Rc<RefCell<Vec<(Instant, Datagram)>>>,
    released: Rc<RefCell<std::collections::HashSet<Vec<u8>>>>,
    next_traffic: Instant,
    last: [Option<SocketAddr>; 2],
    relay: bool,
    /// The side leading the tunnel: the smaller `(role, static key)` of the
    /// scenario's configs and certificates (as `path::Snapshot::leads`
    /// decides it from the handshake), known with or without a tunnel.
    lead: usize,
    roles: [RolePreference; 2],
    led: [u64; 2],
    tunnelless_keys: std::cell::Cell<u64>,
    /// The sessions each side held with the other as it was reloaded: gone
    /// from it, whatever the other still seals on ([`World::answers`]).
    dropped: [std::collections::BTreeSet<SessionId>; 2],
    t0: Instant,
    clock: Rc<std::cell::Cell<Instant>>,
    settled: bool,
    log: Log,
    n: u16,
    judged: Option<Vec<(usize, u16)>>,
    ext_open: bool,
    ext_open_since: Instant,
    check: PathCheck,
    sessions: SessionCheck<SessionId>,
    /// True once settled if at least one direct path or relay is usable.
    reachable: bool,
    data: u64,
    rl: RelayCheck,
    relay_node: Option<usize>,
    meter: Option<Box<outage::Meter>>,
    /// Reloads of a peer during the turbulence: their own RNG (so the
    /// scenario's draws stay as they were), the next one's time, and the
    /// last time one may happen.
    reloads: Option<(StdRng, Instant, Instant)>,
}

impl Run {
    fn new(s: &Scenario, seed: u64) -> Run {
        crate::random::seed(Some(seed));
        wiretap::journal(true);
        let mut sim = Sim::new();
        let ca = Ca::new(sim.now);
        let (ml, _) = ca.host("lh", &[&format!("{LH}/24")], &[], &[]);
        let addr_l = sim.alloc_addr();
        let lh = ip(LH);
        let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
        sim.add_node_at("lh", &yl, ml, addr_l);
        let statics = vec![(lh, addr_l)];
        let relay_node = Some(LH_NODE);
        let mut ab = [0; 2];
        let mut certs = Vec::new();
        for x in 0..2 {
            let (m, c) = ca.host(["a", "b"][x], &[&format!("{}/24", [A, B][x])], &[], &[]);
            let cfg = node_cfg(&statics, &[lh], &s.extra[x]);
            ab[x] = sim.add_node(["a", "b"][x], &cfg, m);
            certs.push(c);
        }
        let roles = [s.role(0), s.role(1)];
        let rank = |x: usize| (roles[x], certs[x].public_key());
        let lead = usize::from(rank(1) < rank(0));
        // When both peers are behind cone NATs, place them behind a shared NAT IP.
        let mut shared = None;
        for (x, &i) in ab.iter().enumerate() {
            sim.add_alias(i, lan_addr(x), s.lan_prefix);
            sim.add_alias(i, static_addr(x), 32);
            if s.symmetric[x] {
                sim.add_nat(i, NAT_TIMEOUT);
                sim.set_symmetric(i);
            } else if s.nat[x] {
                match shared {
                    Some(p) => sim.add_nat_at(i, p, NAT_TIMEOUT),
                    None => {
                        let p: SocketAddr = sim.add_nat(i, NAT_TIMEOUT);
                        shared = Some(SocketAddr::new(p.ip(), p.port() + 1));
                    }
                }
            }
        }
        let ext = [0, 1].map(|x| vec![sim.nodes[ab[x]].addr, sim.public_addr(ab[x])]);
        let wire = Rc::new(RefCell::new(Wire {
            up: s.up,
            up_since: [sim.now.mono; 3],
            loss: 0,
            latency: [1, 1, 1],
            ext,
            rng: StdRng::seed_from_u64(seed ^ 0x5eed),
            lh: addr_l,
            lh_loss: 0,
            blackout_until: sim.now.mono,
            lh_down_until: sim.now.mono,
            all_loss: 0,
            end_loss: [0; 2],
            lh_latency: [0; 2],
            ext_latency: 0,
            local: [0, 1].map(|x| vec![lan_addr(x), static_addr(x)]),
            dup: None,
            copies: Vec::new(),
        }));
        let delayed = Rc::new(RefCell::new(Vec::new()));
        let released = Rc::new(RefCell::new(std::collections::HashSet::new()));
        let (w, dl, rl) = (wire.clone(), delayed.clone(), released.clone());
        let clock = Rc::new(std::cell::Cell::new(sim.now.mono));
        let now = clock.clone();
        sim.drop_fn = Some(Box::new(move |d: &Datagram| {
            if rl.borrow_mut().remove(&d.data) {
                return false;
            }
            let mut w = w.borrow_mut();
            let t = now.get();
            if let Some(r) = &mut w.dup
                && r.random_bool(0.1)
            {
                let late = ms(r.random_range(0..30_000));
                w.copies.push((t + late, t, d.clone()));
            }
            if t < w.blackout_until || (t < w.lh_down_until && (d.src == w.lh || d.dst == w.lh)) {
                return true;
            }
            // Skip RNG draws when disabled so base seeds stay reproducible.
            if w.all_loss > 0 {
                let loss = w.all_loss;
                if w.rng.random_range(0..100) < loss {
                    return true;
                }
            }
            let ends = if w.end_loss == [0; 2] { 0 } else { 2 };
            for a in [d.src, d.dst].into_iter().take(ends) {
                if let Some(x) = w.member(a)
                    && w.end_loss[x] > 0
                {
                    let loss = w.end_loss[x];
                    if w.rng.random_range(0..100) < loss {
                        return true;
                    }
                }
            }
            let jitter = |w: &mut Wire, l: u64| l + w.rng.random_range(0..=l / 4);
            let lh = d.src == w.lh || d.dst == w.lh;
            if w.lh_loss > 0 && lh {
                let loss = w.lh_loss;
                return w.rng.random_range(0..100) < loss;
            }
            let p = match w.path(d) {
                None if !lh || w.lh_latency == [0; 2] => return false,
                None => {
                    let x = w.member(if d.src == w.lh { d.dst } else { d.src });
                    let l = x.map_or(0, |x| w.lh_latency[x]);
                    if l == 0 {
                        return false;
                    }
                    let l = jitter(&mut w, l);
                    dl.borrow_mut().push((now.get() + ms(l), d.clone()));
                    return true;
                }
                Some(Hop::Nowhere) => return true,
                Some(Hop::Path(p)) => p,
            };
            let i = PATHS.iter().position(|q| *q == p).unwrap();
            let loss = w.loss;
            if !w.up[i] || (loss > 0 && w.rng.random_range(0..100) < loss) {
                return true;
            }
            let l = if p == Path::External && w.ext_latency > 0 {
                let l = w.ext_latency;
                jitter(&mut w, l)
            } else {
                w.latency[i]
            };
            dl.borrow_mut().push((now.get() + ms(l), d.clone()));
            true
        }));
        sim.tick();
        let t0 = sim.now.mono;
        Run {
            sim,
            ab,
            wire,
            delayed,
            released,
            last: [None, None],
            relay: true,
            lead,
            roles,
            led: [0; 2],
            tunnelless_keys: std::cell::Cell::new(0),
            dropped: Default::default(),
            t0,
            clock,
            next_traffic: t0,
            settled: false,
            log: Log::default(),
            n: 0,
            judged: None,
            ext_open: false,
            ext_open_since: t0,
            check: PathCheck::default(),
            sessions: SessionCheck::default(),
            reachable: false,
            data: 0,
            rl: RelayCheck::default(),
            relay_node,
            meter: None,
            reloads: None,
        }
    }

    fn vpn(&self, x: usize) -> IpAddr {
        self.sim.nodes[self.ab[x]].vpn
    }

    fn remote(&self, x: usize) -> Option<SocketAddr> {
        let n = self.sim.node(self.ab[x]);
        n.hostmap()
            .by_vpn_addr(self.vpn(1 - x))
            .and_then(|h| n.remote_of(h).addr())
    }

    fn path_of(&self, x: usize, r: Option<SocketAddr>) -> Option<Path> {
        let r = r?;
        if r == lan_addr(1 - x) {
            Some(Path::Lan)
        } else if r == static_addr(1 - x) {
            Some(Path::Static)
        } else if r == self.sim.public_addr(self.ab[1 - x]) {
            Some(Path::External)
        } else {
            None
        }
    }

    fn addr_on(&self, x: usize, p: Path) -> SocketAddr {
        match p {
            Path::Lan => lan_addr(1 - x),
            Path::Static => static_addr(1 - x),
            Path::External => self.sim.public_addr(self.ab[1 - x]),
        }
    }

    /// Path key in the leader's view (`None` means the relay). The leader
    /// and its classes are the scenario's, not read from a tunnel: either
    /// side may be without one, and paths are ranked the same meanwhile
    /// ([`Run::cross_check`] holds both to the nodes' own while one is up).
    fn key(&self, p: Option<Path>) -> Key {
        let Some(p) = p else {
            return RELAY_KEY;
        };
        if (0..2).any(|x| !self.sim.tunnel(self.ab[x], self.ab[1 - x])) {
            self.tunnelless_keys.set(self.tunnelless_keys.get() + 1);
        }
        let x = self.lead;
        Key(self.class(x, p), self.addr_on(x, p).is_ipv6())
    }

    /// The class side `x` gives path `p`: its address against `x`'s
    /// interfaces as the simulator has them.
    fn class(&self, x: usize, p: Path) -> path::Class {
        path::class_of(self.addr_on(x, p), &self.sim.local_nets(self.ab[x]))
    }

    /// Holds [`Run::lead`] and [`Run::class`] to each node with a tunnel
    /// up: its machine says whether it leads, and its classes are the ones
    /// it ranks paths by.
    fn cross_check(&mut self) {
        // The meter's runs take no keys, and move interfaces untold.
        if self.meter.is_some() {
            return;
        }
        for x in 0..2 {
            let Some(leads) = self.machine(x, |m| m.leads()) else {
                continue;
            };
            self.led[x] += 1;
            let name = ["a", "b"][x];
            let mut wrong = (leads != (x == self.lead)).then(|| {
                let lead = ["a", "b"][self.lead];
                format!("{name} leads: {leads}, {lead} to lead by {:?}", self.roles)
            });
            let n = self.sim.node(self.ab[x]);
            for p in PATHS {
                let got = n
                    .env
                    .path_class(&n.ctl, self.vpn(1 - x), self.addr_on(x, p));
                let want = self.class(x, p);
                if got != Some(want) && wrong.is_none() {
                    wrong = Some(format!("{name} has {p:?} as {got:?}, not {want:?}"));
                }
            }
            let t = self.sim.now.mono.saturating_duration_since(self.t0);
            self.log.note("leadership", wrong, Some(t));
        }
    }

    fn witness(&self) -> Witness {
        Witness {
            lead: self.lead,
            roles: self.roles,
            led: self.led,
            tunnelless_keys: self.tunnelless_keys.get(),
            deaths: self.check.deaths,
        }
    }

    fn known(&self, _p: Path) -> bool {
        true
    }

    fn dominated(&self, q: Option<Path>, p: Option<Path>) -> bool {
        self.key(q) < self.key(p)
    }

    fn works(&self, p: Option<Path>) -> bool {
        match p {
            Some(p) => self.wire.borrow().up[PATHS.iter().position(|q| *q == p).unwrap()],
            None => self.relay,
        }
    }

    fn delivers(&self, p: Option<Path>) -> bool {
        self.works(p)
            && (p != Some(Path::External)
                || (0..2).all(|x| {
                    let from = self.sim.public_addr(self.ab[1 - x]);
                    self.sim.admits(self.ab[x], from)
                }))
    }

    fn machine<R>(&self, x: usize, f: impl FnOnce(&path::PeerPath) -> R) -> Option<R> {
        let n = self.sim.node(self.ab[x]);
        let h = n.hostmap().by_vpn_addr(self.vpn(1 - x))?;
        n.path_of(h, f)
    }

    fn observe(&mut self) {
        if self.meter.is_some() {
            self.meter_observe();
            return;
        }
        let obs = wiretap::take_path();
        let mut c = std::mem::take(&mut self.check);
        let now = self.sim.now.mono;
        for (i, peer, o) in obs {
            let Some(x) = (0..2).find(|&x| self.ab[x] == i && self.vpn(1 - x) == peer) else {
                continue;
            };
            if std::env::var("EXPLORE_OBS").is_ok() {
                let t = now.saturating_duration_since(self.t0);
                writeln!(self.log.lines, "{t:?} obs {} {o:?}", ["a", "b"][x]).unwrap();
            }
            match o {
                PathObs::Start { remote } => c.start(x, remote),
                PathObs::ProbeSent { token, to } => c.probe_sent(x, token, to),
                PathObs::Reply { token, from } => c.reply(x, token, from),
                PathObs::Handshake { from } => c.handshake(x, from),
                PathObs::Authenticated { from } => c.authenticated(x, from),
                PathObs::Data { to } => c.data(x, to),
                PathObs::Moved { from, to, why } => {
                    // Enforce rate limit only after the network settles.
                    let judge = Judge {
                        potential: true,
                        false_death: true,
                        rate: self.settled,
                    };
                    let acquitted = c.deaths.unanswered;
                    c.remote_changed(now, x, from, to, why, judge, &*self);
                    if c.deaths.unanswered > acquitted {
                        // For the reader of a log: the sessions each side
                        // held as the death was put down to them.
                        let t = now.saturating_duration_since(self.t0);
                        let held = [0, 1].map(|y| {
                            let s = self.sim.sessions(self.ab[y], self.ab[1 - y]);
                            s.iter().map(|s| (s.0, s.1)).collect::<Vec<_>>()
                        });
                        writeln!(
                            self.log.lines,
                            "{t:?} {}'s challenge of {from:?} went unanswered on a path \
                             that delivered, its peer reloaded: sessions held {held:?}",
                            ["a", "b"][x]
                        )
                        .unwrap();
                    }
                }
            }
        }
        let challenging = [0, 1].map(|x| self.machine(x, |m| m.challenging()).unwrap_or(false));
        let remotes = [0, 1].map(|x| self.machine(x, |m| m.remote()).unwrap_or(Remote::None));
        c.step(challenging, remotes, &*self);
        let t = now.saturating_duration_since(self.t0);
        self.log.note(
            "checker",
            c.violation
                .as_ref()
                .map(|v| format!("{}: {v:?}", v.property())),
            Some(t),
        );
        self.check = c;
        self.observe_sessions();
        self.observe_relay();
        self.log.note(
            "relay",
            self.rl
                .violation
                .as_ref()
                .map(|v| format!("{}: {v:?}", v.property())),
            Some(t),
        );
        self.log.note(
            "sessions",
            self.sessions
                .violation
                .as_ref()
                .map(|v| format!("{}: {v:?}", v.property())),
            Some(t),
        );
    }

    fn observe_relay(&mut self) {
        let now = self.sim.now.mono;
        let print = std::env::var("EXPLORE_OBS").is_ok();
        for (i, o) in wiretap::take_relay() {
            if print {
                let t = now.saturating_duration_since(self.t0);
                let n = &self.sim.nodes[i].name;
                writeln!(self.log.lines, "{t:?} obs {n} {o:?}").unwrap();
            }
            if Some(i) == self.relay_node {
                let pps = self.sim.node(i).relay_pps() as u32;
                match o {
                    RelayObs::Forwarded {
                        sender,
                        stamp,
                        dest,
                        direct,
                    } => self.rl.forwarded(now, sender, stamp, dest, direct, pps),
                    RelayObs::Connect { host } => {
                        let own = self.sim.node(i).settings.relays.contains(&host);
                        self.rl.dialed(host, own);
                    }
                    RelayObs::Unforwardable { .. } | RelayObs::Accepted { .. } => {}
                }
                continue;
            }
            let Some(x) = (0..2).find(|&x| self.ab[x] == i) else {
                continue;
            };
            if let RelayObs::Accepted {
                stamp,
                ours,
                origin,
            } = o
            {
                self.rl.accepted(x, ours, stamp, origin);
            }
        }
        self.rl.tick(now);
    }

    fn observe_sessions(&mut self) {
        let now = self.sim.now.mono;
        let obs = std::env::var("EXPLORE_OBS").is_ok();
        let journal = wiretap::take_sessions();
        for (i, peer, o) in journal {
            let Some(x) = (0..2).find(|&x| self.ab[x] == i) else {
                continue;
            };
            let ours = peer == self.vpn(1 - x) || matches!(o, SessionObs::DataArrived { .. });
            if obs && ours {
                let t = now.saturating_duration_since(self.t0);
                writeln!(self.log.lines, "{t:?} obs {} {o:?}", ["a", "b"][x]).unwrap();
            }
            if let SessionObs::DataArrived { s } = o {
                self.data += 1;
                self.sessions.data_arrived(now, 1 - x, &s, self.settled);
                continue;
            }
            if !ours {
                continue;
            }
            match o {
                SessionObs::Installed {
                    s,
                    expires,
                    initiator,
                } => {
                    self.sessions.installed(x, s, expires);
                    if initiator {
                        let judge = self.settled && self.reachable;
                        self.sessions.handshake(x, judge.then_some(CALM_HANDSHAKES));
                    }
                }
                SessionObs::Removed { s, evicted } => self.sessions.removed(x, &s, evicted),
                SessionObs::Primary { s } => self.sessions.primary(x, s),
                SessionObs::Rekeying { why } => {
                    if why == crate::node::tunnel::Why::Age {
                        self.sessions.disturbed();
                    }
                }
                SessionObs::DataArrived { .. } => {}
            }
        }
    }

    /// Returns convergence violations, flagging each as `true` if caused by a
    /// better path that reopened silently (subject to probe backoff).
    fn convergence(&self) -> Vec<(String, bool)> {
        let (ra, rb) = (self.remote(0), self.remote(1));
        let (pa, pb) = (self.path_of(0, ra), self.path_of(1, rb));
        let same = pa == pb && (pa.is_some() || (ra.is_none() && rb.is_none()));
        if !same {
            let m = format!("convergence: a on {pa:?} ({ra:?}), b on {pb:?} ({rb:?})");
            return vec![(m, false)];
        }
        let mut v = Vec::new();
        for q in PATHS {
            if self.works(Some(q)) && self.known(q) && self.dominated(pa, Some(q)) {
                let i = PATHS.iter().position(|p| *p == q).unwrap();
                let silent = self.wire.borrow().up_since[i] > self.t0
                    || (q == Path::External && self.ext_open_since > self.t0);
                v.push((format!("convergence: on {pa:?} while {q:?} works"), silent));
            }
        }
        v
    }

    fn track(&mut self) {
        self.observe();
        let open = (0..2).all(|x| {
            let from = self.sim.public_addr(self.ab[1 - x]);
            self.sim.admits(self.ab[x], from)
        });
        if open && !self.ext_open {
            self.ext_open_since = self.sim.now.mono;
        }
        self.ext_open = open;
        for x in 0..2 {
            let r = self.remote(x);
            if r == self.last[x] {
                continue;
            }
            let (from, to) = (self.path_of(x, self.last[x]), self.path_of(x, r));
            let t = self.sim.now.mono.saturating_duration_since(self.t0);
            writeln!(
                self.log.lines,
                "{t:?} {}: {:?} ({from:?}) -> {r:?} ({to:?})",
                ["a", "b"][x],
                self.last[x]
            )
            .unwrap();
            if self.settled {
                let known_from = self.last[x].is_none() || from.is_some();
                // Allow a grace window for paths that recently recovered, since
                // an in-flight challenge started while it was down may still expire.
                let fresh = from.is_some_and(|p| {
                    let i = PATHS.iter().position(|q| *q == p).unwrap();
                    let mut since = self.wire.borrow().up_since[i];
                    if p == Path::External {
                        since = since.max(self.ext_open_since);
                    }
                    self.sim.now.mono < since + path::DEATH.1 + Duration::from_secs(1)
                });
                if known_from && !fresh && self.delivers(from) && self.dominated(to, from) {
                    self.log.violations.push(format!(
                        "down only on death: {} left {from:?} for {to:?} at {t:?}",
                        ["a", "b"][x]
                    ));
                }
            }
            self.last[x] = r;
        }
    }

    fn step(&mut self) {
        let now = self.sim.now.mono;
        if let Some((rng, at, until)) = &mut self.reloads
            && now >= *at
            && now < *until
        {
            *at = now + Duration::from_millis(rng.random_range(3_000..15_000));
            // A peer reloads, or the relay, holding relayed packets between
            // the sender's cell and the destination's, reloads (its cells
            // retired under them) or closes its tunnel to a peer.
            let x = rng.random_range(0..4);
            let y = rng.random_range(0..2);
            let t = now.saturating_duration_since(self.t0);
            let what = ["reload a", "reload b", "reload lh", "close lh's tunnel to"][x];
            match x {
                0 | 1 => {
                    writeln!(self.log.lines, "{t:?} {what}").unwrap();
                    self.reload(x);
                }
                2 => {
                    writeln!(self.log.lines, "{t:?} {what} at its next relay").unwrap();
                    self.sim.at_relay_seam = Some(Box::new(|sim| {
                        let n = &sim.nodes[LH_NODE];
                        let (cfg, m) = (n.cfg.clone(), n.material.clone());
                        sim.rebuild(LH_NODE, &cfg, m).unwrap();
                    }));
                    self.sessions.disturbed();
                }
                _ => {
                    let vpn = self.vpn(y);
                    let p = ["a", "b"][y];
                    writeln!(self.log.lines, "{t:?} {what} {p} at its next relay").unwrap();
                    self.sim.at_relay_seam = Some(Box::new(move |sim| {
                        let now = sim.now;
                        let n = &mut sim.nodes[LH_NODE];
                        n.node.close_tunnel(now, vpn, &mut n.out);
                    }));
                    self.sessions.disturbed();
                }
            }
        }
        if now >= self.next_traffic && self.meter.is_some() {
            self.next_traffic = now + TRAFFIC;
            self.app_send();
        } else if now >= self.next_traffic {
            self.next_traffic = now + TRAFFIC;
            let (a, b) = (self.vpn(0), self.vpn(1));
            let pa = udp_packet(a, b, 100, self.n, &Self::payload(0, self.n));
            let pb = udp_packet(b, a, self.n, 100, &Self::payload(1, self.n));
            if self.judged.is_some() {
                let relayed = [0, 1]
                    .map(|x| matches!(self.machine(x, |m| m.remote()), Some(Remote::Relay(_))));
                for (x, relayed) in relayed.into_iter().enumerate() {
                    let id = Self::id(x, self.n);
                    self.sessions.app_sent(x, id);
                    self.rl.sent(id, relayed);
                }
                if let Some(j) = &mut self.judged {
                    j.extend([(0, self.n), (1, self.n)]);
                }
            }
            self.n = self.n.wrapping_add(1);
            self.sim.send_tun(self.ab[0], &pa);
            self.track();
            self.sim.send_tun(self.ab[1], &pb);
            self.track();
        }
        let due: Vec<Datagram> = {
            let mut dl = self.delayed.borrow_mut();
            let mut w = self.wire.borrow_mut();
            let (copies, later) = std::mem::take(&mut w.copies)
                .into_iter()
                .partition::<Vec<_>, _>(|d| d.0 <= now);
            w.copies = later;
            let (due, later) = std::mem::take(&mut *dl)
                .into_iter()
                .partition::<Vec<_>, _>(|d| d.0 <= now);
            *dl = later;
            let mut due: Vec<Datagram> = due.into_iter().map(|d| d.1).collect();
            for (_, since, d) in copies {
                if let Some(s) = &mut self.sim.seams {
                    s.hold(d.data.clone(), since);
                }
                due.push(d);
            }
            due
        };
        for d in due {
            self.released.borrow_mut().insert(d.data.clone());
            self.sim.queue.push_back(d);
        }
        self.sim.run();
        self.app_receive();
        self.track();
        let mut next = self.next_traffic;
        if let Some(d) = self.delayed.borrow().iter().map(|d| d.0).min() {
            next = next.min(d);
        }
        for n in &self.sim.nodes {
            if let Some(t) = n.node.poll_timeout() {
                next = next.min(t);
            }
        }
        let next = next.max(now + Duration::from_millis(1));
        self.sim.now = self.sim.now.advance(next - now);
        self.clock.set(self.sim.now.mono);
        self.sim.tick();
        self.app_receive();
        self.track();
        self.cross_check();
    }

    /// Peer `x` reloads its config (a new node inheriting from the old one,
    /// as the driver swaps them): the old node's cells are retired while
    /// steps on stale tables may still reach them.
    fn reload(&mut self, x: usize) {
        let i = self.ab[x];
        let held = self.sim.sessions(i, self.ab[1 - x]);
        let n = &self.sim.nodes[i];
        let (cfg, m) = (n.cfg.clone(), n.material.clone());
        self.sim.rebuild(i, &cfg, m).unwrap();
        // What `World::answers` rests on: the new node has none of them.
        let kept = self.sim.sessions(i, self.ab[1 - x]);
        let t = self.sim.now.mono.saturating_duration_since(self.t0);
        let kept = (!kept.is_empty()).then(|| format!("{} kept {kept:?}", ["a", "b"][x]));
        self.log.note("reload", kept, Some(t));
        self.dropped[x].extend(held);
        self.sessions.disturbed();
    }

    fn payload(x: usize, n: u16) -> Vec<u8> {
        format!("{} {n}", ["a->b", "b->a"][x]).into_bytes()
    }

    fn id(x: usize, n: u16) -> u32 {
        u32::from(n) * 2 + x as u32
    }

    fn delivery(&mut self) {
        for x in self.ab {
            self.sim.nodes[x].tun_rx.clear();
        }
        self.judged = Some(Vec::new());
        self.run_for(Duration::from_secs(1));
        let sent = self.judged.take().expect("judged");
        self.run_for(Duration::from_secs(2));
        for (x, n) in sent {
            let p = Self::payload(x, n);
            let rx = &self.sim.nodes[self.ab[1 - x]].tun_rx;
            if rx.iter().any(|r| r.ends_with(&p)) {
                self.sessions.app_delivered(Self::id(x, n));
                self.rl.delivered(Self::id(x, n));
            }
        }
        self.sessions.delivery(false);
        self.rl.delivery();
    }

    fn run_for(&mut self, d: Duration) {
        let end = self.sim.now.mono + d;
        while self.sim.now.mono < end {
            self.step();
        }
    }

    fn nodes(&self) -> String {
        let mut o = String::new();
        for x in 0..2 {
            let n = self.sim.node(self.ab[x]);
            let t = n.hostmap();
            for h in t.host_list(self.vpn(1 - x)) {
                let remote = n.remote_of(h);
                let h = t.get(h).unwrap();
                writeln!(
                    o,
                    "{} session {} initiator {} rx_seen {} remote {:?}",
                    ["a", "b"][x],
                    h.local_index,
                    h.cs.initiator,
                    h.rx_seen(),
                    remote
                )
                .unwrap();
            }
            writeln!(o, "{} stats {:?}", ["a", "b"][x], n.stats()).unwrap();
        }
        o
    }

    fn apply(&mut self, e: &Event) {
        let now = self.sim.now.mono;
        let mut w = self.wire.borrow_mut();
        match *e {
            Event::Open(p) | Event::Close(p) => {
                let i = PATHS.iter().position(|q| *q == p).unwrap();
                let open = matches!(e, Event::Open(_));
                if open && !w.up[i] {
                    w.up_since[i] = now;
                }
                w.up[i] = open;
            }
            Event::Loss(l) => {
                if l < w.loss {
                    w.up_since = [now; 3];
                }
                w.loss = l;
            }
            Event::Latency(l) => w.latency = l,
            Event::LighthouseLoss(l) => w.lh_loss = l,
            Event::LighthouseCrash => {
                drop(w);
                self.sim.restart(LH_NODE);
            }
            Event::LighthouseReload => {
                drop(w);
                let n = &self.sim.nodes[LH_NODE];
                let (cfg, m) = (n.cfg.clone(), n.material.clone());
                self.sim.rebuild(LH_NODE, &cfg, m).unwrap();
            }
            Event::Move(x) => {
                drop(w);
                let i = self.ab[x];
                if self.sim.nats.iter().any(|n| n.node == i) {
                    let new = self.sim.move_nat(i);
                    self.wire.borrow_mut().ext[x].push(new);
                }
                self.sim.with_node(i, |n, now, out| n.rebind(now, out));
            }
        }
    }
}

struct Outcome {
    scenario: Scenario,
    log: String,
    violations: Vec<String>,
    nodes: String,
    data: u64,
    evicted_losses: u32,
    seams: wiretap::Seams,
    witness: Witness,
}

fn explore(seed: u64) -> Outcome {
    explore_scenario(Scenario::from_seed(seed), seed)
}

fn explore_scenario(s: Scenario, seed: u64) -> Outcome {
    // The seams between classification and commit, explored until the run
    // settles, each from its own RNG (the scenario's draws stay as they
    // were): indexes from a small space, the most recently freed first
    // (reused while held tokens still name their old sessions), late copies
    // of datagrams committed as batches held since their originals arrived
    // ([`super::sim::Seams`]), reloads of a peer, the relay reloaded or
    // closing a tunnel between the sender's cell and the destination's
    // ([`super::sim::Sim::at_relay_seam`]), and handshake public-key
    // work committed at its node's next event, other events run between
    // ([`super::sim::Sim::hold_released`]).
    crate::random::index_space(Some(INDEX_SPACE));
    let mut run = Run::new(&s, seed);
    run.sim.seams = Some(super::sim::Seams::default());
    run.sim.hold_released = true;
    run.sim.hold_relays = true;
    run.wire.borrow_mut().dup = Some(StdRng::seed_from_u64(seed ^ 0xd0b1e));
    let mut rng = StdRng::seed_from_u64(seed ^ 0x2e10ad);
    let first = run.t0 + Duration::from_millis(rng.random_range(2_000..30_000));
    // Settling starts after the turbulence: the last reload leaves time to
    // recover within it.
    let until = run.t0 + s.turbulence.saturating_sub(Duration::from_secs(5));
    run.reloads = Some((rng, first, until));
    run.step();
    let start = run.sim.now.mono;
    for (at, e) in &s.events {
        let until = start + *at;
        while run.sim.now.mono < until {
            run.step();
        }
        writeln!(run.log.lines, "{at:?} event {e:?}").unwrap();
        run.apply(e);
    }
    let end = start + s.turbulence;
    while run.sim.now.mono < end {
        run.step();
    }
    {
        let mut w = run.wire.borrow_mut();
        let now = run.sim.now.mono;
        for i in 0..3 {
            // Treat loss-clearing as a path recovery too.
            if s.final_up[i] && (!w.up[i] || w.loss > 0) {
                w.up_since[i] = now;
            }
        }
        w.up = s.final_up;
        w.latency = s.final_latency;
        w.loss = 0;
        w.lh_loss = 0;
    }
    writeln!(
        run.log.lines,
        "{:?} settled: up {:?} latency {:?}",
        s.turbulence, s.final_up, s.final_latency
    )
    .unwrap();
    // No late copies once the run settles.
    run.sim.seams = None;
    run.sim.hold_released = false;
    run.sim.hold_relays = false;
    for i in 0..run.sim.nodes.len() {
        run.sim.run_stashed(i);
    }
    {
        let mut w = run.wire.borrow_mut();
        w.dup = None;
        w.copies.clear();
    }
    // Drain packets still in flight from the turbulent phase.
    run.run_for(ms(200));
    let any = run.relay
        || PATHS
            .iter()
            .zip(s.final_up)
            .any(|(p, u)| u && run.known(*p));
    run.settled = true;
    run.reachable = any;
    run.sessions.disturbed();
    run.run_for(s.settle);
    let mut conv = Vec::new();
    if any {
        conv = run.convergence();
        // A better path that reopened silently is discovered after probe backoff.
        if !conv.is_empty() && conv.iter().all(|c| c.1) {
            let deadline = run.sim.now.mono + SILENT_OPENING;
            while !conv.is_empty() && run.sim.now.mono < deadline {
                run.run_for(Duration::from_secs(1));
                conv = run.convergence();
            }
            let t = run.sim.now.mono.saturating_duration_since(run.t0);
            writeln!(run.log.lines, "{t:?} after a silent opening: {conv:?}").unwrap();
        }
    }
    if any {
        run.sessions
            .agreement(run.sim.now.mono, Duration::from_secs(1));
        run.delivery();
        run.log.note(
            "relay",
            run.rl
                .violation
                .as_ref()
                .map(|v| format!("{}: {v:?}", v.property())),
            None,
        );
        run.log.note(
            "sessions",
            run.sessions
                .violation
                .as_ref()
                .map(|v| format!("{}: {v:?}", v.property())),
            None,
        );
    }
    let mut v = std::mem::take(&mut run.log.violations);
    v.extend(conv.into_iter().map(|c| c.0));
    for (idx, n) in run.sim.nodes.iter().enumerate() {
        if let Err(e) = n.node.ctl.hs.by_index.check() {
            v.push(format!("node {idx} pending_indexes: {e}"));
        }
        if let Err(e) = n.node.orphan_tails().check() {
            v.push(format!("node {idx} orphan_tails: {e}"));
        }
    }
    let seams = wiretap::take_seams();
    for b in &seams.broken {
        v.push(format!("seams: {b}"));
    }
    let witness = run.witness();
    if witness.led.contains(&0) {
        v.push(format!("leadership: never confirmed by {:?}", witness.led));
    }
    let nodes = run.nodes();
    crate::random::seed(None);
    crate::random::index_space(None);
    wiretap::journal(false);
    Outcome {
        scenario: s,
        log: run.log.lines,
        violations: v,
        nodes,
        data: run.data,
        evicted_losses: run.sessions.evicted_losses,
        seams,
        witness,
    }
}

fn check_seeds(seeds: impl Iterator<Item = u64>) -> Vec<Witness> {
    check_scenarios(seeds, Scenario::from_seed)
}

/// Runs each seed's scenario, failing on any violation, and returns what
/// each reached.
fn check_scenarios(
    seeds: impl Iterator<Item = u64>,
    scenario: fn(u64) -> Scenario,
) -> Vec<Witness> {
    let mut summary = String::new();
    let mut reports = String::new();
    let (mut count, mut failed) = (0, 0);
    let (mut data, mut lost, mut losing) = (0, 0, 0);
    let mut dropped = std::collections::BTreeMap::new();
    let mut witnesses = Vec::new();
    let (mut deaths, mut tunnelless) = (Deaths::default(), 0);
    for seed in seeds {
        count += 1;
        let o = explore_scenario(scenario(seed), seed);
        deaths.add(o.witness.deaths);
        tunnelless += o.witness.tunnelless_keys;
        if o.witness.deaths.unanswered > 0 {
            // Each death put down to a reloaded peer is listed, to be read
            // in the seed's log.
            println!("seed {seed}: {:?}", o.witness.deaths);
        }
        witnesses.push(o.witness);
        for (why, n) in &o.seams.dropped {
            *dropped.entry(*why).or_insert(0u64) += n;
        }
        data += o.data;
        lost += o.evicted_losses;
        losing += u32::from(o.evicted_losses > 0);
        if o.violations.is_empty() {
            continue;
        }
        failed += 1;
        writeln!(summary, "seed {seed}: {:?}", o.violations).unwrap();
        if failed <= 3 {
            writeln!(
                reports,
                "seed {seed}: {:?}\n{:#?}\n{}",
                o.violations, o.scenario, o.log
            )
            .unwrap();
        }
    }
    println!(
        "{count} seeds: {lost} of {data} data packets lost on evicted sessions, in {losing} seeds"
    );
    println!("{count} seeds: stale tokens dropped by the seams' guards: {dropped:?}");
    println!("{count} seeds: {deaths:?}, {tunnelless} path keys taken without a tunnel");
    assert!(
        failed == 0,
        "{failed} of {count} seeds failed:\n{summary}\n{reports}"
    );
    witnesses
}

#[test]
fn explore_seeds() {
    let w = check_seeds(0..24);
    // Each way of deciding the leader is reached, for either side, and
    // (as in every seed that passes) confirmed by both machines: by role
    // where only one side has a static address for the other, by key where
    // the roles tie.
    for lead in 0..2 {
        for by_role in [true, false] {
            let reached = w.iter().any(|w| {
                w.lead == lead && (w.roles[0] != w.roles[1]) == by_role && !w.led.contains(&0)
            });
            assert!(reached, "side {lead} leading, by role: {by_role}");
        }
    }
    for w in w.iter().filter(|w| w.roles[0] != w.roles[1]) {
        assert_eq!(w.roles[w.lead], RolePreference::Lead, "{w:?}");
    }
}

/// The cross-check has teeth: a harness that takes the follower for the
/// leader is told so by the first machine with a tunnel.
#[test]
fn a_wrong_leader_is_caught() {
    let seed = 3;
    let mut run = Run::new(&Scenario::from_seed(seed), seed);
    run.run_for(Duration::from_secs(1));
    assert_eq!(run.log.violations, [] as [String; 0]);
    assert!(!run.led.contains(&0), "{:?}", run.led);
    run.lead = 1 - run.lead;
    run.step();
    let v = std::mem::take(&mut run.log.violations);
    crate::random::seed(None);
    wiretap::journal(false);
    assert!(
        matches!(&v[..], [l] if l.starts_with("leadership: ") && l.contains("leads")),
        "{v:?}"
    );
}

#[test]
fn tunnelless_keys() {
    let w = check_scenarios(TUNNELLESS_KEYS.into_iter(), Scenario::with_lighthouse);
    for (seed, w) in TUNNELLESS_KEYS.iter().zip(w) {
        assert!(w.tunnelless_keys > 0, "seed {seed}: {w:?}");
    }
}

#[test]
fn reloaded_peer() {
    let mut w = check_scenarios(RELOADED_PEER.into_iter(), Scenario::with_lighthouse);
    w.extend(check_seeds(RELOADED_PEER_BASE.into_iter()));
    for (seed, w) in RELOADED_PEER.iter().chain(&RELOADED_PEER_BASE).zip(w) {
        // A death on a path that delivered throughout its challenge, and
        // one the network itself explains: both judged, each on its facts.
        let d = w.deaths;
        assert!(d.unanswered > 0 && d.undelivered > 0, "seed {seed}: {w:?}");
    }
}

#[test]
fn responder_handshake_restores_a_dead_path() {
    // The responder accepts a handshake on a new address after path death.
    check_seeds([539, 552].into_iter());
}

#[test]
fn relay_crossing() {
    check_seeds(RELAY_CROSSING.into_iter());
}

#[test]
fn explore_lighthouse() {
    check_scenarios(0..24, Scenario::with_lighthouse);
}

/// Runs [`explore_lighthouse`] over `EXPLORE_SEEDS` (default 300) starting at `EXPLORE_FROM`.
#[test]
#[ignore]
fn explore_lighthouse_many() {
    let (from, n) = (env_u64("EXPLORE_FROM", 0), env_u64("EXPLORE_SEEDS", 300));
    check_scenarios(from..from + n, Scenario::with_lighthouse);
}

#[test]
fn relay_lost_answer() {
    check_seeds(RELAY_LOST_ANSWER.into_iter());
}

#[test]
fn crossing_storm() {
    check_seeds(CROSSING_STORM.into_iter());
}

#[test]
fn settled_decisions() {
    check_seeds(SETTLED_DECISIONS.into_iter());
}

#[test]
fn silent_reopening() {
    check_seeds(SILENT_REOPENING.into_iter());
}

#[test]
fn crossed_decisions() {
    check_seeds(CROSSED_DECISIONS.into_iter());
}

#[test]
fn follower_death() {
    check_seeds(FOLLOWER_DEATH.into_iter());
}

#[test]
fn stale_echo() {
    check_seeds(UNECHOED_MOVE.into_iter());
}

#[test]
fn seeds_repeat() {
    for seed in [3, 11] {
        assert_eq!(explore(seed).log, explore(seed).log, "seed {seed}");
    }
}

/// Runs `EXPLORE_SEEDS` (default 1000) starting at `EXPLORE_FROM` (`cargo xtask explore --seeds N`).
#[test]
#[ignore]
fn explore_many() {
    let (from, n) = (env_u64("EXPLORE_FROM", 0), env_u64("EXPLORE_SEEDS", 1000));
    check_seeds(from..from + n);
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Replays one seed with full logs:
/// `EXPLORE_SEED=N cargo test explore_one -- --ignored --nocapture` (`RUST_LOG` enables node logs).
#[test]
#[ignore]
fn explore_one() {
    if let Ok(f) = std::env::var("RUST_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(f)
            .with_test_writer()
            .without_time()
            .try_init();
    }
    let seed: u64 = std::env::var("EXPLORE_SEED")
        .expect("EXPLORE_SEED")
        .parse()
        .unwrap();
    let o = if std::env::var("EXPLORE_LIGHTHOUSE").is_ok() {
        explore_scenario(Scenario::with_lighthouse(seed), seed)
    } else {
        explore(seed)
    };
    println!(
        "{:#?}\n{}\n{}{:?}",
        o.scenario, o.log, o.nodes, o.violations
    );
}
