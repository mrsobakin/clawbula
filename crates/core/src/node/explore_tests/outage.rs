//! Outage and recovery-time harness for simulator scenarios.
//!
//! Runs two peers and a relaying lighthouse through:
//! 1. The base explore turbulent phase, settling onto its final paths.
//! 2. [`PHASE2`] with random faults ([`Fault`]).
//! 3. [`PHASE3`] without new faults under degraded network conditions ([`Bad`]).
//!
//! Measures per-direction time to first delivery, longest delivery gap,
//! delivery ratio, and control-plane churn in phase 3. The soak variant runs
//! 1 hour at 10% loss with a random fault every 1 to 5 minutes.
//!
//! `outage_matrix`, `outage_soak`, and `outage_resume` run multi-seed sweeps on
//! `OUTAGE_THREADS` threads; `outage_one` replays a single run with a timeline;
//! `outage_guard` enforces regression bounds for `cargo xtask explore`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::wiretap::{PathObs, SessionObs};

const PHASE2: Duration = Duration::from_secs(120);
const PHASE3: Duration = Duration::from_secs(600);
const SOAK: Duration = Duration::from_secs(3600);
const DRAIN: Duration = Duration::from_secs(3);
const BURST: Duration = Duration::from_secs(2);
const LONG: Duration = Duration::from_secs(30);
const SEVERE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Traffic {
    Both,
    /// `a` sends every [`TRAFFIC`]; `b` echoes each received packet.
    Echo,
    OneWay,
    /// Both send for [`BURST`], followed by 20 to 40 s of silence.
    Sporadic,
}

const TRAFFICS: [Traffic; 4] = [
    Traffic::Both,
    Traffic::Echo,
    Traffic::OneWay,
    Traffic::Sporadic,
];

impl Traffic {
    fn name(self) -> &'static str {
        match self {
            Traffic::Both => "both",
            Traffic::Echo => "echo",
            Traffic::OneWay => "oneway",
            Traffic::Sporadic => "sporadic",
        }
    }

    fn parse(s: &str) -> Traffic {
        *TRAFFICS
            .iter()
            .find(|t| t.name() == s)
            .expect("OUTAGE_TRAFFIC")
    }

    fn dirs(self) -> &'static [usize] {
        match self {
            Traffic::OneWay => &[0],
            _ => &[0, 1],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bad {
    /// Independent loss percentage on every datagram.
    Loss(u32),
    /// 1 to 5 s blackouts every 10 to 30 s on top of 10% loss.
    Bursts,
    /// Loss percentage on `a`'s access link only (including lighthouse traffic).
    End(u32),
}

const ENDS: [Bad; 3] = [Bad::End(10), Bad::End(30), Bad::End(50)];

const BADS: [Bad; 5] = [
    Bad::Loss(0),
    Bad::Loss(10),
    Bad::Loss(30),
    Bad::Loss(50),
    Bad::Bursts,
];

impl Bad {
    fn name(self) -> String {
        match self {
            Bad::Loss(p) => p.to_string(),
            Bad::Bursts => "bursts".into(),
            Bad::End(p) => format!("a{p}"),
        }
    }

    fn parse(s: &str) -> Bad {
        if s == "bursts" {
            Bad::Bursts
        } else if let Some(p) = s.strip_prefix('a') {
            Bad::End(p.parse().expect("OUTAGE_BAD"))
        } else {
            Bad::Loss(s.parse().expect("OUTAGE_BAD"))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Roam {
    /// Public address changes while LAN/routed addresses stay reachable; node notified.
    Old,
    /// Full network switch via [`Sim::change_network`]; node notified.
    Told,
    /// Full network switch without notification (path changes silently).
    Untold,
}

/// Extra network conditions overridden via `OUTAGE_LATENCY` (`0`/`1`),
/// `OUTAGE_NAT` (`cone`/`sym1`/`sym2`), and `OUTAGE_ROAM` (`old`/`told`/`untold`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cond {
    latency: bool,
    symmetric: u8,
    roam: Roam,
}

impl Cond {
    const FIRST: Cond = Cond {
        latency: false,
        symmetric: 0,
        roam: Roam::Old,
    };
    const REAL: Cond = Cond {
        latency: true,
        symmetric: 0,
        roam: Roam::Told,
    };

    fn for_bad(b: Option<Bad>) -> Cond {
        let d = match b {
            Some(Bad::End(_)) => Cond::REAL,
            _ => Cond::FIRST,
        };
        d.env()
    }

    fn env(mut self) -> Cond {
        if let Ok(v) = std::env::var("OUTAGE_LATENCY") {
            self.latency = v == "1";
        }
        if let Ok(v) = std::env::var("OUTAGE_NAT") {
            self.symmetric = match v.as_str() {
                "cone" => 0,
                "sym1" => 1,
                "sym2" => 2,
                _ => panic!("OUTAGE_NAT"),
            };
        }
        if let Ok(v) = std::env::var("OUTAGE_ROAM") {
            self.roam = match v.as_str() {
                "old" => Roam::Old,
                "told" => Roam::Told,
                "untold" => Roam::Untold,
                _ => panic!("OUTAGE_ROAM"),
            };
        }
        self
    }

    fn vars(self) -> String {
        format!(
            "OUTAGE_LATENCY={} OUTAGE_NAT={} OUTAGE_ROAM={}",
            u8::from(self.latency),
            ["cone", "sym1", "sym2"][self.symmetric as usize],
            format!("{:?}", self.roam).to_lowercase()
        )
    }

    fn scenario(self, seed: u64, nat: [bool; 2]) -> Scenario {
        let mut s = Scenario::from_seed(seed);
        for (x, &behind) in nat.iter().enumerate() {
            s.nat[x] |= behind;
            if x < self.symmetric as usize {
                s.nat[x] = true;
                s.symmetric[x] = true;
            }
        }
        s
    }
}

#[derive(Debug, Clone, Copy)]
enum Fault {
    Restart(usize),
    /// Silent NAT port rebind and flow-table reset.
    Rebind(usize),
    Roam(usize),
    BothRoam,
    Untold(usize),
    /// 30 s lighthouse blackout.
    LighthouseOutage,
    Blackout(Duration),
}

fn draw_fault(r: &mut StdRng, nat: [bool; 2]) -> Fault {
    let x = r.random_range(0..2);
    match r.random_range(0..6) {
        0 => Fault::Restart(x),
        1 if nat[x] => Fault::Rebind(x),
        1 if nat[1 - x] => Fault::Rebind(1 - x),
        1 | 2 => Fault::Roam(x),
        3 => Fault::BothRoam,
        4 => Fault::LighthouseOutage,
        _ => Fault::Blackout(ms(r.random_range(1_000..=20_000))),
    }
}

fn phase2_faults(seed: u64, nat: [bool; 2]) -> Vec<(Duration, Fault)> {
    let mut r = StdRng::seed_from_u64(seed ^ 0x07a6_e002);
    let mut v: Vec<_> = (0..r.random_range(1..=5))
        .map(|_| {
            (
                ms(r.random_range(0..PHASE2.as_millis() as u64)),
                draw_fault(&mut r, nat),
            )
        })
        .collect();
    v.sort_by_key(|f| f.0);
    v
}

pub(super) struct Meter {
    traffic: Traffic,
    cond: Cond,
    rng: StdRng,
    seq: [u32; 2],
    burst: (Instant, Instant),
    window: Option<(Instant, Instant)>,
    sending: bool,
    sent: [Vec<(u32, Instant)>; 2],
    sent_at: [HashMap<u32, Instant>; 2],
    got: [HashMap<u32, Instant>; 2],
    bursts: Vec<(Instant, Instant)>,
    rekeys: [u32; 2],
    deaths: [u32; 2],
    moves: [u32; 2],
    why: BTreeMap<String, u32>,
    last_rx: [Instant; 2],
    timeline: Option<String>,
    t0: Instant,
}

impl Meter {
    fn new(traffic: Traffic, cond: Cond, seed: u64, t0: Instant, verbose: bool) -> Meter {
        Meter {
            traffic,
            cond,
            rng: StdRng::seed_from_u64(seed ^ 0x0b75_7a11),
            seq: [0, 0],
            burst: (t0, t0 + BURST),
            window: None,
            sending: true,
            sent: [Vec::new(), Vec::new()],
            sent_at: [HashMap::new(), HashMap::new()],
            got: [HashMap::new(), HashMap::new()],
            bursts: Vec::new(),
            rekeys: [0; 2],
            deaths: [0; 2],
            moves: [0; 2],
            why: BTreeMap::new(),
            last_rx: [t0; 2],
            timeline: verbose.then(String::new),
            t0,
        }
    }

    fn in_window(&self, t: Instant) -> bool {
        self.window.is_some_and(|(s, e)| t >= s && t < e)
    }

    fn note(&mut self, now: Instant, line: impl FnOnce() -> String) {
        if let Some(tl) = &mut self.timeline {
            let t = now.saturating_duration_since(self.t0);
            writeln!(tl, "{t:?} {}", line()).unwrap();
        }
    }
}

const TAGS: [&str; 2] = ["a->b ", "b->a "];

fn parse(p: &[u8]) -> Option<(usize, u32)> {
    let payload = p.get(28..)?;
    let x = TAGS
        .iter()
        .position(|t| payload.starts_with(t.as_bytes()))?;
    let seq = std::str::from_utf8(&payload[5..]).ok()?.parse().ok()?;
    Some((x, seq))
}

impl Run {
    fn meter(&mut self) -> &mut Meter {
        self.meter.as_mut().expect("a meter")
    }

    fn app_packet(&mut self, x: usize, seq: u32) {
        let now = self.sim.now.mono;
        let pkt = udp_packet(
            self.vpn(x),
            self.vpn(1 - x),
            100,
            200,
            format!("{}{seq}", TAGS[x]).as_bytes(),
        );
        let m = self.meter();
        if m.in_window(now) {
            m.sent[x].push((seq, now));
            m.sent_at[x].insert(seq, now);
        }
        self.sim.send_tun(self.ab[x], &pkt);
        self.track();
    }

    pub(super) fn app_send(&mut self) {
        let now = self.sim.now.mono;
        let m = self.meter();
        if !m.sending {
            return;
        }
        let dirs: &[usize] = match m.traffic {
            Traffic::Both => &[0, 1],
            Traffic::Echo | Traffic::OneWay => &[0],
            Traffic::Sporadic => {
                while now >= m.burst.1 {
                    let start = m.burst.1 + ms(m.rng.random_range(20_000..=40_000));
                    m.burst = (start, start + BURST);
                }
                if m.timeline.is_some() && now >= m.burst.0 && now < m.burst.0 + TRAFFIC {
                    let got = [m.got[0].len(), m.got[1].len()];
                    m.note(now, || {
                        format!("burst starts (measured deliveries so far {got:?})")
                    });
                }
                if now < m.burst.0 {
                    &[]
                } else {
                    if m.in_window(m.burst.0) && m.bursts.last() != Some(&m.burst) {
                        let b = m.burst;
                        m.bursts.push(b);
                    }
                    &[0, 1]
                }
            }
        };
        for &x in dirs {
            let m = self.meter();
            let seq = m.seq[x];
            m.seq[x] += 1;
            self.app_packet(x, seq);
        }
        self.app_receive();
    }

    pub(super) fn app_receive(&mut self) {
        if self.meter.is_none() {
            return;
        }
        loop {
            let mut any = false;
            for to in 0..2 {
                let rx = std::mem::take(&mut self.sim.nodes[self.ab[to]].tun_rx);
                for p in rx {
                    any = true;
                    let Some((x, seq)) = parse(&p) else { continue };
                    if x == to {
                        continue;
                    }
                    let now = self.sim.now.mono;
                    let m = self.meter();
                    m.last_rx[x] = now;
                    if m.sent_at[x].contains_key(&seq) {
                        m.got[x].entry(seq).or_insert(now);
                    }
                    if m.traffic == Traffic::Echo && x == 0 && m.sending {
                        self.app_packet(1, seq);
                    }
                }
            }
            if !any {
                break;
            }
        }
    }

    pub(super) fn meter_observe(&mut self) {
        let now = self.sim.now.mono;
        let paths = wiretap::take_path();
        let sessions = wiretap::take_sessions();
        let _ = wiretap::take_relay();
        let ab = self.ab;
        let vpn = [self.vpn(0), self.vpn(1)];
        let side = |i: usize, peer: IpAddr| (0..2).find(|&x| ab[x] == i && vpn[1 - x] == peer);
        let m = self.meter();
        let inw = m.in_window(now);
        for (i, peer, o) in paths {
            let Some(x) = side(i, peer) else { continue };
            let n = ["a", "b"][x];
            match o {
                PathObs::Moved { from, to, why } => {
                    if inw {
                        m.moves[x] += 1;
                        m.deaths[x] += u32::from(why == crate::node::path::Why::Death);
                    }
                    m.note(now, || format!("{n} moved {from:?} -> {to:?} ({why:?})"));
                }
                PathObs::Start { remote } => {
                    if inw {
                        m.rekeys[x] += 1;
                        *m.why.entry("NewTunnel".into()).or_default() += 1;
                    }
                    m.note(now, || format!("{n} start {remote:?}"));
                }
                _ => {}
            }
        }
        for (i, peer, o) in sessions {
            let Some(x) = side(i, peer) else { continue };
            let n = ["a", "b"][x];
            match o {
                SessionObs::Rekeying { why } => {
                    if inw {
                        m.rekeys[x] += 1;
                        *m.why.entry(format!("{why:?}")).or_default() += 1;
                    }
                    m.note(now, || format!("{n} handshake ({why:?})"));
                }
                SessionObs::Installed { s, initiator, .. } => {
                    m.note(now, || format!("{n} installed {s:?} initiator {initiator}"));
                }
                SessionObs::Removed { s, evicted } => {
                    m.note(now, || format!("{n} removed {s:?} evicted {evicted}"));
                }
                SessionObs::Primary { s } => m.note(now, || format!("{n} primary {s:?}")),
                SessionObs::DataArrived { .. } => {}
            }
        }
    }

    fn snapshot(&self) -> String {
        let now = self.sim.now.mono;
        let mut o = String::new();
        for x in 0..2 {
            let n = self.sim.node(self.ab[x]);
            let peer = self.vpn(1 - x);
            let remote = self.machine(x, |m| m.remote());
            let challenging = self.machine(x, |m| m.challenging());
            let t = n.control.lock().tunnels.with(peer, |st| {
                let m = st.peer.tunnel();
                (
                    [m.current(), m.previous(), m.next()],
                    m.attempt()
                        .map(|a| (a.rekey, a.tries, a.next_at.saturating_duration_since(now))),
                )
            });
            write!(
                o,
                " | {}: remote {remote:?} challenging {challenging:?} [cur,prev,next] {:?} attempt (rekey,tries,next in) {:?}",
                ["a", "b"][x],
                t.as_ref().map(|t| t.0),
                t.and_then(|t| t.1)
            )
            .unwrap();
        }
        o
    }

    fn run_until(&mut self, t: Instant) {
        let mut next_snap = self.sim.now.mono;
        while self.sim.now.mono < t {
            self.step();
            let now = self.sim.now.mono;
            let m = self.meter();
            if m.timeline.is_some() && now >= next_snap && m.sending {
                next_snap = now
                    + if m.traffic == Traffic::Sporadic {
                        ms(500)
                    } else {
                        Duration::from_secs(1)
                    };
                let quiet = (m.traffic != Traffic::Sporadic
                    || (now >= m.burst.0 && now < m.burst.1))
                    && m.traffic.dirs().iter().any(|&x| {
                        now.saturating_duration_since(m.last_rx[x]) > Duration::from_secs(3)
                    });
                if quiet {
                    let s = self.snapshot();
                    let last =
                        [0, 1].map(|x| now.saturating_duration_since(self.meter().last_rx[x]));
                    self.meter().note(now, || format!("quiet {last:?}{s}"));
                }
            }
        }
    }

    fn roam(&mut self, x: usize) {
        let i = self.ab[x];
        let new = if self.sim.nats.iter().any(|n| n.node == i) {
            let new = self.sim.move_nat(i);
            self.sim.with_node(i, |n, now, out| n.rebind(now, out));
            new
        } else {
            self.sim.move_addr(i)
        };
        self.wire.borrow_mut().ext[x].push(new);
    }

    fn real_roam(&mut self, x: usize, tell: bool) {
        let k = 2 * self.wire.borrow().local[x].len() + x;
        let lan = roamed_lan(x, k as u8);
        let new = self.sim.change_network(self.ab[x], &[(lan, 24)], tell);
        let mut w = self.wire.borrow_mut();
        w.ext[x].push(new);
        w.local[x].push(lan);
    }

    fn roam_as(&mut self, x: usize) {
        match self.meter().cond.roam {
            Roam::Old => self.roam(x),
            Roam::Told => self.real_roam(x, true),
            Roam::Untold => self.real_roam(x, false),
        }
    }

    fn latency(&mut self, seed: u64, cond: Cond) {
        if !cond.latency {
            return;
        }
        let mut r = StdRng::seed_from_u64(seed ^ 0x1a7e_0c11);
        let mut w = self.wire.borrow_mut();
        w.lh_latency = [r.random_range(20..=100), r.random_range(20..=100)];
        w.ext_latency = r.random_range(20..=100);
    }

    fn fault(&mut self, f: Fault) {
        let now = self.sim.now.mono;
        let t = now.saturating_duration_since(self.t0);
        writeln!(self.log.lines, "{t:?} fault {f:?}").unwrap();
        self.meter().note(now, || format!("fault {f:?}"));
        match f {
            Fault::Restart(x) => self.sim.restart(self.ab[x]),
            Fault::Rebind(x) => {
                let new = self.sim.rebind_nat(self.ab[x]);
                self.wire.borrow_mut().ext[x].push(new);
            }
            Fault::Roam(x) => self.roam_as(x),
            Fault::BothRoam => {
                self.roam_as(0);
                self.roam_as(1);
            }
            Fault::Untold(x) => self.real_roam(x, false),
            Fault::LighthouseOutage => {
                self.wire.borrow_mut().lh_down_until = now + Duration::from_secs(30)
            }
            Fault::Blackout(d) => self.wire.borrow_mut().blackout_until = now + d,
        }
    }

    fn phase1(&mut self, s: &Scenario) {
        self.step();
        let start = self.sim.now.mono;
        for (at, e) in &s.events {
            self.run_until(start + *at);
            writeln!(self.log.lines, "{at:?} event {e:?}").unwrap();
            self.apply(e);
        }
        self.run_until(start + s.turbulence);
        let mut w = self.wire.borrow_mut();
        w.up = s.final_up;
        w.latency = s.final_latency;
        w.loss = 0;
        w.lh_loss = 0;
    }
}

#[derive(Debug, Clone, Default)]
struct DirRes {
    sent: u32,
    delivered: u32,
    /// Time from window (or first burst) start to first delivery, or `None`.
    ttfd: Option<Duration>,
    /// Longest stretch without a delivery (`Traffic::Sporadic`: within a burst).
    gap: Duration,
    at: (Duration, Duration),
    /// For [`Traffic::Sporadic`], longest delay from burst start to first delivery.
    resume: Duration,
    bursts: u32,
    lost_bursts: u32,
    secs_up: u32,
    secs: u32,
}

impl DirRes {
    fn worst(&self, t: Traffic) -> Duration {
        if t == Traffic::Sporadic {
            self.resume
        } else {
            self.gap
        }
    }
}

fn dir_result(m: &Meter, x: usize) -> DirRes {
    let (s, e) = m.window.expect("a window");
    let mut got: Vec<Instant> = m.got[x].values().copied().collect();
    got.sort();
    let inside: Vec<Instant> = got.iter().copied().filter(|t| *t < e).collect();
    let start = match m.traffic {
        Traffic::Sporadic => m.bursts.first().map_or(s, |b| b.0),
        _ => s,
    };
    let mut r = DirRes {
        sent: m.sent[x].len() as u32,
        delivered: got.len() as u32,
        ttfd: inside.iter().find(|t| **t >= start).map(|t| *t - start),
        ..DirRes::default()
    };
    let gap_in = |a: Instant, b: Instant, ts: &[Instant]| {
        let mut prev = a;
        let mut g = (Duration::ZERO, a);
        for &t in ts.iter().filter(|t| **t >= a && **t <= b) {
            if t - prev > g.0 {
                g = (t - prev, prev);
            }
            prev = t;
        }
        if b.saturating_duration_since(prev) > g.0 {
            g = (b - prev, prev);
        }
        g
    };
    let rel = |from: Instant, d: Duration| {
        let f = from.saturating_duration_since(m.t0);
        (f, f + d)
    };
    if m.traffic == Traffic::Sporadic {
        for &(bs, be) in m.bursts.iter().filter(|b| b.1 <= e) {
            let ts: Vec<Instant> = m.sent[x]
                .iter()
                .filter(|(_, t)| *t >= bs && *t < be)
                .filter_map(|(q, _)| m.got[x].get(q).copied())
                .collect();
            r.bursts += 1;
            if ts.is_empty() {
                r.lost_bursts += 1;
            }
            let mut ts = ts;
            ts.sort();
            r.gap = r.gap.max(gap_in(bs, be, &ts).0);
            let first = m.sent[x]
                .iter()
                .filter(|(_, t)| *t >= bs)
                .filter_map(|(q, _)| m.got[x].get(q).copied())
                .min()
                .unwrap_or(e);
            if first.saturating_duration_since(bs) > r.resume {
                r.resume = first.saturating_duration_since(bs);
                r.at = rel(bs, r.resume);
            }
        }
    } else {
        let (g, from) = gap_in(s, e, &inside);
        r.gap = g;
        r.at = rel(from, g);
    }
    let mut k = 0;
    let mut sec = s;
    while sec < e {
        let to = sec + Duration::from_secs(1);
        while k < inside.len() && inside[k] < sec {
            k += 1;
        }
        r.secs += 1;
        r.secs_up += u32::from(k < inside.len() && inside[k] < to);
        sec = to;
    }
    r
}

#[derive(Debug, Clone)]
struct Res {
    seed: u64,
    traffic: Traffic,
    bad: Option<Bad>,
    cond: Cond,
    dirs: Vec<(usize, DirRes)>,
    rekeys: [u32; 2],
    deaths: [u32; 2],
    moves: [u32; 2],
    why: BTreeMap<String, u32>,
    timed_out: u64,
    faults: Vec<(Duration, Fault)>,
}

impl Res {
    fn worst(&self) -> Duration {
        self.dirs
            .iter()
            .map(|d| d.1.worst(self.traffic))
            .max()
            .unwrap_or_default()
    }

    fn line(&self) -> String {
        let mut o = format!(
            "seed {} bad {} traffic {}",
            self.seed,
            self.bad.map_or("soak".into(), |b| b.name()),
            self.traffic.name()
        );
        for (x, d) in &self.dirs {
            write!(
                o,
                " | {}: ttfd {:?} gap {:.1}s resume {:.1}s at {:.1}..{:.1} deliv {}/{} up {}/{} bursts lost {}/{}",
                ["a->b", "b->a"][*x],
                d.ttfd.map(|t| (t.as_secs_f64() * 10.0).round() / 10.0),
                d.gap.as_secs_f64(),
                d.resume.as_secs_f64(),
                d.at.0.as_secs_f64(),
                d.at.1.as_secs_f64(),
                d.delivered,
                d.sent,
                d.secs_up,
                d.secs,
                d.lost_bursts,
                d.bursts
            )
            .unwrap();
        }
        write!(
            o,
            " | hs {:?} timed out {} deaths {:?} moves {:?} why {:?} faults {:?}",
            self.rekeys, self.timed_out, self.deaths, self.moves, self.why, self.faults
        )
        .unwrap();
        o
    }
}

fn outage_run(
    seed: u64,
    traffic: Traffic,
    bad: Option<Bad>,
    cond: Cond,
    verbose: bool,
) -> (Res, String) {
    let s = cond.scenario(seed, [false; 2]);
    let mut run = Run::new(&s, seed);
    run.latency(seed, cond);
    run.meter = Some(Box::new(Meter::new(traffic, cond, seed, run.t0, verbose)));
    run.phase1(&s);
    let timed_out = |run: &Run| {
        run.ab
            .map(|i| {
                run.sim
                    .node(i)
                    .stats
                    .handshakes_timed_out
                    .load(Ordering::Relaxed)
            })
            .iter()
            .sum::<u64>()
    };
    let before;
    let faults;
    let (from, to);
    if let Some(bad) = bad {
        faults = phase2_faults(seed, s.nat);
        let p2 = run.sim.now.mono;
        for &(at, f) in &faults {
            run.run_until(p2 + at);
            run.fault(f);
        }
        run.run_until(p2 + PHASE2);
        from = run.sim.now.mono;
        to = from + PHASE3;
        {
            let mut w = run.wire.borrow_mut();
            w.blackout_until = from;
            w.lh_down_until = from;
            match bad {
                Bad::Loss(p) => w.all_loss = p,
                Bad::Bursts => w.all_loss = 10,
                Bad::End(p) => w.end_loss[0] = p,
            }
        }
        run.meter().window = Some((from, to));
        before = timed_out(&run);
        run.meter().note(from, || format!("phase 3: {bad:?}"));
        if bad == Bad::Bursts {
            let mut r = StdRng::seed_from_u64(seed ^ 0x0b0b_5757);
            let mut t = from + ms(r.random_range(10_000..=30_000));
            while t < to {
                run.run_until(t);
                let d = ms(r.random_range(1_000..=5_000));
                run.wire.borrow_mut().blackout_until = t + d;
                run.meter().note(t, || format!("burst blackout {d:?}"));
                t += ms(r.random_range(10_000..=30_000));
            }
        }
    } else {
        from = run.sim.now.mono;
        to = from + SOAK;
        run.wire.borrow_mut().all_loss = 10;
        run.meter().window = Some((from, to));
        before = timed_out(&run);
        let mut r = StdRng::seed_from_u64(seed ^ 0x50a6_0001);
        let mut v = Vec::new();
        let mut t = from;
        loop {
            t += ms(r.random_range(60_000..=300_000));
            if t >= to {
                break;
            }
            v.push((t - from, draw_fault(&mut r, s.nat)));
        }
        for &(at, f) in &v {
            run.run_until(from + at);
            run.fault(f);
        }
        faults = v;
    }
    run.run_until(to);
    // Saturate because soak restarts reset node stats counters.
    let timed_out = timed_out(&run).saturating_sub(before);
    run.meter().sending = false;
    run.run_until(to + DRAIN);
    let m = run.meter.take().expect("a meter");
    let res = Res {
        seed,
        traffic,
        bad,
        cond,
        dirs: traffic
            .dirs()
            .iter()
            .map(|&x| (x, dir_result(&m, x)))
            .collect(),
        rekeys: m.rekeys,
        deaths: m.deaths,
        moves: m.moves,
        why: m.why.clone(),
        timed_out,
        faults,
    };
    let mut log = String::new();
    if verbose {
        writeln!(
            log,
            "{s:#?}\n{}\ntimeline:\n{}",
            run.log.lines,
            m.timeline.unwrap()
        )
        .unwrap();
        log.push_str(&run.nodes());
    }
    crate::random::seed(None);
    wiretap::journal(false);
    (res, log)
}

fn run_jobs<J: Sync, R: Send>(
    jobs: &[J],
    threads: usize,
    print: bool,
    f: impl Fn(&J) -> R + Sync,
    line: impl Fn(&R) -> String + Sync,
) -> Vec<R> {
    let threads = env_u64("OUTAGE_THREADS", threads as u64) as usize;
    let next = AtomicUsize::new(0);
    let out = Mutex::new(Vec::new());
    let started = std::time::Instant::now();
    std::thread::scope(|sc| {
        for _ in 0..threads {
            std::thread::Builder::new()
                .stack_size(16 << 20)
                .spawn_scoped(sc, || {
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        let Some(j) = jobs.get(k) else {
                            break;
                        };
                        let r = f(j);
                        if print {
                            println!("{:.0}s {}", started.elapsed().as_secs_f64(), line(&r));
                        }
                        out.lock().unwrap().push(r);
                    }
                })
                .unwrap();
        }
    });
    out.into_inner().unwrap()
}

fn outage_jobs(jobs: Vec<(u64, Traffic, Option<Bad>)>, threads: usize, print: bool) -> Vec<Res> {
    run_jobs(
        &jobs,
        threads,
        print,
        |&(seed, t, b)| outage_run(seed, t, b, Cond::for_bad(b), false).0,
        Res::line,
    )
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let k = ((p * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1;
    v[k]
}

fn stats(mut v: Vec<f64>) -> String {
    format!(
        "{:>6.1} {:>6.1} {:>6.1}",
        pct(&mut v, 0.5),
        pct(&mut v, 0.99),
        pct(&mut v, 1.0)
    )
}

fn replay(r: &Res) -> String {
    let bad = r.bad.map_or("soak".into(), |b| b.name());
    format!(
        "OUTAGE_SEED={} OUTAGE_BAD={bad} OUTAGE_TRAFFIC={} {} <bin> outage_one --ignored --nocapture",
        r.seed,
        r.traffic.name(),
        r.cond.vars()
    )
}

fn worst(rs: &[Res]) -> String {
    let mut v: Vec<&Res> = rs.iter().collect();
    v.sort_by_key(|r| std::cmp::Reverse(r.worst()));
    let mut o = String::from("worst runs (worst direction's gap; sporadic: resumption):\n");
    for (k, r) in v.iter().enumerate() {
        if k >= 10 && r.worst() <= SEVERE {
            break;
        }
        writeln!(
            o,
            "{:.1}s {}\n    {}",
            r.worst().as_secs_f64(),
            replay(r),
            r.line()
        )
        .unwrap();
    }
    o
}

/// Sweep over `(bad, traffic)`: configure via `OUTAGE_SEEDS` (default 20),
/// `OUTAGE_FROM`, `OUTAGE_BAD` (comma-separated; `ends` selects all `End` rates),
/// and `OUTAGE_TRAFFIC`.
#[test]
#[ignore]
fn outage_matrix() {
    let (from, n) = (env_u64("OUTAGE_FROM", 0), env_u64("OUTAGE_SEEDS", 20));
    let bads: Vec<Bad> = std::env::var("OUTAGE_BAD").map_or(BADS.to_vec(), |s| {
        s.split(',')
            .flat_map(|b| match b {
                "ends" => ENDS.to_vec(),
                _ => vec![Bad::parse(b)],
            })
            .collect()
    });
    let traffics: Vec<Traffic> = std::env::var("OUTAGE_TRAFFIC").map_or(TRAFFICS.to_vec(), |s| {
        s.split(',').map(Traffic::parse).collect()
    });
    let mut jobs = Vec::new();
    for seed in from..from + n {
        for &b in &bads {
            for &t in &traffics {
                jobs.push((seed, t, Some(b)));
            }
        }
    }
    let rs = outage_jobs(jobs, 8, true);
    let mut o = String::new();
    writeln!(
        o,
        "{:<7} {:<9} {:>5} | {:^20} {:>5} | {:^20} | {:>4} {:>4} | {:>6} {:>6} {:>6} {:>6} {:>6}",
        "loss",
        "traffic",
        "runs",
        "ttfd s med/p99/max",
        "never",
        "gap s med/p99/max",
        "long",
        "sev",
        "hs/run",
        "t.out",
        "death",
        "moves",
        "deliv"
    )
    .unwrap();
    for &b in &bads {
        for &t in &traffics {
            let g: Vec<&Res> = rs
                .iter()
                .filter(|r| r.bad == Some(b) && r.traffic == t)
                .collect();
            let ds: Vec<&DirRes> = g.iter().flat_map(|r| r.dirs.iter().map(|d| &d.1)).collect();
            let ttfd: Vec<f64> = ds
                .iter()
                .filter_map(|d| d.ttfd.map(|t| t.as_secs_f64()))
                .collect();
            let never = ds.iter().filter(|d| d.ttfd.is_none()).count();
            let gap: Vec<f64> = ds.iter().map(|d| d.worst(t).as_secs_f64()).collect();
            let long = ds.iter().filter(|d| d.worst(t) > LONG).count();
            let sev = ds.iter().filter(|d| d.worst(t) > SEVERE).count();
            let per = |f: &dyn Fn(&Res) -> u32| {
                g.iter().map(|r| f(r)).sum::<u32>() as f64 / g.len().max(1) as f64
            };
            let (sent, deliv) = ds.iter().fold((0u64, 0u64), |a, d| {
                (a.0 + u64::from(d.sent), a.1 + u64::from(d.delivered))
            });
            writeln!(
                o,
                "{:<7} {:<9} {:>5} | {} {:>5} | {} | {:>4} {:>4} | {:>6.2} {:>6.2} {:>6.2} {:>6.2} {:>5.1}%",
                b.name(),
                t.name(),
                g.len(),
                stats(ttfd),
                never,
                stats(gap),
                long,
                sev,
                per(&|r| r.rekeys[0] + r.rekeys[1]),
                per(&|r| r.timed_out as u32),
                per(&|r| r.deaths[0] + r.deaths[1]),
                per(&|r| r.moves[0] + r.moves[1]),
                100.0 * deliv as f64 / sent.max(1) as f64
            )
            .unwrap();
            if t == Traffic::Sporadic {
                let (n, l) = ds
                    .iter()
                    .fold((0, 0), |a, d| (a.0 + d.bursts, a.1 + d.lost_bursts));
                let inb: Vec<f64> = ds.iter().map(|d| d.gap.as_secs_f64()).collect();
                writeln!(
                    o,
                    "{:<17} bursts lost {l}/{n}, in-burst gap s med/p99/max {}",
                    "",
                    stats(inb)
                )
                .unwrap();
            }
        }
    }
    let mut why: BTreeMap<String, u32> = BTreeMap::new();
    for r in &rs {
        for (k, v) in &r.why {
            *why.entry(k.clone()).or_default() += v;
        }
    }
    writeln!(o, "handshake reasons in phase 3: {why:?}").unwrap();
    println!("\n{o}\n{}", worst(&rs));
}

/// 1-hour soak at 10% loss with periodic faults (`OUTAGE_SEEDS`, default 100,
/// from `OUTAGE_FROM`).
#[test]
#[ignore]
fn outage_soak() {
    let (from, n) = (env_u64("OUTAGE_FROM", 0), env_u64("OUTAGE_SEEDS", 100));
    let rs = outage_jobs(
        (from..from + n).map(|s| (s, Traffic::Both, None)).collect(),
        8,
        true,
    );
    let mut o = String::new();
    for x in 0..2 {
        let ds: Vec<&DirRes> = rs
            .iter()
            .flat_map(|r| r.dirs.iter().filter(|d| d.0 == x).map(|d| &d.1))
            .collect();
        let avail: Vec<f64> = ds
            .iter()
            .map(|d| 100.0 * d.secs_up as f64 / d.secs.max(1) as f64)
            .collect();
        let mean = avail.iter().sum::<f64>() / avail.len().max(1) as f64;
        let mut lo = avail.clone();
        let gap: Vec<f64> = ds.iter().map(|d| d.gap.as_secs_f64()).collect();
        writeln!(
            o,
            "soak {}: {} runs, seconds with a delivery: mean {mean:.2}% min {:.2}% | longest gap s med/p99/max {} | long {} severe {}",
            ["a->b", "b->a"][x],
            ds.len(),
            pct(&mut lo, 0.0),
            stats(gap),
            ds.iter().filter(|d| d.gap > LONG).count(),
            ds.iter().filter(|d| d.gap > SEVERE).count(),
        )
        .unwrap();
    }
    let hs =
        rs.iter().map(|r| r.rekeys[0] + r.rekeys[1]).sum::<u32>() as f64 / rs.len().max(1) as f64;
    writeln!(o, "handshakes per run: {hs:.1}").unwrap();
    println!("\n{o}\n{}", worst(&rs));
}

/// Replays one run with full timeline via `OUTAGE_SEED`, `OUTAGE_BAD`
/// (`<pct>`, `a<pct>`, `bursts`, or `soak`), `OUTAGE_TRAFFIC`, or `OUTAGE_QUIET`
/// for a resumption run.
#[test]
#[ignore]
fn outage_one() {
    let seed = env_u64("OUTAGE_SEED", 0);
    if let Ok(q) = std::env::var("OUTAGE_QUIET") {
        let live = env_u64("OUTAGE_LIVE", 0) == 1;
        let loss = env_u64("OUTAGE_LOSS", 0) as u32;
        let (r, log) = resume_run(seed, Quiet::parse(&q), live, loss, Cond::REAL.env(), true);
        println!("{log}\n{}", r.line());
        return;
    }
    let bad = std::env::var("OUTAGE_BAD").unwrap_or("10".into());
    let bad = (bad != "soak").then(|| Bad::parse(&bad));
    let t = Traffic::parse(&std::env::var("OUTAGE_TRAFFIC").unwrap_or("both".into()));
    let (r, log) = outage_run(seed, t, bad, Cond::for_bad(bad), true);
    println!("{log}\n{}", r.line());
}

/// Fault injected during the quiet (or live) window of [`resume_run`], applied
/// to side `a` (or both).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Quiet {
    Nothing,
    Rebind,
    RebindBoth,
    Roam,
    BothRoam,
    Untold,
}

const QUIETS: [Quiet; 6] = [
    Quiet::Nothing,
    Quiet::Rebind,
    Quiet::RebindBoth,
    Quiet::Roam,
    Quiet::BothRoam,
    Quiet::Untold,
];

impl Quiet {
    fn name(self) -> &'static str {
        match self {
            Quiet::Nothing => "nothing",
            Quiet::Rebind => "rebind",
            Quiet::RebindBoth => "rebind2",
            Quiet::Roam => "roam",
            Quiet::BothRoam => "roam2",
            Quiet::Untold => "untold",
        }
    }

    fn parse(s: &str) -> Quiet {
        *QUIETS.iter().find(|q| q.name() == s).expect("OUTAGE_QUIET")
    }

    fn nat(self) -> [bool; 2] {
        match self {
            Quiet::Rebind => [true, false],
            Quiet::RebindBoth => [true, true],
            _ => [false; 2],
        }
    }

    fn faults(self) -> &'static [Fault] {
        match self {
            Quiet::Nothing => &[],
            Quiet::Rebind => &[Fault::Rebind(0)],
            Quiet::RebindBoth => &[Fault::Rebind(0), Fault::Rebind(1)],
            Quiet::Roam => &[Fault::Roam(0)],
            Quiet::BothRoam => &[Fault::BothRoam],
            Quiet::Untold => &[Fault::Untold(0)],
        }
    }
}

const STEADY: Duration = Duration::from_secs(30);
const RESUME_CAP: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
struct ResumeRes {
    seed: u64,
    quiet: Quiet,
    live: bool,
    loss: u32,
    cond: Cond,
    silence: Duration,
    /// Per direction: delay from first post-silence packet to first delivery,
    /// or `None` if nothing delivered within [`RESUME_CAP`].
    resume: [Option<Duration>; 2],
    rekeys: [u32; 2],
    deaths: [u32; 2],
    moves: [u32; 2],
    why: BTreeMap<String, u32>,
}

impl ResumeRes {
    fn worst(&self) -> Duration {
        self.resume
            .iter()
            .map(|r| r.unwrap_or(RESUME_CAP))
            .max()
            .unwrap()
    }

    fn line(&self) -> String {
        format!(
            "seed {} quiet {} live {} loss {} silence {:.1}s | resume a->b {:?} b->a {:?} | hs {:?} deaths {:?} moves {:?} why {:?}",
            self.seed,
            self.quiet.name(),
            u8::from(self.live),
            self.loss,
            self.silence.as_secs_f64(),
            self.resume[0].map(|d| d.as_secs_f64()),
            self.resume[1].map(|d| d.as_secs_f64()),
            self.rekeys,
            self.deaths,
            self.moves,
            self.why
        )
    }

    fn replay(&self) -> String {
        format!(
            "OUTAGE_SEED={} OUTAGE_QUIET={} OUTAGE_LIVE={} OUTAGE_LOSS={} {} <bin> outage_one --ignored --nocapture",
            self.seed,
            self.quiet.name(),
            u8::from(self.live),
            self.loss,
            self.cond.vars()
        )
    }
}

/// Simulates idle-then-resume (e.g. laptop sleep/wake): phase 1, [`STEADY`]
/// bidirectional traffic, 60 to 180 s of silence during which `quiet` fires,
/// then traffic resumes until both directions deliver. With `live = true`,
/// `quiet` fires without silence.
fn resume_run(
    seed: u64,
    quiet: Quiet,
    live: bool,
    loss: u32,
    cond: Cond,
    verbose: bool,
) -> (ResumeRes, String) {
    let s = cond.scenario(seed, quiet.nat());
    let mut run = Run::new(&s, seed);
    run.latency(seed, cond);
    run.meter = Some(Box::new(Meter::new(
        Traffic::Both,
        cond,
        seed,
        run.t0,
        verbose,
    )));
    run.phase1(&s);
    run.wire.borrow_mut().end_loss[0] = loss;
    let mut r = StdRng::seed_from_u64(seed ^ 0x2e50_3e01);
    let silence = if live {
        Duration::ZERO
    } else {
        ms(r.random_range(60_000..=180_000))
    };
    let at = if live {
        Duration::ZERO
    } else {
        ms(r.random_range(silence.as_millis() as u64 / 10..=silence.as_millis() as u64 * 9 / 10))
    };
    run.run_until(run.sim.now.mono + STEADY);
    let from = run.sim.now.mono;
    let end = from + silence + RESUME_CAP;
    run.meter().window = Some((from, end));
    run.meter().sending = live;
    run.meter()
        .note(from, || format!("silence {silence:?}: {quiet:?} at {at:?}"));
    run.run_until(from + at);
    for &f in quiet.faults() {
        run.fault(f);
    }
    run.run_until(from + silence);
    run.meter().sending = true;
    run.meter()
        .note(from + silence, || "traffic resumes".into());
    while run.sim.now.mono < end && run.meter().got.iter().any(|g| g.is_empty()) {
        let t = run.sim.now.mono + Duration::from_secs(1);
        run.run_until(t);
    }
    let m = run.meter.take().expect("a meter");
    let resume = [0, 1].map(|x| {
        let first = m.sent[x].first()?.1;
        m.got[x]
            .values()
            .min()
            .map(|t| t.saturating_duration_since(first))
    });
    let res = ResumeRes {
        seed,
        quiet,
        live,
        loss,
        cond,
        silence,
        resume,
        rekeys: m.rekeys,
        deaths: m.deaths,
        moves: m.moves,
        why: m.why.clone(),
    };
    let mut log = String::new();
    if verbose {
        writeln!(
            log,
            "{s:#?}\n{}\ntimeline:\n{}",
            run.log.lines,
            m.timeline.unwrap()
        )
        .unwrap();
        log.push_str(&run.nodes());
    }
    crate::random::seed(None);
    wiretap::journal(false);
    (res, log)
}

fn resume_jobs(jobs: &[(u64, Quiet, bool, u32)], threads: usize, print: bool) -> Vec<ResumeRes> {
    let cond = Cond::REAL.env();
    run_jobs(
        jobs,
        threads,
        print,
        |&(seed, q, live, loss)| resume_run(seed, q, live, loss, cond, false).0,
        ResumeRes::line,
    )
}

fn resume_report(rs: &[ResumeRes]) -> String {
    let mut o = String::new();
    writeln!(
        o,
        "{:<8} {:<4} {:>5} | {:^20} | {:>5} {:>5} {:>5} | {:>6} {:>6} {:>6}",
        "quiet",
        "live",
        "runs",
        "resume s med/p99/max",
        ">30s",
        ">120s",
        "never",
        "hs/run",
        "death",
        "moves"
    )
    .unwrap();
    let mut keys: Vec<(Quiet, bool, u32)> = rs.iter().map(|r| (r.quiet, r.live, r.loss)).collect();
    keys.sort();
    keys.dedup();
    for (q, live, loss) in keys {
        let g: Vec<&ResumeRes> = rs
            .iter()
            .filter(|r| (r.quiet, r.live, r.loss) == (q, live, loss))
            .collect();
        let ds: Vec<Option<Duration>> = g.iter().flat_map(|r| r.resume).collect();
        let secs: Vec<f64> = ds
            .iter()
            .map(|d| d.unwrap_or(RESUME_CAP).as_secs_f64())
            .collect();
        let over = |l: f64| secs.iter().filter(|s| **s > l).count();
        let per = |f: &dyn Fn(&ResumeRes) -> u32| {
            g.iter().map(|r| f(r)).sum::<u32>() as f64 / g.len().max(1) as f64
        };
        writeln!(
            o,
            "{:<8} {:<4} {:>5} | {} | {:>5} {:>5} {:>5} | {:>6.2} {:>6.2} {:>6.2}{}",
            q.name(),
            u8::from(live),
            g.len(),
            stats(secs.clone()),
            over(30.0),
            over(120.0),
            ds.iter().filter(|d| d.is_none()).count(),
            per(&|r| r.rekeys[0] + r.rekeys[1]),
            per(&|r| r.deaths[0] + r.deaths[1]),
            per(&|r| r.moves[0] + r.moves[1]),
            if loss > 0 {
                format!(" (a's link {loss} %)")
            } else {
                String::new()
            }
        )
        .unwrap();
    }
    let mut why: BTreeMap<String, u32> = BTreeMap::new();
    for r in rs {
        for (k, v) in &r.why {
            *why.entry(k.clone()).or_default() += v;
        }
    }
    writeln!(o, "handshake reasons: {why:?}\nworst runs:").unwrap();
    let mut v: Vec<&ResumeRes> = rs.iter().collect();
    v.sort_by_key(|r| std::cmp::Reverse(r.worst()));
    for (k, r) in v.iter().enumerate() {
        if k >= 10 && r.worst() <= Duration::from_secs(60) {
            break;
        }
        writeln!(
            o,
            "{:.1}s {}\n    {}",
            r.worst().as_secs_f64(),
            r.replay(),
            r.line()
        )
        .unwrap();
    }
    o
}

/// Resumption sweep configured via `OUTAGE_SEEDS` (default 20), `OUTAGE_FROM`,
/// `OUTAGE_QUIET`, `OUTAGE_LIVE` (`0`/`1`), and `OUTAGE_LOSS` (default 0).
#[test]
#[ignore]
fn outage_resume() {
    let (from, n) = (env_u64("OUTAGE_FROM", 0), env_u64("OUTAGE_SEEDS", 20));
    let quiets: Vec<Quiet> = std::env::var("OUTAGE_QUIET").map_or(QUIETS.to_vec(), |s| {
        s.split(',').map(Quiet::parse).collect()
    });
    let lives: Vec<bool> = match std::env::var("OUTAGE_LIVE").as_deref() {
        Ok("0") => vec![false],
        Ok("1") => vec![true],
        _ => vec![false, true],
    };
    let loss = env_u64("OUTAGE_LOSS", 0) as u32;
    let mut jobs = Vec::new();
    for seed in from..from + n {
        for &q in &quiets {
            for &l in &lives {
                jobs.push((seed, q, l, loss));
            }
        }
    }
    let rs = resume_jobs(&jobs, 8, true);
    println!("\n{}", resume_report(&rs));
}

const GUARD_STEADY_SEEDS: u64 = 200;
const GUARD_RESUME_SEEDS: u64 = 300;

/// Max allowed delivery gap under steady bidirectional traffic with one-end
/// loss on `a`'s link. At 10% loss ~1.5x the worst of 1500 seeds (10.4 s).
/// At 30% loss a sweep of 7,500 seeds found a rare tail of ~1 run in 3,000
/// (worst 26.5 s and 21.4 s before the address book, 28.4 s after, with the
/// same p99 of 4.5 to 4.7 s and the same handshake timeout counts), so the
/// bound is ~1.3x that tail; [`GUARD_TAIL`] keeps the guard sensitive to a
/// shifted distribution the max alone would miss. Worst gaps occur at phase
/// 3 entry after a phase-2 blackout or lighthouse outage while relayed
/// rehandshakes wait for their next attempt (10 tries over ~6.5 s via
/// `HANDSHAKE_TRY_INTERVAL` and `HANDSHAKE_RETRIES`), and compound when
/// consecutive handshake rounds are lost.
const GUARD_GAP: [(u32, Duration); 2] =
    [(10, Duration::from_secs(16)), (30, Duration::from_secs(36))];

/// Tail guard over the [`GUARD_STEADY_SEEDS`] steady runs per loss rate:
/// (loss %, gap, most runs whose worst gap may exceed it). Baseline counts
/// over the 200 seeds: 5 over 6 s at 10% loss, 5 over 8 s at 30% loss; the
/// limit of 10 gives <2% false-alarm probability on RNG shifts while still
/// catching any real distribution regression.
const GUARD_TAIL: [(u32, Duration, usize); 2] = [
    (10, Duration::from_secs(6), 10),
    (30, Duration::from_secs(8), 10),
];

/// Max allowed resumption delay after silence (~1.5x the worst of 1500 seeds):
/// - `Nothing` (1.8 s), `Rebind` (2.3 s): sessions expired during silence
///   (`REJECT_AFTER_TIME`), requiring a fresh handshake through the lighthouse
///   (up to 125 ms per hop).
/// - `RebindBoth` (3.3 s), `Roam`/`BothRoam`/`Untold` (4.2 s): idle resume
///   triggers an immediate probe (`on_idle_resume`) and applies any deferred
///   network change; a dead remote hits the challenge deadline (`DEATH`, >= 3 s)
///   before failing over to the relay or rehandshaking.
const GUARD_RESUME: [(Quiet, Duration); 6] = [
    (Quiet::Nothing, Duration::from_secs(3)),
    (Quiet::Rebind, Duration::from_millis(3500)),
    (Quiet::RebindBoth, Duration::from_secs(5)),
    (Quiet::Roam, Duration::from_millis(6500)),
    (Quiet::BothRoam, Duration::from_millis(6500)),
    (Quiet::Untold, Duration::from_millis(5500)),
];

/// Regression guard invoked by `cargo xtask explore`: checks [`GUARD_GAP`],
/// [`GUARD_TAIL`] and [`GUARD_RESUME`] over fixed seeds under [`Cond::REAL`].
#[test]
#[ignore]
fn outage_guard() {
    let started = std::time::Instant::now();
    let threads = std::thread::available_parallelism().map_or(8, |n| n.get());
    let steady: Vec<_> = (0..GUARD_STEADY_SEEDS)
        .flat_map(|s| GUARD_GAP.map(|(p, _)| (s, Traffic::Both, Some(Bad::End(p)))))
        .collect();
    let resume: Vec<_> = (0..GUARD_RESUME_SEEDS)
        .flat_map(|s| GUARD_RESUME.map(|(q, _)| (s, q, false, 0)))
        .collect();
    let mut failed = Vec::new();
    let mut gaps: Vec<(u32, Duration)> = Vec::new();
    for r in outage_jobs(steady, threads, false) {
        let Some(Bad::End(p)) = r.bad else { continue };
        gaps.push((p, r.worst()));
        let bound = GUARD_GAP.iter().find(|g| g.0 == p).unwrap().1;
        if r.worst() > bound {
            failed.push(format!(
                "gap {:.1}s > {bound:?}: {}",
                r.worst().as_secs_f64(),
                replay(&r)
            ));
        }
    }
    for (p, over, most) in GUARD_TAIL {
        let mut mine: Vec<Duration> = gaps.iter().filter(|g| g.0 == p).map(|g| g.1).collect();
        mine.sort_unstable();
        assert_eq!(
            mine.len() as u64,
            GUARD_STEADY_SEEDS,
            "every seed ran at {p}%"
        );
        let tail = mine.iter().filter(|g| **g > over).count();
        let p99 = mine[(mine.len() * 99).div_ceil(100) - 1];
        println!(
            "outage guard: {p}% loss: p50 {:.1}s, p99 {:.1}s, max {:.1}s, {tail} over {over:?}",
            mine[mine.len() / 2].as_secs_f64(),
            p99.as_secs_f64(),
            mine.last().unwrap().as_secs_f64(),
        );
        if tail > most {
            failed.push(format!(
                "{tail} steady runs at {p}% loss over {over:?} (at most {most})"
            ));
        }
    }
    for r in resume_jobs(&resume, threads, false) {
        let bound = GUARD_RESUME.iter().find(|g| g.0 == r.quiet).unwrap().1;
        if r.worst() > bound {
            failed.push(format!(
                "resumption {:.1}s > {bound:?}: {}",
                r.worst().as_secs_f64(),
                r.replay()
            ));
        }
    }
    println!(
        "outage guard: {} steady runs, {} resumptions in {:.1}s",
        GUARD_STEADY_SEEDS as usize * GUARD_GAP.len(),
        resume.len(),
        started.elapsed().as_secs_f64()
    );
    assert!(failed.is_empty(), "outage guard:\n{}", failed.join("\n"));
}
