//! Candidate discovery, path probing, and NAT hole punching: the heuristics.
//!
//! Probe rounds test peer candidates; a reply carrying our token from the
//! probed address proves reachability and lets the leader promote to a
//! strictly higher-ranked path, once a full-size probe made the round trip
//! (make-before-break: a small discovery probe, then a full-size one).
//! Probes also open NAT mappings after local network changes and in response
//! to peer punch requests. Relays are paths too: a recovery probes every
//! relay, so a failover finds one already proven.
//!
//! The steps themselves (and what they may send) live in the verified
//! [`kernel`](super::kernel); these functions only advise them on which
//! candidates to probe and keep.

use core::net::IpAddr;
use core::net::SocketAddr;
use core::time::Duration;

use alloc::vec::Vec;

use super::kernel::Core;
use super::*;

pub const MAX_CANDIDATES: usize = 8;

const _: () = assert!(MAX_PATHS == 4 * MAX_CANDIDATES);
const _: () = assert!(MAX_PROBES == MAX_PATHS);

/// Mean interval between promotion checks while a tunnel carries traffic.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

pub const BACKOFF: Duration = Duration::from_secs(5);

pub const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Delay before running a recovery probe round after a path death move.
/// Also serves as the retry timer after falling back to `Remote::None`, when
/// no traffic flows to trigger `TrafficCheck`.
pub const CLIMB_BACK: Duration = Duration::from_secs(5);

pub const PROOF_TTL: Duration = Duration::from_secs(10);

vstd::prelude::verus! {

/// Rate limit on incoming peer punch requests per [`PUNCH_WINDOW`].
/// A single peer network change produces up to two requests (immediately, and
/// once a lighthouse reports the new reflexive address).
pub const MAX_PUNCHES: usize = 4;

} // verus!
pub const PUNCH_WINDOW: Duration = Duration::from_secs(2);

/// Clamp range for 2-RTT probe retry spacing.
pub(super) const SPACING: (Duration, Duration) =
    (Duration::from_millis(250), Duration::from_secs(1));

pub(super) fn backoff(failures: u32, rng: &mut impl Random) -> Duration {
    let d = BACKOFF
        .saturating_mul(1u32 << failures.saturating_sub(1).min(16))
        .min(BACKOFF_MAX);
    rng.jitter(d, 200)
}

/// Silence threshold after which an outbound packet triggers a punch request.
/// Chosen at 25 s to sit just under common 30-60 s NAT UDP timeouts while
/// staying above the 10 s passive keepalive interval on active tunnels.
pub const IDLE_PUNCH_AFTER: Duration = Duration::from_secs(25);

/// Sorts and deduplicates addresses: IPv6 first, then public IPv4, then
/// private IPv4, then IP and port.
pub fn sort_addrs(addrs: &mut Vec<SocketAddr>) {
    if addrs.len() < 2 {
        return;
    }
    addrs.sort_unstable_by(addr_order);
    addrs.dedup();
}

pub(super) fn addr_order(a: &SocketAddr, b: &SocketAddr) -> core::cmp::Ordering {
    use core::cmp::Ordering::*;
    match (a.ip(), b.ip()) {
        (IpAddr::V6(_), IpAddr::V4(_)) => return Less,
        (IpAddr::V4(_), IpAddr::V6(_)) => return Greater,
        (IpAddr::V4(a4), IpAddr::V4(b4)) => match (a4.is_private(), b4.is_private()) {
            (false, true) => return Less,
            (true, false) => return Greater,
            _ => {}
        },
        _ => {}
    }
    // Fall back to full SocketAddr ordering (including IPv6 flowinfo/scope_id)
    // so `addr_order` is a strict total order matching `Eq`.
    (a.ip().cmp(&b.ip()).then(a.port().cmp(&b.port()))).then_with(|| a.cmp(b))
}

/// Metadata for an in-flight probe matched by a reply token (only the latest
/// attempt's token matches).
#[derive(Debug, Clone, Copy)]
pub struct Sent {
    pub to: Remote,
    /// True if a reply to this probe resolves the active remote challenge
    /// (either the challenge's own probe or a post-challenge probe to the same
    /// remote sent by a network change).
    pub challenge: bool,
    pub at: Instant,
    pub after_move: bool,
    /// The probe's size.
    pub size: u16,
}

/// Known peer candidates: view candidates, peer-advertised candidates, and
/// remembered direct remotes.
pub(super) fn candidates(c: &Core<Instant>, v: &Snapshot) -> Addrs {
    let mut out = v.candidates.clone();
    for a in c.peer() {
        out.insert(a.socket());
    }
    for a in c.remembered().into_iter().flatten() {
        out.insert(a.socket());
    }
    out
}

/// [`candidates`] unioned with reflexive addresses that have probed us.
pub(super) fn reachable(c: &Core<Instant>, v: &Snapshot) -> Addrs {
    let mut out = candidates(c, v);
    out.union(&c.paths().reflexives());
    out
}

pub(super) fn fresh(now: Instant, at: Instant) -> bool {
    now < at + PROOF_TTL
}

/// Whether path `a` was proven within [`PROOF_TTL`].
pub(super) fn proven(c: &Core<Instant>, now: Instant, a: Addr) -> bool {
    c.paths()
        .of(a)
        .and_then(|p| p.proven_at)
        .is_some_and(|t| fresh(now, t))
}

pub(super) fn backed_off(c: &Core<Instant>, now: Instant, a: Addr) -> bool {
    c.paths()
        .of(a)
        .and_then(|p| p.retry_at)
        .is_some_and(|t| now < t)
}

pub(super) fn spacing(rtt: Duration) -> Duration {
    clamp(rtt * 2, SPACING)
}

/// Returns true if traffic passed in either direction within [`IDLE_PUNCH_AFTER`].
pub(super) fn in_use(now: Instant, v: &Snapshot) -> bool {
    [v.last_rx, v.last_tx]
        .into_iter()
        .flatten()
        .any(|t| now < t + IDLE_PUNCH_AFTER)
}

/// Returns the highest-ranked path proven within [`PROOF_TTL`] matching
/// `keep` (called with the path and the size it was proven at): by class
/// (relays last), then not on hold for flapping, then the lowest measured
/// RTT, then path order.
pub(super) fn best(
    c: &Core<Instant>,
    now: Instant,
    v: &Snapshot,
    heur: &Heur,
    keep: impl Fn(Addr, u16) -> bool,
) -> Option<(Key, Addr)> {
    // Class first, then not on hold, then the lowest RTT.
    type Rank = (Key, bool, core::cmp::Reverse<u64>);
    let mut best: Option<(Rank, Addr)> = None;
    for (a, p) in c.paths().entries() {
        let Some(t) = p.proven_at else { continue };
        if !keep(a, p.size) || !fresh(now, t) {
            continue;
        }
        let Some(k) = key_of(Way::of_addr(a), v) else {
            continue;
        };
        let rank = (
            k,
            !heur.held(c, a, now),
            core::cmp::Reverse(heur.rtt_of(a).unwrap_or(u64::MAX)),
        );
        if best.is_none_or(|(b, _)| rank > b) {
            best = Some((rank, a));
        }
    }
    best.map(|((k, _, _), a)| (k, a))
}

/// Returns the paths a promotion round will probe: unproven direct
/// candidates outranking the remote (in address order), and with no path
/// at all every relay too.
pub(super) fn round_targets(
    c: &Core<Instant>,
    now: Instant,
    v: &Snapshot,
    heur: &Heur,
) -> Vec<Addr> {
    let current = key(c, v);
    let mut out = Addrs::default();
    for a in reachable(c, v).iter() {
        let k = Addr::of(a);
        if !v.allowed(a) || !usable_candidate(a.ip()) || c.in_flight(k) {
            continue;
        }
        // Bypass backoff when we have no path at all.
        if c.remote() != Way::None && backed_off(c, now, k) {
            continue;
        }
        if !proven(c, now, k) && key_of(Way::Direct(k), v) > current {
            out.insert(a);
        }
    }
    let mut targets: Vec<Addr> = capped(out, v).iter().map(Addr::of).collect();
    if c.remote() == Way::None {
        for &ip in v.relays {
            let r = Addr::relay(ip);
            if !c.in_flight(r) && !proven(c, now, r) && !heur.held(c, r, now) {
                targets.push(r);
            }
        }
    }
    targets
}

/// The paths a recovery probes: every reachable direct candidate that is a
/// [`usable_candidate`] (capped; as for a round, no loopback or link-local
/// address is probed on anyone's word) and every relay but the remote.
pub(super) fn recover_targets(c: &Core<Instant>, v: &Snapshot) -> Vec<Addr> {
    let reach = reachable(c, v);
    let usable = reach.iter().filter(|a| usable_candidate(a.ip())).collect();
    let mut targets: Vec<Addr> = capped(Addrs::sorted(usable), v)
        .iter()
        .map(Addr::of)
        .collect();
    for &ip in v.relays {
        let r = Addr::relay(ip);
        if c.remote().at() != Some(r) {
            targets.push(r);
        }
    }
    targets
}

/// Caps `addrs` to at most [`MAX_CANDIDATES`] highest-ranked entries.
pub(super) fn capped(addrs: Addrs, v: &Snapshot) -> Addrs {
    addrs.best(MAX_CANDIDATES, |a| key_of(Way::Direct(Addr::of(a)), v))
}

/// The reflexive entries beyond the `max` most recent, to forget.
pub(super) fn trim(c: &Core<Instant>, max: usize) -> Vec<Addr> {
    let mut probed_us: Vec<(Instant, SocketAddr)> = c
        .paths()
        .iter()
        .filter_map(|(a, p)| Some((p.reflexive_at?, a)))
        .collect();
    if probed_us.len() <= max {
        return Vec::new();
    }
    probed_us.sort_unstable_by(|x, y| y.cmp(x));
    probed_us[max..].iter().map(|&(_, a)| Addr::of(a)).collect()
}

/// The path entries a prune drops: all but the active remote, fresh proofs,
/// in-flight probes, current candidates, relays, and reflexive sources
/// (trimmed to the [`MAX_CANDIDATES`] most recent first).
pub(super) fn prune(c: &Core<Instant>, now: Instant, v: &Snapshot) -> Vec<Addr> {
    let keep = candidates(c, v);
    c.paths()
        .entries()
        .filter(|&(a, p)| {
            let kept = if a.is_relay() {
                v.relays.contains(&a.relay_ip())
            } else {
                keep.contains(a.socket())
            };
            !(kept
                || c.remote().at() == Some(a)
                || c.probes().of(a).is_some()
                || p.reflexive_at.is_some()
                || proven(c, now, a))
        })
        .map(|(a, _)| a)
        .collect()
}
