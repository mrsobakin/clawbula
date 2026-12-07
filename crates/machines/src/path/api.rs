//! Public interface for the path state machine: [`Snapshot`], [`Random`],
//! [`Event`], and [`Action`].

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use ipnet::IpNet;
use vstd::prelude::*;

use crate::Instant;

use super::{Addrs, Class, RouteTag, Token, class_of};

/// Everything a [`PeerPath`](super::PeerPath) step reads from outside the
/// machine, captured once per step.
#[derive(Debug, Clone)]
pub struct Snapshot<'a> {
    /// True if this node is a hub (lighthouse or relay). Hubs never lead, do
    /// not run periodic discovery rounds (only after local network changes or
    /// path death), do not probe on network change, and do not fall back to
    /// relays.
    pub hub: bool,
    /// True if this side leads path selection (`route`), determined by the
    /// smaller `(`[`role_preference`]`, static_key)` tuple (agreed on by both
    /// peers via the handshake).
    pub leads: bool,
    /// The relays that may carry this tunnel: each is a path of its own
    /// ([`Remote::Relay`]), probed, failed over to, and promoted from like a
    /// direct one.
    pub relays: &'a [IpAddr],
    /// Known peer addresses beyond those received in handshakes and punch requests.
    pub candidates: Addrs,
    /// Timestamp of the earliest unanswered outbound data packet.
    pub dead_since: Option<Instant>,
    /// Timestamp of the last received non-keepalive data packet from the peer.
    pub last_peer_data: Option<Instant>,
    /// The largest packet the tunnel sent recently (a sliding window of
    /// about 30 s; 0 if none): the size a path must carry to be promoted to.
    pub big: u16,
    pub last_tx: Option<Instant>,
    pub last_rx: Option<Instant>,
    /// Local networks: a direct path into one of them is [`Class::OnLink`].
    pub local: &'a [IpNet],
    /// Remote addresses direct paths may use.
    pub allow: Allow<'a>,
}

impl Snapshot<'_> {
    /// A snapshot with no candidates, no local networks, and nothing allowed.
    pub fn blank() -> Snapshot<'static> {
        Snapshot {
            hub: false,
            leads: false,
            relays: &[],
            candidates: Addrs::default(),
            dead_since: None,
            last_peer_data: None,
            big: 0,
            last_tx: None,
            last_rx: None,
            local: &[],
            allow: Allow::Nothing,
        }
    }

    /// Local quality class for a direct path to `addr`.
    pub fn class(&self, addr: SocketAddr) -> Class {
        class_of(addr, self.local)
    }

    /// True if direct paths may use `addr`.
    pub fn allowed(&self, addr: SocketAddr) -> bool {
        self.allow.allows(addr.ip())
    }
}

/// Which remote addresses direct paths may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allow<'a> {
    /// None: the tunnel stays relayed ([`crate::isolation::shares_candidates`]).
    Nothing,
    Any,
    /// The longest matching prefix decides; unmatched addresses are denied.
    /// Rules are sorted longest prefix first, so the first match is the longest.
    Rules(&'a [(IpNet, bool)]),
}

impl Allow<'_> {
    pub fn allows(self, ip: IpAddr) -> bool {
        match self {
            Allow::Nothing => false,
            Allow::Any => true,
            Allow::Rules(rules) => rules
                .iter()
                .find(|(n, _)| n.contains(&ip))
                .is_some_and(|(_, allow)| *allow),
        }
    }

    /// An address the policy allows that a path may use
    /// ([`usable_candidate`](super::usable_candidate)), vouching for a
    /// punch request: `None` if the policy allows no usable address. The
    /// search tries the first [`WITNESS_TRIES`] addresses of each allowed
    /// range (its network address, and the address right past each longer
    /// nested rule), so it finds one for any rule set but pathological
    /// ones (where it only loses a punch request).
    pub fn witness(self) -> Option<IpAddr> {
        let usable = |ip: IpAddr| self.allows(ip) && super::usable_candidate(ip);
        // From `start`, the first usable allowed address within `net`.
        let from = |start: IpAddr, net: Option<IpNet>| {
            let mut ip = Some(start);
            for _ in 0..WITNESS_TRIES {
                let a = ip?;
                if net.is_some_and(|n| !n.contains(&a)) {
                    return None;
                }
                if usable(a) {
                    return Some(a);
                }
                ip = next_ip(a);
            }
            None
        };
        match self {
            Allow::Nothing => None,
            Allow::Any => from(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED), None),
            Allow::Rules(rules) => {
                for (i, &(net, allow)) in rules.iter().enumerate() {
                    if !allow {
                        continue;
                    }
                    // The lowest address allowed by `net` is either its network
                    // address or the address right past some longer nested rule.
                    if let Some(w) = from(net.network(), Some(net)) {
                        return Some(w);
                    }
                    for &(inner, _) in &rules[..i] {
                        if !net.contains(&inner) {
                            continue;
                        }
                        if let Some(after) = next_ip(inner.broadcast())
                            && let Some(w) = from(after, Some(net))
                        {
                            return Some(w);
                        }
                    }
                }
                None
            }
        }
    }
}

/// Addresses [`Allow::witness`] tries from each start: enough to step past
/// an unspecified network address and a loopback one (`::`, `::1`).
const WITNESS_TRIES: usize = 3;

fn next_ip(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => u32::from(v4).checked_add(1).map(|n| IpAddr::V4(n.into())),
        IpAddr::V6(v6) => u128::from(v6).checked_add(1).map(|n| IpAddr::V6(n.into())),
    }
}

/// Preferred path-leadership role exchanged in the handshake.
///
/// The peer with the smaller `(RolePreference, static_key)` leads ([`Snapshot::leads`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RolePreference {
    Lead = 0,
    Either = 1,
    Follow = 2,
}

verus! {

/// Reason for sending a punch request to the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Structural)]
pub enum PunchReason {
    NetworkChange,
    IdleResume,
    Promotion,
    Recovery,
}

/// Cause of a remote path change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Structural)]
pub enum Why {
    Up,
    Death,
    Handshake,
    Roam,
    /// Back to the latest live source (or the fallback) while the remote
    /// ignores our asks.
    Revert,
}

} // verus!

/// Computes this node's [`RolePreference`] for a peer.
///
/// Hubs always follow because they hold many tunnels on static addresses. A
/// non-hub with a static address configured for the peer prefers to lead so
/// path ranking uses its local view (which may see a private route the peer
/// only sees through NAT).
pub fn role_preference(hub: bool, static_host: bool) -> RolePreference {
    match (hub, static_host) {
        (true, _) => RolePreference::Follow,
        (false, true) => RolePreference::Lead,
        (false, false) => RolePreference::Either,
    }
}

/// Randomness source for probe tokens and timer jitter (deterministic in tests).
pub trait Random {
    /// A fresh probe token.
    fn token(&mut self) -> Token;
    /// A duration in `lo..=hi`.
    fn between(&mut self, lo: Duration, hi: Duration) -> Duration;
    /// Scales `d` by a random factor in `1 ± per_mille / 1000`.
    fn jitter(&mut self, d: Duration, per_mille: u16) -> Duration {
        let (lo, hi) = crate::time::jitter_range(d, per_mille);
        self.between(lo, hi)
    }
}

// Candidates are stored inline so events avoid heap allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    /// Newest authenticated roaming packet on the top (or newer) session that
    /// passed [`Gates`](super::Gates), from the path it arrived on, with its
    /// route word and whether it is the first to acknowledge our last
    /// retarget (its ack is past that session's move mark).
    Rx {
        from: Remote,
        tag: RouteTag,
        first_ack: bool,
    },
    /// A side-lane probe of `size` bytes.
    Probe {
        from: Remote,
        token: Token,
        size: u16,
    },
    /// A side-lane probe reply of `size` bytes.
    Reply {
        from: Remote,
        token: Token,
        size: u16,
    },
    /// A handshake created a session. `dead` is true if the peer had been
    /// declared dead with no answer since; `epoch` is the peer's decision
    /// epoch from its handshake payload.
    Handshake {
        from: Remote,
        message2: bool,
        cands: Candidates,
        dead: bool,
        epoch: u16,
    },
    PunchRequest {
        cands: Candidates,
    },
    NetworkChange,
    /// Local address candidates changed without an OS network-change event
    /// (e.g. a lighthouse observed a new reflexive address).
    OwnCandidates,
    /// First outbound packet after an idle period longer than [`IDLE_PUNCH_AFTER`](super::IDLE_PUNCH_AFTER).
    IdleResume,
    /// Periodic promotion check triggered by traffic ([`Gates::check_due`](super::Gates::check_due))
    /// or by acquiring the first sendable session.
    TrafficCheck,
    Tick,
}

/// Actions emitted by [`PeerPath`](super::PeerPath).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    /// A side-lane probe of `size` bytes (padded), direct or through a relay.
    Probe {
        to: Remote,
        token: Token,
        size: u16,
    },
    /// A side-lane reply mirroring a probe of `size` bytes (capped).
    ProbeReply {
        to: Remote,
        token: Token,
        size: u16,
    },
    /// Send a punch request carrying local candidates over both the session
    /// and a relay.
    Punch(PunchReason),
    /// No usable path remains; start a new handshake and mark the peer dead.
    Rehandshake,
    /// Send a keepalive to the active remote so the peer follows a local path
    /// move or learns our new source address after a network change.
    Keepalive,
    Wake,
    Note(Note),
}

/// Per-step action list.
pub type Actions = Vec<Action>;

/// Diagnostic events for logging and metrics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Note {
    Probing {
        targets: Vec<Remote>,
    },
    Moved {
        from: Remote,
        to: Remote,
        why: Why,
    },
    Challenging {
        remote: Remote,
    },
    /// A probe or reply arrived from no path or a disallowed address.
    Ignored,
    /// A probe reply matched our token but arrived from a different path
    /// than the one probed.
    ReplyWrongAddr {
        from: Remote,
        probed: Remote,
    },
}

/// Active send target for a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Remote {
    /// No usable path; a rehandshake is needed.
    None,
    /// Through the relay at this IP.
    Relay(IpAddr),
    Direct(SocketAddr),
}

impl Remote {
    pub fn addr(self) -> Option<SocketAddr> {
        match self {
            Remote::Direct(a) => Some(a),
            _ => None,
        }
    }

    /// The relay's IP of a relay path.
    pub fn relay(self) -> Option<IpAddr> {
        match self {
            Remote::Relay(ip) => Some(ip),
            _ => None,
        }
    }
}

impl core::fmt::Display for Remote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Remote::None => f.write_str("none"),
            Remote::Relay(ip) => write!(f, "relay {ip}"),
            Remote::Direct(a) => a.fmt(f),
        }
    }
}

/// Packed fixed-size array of up to [`MAX_CANDIDATES`](super::MAX_CANDIDATES)
/// peer candidates, kept inline so events stay `Copy` and allocation-free.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Candidates([Option<SocketAddr>; super::MAX_CANDIDATES]);

impl Candidates {
    pub const EMPTY: Candidates = Candidates([None; super::MAX_CANDIDATES]);

    /// Copies up to [`MAX_CANDIDATES`](super::MAX_CANDIDATES) entries from `addrs`.
    pub fn new(addrs: &[SocketAddr]) -> Candidates {
        let mut c = Candidates::default();
        for (slot, a) in c.0.iter_mut().zip(addrs) {
            *slot = Some(*a);
        }
        c
    }

    pub fn iter(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.0.iter().map_while(|a| *a)
    }

    pub fn is_empty(&self) -> bool {
        self.0[0].is_none()
    }

    pub fn set(&self) -> Addrs {
        Addrs::of(self.iter())
    }
}
