//! Underlay path selection types: [`PeerPath`] (`clawbula_machines::path`) and
//! [`SharedPath`], the per-peer snapshot the data path reads.
//! Event handling and actions live in `node/path_io.rs`.

use std::net::SocketAddr;

pub use clawbula_machines::path::*;

/// The path machine's per-step input (its `Snapshot`, which this module's
/// data-path [`Snapshot`] shadows).
pub(crate) use clawbula_machines::path::Snapshot as PathFacts;

use crate::time::Instant;

/// A peer's primary outbound session as a snapshot names it: its id and
/// its (immutable) expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Primary {
    pub id: u32,
    pub reject_at: Option<Instant>,
}

impl Primary {
    #[inline]
    pub fn expired(&self, now: Instant) -> bool {
        self.reject_at.is_some_and(|t| now >= t)
    }
}

/// Data-path snapshot taken after a peer state-machine step: one copy reads
/// a consistent step state.
#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    /// Wrapping version counter incremented on each state change.
    pub version: u32,
    /// Path machine gates (`remote` is `Remote::None` when no path exists).
    pub gates: Gates,
    /// Primary outbound session (authoritative for sending; hostmap only locates the peer).
    pub primary: Option<Primary>,
    /// Peer's top session `(local_index, seq)` from the session machine.
    pub top: Option<(u32, u64)>,
}

impl Snapshot {
    pub(crate) fn blank(now: Instant) -> Snapshot {
        Snapshot {
            version: 0,
            gates: Gates::blank(now),
            primary: None,
            top: None,
        }
    }

    /// The active send target.
    #[inline]
    pub fn remote(&self) -> Remote {
        self.gates.remote
    }

    /// Direct remote address, or `None` when relayed or without a path.
    #[inline]
    pub fn direct(&self) -> Option<SocketAddr> {
        self.gates.direct()
    }

    /// Route word carried in outbound session headers ([`Gates::tag`]).
    #[inline]
    pub fn tag(&self) -> RouteTag {
        self.gates.tag
    }

    /// Retarget generation of this snapshot ([`Gates::moves`]): every send
    /// routed by it allocates its counter under this generation
    /// ([`Session::next_counter`](crate::node::session::Session::next_counter)).
    #[inline]
    pub fn generation(&self) -> u32 {
        self.gates.moves
    }

    /// Primary outbound session if present and unexpired at `now`.
    #[inline]
    pub fn sending(&self, now: Instant) -> Option<u32> {
        self.primary.filter(|p| !p.expired(now)).map(|p| p.id)
    }

    /// Outbound session usable as a relay hop ([`Snapshot::sending`] with a direct remote).
    #[inline]
    pub fn hop(&self, now: Instant) -> Option<u32> {
        self.sending(now).filter(|_| self.direct().is_some())
    }

    /// Returns `self` unchanged if `gates`, `primary`, and `top` match, or a new
    /// snapshot with an incremented `version`.
    pub(crate) fn next(
        self,
        gates: Gates,
        primary: Option<Primary>,
        top: Option<(u32, u64)>,
    ) -> Snapshot {
        if self.gates == gates && self.primary == primary && self.top == top {
            return self;
        }
        Snapshot {
            version: self.version.wrapping_add(1),
            gates,
            primary,
            top,
        }
    }

    /// Evaluates [`Gates::rx_needed`] for an incoming packet on `(index, seq)`
    /// from `from` with route word `tag`. `roams` indicates a roaming packet
    /// kind ([`Inner::roams`](crate::wire::Inner::roams)) with the highest
    /// counter seen on that session; `first_ack` that its ack is past the
    /// session's move mark for this snapshot's generation.
    #[inline]
    pub fn rx_needed(
        &self,
        from: Remote,
        index: u32,
        seq: u64,
        roams: bool,
        tag: RouteTag,
        first_ack: bool,
    ) -> bool {
        self.gates
            .rx_needed(from, roams && self.top_roams(index, seq), tag, first_ack)
    }

    /// Returns true if `(index, seq)` is the primary session, the top session,
    /// or newer than the top session.
    fn top_roams(&self, index: u32, seq: u64) -> bool {
        if self.primary.is_some_and(|p| p.id == index) {
            return true;
        }
        match self.top {
            Some((i, o)) => i == index || seq > o,
            None => true,
        }
    }
}

/// Wrapping comparison: true if `a` is ahead of `b` within half the `u32` range.
#[inline]
fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// A peer's latest step snapshot and the version whose promotion check was
/// claimed, owned by the peer's shared state.
#[derive(Debug)]
pub struct SharedPath {
    snap: Snapshot,
    /// `Snapshot::version` whose promotion check was claimed.
    checked: u32,
}

impl SharedPath {
    pub fn new(now: Instant) -> SharedPath {
        SharedPath {
            snap: Snapshot::blank(now),
            checked: 0,
        }
    }

    #[inline]
    pub fn load(&self) -> Snapshot {
        self.snap
    }

    /// Updates the snapshot while control holds the peer lock.
    pub(crate) fn publish(&mut self, s: Snapshot) {
        self.snap = s;
    }

    /// Whether a promotion check is due at `now` (at most once per snapshot
    /// version): [`SharedPath::check_due`]'s predicate, without taking it.
    #[inline]
    pub fn is_check_due(&self, snap: &Snapshot, now: Instant) -> bool {
        snap.gates.check_due(now) && after(snap.version, self.checked)
    }

    /// Returns true at most once per snapshot version when a promotion check is
    /// due at `now`.
    #[inline]
    pub fn check_due(&mut self, snap: &Snapshot, now: Instant) -> bool {
        let due = self.is_check_due(snap, now);
        if due {
            self.checked = snap.version;
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "192.0.2.1:1";

    fn gates(now: Instant, moves: u32) -> Gates {
        let a = Remote::Direct(A.parse().unwrap());
        Gates {
            remote: a,
            heard: a,
            live: a,
            moves,
            ..Gates::blank(now)
        }
    }

    fn step(p: &mut SharedPath, g: Gates) -> Snapshot {
        let s = p.load().next(g, None, None);
        p.publish(s);
        s
    }

    fn primary(id: u32) -> Option<Primary> {
        Some(Primary {
            id,
            reject_at: None,
        })
    }

    /// In the steady state no packet takes the lock; every other case does.
    #[test]
    fn only_news_takes_the_lock() {
        let now = Instant::now();
        let mut p = SharedPath::new(now);
        let s = step(&mut p, gates(now, 1));
        let a = s.remote();
        let b = Remote::Direct("192.0.2.2:2".parse().unwrap());
        let tag = s.tag();
        assert_eq!(s.generation(), 1);
        assert!(!s.rx_needed(a, 7, 1, true, tag, false));
        assert!(!s.rx_needed(b, 7, 1, false, tag, false), "not roaming");
        assert!(s.rx_needed(b, 7, 1, true, tag, false), "a new source");
        let newer = RouteTag { epoch: 1, ..tag };
        assert!(s.rx_needed(a, 7, 1, true, newer, false), "another epoch");
        assert!(!s.rx_needed(a, 7, 1, true, tag, true), "not polling");
        let g = gates(now, 1);
        let polling = RouteTag {
            poll: true,
            ..g.tag
        };
        let marked = step(&mut p, Gates { tag: polling, ..g });
        assert!(marked.rx_needed(a, 7, 1, true, tag, true), "the first ack");
        let blank = step(&mut p, Gates::blank(now));
        assert!(blank.rx_needed(a, 7, 1, true, tag, false), "no remote");
    }

    #[test]
    fn hops_are_direct() {
        let now = Instant::now();
        let p = SharedPath::new(now);
        let direct = p.load().next(gates(now, 0), primary(7), None);
        assert!(direct.hop(now).is_some());
        let relayed = Gates {
            remote: Remote::Relay("10.0.0.9".parse().unwrap()),
            ..gates(now, 0)
        };
        let relayed = direct.next(relayed, primary(7), None);
        assert!(relayed.sending(now).is_some() && relayed.hop(now).is_none());
    }

    #[test]
    fn one_check_per_version() {
        let now = Instant::now();
        let mut p = SharedPath::new(now);
        let first = step(&mut p, gates(now, 0));
        assert!(p.check_due(&first, now));
        assert!(!p.check_due(&first, now), "taken");
        let later = step(
            &mut p,
            Gates {
                next_check: now + CHECK_INTERVAL,
                ..gates(now, 0)
            },
        );
        assert!(!p.check_due(&later, now), "not due");
        assert!(!p.check_due(&first, now), "an old version");
        assert!(p.check_due(&later, now + CHECK_INTERVAL));
    }

    #[test]
    fn a_snapshot_changes_with_what_it_holds() {
        let now = Instant::now();
        let mut p = SharedPath::new(now);
        let a = step(&mut p, gates(now, 0));
        assert_eq!(a.next(gates(now, 0), None, None).version, a.version);
        let b = a.next(gates(now, 0), primary(7), None);
        assert_eq!(b.version, a.version + 1);
        assert_eq!(b.next(gates(now, 0), primary(7), None).version, b.version);
    }

    #[test]
    fn the_top_and_the_primary_roam() {
        let now = Instant::now();
        let p = SharedPath::new(now);
        let top = p.load().next(gates(now, 0), None, Some((7, 20)));
        assert!(top.top_roams(7, 20) && top.top_roams(9, 21));
        assert!(!top.top_roams(5, 10));
        let with = top.next(gates(now, 0), primary(5), Some((7, 20)));
        assert!(with.top_roams(5, 10));
        let none = with.next(gates(now, 0), None, Some((7, 20)));
        assert!(!none.top_roams(5, 10));
    }
}
