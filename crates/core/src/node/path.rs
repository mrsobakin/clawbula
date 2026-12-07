//! Underlay path selection types: [`PeerPath`] (`clawbula_machines::path`) and
//! [`SharedPath`], the lock-free snapshot published to the data path.
//! Event handling and actions live in `node/path_io.rs`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use arc_swap::{ArcSwap, Guard};

pub use clawbula_machines::path::*;

/// The path machine's per-step input (its `Snapshot`, which this module's
/// data-path [`Snapshot`] shadows).
pub(crate) use clawbula_machines::path::Snapshot as PathFacts;

use super::session::Session;
use crate::time::Instant;

/// Immutable data-path snapshot published after a peer state-machine step.
/// A single [`SharedPath::load`] reads a consistent step state.
#[derive(Debug)]
pub struct Snapshot {
    /// Wrapping version counter incremented on each state change.
    pub version: u32,
    /// Path machine gates (`remote` is `Remote::None` when no path exists).
    pub gates: Gates,
    /// Primary outbound session (authoritative for sending; hostmap only locates the peer).
    pub primary: Option<Arc<Session>>,
    /// Peer's top session `(local_index, seq)` from the session machine.
    pub top: Option<(u32, u64)>,
}

impl Snapshot {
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
    /// ([`Session::next_counter`]).
    #[inline]
    pub fn generation(&self) -> u32 {
        self.gates.moves
    }

    /// Primary outbound session if present and unexpired at `now`.
    #[inline]
    pub fn sending(&self, now: Instant) -> Option<&Arc<Session>> {
        self.primary.as_ref().filter(|p| !p.expired(now))
    }

    /// Outbound session usable as a relay hop ([`Snapshot::sending`] with a direct remote).
    #[inline]
    pub fn hop(&self, now: Instant) -> Option<&Arc<Session>> {
        self.sending(now).filter(|_| self.direct().is_some())
    }

    /// Returns `self` unchanged if `gates`, `primary`, and `top` match, or a new
    /// snapshot with an incremented `version`.
    pub(crate) fn next(
        self: Arc<Snapshot>,
        gates: Gates,
        primary: &Option<Arc<Session>>,
        top: Option<(u32, u64)>,
    ) -> Arc<Snapshot> {
        let same_primary = match (&self.primary, primary) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (a, b) => a.is_none() && b.is_none(),
        };
        if self.gates == gates && same_primary && self.top == top {
            return self;
        }
        Arc::new(Snapshot {
            version: self.version.wrapping_add(1),
            gates,
            primary: primary.clone(),
            top,
        })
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
        if self
            .primary
            .as_ref()
            .is_some_and(|p| p.local_index == index)
        {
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

/// Atomically raises `word` to `to` if `after(to, word)`, returning true if updated.
#[inline]
fn raise(word: &AtomicU32, to: u32) -> bool {
    let mut w = word.load(Ordering::Relaxed);
    while after(to, w) {
        match word.compare_exchange_weak(w, to, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(now) => w = now,
        }
    }
    false
}

/// Lock-free view of a peer's state machines shared across all of its sessions.
///
/// Single writer: [`SharedPath::publish`] swaps in new snapshots under the peer
/// lock. `ArcSwap` release/acquire orders the snapshot contents before worker
/// loads. Workers only update `checked` via a monotonic `raise` CAS using the
/// version of the snapshot they read, so a worker observing an older snapshot
/// cannot regress state written for a newer one.
#[derive(Debug)]
pub struct SharedPath {
    snap: ArcSwap<Snapshot>,
    /// `Snapshot::version` whose promotion check was claimed by a worker.
    checked: AtomicU32,
}

impl SharedPath {
    pub fn new(now: Instant) -> SharedPath {
        SharedPath {
            snap: ArcSwap::from_pointee(Snapshot {
                version: 0,
                gates: Gates::blank(now),
                primary: None,
                top: None,
            }),
            checked: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn load(&self) -> Guard<Arc<Snapshot>> {
        self.snap.load()
    }

    /// Loads an owned `Arc<Snapshot>` for control-plane use.
    pub fn current(&self) -> Arc<Snapshot> {
        self.snap.load_full()
    }

    /// Publishes a new snapshot. Must be called under the peer lock.
    pub(crate) fn publish(&self, s: Arc<Snapshot>) {
        if !Arc::ptr_eq(&self.snap.load(), &s) {
            self.snap.store(s);
        }
    }

    /// Returns true at most once per snapshot version when a promotion check is
    /// due at `now`, avoiding atomic writes while not due.
    #[inline]
    pub fn check_due(&self, snap: &Snapshot, now: Instant) -> bool {
        snap.gates.check_due(now) && raise(&self.checked, snap.version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::session::test_support::session;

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

    fn step(p: &SharedPath, g: Gates) -> Arc<Snapshot> {
        let s = p.current().next(g, &None, None);
        p.publish(s.clone());
        s
    }

    /// In the steady state no packet takes the lock; every other case does.
    #[test]
    fn only_news_takes_the_lock() {
        let now = Instant::now();
        let p = SharedPath::new(now);
        let s = step(&p, gates(now, 1));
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
        let marked = step(&p, Gates { tag: polling, ..g });
        assert!(marked.rx_needed(a, 7, 1, true, tag, true), "the first ack");
        let blank = step(&p, Gates::blank(now));
        assert!(blank.rx_needed(a, 7, 1, true, tag, false), "no remote");
    }

    #[test]
    fn hops_are_direct() {
        let now = Instant::now();
        let p = SharedPath::new(now);
        let h = session(&["10.0.0.2".parse().unwrap()], 7);
        let direct = p.current().next(gates(now, 0), &Some(h.clone()), None);
        assert!(direct.hop(now).is_some());
        let relayed = Gates {
            remote: Remote::Relay("10.0.0.9".parse().unwrap()),
            ..gates(now, 0)
        };
        let relayed = direct.next(relayed, &Some(h), None);
        assert!(relayed.sending(now).is_some() && relayed.hop(now).is_none());
    }

    #[test]
    fn one_check_per_version() {
        let now = Instant::now();
        let p = SharedPath::new(now);
        let first = step(&p, gates(now, 0));
        assert!(p.check_due(&first, now));
        assert!(!p.check_due(&first, now), "taken");
        let later = step(
            &p,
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
        let p = SharedPath::new(now);
        let a = step(&p, gates(now, 0));
        assert!(Arc::ptr_eq(&a.clone().next(gates(now, 0), &None, None), &a));
        let h = session(&["10.0.0.2".parse().unwrap()], 7);
        let b = a.clone().next(gates(now, 0), &Some(h.clone()), None);
        assert_eq!(b.version, a.version + 1);
        assert!(Arc::ptr_eq(
            &b.clone().next(gates(now, 0), &Some(h), None),
            &b
        ));
    }

    #[test]
    fn the_top_and_the_primary_roam() {
        let now = Instant::now();
        let p = SharedPath::new(now);
        let top = p.current().next(gates(now, 0), &None, Some((7, 20)));
        assert!(top.top_roams(7, 20) && top.top_roams(9, 21));
        assert!(!top.top_roams(5, 10));
        let h = session(&["10.0.0.2".parse().unwrap()], 5);
        let primary = top.clone().next(gates(now, 0), &Some(h), Some((7, 20)));
        assert!(primary.top_roams(5, 10));
        let none = primary.next(gates(now, 0), &None, Some((7, 20)));
        assert!(!none.top_roams(5, 10));
    }
}
