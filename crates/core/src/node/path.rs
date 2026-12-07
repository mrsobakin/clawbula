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
    /// Wrapping count of local path moves; compared against `SharedPath::heard`.
    moved: u32,
    /// Primary outbound session (authoritative for sending; hostmap only locates the peer).
    pub primary: Option<Arc<Session>>,
    /// Peer's top session `(local_index, seq)` from the session machine.
    pub top: Option<(u32, u64)>,
}

impl Snapshot {
    /// Direct remote address, or `None` when relayed or without a path.
    #[inline]
    pub fn remote(&self) -> Option<SocketAddr> {
        self.gates.remote.addr()
    }

    /// Path clock carried in outbound packet headers ([`PeerPath::clock`]).
    #[inline]
    pub fn clock(&self) -> Clock {
        self.gates.clock
    }

    /// Primary outbound session if present and unexpired at `now`.
    #[inline]
    pub fn sending(&self, now: Instant) -> Option<&Arc<Session>> {
        self.primary.as_ref().filter(|p| !p.expired(now))
    }

    /// Outbound session usable as a relay hop ([`Snapshot::sending`] with a direct remote).
    #[inline]
    pub fn hop(&self, now: Instant) -> Option<&Arc<Session>> {
        self.sending(now).filter(|_| self.remote().is_some())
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
        let moved = u32::from(gates.clock.moves != self.gates.clock.moves);
        Arc::new(Snapshot {
            version: self.version.wrapping_add(1),
            gates,
            moved: self.moved.wrapping_add(moved),
            primary: primary.clone(),
            top,
        })
    }

    /// Evaluates [`Gates::rx_needed`] for an incoming packet on `(index, seq)`.
    /// `roams` indicates a roaming packet kind ([`Inner::roams`](crate::wire::Inner::roams))
    /// with the highest counter seen on that session.
    #[inline]
    pub fn rx_needed(
        &self,
        from: Option<SocketAddr>,
        index: u32,
        seq: u64,
        roams: bool,
        peer: Clock,
    ) -> bool {
        self.gates
            .rx_needed(from, roams && self.top_roams(index, seq), peer)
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
/// loads. Workers only update `heard` and `checked` via monotonic `raise` CAS
/// operations using values from the snapshot they read, so a worker observing
/// an older snapshot cannot regress state written for a newer one.
#[derive(Debug)]
pub struct SharedPath {
    snap: ArcSwap<Snapshot>,
    /// `Snapshot::moved` value last echoed back by the peer.
    heard: AtomicU32,
    /// `Snapshot::version` whose promotion check was claimed by a worker.
    checked: AtomicU32,
}

impl SharedPath {
    pub fn new(now: Instant) -> SharedPath {
        SharedPath {
            snap: ArcSwap::from_pointee(Snapshot {
                version: 0,
                gates: Gates {
                    remote: Remote::None,
                    clock: Clock::default(),
                    followed: None,
                    next_check: now,
                },
                moved: 0,
                primary: None,
                top: None,
            }),
            heard: AtomicU32::new(0),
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

    /// Records an echoed move counter from the peer. Returns true if `echo`
    /// matches `snap`'s current move counter and advances `heard`.
    #[inline]
    pub fn echoed(&self, snap: &Snapshot, echo: u16) -> bool {
        let answer = echo == snap.gates.clock.moves;
        if answer {
            raise(&self.heard, snap.moved);
        }
        answer
    }

    /// Returns true if the peer has echoed our latest move as of `snap`.
    /// Until then, keepalives request a reply ([`clawbula_machines::node::keepalive`]).
    #[inline]
    pub fn move_heard(&self, snap: &Snapshot) -> bool {
        !after(snap.moved, self.heard.load(Ordering::Relaxed))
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

    fn gates(now: Instant, moves: u16) -> Gates {
        Gates {
            remote: Remote::Direct("192.0.2.1:1".parse().unwrap()),
            clock: Clock {
                moves,
                ..Clock::default()
            },
            followed: Some((Clock::default(), Remote::None)),
            next_check: now,
        }
    }

    fn step(p: &SharedPath, g: Gates) -> Arc<Snapshot> {
        let s = p.current().next(g, &None, None);
        p.publish(s.clone());
        s
    }

    #[test]
    fn only_an_echo_of_our_last_move_hears_it() {
        let now = Instant::now();
        let p = SharedPath::new(now);
        assert!(p.move_heard(&p.load()), "no move yet");
        let one = step(&p, gates(now, 1));
        assert!(!p.move_heard(&one));
        assert!(!p.echoed(&one, 0));
        assert!(!p.move_heard(&one));
        assert!(p.echoed(&one, 1));
        assert!(p.move_heard(&one));
        let same = step(
            &p,
            Gates {
                followed: None,
                ..gates(now, 1)
            },
        );
        assert!(same.version > one.version);
        assert!(p.move_heard(&same), "the same moves stay heard");
        let two = step(&p, gates(now, 2));
        assert!(!p.move_heard(&two) && !p.echoed(&two, 1) && !p.move_heard(&two));
        assert!(p.echoed(&two, 2));
        assert!(p.echoed(&one, 1), "late, on the old snapshot");
        assert!(p.move_heard(&two));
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
