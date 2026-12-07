//! Peer timer rules over relaxed `AtomicU64` slots ([`super::session::PeerTimers`]),
//! generic over [`Slot`] so tests can inject races.
//!
//! Stamps are milliseconds since the timer base plus 1 (0 means never).
//! Traffic stamps advance monotonically via `fetch_max` ([`Slot::raise`]).
//! Timer arming (`tx_first`, `rx_first`) uses a CAS loop from the observed
//! value so concurrent workers never overwrite a newer arming; `declared_dead`
//! is written only by the control thread.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub trait Slot {
    fn get(&self) -> u64;
    fn put(&self, t: u64);
    /// Monotonically advances the slot to `max(current, t)`.
    fn raise(&self, t: u64);
    /// Atomically replaces `seen` with `t`, or returns the current value on mismatch.
    fn swap_from(&self, seen: u64, t: u64) -> Result<(), u64>;
}

impl Slot for AtomicU64 {
    #[inline]
    fn get(&self) -> u64 {
        self.load(Ordering::Relaxed)
    }
    #[inline]
    fn put(&self, t: u64) {
        self.store(t, Ordering::Relaxed);
    }
    #[inline]
    fn raise(&self, t: u64) {
        self.fetch_max(t, Ordering::Relaxed);
    }
    #[inline]
    fn swap_from(&self, seen: u64, t: u64) -> Result<(), u64> {
        self.compare_exchange(seen, t, Ordering::Relaxed, Ordering::Relaxed)
            .map(drop)
    }
}

#[inline]
pub fn stamp(elapsed: Duration) -> u64 {
    elapsed.as_millis() as u64 + 1
}

pub fn elapsed(stamp: u64) -> Option<Duration> {
    (stamp != 0).then(|| Duration::from_millis(stamp - 1))
}

/// Advances `slot` to `t` using `fetch_max` only when `t` is newer, avoiding
/// RMW traffic within the same millisecond and preventing older stamps from
/// regressing newer ones.
#[inline]
fn set(slot: &impl Slot, t: u64) {
    if slot.get() < t {
        slot.raise(t);
    }
}

/// Arms `first` at `t` if `t > since` and `first` is not already armed
/// (`first <= since`). Uses CAS so a stale decision cannot overwrite a newer arming.
#[inline]
fn arm(first: &impl Slot, since: &impl Slot, t: u64) -> bool {
    let mut seen = first.get();
    loop {
        let s = since.get();
        if t <= s || seen > s {
            return false;
        }
        match first.swap_from(seen, t) {
            Ok(()) => return true,
            Err(now) => seen = now,
        }
    }
}

fn some(t: u64) -> Option<u64> {
    (t != 0).then_some(t)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Stamps<S> {
    pub last_rx: S,
    /// Timestamp of the last inbound packet that acknowledged outbound traffic
    /// sent since `armed_at` (`node::answers`).
    pub last_answer: S,
    pub last_tx: S,
    /// First outbound data packet after `last_answer` (armed while `tx_first > last_answer`).
    pub tx_first: S,
    /// Timestamp of the latest `tx_first` arming, preserved across disarms so
    /// sessions can mark their first outbound packet (`Session::tx_mark`).
    pub armed_at: S,
    /// First inbound data packet after `last_tx` (armed while `rx_first > last_tx`).
    pub rx_first: S,
    /// Timestamp of the peer's last data packet, used to check liveness after a challenge.
    pub peer_data: S,
    pub declared_dead: S,
}

impl<S: Slot> Stamps<S> {
    /// Records an outbound packet at `t` (`data` is false for keepalives).
    /// Returns true if this packet newly armed the dead-peer timer.
    #[inline]
    pub fn sent(&self, t: u64, data: bool) -> bool {
        set(&self.last_tx, t);
        let armed = data && arm(&self.tx_first, &self.last_answer, t);
        if armed {
            set(&self.armed_at, t);
        }
        armed
    }

    #[inline]
    pub fn armed_at(&self) -> u64 {
        self.armed_at.get()
    }

    /// Records an authenticated inbound packet at `t`. Arms the passive
    /// keepalive timer on the first unanswered `data` packet.
    #[inline]
    pub fn received(&self, t: u64, data: bool, answer: bool) {
        set(&self.last_rx, t);
        if answer {
            set(&self.last_answer, t);
        }
        if data {
            arm(&self.rx_first, &self.last_tx, t);
        }
    }

    #[inline]
    pub fn peer_data(&self, t: u64) {
        set(&self.peer_data, t);
    }

    /// Disarms the dead-peer timer only if `tx_first` still equals `armed`,
    /// preserving any newer arming made concurrently.
    pub fn disarm(&self, armed: u64) {
        let _ = self.tx_first.swap_from(armed, 0);
    }

    pub fn reset_dead(&self) {
        self.disarm(self.tx_first.get());
    }

    pub fn mark_dead(&self, t: u64) {
        self.declared_dead.put(t);
    }

    pub fn dead_since(&self) -> Option<u64> {
        let first = self.tx_first.get();
        (first > self.last_answer.get()).then_some(first)
    }

    pub fn keepalive_since(&self) -> Option<u64> {
        let first = self.rx_first.get();
        (first > self.last_tx.get()).then_some(first)
    }

    pub fn declared_dead(&self) -> bool {
        self.declared_dead.get() > self.last_answer.get()
    }

    pub fn last_rx(&self) -> Option<u64> {
        some(self.last_rx.get())
    }

    pub fn last_tx(&self) -> Option<u64> {
        some(self.last_tx.get())
    }

    pub fn last_peer_data(&self) -> Option<u64> {
        some(self.peer_data.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_only_move_forward() {
        let s = Stamps::<AtomicU64>::default();
        s.received(5, true, true);
        s.received(3, true, true);
        assert_eq!(s.last_rx(), Some(5));
        s.sent(6, true);
        s.received(4, false, true);
        assert_eq!(s.dead_since(), Some(6), "an older answer disarms nothing");
    }

    #[test]
    fn first_unanswered_packets() {
        let s = Stamps::<AtomicU64>::default();
        s.sent(1, false);
        assert_eq!(s.dead_since(), None, "a keepalive arms nothing");
        s.sent(2, true);
        s.sent(3, true);
        assert_eq!(s.dead_since(), Some(2), "the first unanswered one");
        s.received(3, false, true);
        assert_eq!(s.dead_since(), None, "any packet answers");
        assert_eq!(s.keepalive_since(), None, "a keepalive asks none");
        s.received(4, true, true);
        assert_eq!(s.keepalive_since(), Some(4));
        s.sent(4, true);
        assert_eq!(s.keepalive_since(), None, "sent in the same millisecond");
        assert_eq!(s.dead_since(), None, "and not after it");
        s.sent(5, true);
        s.reset_dead();
        assert_eq!(s.dead_since(), None);
        s.mark_dead(6);
        assert!(s.declared_dead());
        s.received(7, false, true);
        assert!(!s.declared_dead());
    }

    struct Raced {
        v: AtomicU64,
        then: std::cell::Cell<Option<u64>>,
    }

    impl Slot for Raced {
        fn get(&self) -> u64 {
            self.v.get()
        }
        fn put(&self, t: u64) {
            self.v.put(t);
        }
        fn raise(&self, t: u64) {
            self.v.raise(t);
        }
        fn swap_from(&self, seen: u64, t: u64) -> Result<(), u64> {
            if let Some(w) = self.then.take() {
                self.v.put(w);
            }
            self.v.swap_from(seen, t)
        }
    }

    #[test]
    fn armings_land_from_what_they_judged() {
        let answer = AtomicU64::default();
        answer.put(3);
        let raced = |then| {
            let first = Raced {
                v: AtomicU64::default(),
                then: std::cell::Cell::new(Some(then)),
            };
            first.put(2);
            first
        };
        let first = raced(5);
        assert!(!arm(&first, &answer, 4), "the later send armed it");
        assert_eq!(first.get(), 5);
        let first = raced(0);
        assert!(arm(&first, &answer, 4));
        assert_eq!(first.get(), 4);
        let s = Stamps::<AtomicU64>::default();
        s.sent(2, true);
        s.received(3, false, true);
        s.sent(5, true);
        s.disarm(2);
        assert_eq!(s.dead_since(), Some(5));
        s.disarm(5);
        assert_eq!(s.dead_since(), None);
    }

    #[test]
    fn only_an_acknowledgement_answers() {
        let s = Stamps::<AtomicU64>::default();
        s.sent(2, true);
        s.received(3, true, false);
        assert_eq!(s.dead_since(), Some(2));
        assert_eq!(s.last_rx(), Some(3));
        s.received(4, false, true);
        assert_eq!(s.dead_since(), None);
    }
}
