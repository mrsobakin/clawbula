//! Lock-free WireGuard-style sliding replay window using only 32-bit atomics
//! (for 32-bit router targets). The slot, mark, and window-edge math is
//! [`clawbula_machines::replay`], verified there along with a sequential
//! model of this window's transition (each counter accepted at most once).
//!
//! Each counter `c < LIMIT` within `REPLAY_WINDOW` of the highest accepted
//! counter is accepted at most once. Slot `c % REPLAY_WINDOW` stores
//! `1 + c / REPLAY_WINDOW` of the highest accepted counter mapped to it (0 if
//! unused), updated via `fetch_max`. Because distinct counters sharing a slot
//! are at least `REPLAY_WINDOW` apart, each slot tracks a single counter within
//! any active window.
//!
//! `top` stores the low 32 bits of the highest accepted counter, compared with
//! signed wrapping subtraction for window-edge checks and `newest` detection
//! (exact unless counters jump by >= 2^31 without intermediate packets; even
//! then, slots still enforce at-most-once acceptance).
//!
//! Memory ordering: all operations use `Relaxed`. A counter's acceptance is
//! decided by a single `fetch_max` RMW on its slot; RMWs on a single atomic
//! location are totally ordered across all threads regardless of ordering, so
//! at most one worker observes a value below `mark`. No non-atomic state is
//! published through the window.

use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::Relaxed;

/// [`LIMIT`] is the first counter refused because its slot mark would
/// overflow `u32` (~2^45; well above
/// [`REJECT_AFTER`](super::conn_state::REJECT_AFTER)).
pub use clawbula_machines::replay::{LIMIT, REPLAY_WINDOW};
use clawbula_machines::replay::{raises, slot_index, slot_mark, too_old};

pub struct ReplayWindow {
    slots: Box<[AtomicU32]>,
    /// Low 32 bits of the highest accepted counter.
    top: AtomicU32,
}

impl ReplayWindow {
    /// Creates a window with counters `0..=last` already marked seen.
    pub fn new(last: u64) -> ReplayWindow {
        let w = ReplayWindow {
            slots: (0..REPLAY_WINDOW).map(|_| AtomicU32::new(0)).collect(),
            top: AtomicU32::new(0),
        };
        for c in 0..=last {
            w.take(c);
        }
        w
    }

    #[inline]
    fn slot(&self, c: u64) -> (&AtomicU32, u32) {
        (&self.slots[slot_index(c)], slot_mark(c))
    }

    /// Returns true if `c` trails `top` by at least `REPLAY_WINDOW`. A slightly
    /// stale `top` only shifts acceptance near the window edge; slots still
    /// guarantee at-most-once acceptance.
    #[inline]
    fn behind(&self, c: u64) -> bool {
        too_old(self.top.load(Relaxed), c)
    }

    /// Pre-AEAD check returning true if `c` has not yet been seen and is in window.
    #[inline]
    pub fn check(&self, c: u64) -> bool {
        if c >= LIMIT || self.behind(c) {
            return false;
        }
        let (slot, mark) = self.slot(c);
        slot.load(Relaxed) < mark
    }

    /// Marks `c` seen after AEAD authentication. Returns `None` if already seen
    /// or out of window, or `Some(newest)` indicating whether `c` raised `top`.
    #[inline]
    pub fn take(&self, c: u64) -> Option<bool> {
        if c >= LIMIT || self.behind(c) {
            return None;
        }
        let (slot, mark) = self.slot(c);
        if slot.fetch_max(mark, Relaxed) >= mark {
            return None;
        }
        let above = |top: u32| raises(top, c).then_some(c as u32);
        Some(self.top.try_update(Relaxed, Relaxed, above).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_each_counter_once() {
        let w = ReplayWindow::new(2);
        for c in 0..=2 {
            assert!(!w.check(c));
            assert_eq!(w.take(c), None);
        }
        assert!(w.check(3));
        assert_eq!(w.take(3), Some(true));
        assert!(!w.check(3));
        assert_eq!(w.take(3), None);
        assert_eq!(w.take(10), Some(true));
        assert_eq!(w.take(5), Some(false));
        assert_eq!(w.take(5), None);
        assert_eq!(w.take(11), Some(true));
    }

    #[test]
    fn takes_counters_less_than_a_window_behind() {
        let w = ReplayWindow::new(2);
        let c = 100;
        assert_eq!(w.take(c + REPLAY_WINDOW - 1), Some(true));
        assert_eq!(w.take(c), Some(false), "within the window");
        assert_eq!(w.take(c + 1 + REPLAY_WINDOW), Some(true));
        assert!(!w.check(c + 1));
        assert_eq!(w.take(c + 1), None, "a window behind");
        assert_eq!(w.take(c + 1 + 2 * REPLAY_WINDOW), Some(true));
        assert_eq!(w.take(c + 1 + REPLAY_WINDOW), None);
    }

    #[test]
    fn refuses_a_counter_a_window_behind_though_its_slot_never_advanced() {
        let w = ReplayWindow::new(2);
        let top = 3 * REPLAY_WINDOW + 10;
        assert_eq!(w.take(top), Some(true));
        let old = top - REPLAY_WINDOW - 1;
        assert_ne!(old % REPLAY_WINDOW, top % REPLAY_WINDOW);
        assert!(!w.check(old));
        assert_eq!(w.take(old), None);
        assert_eq!(w.take(old + 2), Some(false), "less than a window behind");
    }

    #[test]
    fn refuses_counters_from_the_limit() {
        let w = ReplayWindow::new(2);
        let mut c = 0;
        while c + (1 << 30) < LIMIT {
            c += 1 << 30;
            assert_eq!(w.take(c), Some(true));
        }
        assert!(w.check(LIMIT - 1));
        assert!(!w.check(LIMIT));
        assert_eq!(w.take(LIMIT), None);
        assert_eq!(w.take(u64::MAX), None);
        assert!(w.take(LIMIT - 1).is_some());
        assert_eq!(w.take(LIMIT - 1), None);
    }

    #[test]
    fn newest_across_the_low_word_wrap() {
        let w = ReplayWindow::new(2);
        let wrap = 1u64 << 32;
        assert_eq!(w.take(wrap / 2), Some(true));
        assert_eq!(w.take(wrap - 2), Some(true));
        assert_eq!(w.take(wrap + 3), Some(true));
        assert_eq!(w.take(wrap - 1), Some(false));
        assert_eq!(w.take(wrap + 4), Some(true));
    }

    /// Sequentially, the window answers as the verified model does, over
    /// counters scattered around a moving edge (with jumps past 2^31 and
    /// counters at the limit); every outcome is reached.
    #[test]
    fn matches_the_verified_model() {
        use clawbula_machines::replay::ReplayModel;
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x7e91a);
        let mut seen = [0usize; 3];
        for _ in 0..16 {
            let w = ReplayWindow::new(0);
            let mut m = ReplayModel::new();
            assert_eq!(m.take(0), Some(false), "as `ReplayWindow::new(0)` did");
            let mut edge: u64 = 0;
            for _ in 0..4000 {
                let c = match rng.random_range(0..64) {
                    0 => LIMIT - 1 + rng.random_range(0..3),
                    1 => {
                        edge = rng.random_range(0..LIMIT);
                        edge
                    }
                    2 => {
                        edge = edge.saturating_add(rng.random_range(1 << 30..1 << 33)) % LIMIT;
                        edge
                    }
                    _ => (edge + rng.random_range(0..3 * REPLAY_WINDOW))
                        .saturating_sub(2 * REPLAY_WINDOW),
                };
                if rng.random_range(0..8) == 0 {
                    edge += rng.random_range(0..REPLAY_WINDOW);
                }
                let got = w.take(c);
                assert_eq!(got, m.take(c), "counter {c}");
                seen[match got {
                    Some(true) => 0,
                    Some(false) => 1,
                    None => 2,
                }] += 1;
            }
        }
        assert!(seen.iter().all(|&n| n > 100), "{seen:?}");
    }

    #[test]
    fn concurrent_workers_take_each_counter_once() {
        const N: u64 = 3 * REPLAY_WINDOW;
        let w = ReplayWindow::new(2);
        let taken: Vec<Vec<u64>> = std::thread::scope(|s| {
            let ws = (0..4)
                .map(|_| s.spawn(|| (3..N).filter(|&c| w.take(c).is_some()).collect()))
                .collect::<Vec<_>>();
            ws.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut all: Vec<u64> = taken.concat();
        all.sort_unstable();
        let n = all.len();
        all.dedup();
        assert_eq!(all.len(), n, "a counter taken twice");
        assert_eq!(n as u64, N - 3);
    }
}
