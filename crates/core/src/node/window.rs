//! WireGuard-style sliding replay window, owned by its session and mutated
//! only through `&mut`. The transition is exactly
//! [`clawbula_machines::replay::ReplayModel::take`], verified there (each
//! counter accepted at most once), so this type only seeds the window.

/// [`LIMIT`] is the first counter refused because its slot mark would
/// overflow `u32` (~2^45; well above
/// [`REJECT_AFTER`](super::conn_state::REJECT_AFTER)).
pub use clawbula_machines::replay::LIMIT;
#[cfg(test)]
use clawbula_machines::replay::REPLAY_WINDOW;
use clawbula_machines::replay::ReplayModel;

pub struct ReplayWindow(ReplayModel);

impl ReplayWindow {
    /// Creates a window with counters `0..=last` already marked seen.
    pub fn new(last: u64) -> ReplayWindow {
        let mut w = ReplayWindow(ReplayModel::new());
        for c in 0..=last {
            w.take(c);
        }
        w
    }

    /// Marks `c` seen after AEAD authentication. Returns `None` if already seen
    /// or out of window, or `Some(newest)` indicating whether `c` raised the top.
    #[inline]
    pub fn take(&mut self, c: u64) -> Option<bool> {
        self.0.take(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_each_counter_once() {
        let mut w = ReplayWindow::new(2);
        for c in 0..=2 {
            assert_eq!(w.take(c), None);
        }
        assert_eq!(w.take(3), Some(true));
        assert_eq!(w.take(3), None);
        assert_eq!(w.take(10), Some(true));
        assert_eq!(w.take(5), Some(false));
        assert_eq!(w.take(5), None);
        assert_eq!(w.take(11), Some(true));
    }

    #[test]
    fn takes_counters_less_than_a_window_behind() {
        let mut w = ReplayWindow::new(2);
        let c = 100;
        assert_eq!(w.take(c + REPLAY_WINDOW - 1), Some(true));
        assert_eq!(w.take(c), Some(false), "within the window");
        assert_eq!(w.take(c + 1 + REPLAY_WINDOW), Some(true));
        assert_eq!(w.take(c + 1), None, "a window behind");
        assert_eq!(w.take(c + 1 + 2 * REPLAY_WINDOW), Some(true));
        assert_eq!(w.take(c + 1 + REPLAY_WINDOW), None);
    }

    #[test]
    fn refuses_a_counter_a_window_behind_though_its_slot_never_advanced() {
        let mut w = ReplayWindow::new(2);
        let top = 3 * REPLAY_WINDOW + 10;
        assert_eq!(w.take(top), Some(true));
        let old = top - REPLAY_WINDOW - 1;
        assert_ne!(old % REPLAY_WINDOW, top % REPLAY_WINDOW);
        assert_eq!(w.take(old), None);
        assert_eq!(w.take(old + 2), Some(false), "less than a window behind");
    }

    #[test]
    fn refuses_counters_from_the_limit() {
        let mut w = ReplayWindow::new(2);
        let mut c = 0;
        while c + (1 << 30) < LIMIT {
            c += 1 << 30;
            assert_eq!(w.take(c), Some(true));
        }
        assert_eq!(w.take(LIMIT), None);
        assert_eq!(w.take(u64::MAX), None);
        assert!(w.take(LIMIT - 1).is_some());
        assert_eq!(w.take(LIMIT - 1), None);
    }

    #[test]
    fn newest_across_the_low_word_wrap() {
        let mut w = ReplayWindow::new(2);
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
            let mut w = ReplayWindow::new(0);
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
}
