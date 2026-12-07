//! Token buckets: [`Bucket`] for a single limit (verified in
//! [`clawbula_machines::ratelimit`]) and [`Keyed`] for per-key limits in a
//! bounded table. Callers drop rate-limited messages rather than
//! queuing them; [`Full`] controls table-full behavior.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Duration;

use crate::time::Instant;

pub use clawbula_machines::ratelimit::{Bucket, Rate, TOKEN};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// Clears the entire table when full, resetting every key to a fresh burst.
    /// Cheap, but an attacker who controls keys can reset any bucket by sending
    /// `cap` distinct keys; use only for trusted/internal keys.
    Clear,
    /// Evicts fully refilled buckets at most once per `1 / rate` seconds and
    /// denies the new key if the table is still full. Safe for attacker-chosen
    /// keys as long as keeping `cap` buckets non-full exceeds `cap * rate`
    /// checks/sec.
    Deny,
}

/// Bounded map of up to `cap` per-key [`Bucket`]s.
#[derive(Debug, Clone)]
pub struct Keyed<K> {
    rate: Rate,
    cap: usize,
    full: Full,
    /// Earliest time the next eviction scan may run under [`Full::Deny`].
    rescan_at: Option<Instant>,
    buckets: HashMap<K, Bucket>,
}

impl<K: Hash + Eq + Copy> Keyed<K> {
    pub fn new(rate: Rate, cap: usize, full: Full) -> Keyed<K> {
        Keyed {
            rate,
            cap,
            full,
            rescan_at: None,
            buckets: HashMap::new(),
        }
    }

    pub fn check(&mut self, now: Instant, key: K) -> bool {
        let r = self.rate;
        if self.buckets.len() >= self.cap && !self.buckets.contains_key(&key) {
            match self.full {
                Full::Clear => self.buckets.clear(),
                Full::Deny => {
                    if self.rescan_at.is_none_or(|at| now >= at) {
                        self.buckets.retain(|_, b| b.credit_at(now, r) < r.cap());
                        let gap = Duration::from_nanos(TOKEN / r.per_sec.max(1));
                        self.rescan_at = Some(now + gap);
                    }
                    if self.buckets.len() >= self.cap {
                        return false;
                    }
                }
            }
        }
        self.buckets
            .entry(key)
            .or_insert_with(|| Bucket::full(r, now))
            .check(now, r)
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn cap(&self) -> usize {
        self.cap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bucket_burst_then_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::full(Rate::new(10, 5), t0);
        assert_eq!((0..10).filter(|_| b.check(t0, Rate::new(10, 5))).count(), 5);
        let t1 = t0 + Duration::from_millis(300);
        assert_eq!((0..10).filter(|_| b.check(t1, Rate::new(10, 5))).count(), 3);
        // An earlier time never refills nor moves the bucket back.
        assert!(!b.check(t0, Rate::new(10, 5)));
    }

    #[test]
    fn keys_are_independent() {
        let t0 = Instant::now();
        let mut k = Keyed::new(Rate::new(1, 2), 16, Full::Clear);
        assert!(k.check(t0, 1) && k.check(t0, 1));
        assert!(!k.check(t0, 1));
        assert!(k.check(t0, 2));
    }

    #[test]
    fn bucket_never_holds_more_than_its_burst() {
        let t0 = Instant::now();
        let mut b = Bucket::full(Rate::new(10, 5), t0);
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(
            (0..100).filter(|_| b.check(t1, Rate::new(10, 5))).count(),
            5
        );
    }

    #[test]
    fn bucket_ignores_time_going_back() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        let mut b = Bucket::full(Rate::new(1, 5), t1);
        while b.check(t1, Rate::new(1, 5)) {}
        assert!(!b.check(t0, Rate::new(1, 5)));
        // One second after t1: one token, not two.
        let t2 = t1 + Duration::from_secs(1);
        assert_eq!((0..5).filter(|_| b.check(t2, Rate::new(1, 5))).count(), 1);
    }

    #[test]
    fn bounded_table() {
        let t0 = Instant::now();
        let mut k = Keyed::new(Rate::new(1, 1), 3, Full::Clear);
        for key in 0..3 {
            assert!(k.check(t0, key));
        }
        assert!(!k.check(t0, 2), "a known key keeps its bucket");
        assert_eq!(k.len(), 3);
        assert!(k.check(t0, 3));
        assert_eq!(k.len(), 1);
        assert!(k.check(t0, 0), "forgotten keys start over");
    }

    #[test]
    fn deny_when_full() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut k = Keyed::new(Rate::new(10, 2), 2, Full::Deny);
        assert!(k.check(ms(0), 0));
        assert!(k.check(ms(50), 1) && k.check(ms(50), 1));
        // Nothing refilled: refused, and the drained buckets stay.
        assert!(!k.check(ms(60), 2));
        assert_eq!(k.len(), 2);
        // Key 0 refilled at 100 ms, but no rescan before 160 ms.
        assert!(!k.check(ms(150), 2));
        assert!(k.check(ms(160), 2));
        assert_eq!(k.len(), 2);
        // Key 1 kept its drained bucket: 1.1 tokens refilled since.
        assert!(k.check(ms(160), 1));
        assert!(!k.check(ms(160), 1));
    }

    /// Cross-checks the verified invariants at runtime. Over random rates,
    /// bursts, and times (some going back): credit stays
    /// within the burst, the clock never moves back, going back refills
    /// nothing, and `take` succeeds exactly when a whole token is there.
    #[test]
    fn bucket_invariants() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xb0c4e7);
        let base = Instant::now();
        for _ in 0..20_000 {
            let r = Rate::new(
                rng.random_range(1..=1_000_000),
                rng.random_range(1..=1_000_000),
            );
            let t0 = base + Duration::from_nanos(rng.random_range(0..1 << 40));
            let mut b = Bucket {
                credit: rng.random_range(0..=r.cap()),
                at: t0.as_nanos(),
            };
            let before = b.credit;
            let t1 = base + Duration::from_nanos(rng.random_range(0..1 << 40));
            b.refill(t1, r);
            assert_eq!(b.at, t0.max(t1).as_nanos());
            assert!(before <= b.credit && b.credit <= r.cap());
            if t1 <= t0 {
                assert_eq!(b.credit, before, "going back refills nothing");
            }
            let after = b.credit;
            assert_eq!(b.take(), after >= TOKEN);
            assert!(b.credit <= r.cap());
        }
    }

    #[test]
    fn refills_are_exact() {
        let t0 = Instant::now();
        let r = Rate::new(3, 1);
        let mut b = Bucket::full(r, t0);
        assert!(b.check(t0, r) && !b.check(t0, r));
        // 1/3 s refills exactly 999_999_999 nano-tokens at 3/s: one short.
        let third = Duration::from_nanos(333_333_333);
        assert!(!b.check(t0 + third, r));
        assert!(b.check(t0 + third + Duration::from_nanos(1), r));
        // Huge gaps and rates saturate instead of overflowing.
        let big = Rate::new(u64::MAX, u64::MAX);
        let mut b = Bucket::full(big, t0);
        assert!(b.check(t0 + Duration::from_secs(1 << 20), big));
    }
}
