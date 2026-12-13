//! Randomness helpers for the core: uses the OS RNG in production and an
//! optional thread-local seeded RNG in tests for reproducible simulations.

#[cfg(test)]
thread_local! {
    static TEST_RNG: std::cell::RefCell<Option<rand::rngs::StdRng>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static INDEX_SPACE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    static FREED: std::cell::RefCell<Vec<u32>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Draws local indexes from `1..=n` on this thread, the most recently freed
/// first (`None`: all of them, at random), so a test sees indexes reused
/// while tokens naming their old sessions are about.
#[cfg(test)]
pub(crate) fn index_space(n: Option<u32>) {
    INDEX_SPACE.with(|s| s.set(n));
    FREED.with(|f| f.borrow_mut().clear());
}

/// Local index `i` was freed (see [`index_space`]).
#[cfg(test)]
pub(crate) fn index_freed(i: u32) {
    if INDEX_SPACE.with(|s| s.get().is_some()) {
        FREED.with(|f| f.borrow_mut().push(i));
    }
}

/// The freed indexes to try first, most recent first.
#[cfg(test)]
pub(crate) fn freed_indexes() -> Vec<u32> {
    FREED.with(|f| f.borrow().iter().rev().copied().collect())
}

/// `i` folded into the test's index space.
#[cfg(test)]
pub(crate) fn fold_index(i: u32) -> u32 {
    INDEX_SPACE.with(|s| s.get().map_or(i, |n| i % n + 1))
}

/// Sets or clears (`None`) the thread-local test RNG seed.
#[cfg(test)]
pub(crate) fn seed(seed: Option<u64>) {
    use rand::SeedableRng;
    TEST_RNG.with(|r| *r.borrow_mut() = seed.map(rand::rngs::StdRng::seed_from_u64));
}

fn with_rng<R>(f: impl FnOnce(&mut dyn rand::RngCore) -> R) -> R {
    #[cfg(test)]
    {
        let mut f = Some(f);
        let seeded = TEST_RNG.with(|r| {
            let mut r = r.borrow_mut();
            r.as_mut().map(|g| (f.take().expect("unused"))(g))
        });
        match seeded {
            Some(v) => v,
            None => (f.take().expect("unused"))(&mut rand::rng()),
        }
    }
    #[cfg(not(test))]
    f(&mut rand::rng())
}

/// A uniformly random value in `lo..=hi` (`lo` if the range is empty).
pub fn in_range(lo: usize, hi: usize) -> usize {
    use rand::Rng;
    if hi <= lo {
        return lo;
    }
    with_rng(|r| r.random_range(lo..=hi))
}

pub fn duration(lo: std::time::Duration, hi: std::time::Duration) -> std::time::Duration {
    use rand::Rng;
    if hi <= lo {
        return lo;
    }
    with_rng(|r| r.random_range(lo..=hi))
}

pub fn bytes(buf: &mut [u8]) {
    with_rng(|r| r.fill_bytes(buf));
}

pub fn jitter(d: std::time::Duration, frac: f64) -> std::time::Duration {
    use rand::Rng;
    let f: f64 = with_rng(|r| r.random_range(-frac..=frac));
    d.mul_f64(1.0 + f)
}
