//! Monotonic timestamps in nanoseconds with `std::time::Instant` semantics.
//!
//! Production code reads the system clock via [`Instant::now`] (under `std`);
//! tests construct synthetic timestamps with [`Instant::from_nanos`].

use core::fmt;
use core::ops::{Add, AddAssign, Sub, SubAssign};
use core::time::Duration;

use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(u64);

impl Instant {
    /// The nanoseconds an instant holds (what verified code reasons about).
    pub closed spec fn nanos(self) -> u64 {
        self.0
    }

    pub const fn from_nanos(n: u64) -> (r: Instant)
        ensures
            r.nanos() == n,
    {
        Instant(n)
    }

    pub const fn as_nanos(self) -> (r: u64)
        ensures
            r == self.nanos(),
    {
        self.0
    }
}

} // verus!

fn nanos(d: Duration) -> Option<u64> {
    u64::try_from(d.as_nanos()).ok()
}

impl Instant {
    pub fn checked_duration_since(self, earlier: Instant) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_nanos)
    }

    /// Returns `Duration::ZERO` if `earlier` is later than `self`.
    pub fn saturating_duration_since(self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    /// Alias for [`Instant::saturating_duration_since`], matching `std::time::Instant`.
    pub fn duration_since(self, earlier: Instant) -> Duration {
        self.saturating_duration_since(earlier)
    }

    pub fn checked_add(self, d: Duration) -> Option<Instant> {
        self.0.checked_add(nanos(d)?).map(Instant)
    }

    pub fn checked_sub(self, d: Duration) -> Option<Instant> {
        self.0.checked_sub(nanos(d)?).map(Instant)
    }
}

/// The range `d ± d * per_mille / 1000` that jitter draws from (saturating).
pub const fn jitter_range(d: Duration, per_mille: u16) -> (Duration, Duration) {
    let n = d.as_nanos();
    let delta = n * per_mille as u128 / 1000;
    let lo = n.saturating_sub(delta);
    let hi = n.saturating_add(delta);
    (saturate(lo), saturate(hi))
}

const fn saturate(n: u128) -> Duration {
    if n > u64::MAX as u128 {
        Duration::from_nanos(u64::MAX)
    } else {
        Duration::from_nanos(n as u64)
    }
}

#[cfg(any(feature = "std", test))]
mod clock {
    use super::Instant;
    use std::time::Duration;

    /// Offset far from zero (~146 years) so subtracting reasonable durations never underflows.
    const ORIGIN: u64 = 1 << 62;

    /// Returns time since boot including system suspend (`CLOCK_BOOTTIME`).
    ///
    /// Including sleep ensures that after a device wakes up, session and path
    /// timers reflect the real time elapsed while peers kept ticking.
    fn since_boot() -> Duration {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` is a valid, writable `timespec`.
        #[allow(unsafe_code)] // std has no `CLOCK_BOOTTIME`
        let r = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
        assert_eq!(r, 0, "clock_gettime(CLOCK_BOOTTIME)");
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }

    impl Instant {
        pub fn now() -> Instant {
            Instant(ORIGIN) + since_boot()
        }

        pub fn elapsed(&self) -> Duration {
            Instant::now().saturating_duration_since(*self)
        }

        /// Converts to a `std::time::Instant` offset by the remaining duration
        /// from now, for sleep/timer waits (which do not advance during suspend).
        pub fn to_std(self) -> std::time::Instant {
            std::time::Instant::now() + self.saturating_duration_since(Instant::now())
        }
    }
}

impl Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, d: Duration) -> Instant {
        self.checked_add(d)
            .expect("overflow when adding duration to instant")
    }
}

impl AddAssign<Duration> for Instant {
    fn add_assign(&mut self, d: Duration) {
        *self = *self + d;
    }
}

impl Sub<Duration> for Instant {
    type Output = Instant;
    fn sub(self, d: Duration) -> Instant {
        self.checked_sub(d)
            .expect("overflow when subtracting duration from instant")
    }
}

impl SubAssign<Duration> for Instant {
    fn sub_assign(&mut self, d: Duration) {
        *self = *self - d;
    }
}

impl Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, earlier: Instant) -> Duration {
        self.saturating_duration_since(earlier)
    }
}

impl fmt::Debug for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{:09}s",
            self.0 / 1_000_000_000,
            self.0 % 1_000_000_000
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn arithmetic() {
        let t = Instant::from_nanos(5_000_000_000);
        let d = Duration::from_millis(1500);
        assert_eq!((t + d) - t, d);
        assert_eq!(t - (t + d), Duration::ZERO);
        assert_eq!((t - d).as_nanos(), 3_500_000_000);
        assert_eq!(t.checked_sub(Duration::from_secs(6)), None);
        assert_eq!(format!("{t:?}"), "5.000000000s");
    }

    #[test]
    fn jitter_ranges() {
        let s = Duration::from_secs(10);
        assert_eq!(
            jitter_range(s, 200),
            (Duration::from_secs(8), Duration::from_secs(12))
        );
        assert_eq!(jitter_range(s, 0), (s, s));
        assert_eq!(jitter_range(s, 2000).0, Duration::ZERO);
        assert_eq!(
            jitter_range(Duration::MAX, 1000).1,
            Duration::from_nanos(u64::MAX)
        );
    }

    #[test]
    fn the_system_clock() {
        let t = Instant::now();
        assert!(Instant::now() >= t);
        // A second before boot is still a valid instant.
        assert!(t - Duration::from_secs(1) < t);
        let wait = (t + Duration::from_secs(60)).to_std() - std::time::Instant::now();
        assert!(wait > Duration::from_secs(59) && wait <= Duration::from_secs(60));
        assert!(t.to_std() <= std::time::Instant::now());
    }
}
