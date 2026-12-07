//! Fixed-capacity sliding-window rate limiters for path moves and punch requests.

use core::time::Duration;

use vstd::prelude::*;

use crate::Instant;

use super::{MAX_MOVES, MAX_PUNCHES, MOVE_WINDOW, PUNCH_WINDOW};

/// Rate-limited event categories ([`MAX_MOVES`] per [`MOVE_WINDOW`],
/// [`MAX_PUNCHES`] per [`PUNCH_WINDOW`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit {
    Moves,
    Punches,
}

verus! {

/// Sliding-window timestamps for upward path moves and accepted punch requests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Limits {
    pub(super) moves: Recent<MAX_MOVES>,
    pub(super) punches: Recent<MAX_PUNCHES>,
}

/// Packed fixed-capacity buffer of up to `N` timestamps (oldest first, no heap allocation).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Recent<const N: usize>([Option<Instant>; N]);

impl Limits {
    /// No moves or punches yet (`Limits::default`, for verified callers).
    #[cfg(verus_keep_ghost)]
    pub(super) fn empty() -> Limits {
        Limits { moves: Recent([None; MAX_MOVES]), punches: Recent([None; MAX_PUNCHES]) }
    }
}

} // verus!

impl Limits {
    /// Returns true if `l` has not reached its rate limit at `now`.
    pub(super) fn room(&mut self, l: Limit, now: Instant) -> bool {
        match l {
            Limit::Moves => {
                self.moves.forget(now, MOVE_WINDOW);
                !self.moves.is_full()
            }
            Limit::Punches => {
                self.punches.forget(now, PUNCH_WINDOW);
                !self.punches.is_full()
            }
        }
    }

    /// Records one occurrence against rate limit `l` at `now`.
    pub(super) fn take(&mut self, l: Limit, now: Instant) {
        match l {
            Limit::Moves => self.moves.push(now),
            Limit::Punches => self.punches.push(now),
        }
    }

    /// Returns how many punch requests were accepted within [`super::PUNCH_WINDOW`] ending at `now`.
    pub fn punches_taken(&self, now: Instant) -> usize {
        self.punches
            .iter()
            .filter(|t| now < *t + super::PUNCH_WINDOW)
            .count()
    }
}

impl<const N: usize> Default for Recent<N> {
    fn default() -> Recent<N> {
        Recent([None; N])
    }
}

impl<const N: usize> Recent<N> {
    /// Drops entries older than or equal to `window` before `now`.
    pub(super) fn forget(&mut self, now: Instant, window: Duration) {
        let mut n = 0;
        for i in 0..N {
            if let Some(t) = self.0[i].take()
                && now < t + window
            {
                self.0[n] = Some(t);
                n += 1;
            }
        }
    }

    pub(super) fn is_full(&self) -> bool {
        self.0[N - 1].is_some()
    }

    pub(super) fn push(&mut self, t: Instant) {
        debug_assert!(!self.is_full(), "no room for another time");
        if let Some(slot) = self.0.iter_mut().find(|s| s.is_none()) {
            *slot = Some(t);
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = Instant> + '_ {
        self.0.iter().map_while(|t| *t)
    }
}
