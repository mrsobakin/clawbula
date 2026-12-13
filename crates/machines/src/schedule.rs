//! Verified timer-hold budget and sliding-window relay-connect slot scheduler.
//!
//! `clawbula-core` delegates per-hold budget accounting (`Budget`) and
//! relay-connect rate-limit deadline calculation (`RelaySlots`) to these
//! exec types directly, so Verus proves on the shipped code that:
//! - one timer hold never exceeds its configured peer budget (`Budget`);
//! - at most `limit` relay connects are started per window (`RelaySlots`);
//! - when all relay slots are active and no immediate work is queued, the
//!   reported wake deadline is strictly in the future (`t > now`), preventing
//!   timer busy-loops.

use alloc::vec::Vec;
use vstd::prelude::*;

use crate::Instant;

verus! {

/// Shared work budget for a single timer lock hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    remaining: usize,
}

impl Budget {
    pub closed spec fn rem_spec(self) -> nat {
        self.remaining as nat
    }

    pub const fn new(limit: usize) -> (r: Budget)
        ensures
            r.rem_spec() == limit as nat,
    {
        Budget { remaining: limit }
    }

    pub const fn remaining(&self) -> (r: usize)
        ensures
            r as nat == self.rem_spec(),
    {
        self.remaining
    }

    pub const fn exhausted(&self) -> (r: bool)
        ensures
            r == (self.rem_spec() == 0),
    {
        self.remaining == 0
    }

    /// Consumes up to `want` units from this hold's budget and returns how
    /// many were granted.
    pub fn take(&mut self, want: usize) -> (taken: usize)
        ensures
            taken as nat <= old(self).rem_spec(),
            taken <= want,
            taken as nat == if want < old(self).rem_spec() {
                want as nat
            } else {
                old(self).rem_spec()
            },
            final(self).rem_spec() == old(self).rem_spec() - taken as nat,
    {
        let taken = if want < self.remaining {
            want
        } else {
            self.remaining
        };
        self.remaining -= taken;
        taken
    }
}

/// Sliding-window slot tracker for rate-limited relay handshakes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySlots {
    limit: usize,
    expiries: Vec<Instant>,
}

impl RelaySlots {
    pub closed spec fn limit_spec(self) -> nat {
        self.limit as nat
    }

    pub closed spec fn expiries_spec(self) -> Seq<Instant> {
        self.expiries@
    }

    pub open spec fn wf(self) -> bool {
        self.expiries_spec().len() <= self.limit_spec()
    }

    pub open spec fn all_active_at(self, now: Instant) -> bool {
        forall|i: int|
            0 <= i < self.expiries_spec().len() ==> now.nanos()
                < #[trigger] self.expiries_spec()[i].nanos()
    }

    pub fn new(limit: usize) -> (r: RelaySlots)
        ensures
            r.wf(),
            r.limit_spec() == limit as nat,
            r.expiries_spec().len() == 0,
    {
        RelaySlots {
            limit,
            expiries: Vec::new(),
        }
    }

    /// Drops every slot whose expiry is at or before `now`.
    pub fn prune(&mut self, now: Instant)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).limit_spec() == old(self).limit_spec(),
            final(self).expiries_spec().len() <= old(self).expiries_spec().len(),
            old(self).all_active_at(now) ==> final(self).expiries_spec()
                == old(self).expiries_spec(),
            final(self).all_active_at(now),
    {
        let mut kept: Vec<Instant> = Vec::new();
        let mut i: usize = 0;
        while i < self.expiries.len()
            invariant
                0 <= i <= self.expiries@.len(),
                self.expiries@ == old(self).expiries@,
                self.expiries@.len() <= self.limit,
                kept@.len() <= i,
                forall|j: int| 0 <= j < kept@.len() ==> now.nanos() < #[trigger] kept@[j].nanos(),
                old(self).all_active_at(now) ==> kept@ == self.expiries@.take(i as int),
            decreases self.expiries@.len() - i,
        {
            let until = self.expiries[i];
            if now.as_nanos() < until.as_nanos() {
                kept.push(until);
            }
            proof {
                if old(self).all_active_at(now) {
                    assert(now.nanos() < old(self).expiries_spec()[i as int].nanos());
                    assert(kept@ =~= self.expiries@.take((i + 1) as int));
                }
            }
            i += 1;
        }
        assert(old(self).all_active_at(now) ==> self.expiries@.take(self.expiries@.len() as int)
            == self.expiries@);
        self.expiries = kept;
    }

    /// Attempts to claim one slot expiring at `now + window`.
    /// Returns `true` if a slot was claimed, `false` if all `limit` slots are
    /// still active at `now`.
    pub fn take(&mut self, now: Instant, window: u64) -> (granted: bool)
        requires
            old(self).wf(),
            window > 0,
            now.nanos() <= u64::MAX - window,
        ensures
            final(self).wf(),
            final(self).limit_spec() == old(self).limit_spec(),
            final(self).all_active_at(now),
            granted ==> final(self).expiries_spec().len() <= final(self).limit_spec(),
            !granted ==> final(self).expiries_spec().len() == final(self).limit_spec(),
            old(self).all_active_at(now) ==> (granted == (old(self).expiries_spec().len()
                < old(self).limit_spec())),
            old(self).all_active_at(now) && granted ==> final(self).expiries_spec().len()
                == old(self).expiries_spec().len() + 1,
    {
        self.prune(now);
        if self.expiries.len() >= self.limit {
            return false;
        }
        self.expiries.push(Instant::from_nanos(now.as_nanos() + window));
        true
    }

    /// Earliest instant at which deferred work can run:
    /// - `Some(now)` if any immediate work is queued, or if relay connects are
    ///   queued and a slot is free;
    /// - `None` if no work is queued (or `limit == 0` with only relays queued);
    /// - the earliest slot expiry when all `limit` slots are occupied.
    pub fn next_eligible(
        &self,
        now: Instant,
        has_immediate: bool,
        has_relays: bool,
    ) -> (r: Option<Instant>)
        requires
            self.wf(),
        ensures
            has_immediate ==> r == Some(now),
            !has_immediate && !has_relays ==> r is None,
            !has_immediate && has_relays && self.expiries_spec().len() < self.limit_spec() ==> r
                == Some(now),
            !has_immediate && has_relays && self.expiries_spec().len() == self.limit_spec()
                && self.limit_spec() == 0 ==> r is None,
            !has_immediate && has_relays && self.expiries_spec().len() == self.limit_spec()
                && self.limit_spec() > 0 ==> {
                &&& r is Some
                &&& exists|i: int|
                    0 <= i < self.expiries_spec().len() && #[trigger] self.expiries_spec()[i]
                        == r.unwrap()
                &&& forall|i: int|
                    0 <= i < self.expiries_spec().len() ==> r.unwrap().nanos()
                        <= #[trigger] self.expiries_spec()[i].nanos()
                &&& (self.all_active_at(now) ==> now.nanos() < r.unwrap().nanos())
            },
    {
        if has_immediate {
            return Some(now);
        }
        if !has_relays {
            return None;
        }
        if self.expiries.len() < self.limit {
            return Some(now);
        }
        if self.expiries.is_empty() {
            return None;
        }
        let mut best = self.expiries[0];
        let ghost mut best_idx: int = 0;
        let mut i: usize = 1;
        while i < self.expiries.len()
            invariant
                1 <= i <= self.expiries@.len(),
                0 <= best_idx < i,
                self.expiries@[best_idx] == best,
                forall|j: int| 0 <= j < i ==> best.nanos() <= #[trigger] self.expiries@[j].nanos(),
            decreases self.expiries@.len() - i,
        {
            let cur = self.expiries[i];
            if cur.as_nanos() < best.as_nanos() {
                best = cur;
                proof {
                    best_idx = i as int;
                }
            }
            i += 1;
        }
        Some(best)
    }
}

/// Across any sequence of `Budget::take` steps starting from `limit`, the sum
/// of granted work never exceeds `limit`.
pub proof fn lemma_budget_sum(limit: nat, grants: Seq<nat>, rems: Seq<nat>)
    requires
        rems.len() == grants.len() + 1,
        rems[0] == limit,
        forall|i: int|
            0 <= i < grants.len() ==> #[trigger] grants[i] <= rems[i] && rems[i + 1] == rems[i]
                - grants[i],
    ensures
        rems[grants.len() as int] <= limit,
        rems[grants.len() as int] + grants.fold_left(0nat, |acc: nat, x: nat| acc + x) == limit,
    decreases grants.len(),
{
    if grants.len() == 0 {
    } else {
        let k = grants.len() - 1;
        let pg = grants.take(k);
        let pr = rems.take(k + 1);
        assert forall|i: int| 0 <= i < pg.len() implies #[trigger] pg[i] <= pr[i] && pr[i + 1]
            == pr[i] - pg[i] by {
            assert(pg[i] == grants[i]);
            assert(pr[i] == rems[i]);
            assert(pr[i + 1] == rems[i + 1]);
        }
        lemma_budget_sum(limit, pg, pr);
        assert(grants.drop_last() == pg);
        assert(pr[k] == rems[k]);
        assert(grants[k] <= rems[k]);
    }
}

} // verus!
