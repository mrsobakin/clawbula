//! Integer token bucket in nano-tokens (exact refills, no overflow or panic).
//!
//! Verus verifies for all rates, bursts, states, and timestamps that:
//! - refills stay within `burst`, never move the clock backward, and add
//!   nothing for non-advancing timestamps;
//! - [`Bucket::take`] succeeds iff at least one whole token is available;
//! - any sequence of refills and takes ([`run`]) within `dt` nanoseconds of
//!   the bucket's clock grants at most `burst + per_sec * dt` tokens
//!   ([`granted_within_window`]).
//!
//! Time is in nanoseconds; the `Instant` wrappers below `verus!` only convert.

use crate::Instant;
use vstd::prelude::*;

verus! {

/// Credit of one token, in nano-tokens: a bucket refilling at `per_sec`
/// tokens/sec gains exactly `per_sec` nano-tokens per nanosecond.
pub const TOKEN: u64 = 1_000_000_000;

pub open spec fn sat(x: int) -> u64 {
    if x > u64::MAX { u64::MAX } else { x as u64 }
}

/// Rate limit of `per_sec` tokens/sec with maximum `burst` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rate {
    pub per_sec: u64,
    pub burst: u64,
}

proof fn lemma_mul_fits(a: u64, b: u64)
    ensures
        0 <= a as int * b as int <= u128::MAX,
{
    assert(0 <= a as int * b as int <= 0xffff_ffff_ffff_ffff * 0xffff_ffff_ffff_ffff)
        by (nonlinear_arith)
        requires
            0 <= a <= 0xffff_ffff_ffff_ffff,
            0 <= b <= 0xffff_ffff_ffff_ffff,
    ;
}

impl Rate {
    pub const fn new(per_sec: u64, burst: u64) -> (r: Rate)
        ensures
            r == (Rate { per_sec, burst }),
    {
        Rate { per_sec, burst }
    }

    /// The most credit a bucket holds: `burst` tokens (saturating).
    pub open spec fn cap_spec(self) -> u64 {
        sat(self.burst * TOKEN)
    }

    /// Credit refilled over `dt` nanoseconds (saturating).
    pub open spec fn refilled_spec(self, dt: u64) -> u64 {
        sat(self.per_sec * dt)
    }

    pub fn cap(self) -> (r: u64)
        ensures
            r == self.cap_spec(),
    {
        proof {
            lemma_mul_fits(self.burst, TOKEN);
        }
        let c = self.burst as u128 * TOKEN as u128;
        if c > u64::MAX as u128 {
            u64::MAX
        } else {
            c as u64
        }
    }

    pub fn refilled(self, dt: u64) -> (r: u64)
        ensures
            r == self.refilled_spec(dt),
    {
        proof {
            lemma_mul_fits(self.per_sec, dt);
        }
        let c = self.per_sec as u128 * dt as u128;
        if c > u64::MAX as u128 {
            u64::MAX
        } else {
            c as u64
        }
    }
}

/// Token bucket: `credit` nano-tokens as of `at` (nanoseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket {
    pub credit: u64,
    pub at: u64,
}

/// Credit at `now`: refilled for the time since `at` (none for an earlier
/// `now`), capped at the burst.
pub open spec fn credit_at_spec(b: Bucket, now: u64, r: Rate) -> u64 {
    let dt = if now > b.at { (now - b.at) as u64 } else { 0 };
    let c = sat(b.credit + r.refilled_spec(dt));
    if c < r.cap_spec() { c } else { r.cap_spec() }
}

pub open spec fn refill_spec(b: Bucket, now: u64, r: Rate) -> Bucket {
    Bucket { credit: credit_at_spec(b, now, r), at: if now > b.at { now } else { b.at } }
}

/// Takes one token if a whole one is there: the new bucket and whether it did.
pub open spec fn take_spec(b: Bucket) -> (Bucket, bool) {
    if b.credit >= TOKEN {
        (Bucket { credit: (b.credit - TOKEN) as u64, ..b }, true)
    } else {
        (b, false)
    }
}

impl Bucket {
    pub fn full_at(r: Rate, now: u64) -> (b: Bucket)
        ensures
            b == (Bucket { credit: r.cap_spec(), at: now }),
    {
        Bucket { credit: r.cap(), at: now }
    }

    /// Credit at `now` (an earlier `now` adds nothing).
    pub fn credit_at_nanos(&self, now: u64, r: Rate) -> (c: u64)
        ensures
            c == credit_at_spec(*self, now, r),
            c <= r.cap_spec(),
    {
        let dt = now.saturating_sub(self.at);
        let c = self.credit.saturating_add(r.refilled(dt));
        let cap = r.cap();
        if c < cap {
            c
        } else {
            cap
        }
    }

    pub fn refill_nanos(&mut self, now: u64, r: Rate)
        ensures
            *final(self) == refill_spec(*old(self), now, r),
            final(self).credit <= r.cap_spec(),
            final(self).at == if now > old(self).at { now } else { old(self).at },
            now <= old(self).at && old(self).credit <= r.cap_spec() ==> final(self).credit == old(
                self,
            ).credit,
            old(self).credit <= r.cap_spec() ==> old(self).credit <= final(self).credit,
    {
        self.credit = self.credit_at_nanos(now, r);
        if now > self.at {
            self.at = now;
        }
    }

    pub fn under_half(&self, r: Rate) -> (h: bool)
        ensures
            h == (self.credit < r.cap_spec() / 2),
    {
        self.credit < r.cap() / 2
    }

    pub fn take(&mut self) -> (ok: bool)
        ensures
            (*final(self), ok) == take_spec(*old(self)),
            ok == (old(self).credit >= TOKEN),
            final(self).at == old(self).at,
    {
        if self.credit >= TOKEN {
            self.credit -= TOKEN;
            true
        } else {
            false
        }
    }

    pub fn check_nanos(&mut self, now: u64, r: Rate) -> (ok: bool)
        ensures
            (*final(self), ok) == take_spec(refill_spec(*old(self), now, r)),
    {
        self.refill_nanos(now, r);
        self.take()
    }
}

pub enum Op {
    Refill(u64),
    Take,
}

/// Bucket state and total tokens granted after executing `ops`.
pub open spec fn run(b: Bucket, r: Rate, ops: Seq<Op>) -> (Bucket, nat)
    decreases ops.len(),
{
    if ops.len() == 0 {
        (b, 0)
    } else {
        let (b1, n) = run(b, r, ops.drop_last());
        match ops.last() {
            Op::Refill(t) => (refill_spec(b1, t, r), n),
            Op::Take => {
                let (b2, ok) = take_spec(b1);
                (b2, if ok { n + 1 } else { n })
            },
        }
    }
}

/// One refill adds at most `per_sec` nano-tokens per nanosecond the clock
/// moves.
proof fn lemma_refill_gain(b: Bucket, now: u64, r: Rate)
    ensures
        refill_spec(b, now, r).credit <= b.credit + r.per_sec * (refill_spec(b, now, r).at - b.at),
{
}

/// The inductive invariant: every token granted and the credit left came
/// from the starting credit or from refills at `per_sec` over the time the
/// clock moved; the clock never moves back, and the credit stays within the
/// burst.
pub proof fn granted_bound(b: Bucket, r: Rate, ops: Seq<Op>)
    ensures
        run(b, r, ops).0.at >= b.at,
        run(b, r, ops).1 * TOKEN + run(b, r, ops).0.credit <= b.credit + r.per_sec * (run(
            b,
            r,
            ops,
        ).0.at - b.at),
        b.credit <= r.cap_spec() ==> run(b, r, ops).0.credit <= r.cap_spec(),
    decreases ops.len(),
{
    if ops.len() > 0 {
        let rest = ops.drop_last();
        granted_bound(b, r, rest);
        let (b1, n) = run(b, r, rest);
        match ops.last() {
            Op::Refill(t) => {
                lemma_refill_gain(b1, t, r);
                let b2 = refill_spec(b1, t, r);
                vstd::arithmetic::mul::lemma_mul_is_distributive_add(
                    r.per_sec as int,
                    b1.at - b.at,
                    b2.at - b1.at,
                );
            },
            Op::Take => {},
        }
    }
}

/// The clock ends at most at the latest of its start and the refill times.
pub proof fn clock_bound(b: Bucket, r: Rate, ops: Seq<Op>, end: u64)
    requires
        b.at <= end,
        forall|i: int| 0 <= i < ops.len() ==> (#[trigger] ops[i] matches Op::Refill(t) ==> t <= end),
    ensures
        run(b, r, ops).0.at <= end,
    decreases ops.len(),
{
    if ops.len() > 0 {
        let rest = ops.drop_last();
        clock_bound(b, r, rest, end);
    }
}

/// Over any window of `dt` nanoseconds from the bucket's clock, a bucket
/// within its burst grants at most `burst + per_sec * dt` tokens (in
/// nano-tokens: `burst * TOKEN + per_sec * dt`).
pub proof fn granted_within_window(b: Bucket, r: Rate, ops: Seq<Op>, dt: nat)
    requires
        b.credit <= r.cap_spec(),
        b.at + dt <= u64::MAX,
        forall|i: int|
            0 <= i < ops.len() ==> (#[trigger] ops[i] matches Op::Refill(t) ==> t <= b.at + dt),
    ensures
        run(b, r, ops).1 * TOKEN <= r.burst * TOKEN + r.per_sec * dt,
{
    granted_bound(b, r, ops);
    clock_bound(b, r, ops, (b.at + dt) as u64);
    let f = run(b, r, ops).0;
    vstd::arithmetic::mul::lemma_mul_inequality((f.at - b.at) as int, dt as int, r.per_sec as int);
    assert(r.per_sec * (f.at - b.at) <= r.per_sec * dt) by {
        vstd::arithmetic::mul::lemma_mul_is_commutative(r.per_sec as int, (f.at - b.at) as int);
        vstd::arithmetic::mul::lemma_mul_is_commutative(r.per_sec as int, dt as int);
    }
}

/// Non-vacuity: a full two-token bucket grants two tokens, refuses a third,
/// and grants one more a second later at one token/sec.
proof fn window_witness() {
    let r = Rate { per_sec: 1, burst: 2 };
    let b = Bucket { credit: 2_000_000_000, at: 0 };
    let s1 = seq![Op::Take];
    let s2 = s1.push(Op::Take);
    let s3 = s2.push(Op::Take);
    let s4 = s3.push(Op::Refill(1_000_000_000));
    let s5 = s4.push(Op::Take);
    reveal_with_fuel(run, 2);
    assert(s1.drop_last() =~= Seq::<Op>::empty());
    assert(s2.drop_last() =~= s1);
    assert(s3.drop_last() =~= s2);
    assert(s4.drop_last() =~= s3);
    assert(s5.drop_last() =~= s4);
    assert(run(b, r, s1).1 == 1);
    assert(run(b, r, s2).1 == 2);
    assert(run(b, r, s3).1 == 2);
    assert(run(b, r, s4).0.credit == 1_000_000_000);
    assert(run(b, r, s5).1 == 3);
}

} // verus!

impl Bucket {
    pub fn full(r: Rate, now: Instant) -> Bucket {
        Bucket::full_at(r, now.as_nanos())
    }

    /// Credit at `now` (an earlier `now` adds nothing).
    pub fn credit_at(&self, now: Instant, r: Rate) -> u64 {
        self.credit_at_nanos(now.as_nanos(), r)
    }

    pub fn refill(&mut self, now: Instant, r: Rate) {
        self.refill_nanos(now.as_nanos(), r)
    }

    pub fn check(&mut self, now: Instant, r: Rate) -> bool {
        self.check_nanos(now.as_nanos(), r)
    }
}
