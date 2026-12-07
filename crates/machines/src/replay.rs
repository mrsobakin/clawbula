//! Anti-replay window math shared with `clawbula-core`'s lock-free
//! `ReplayWindow`, plus a sequential model of its slot transition.
//!
//! Slot [`slot_index`]`(c)` stores [`slot_mark`]`(c)` (`1 + c / REPLAY_WINDOW`,
//! 0 if unused) of the highest counter accepted into it; `top` tracks the low
//! 32 bits of the highest accepted counter for [`too_old`] and [`raises`].
//!
//! Verus verifies that distinct counters below [`LIMIT`] sharing a slot are at
//! least [`REPLAY_WINDOW`] apart with identically ordered non-zero `u32` marks
//! ([`same_slot`]), and that [`ReplayModel::take`] accepts each counter at most
//! once and rejects all counters `>= LIMIT` ([`at_most_once`]).

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Sliding replay window size (WireGuard default).
pub const REPLAY_WINDOW: u64 = 8192;

/// First counter refused because its slot mark would overflow `u32` (~2^45).
pub const LIMIT: u64 = u32::MAX as u64 * REPLAY_WINDOW;

pub open spec fn slot_spec(c: u64) -> int {
    c as int % REPLAY_WINDOW as int
}

pub open spec fn mark_spec(c: u64) -> int {
    1 + c as int / REPLAY_WINDOW as int
}

pub fn slot_index(c: u64) -> (i: usize)
    ensures
        i == slot_spec(c),
        i < REPLAY_WINDOW,
{
    (c % REPLAY_WINDOW) as usize
}

/// Non-zero mark stored in `c`'s slot (`0` means unused).
pub fn slot_mark(c: u64) -> (m: u32)
    requires
        c < LIMIT,
    ensures
        m == mark_spec(c),
        m >= 1,
{
    1 + (c / REPLAY_WINDOW) as u32
}

/// How far `c` trails `top` in the low 32 bits, modulo `2^32`.
pub open spec fn lag(top: u32, c: u64) -> int {
    (top as int - (c as u32) as int) % 0x1_0000_0000
}

/// `c` trails `top` by at least a window (as a signed 32-bit difference).
pub open spec fn too_old_spec(top: u32, c: u64) -> bool {
    REPLAY_WINDOW <= lag(top, c) < 0x8000_0000
}

/// `c` is ahead of `top` (as a signed 32-bit difference).
pub open spec fn raises_spec(top: u32, c: u64) -> bool {
    let ahead = ((c as u32) as int - top as int) % 0x1_0000_0000;
    0 < ahead < 0x8000_0000
}

/// Returns true if `c` trails `top` by at least `REPLAY_WINDOW`.
pub fn too_old(top: u32, c: u64) -> (r: bool)
    ensures
        r == too_old_spec(top, c),
{
    let w = top.wrapping_sub(c as u32);
    assert((w as i32 >= 8192i32) == (8192u32 <= w && w < 0x8000_0000u32)) by (bit_vector);
    w as i32 >= REPLAY_WINDOW as i32
}

/// Returns true if accepting `c` raises `top` to its low 32 bits.
pub fn raises(top: u32, c: u64) -> (r: bool)
    ensures
        r == raises_spec(top, c),
{
    let w = (c as u32).wrapping_sub(top);
    assert((w as i32 > 0i32) == (0u32 < w && w < 0x8000_0000u32)) by (bit_vector);
    w as i32 > 0
}

/// Counters sharing a slot: distinct ones are at least a window apart, and
/// below [`LIMIT`] their marks are non-zero `u32`s ordered as the counters.
pub proof fn same_slot(c1: u64, c2: u64)
    requires
        slot_spec(c1) == slot_spec(c2),
        c1 < LIMIT,
        c2 < LIMIT,
    ensures
        c1 != c2 ==> c1 + REPLAY_WINDOW <= c2 || c2 + REPLAY_WINDOW <= c1,
        (mark_spec(c1) < mark_spec(c2)) == (c1 < c2),
        (mark_spec(c1) == mark_spec(c2)) == (c1 == c2),
        1 <= mark_spec(c1) <= u32::MAX,
{
}

/// One `take(c)` on a window with `slots` and `top`: the new slots, the new
/// `top`, and the result (`None`: refused; `Some(raised)`: accepted). The
/// slot moves by `fetch_max` to the larger of its mark and `c`'s; `c` is
/// accepted iff its mark was larger.
pub open spec fn step(slots: Seq<u32>, top: u32, c: u64) -> (Seq<u32>, u32, Option<bool>) {
    if c >= LIMIT || too_old_spec(top, c) {
        (slots, top, None)
    } else {
        let i = slot_spec(c);
        let m = mark_spec(c) as u32;
        let old = slots[i];
        let slots2 = slots.update(i, if old > m { old } else { m });
        if old >= m {
            (slots2, top, None)
        } else if raises_spec(top, c) {
            (slots2, c as u32, Some(true))
        } else {
            (slots2, top, Some(false))
        }
    }
}

/// The window after taking `cs` in order, and the counters it accepted.
pub open spec fn run(slots: Seq<u32>, top: u32, cs: Seq<u64>) -> (Seq<u32>, u32, Seq<u64>)
    decreases cs.len(),
{
    if cs.len() == 0 {
        (slots, top, Seq::empty())
    } else {
        let (s1, t1, acc) = run(slots, top, cs.drop_last());
        let (s2, t2, r) = step(s1, t1, cs.last());
        (s2, t2, if r is Some { acc.push(cs.last()) } else { acc })
    }
}

/// The inductive invariant: every accepted counter is below [`LIMIT`], its
/// slot holds at least its mark (slots only grow), and none repeats.
proof fn run_invariant(slots: Seq<u32>, top: u32, cs: Seq<u64>)
    requires
        slots.len() == REPLAY_WINDOW,
    ensures
        run(slots, top, cs).0.len() == REPLAY_WINDOW,
        forall|j: int|
            0 <= j < run(slots, top, cs).2.len() ==> {
                let k = #[trigger] run(slots, top, cs).2[j];
                &&& k < LIMIT
                &&& run(slots, top, cs).0[slot_spec(k)] >= mark_spec(k)
            },
        run(slots, top, cs).2.no_duplicates(),
    decreases cs.len(),
{
    if cs.len() > 0 {
        let rest = cs.drop_last();
        run_invariant(slots, top, rest);
        let (s1, t1, acc) = run(slots, top, rest);
        let c = cs.last();
        let (s2, t2, r) = step(s1, t1, c);
        let acc2 = run(slots, top, cs).2;
        if r is Some {
            let i = slot_spec(c);
            // `c`'s slot held less than its mark, so it was never accepted.
            assert forall|j: int| 0 <= j < acc.len() implies acc[j] != c by {
                let k = acc[j];
            }
        }
    }
}

/// Over any sequence of counters, from any window state, each counter is
/// accepted at most once and no counter at or above [`LIMIT`] is.
pub proof fn at_most_once(slots: Seq<u32>, top: u32, cs: Seq<u64>)
    requires
        slots.len() == REPLAY_WINDOW,
    ensures
        run(slots, top, cs).2.no_duplicates(),
        forall|j: int| 0 <= j < run(slots, top, cs).2.len() ==> #[trigger] run(slots, top, cs).2[j] < LIMIT,
{
    run_invariant(slots, top, cs);
}

/// Non-vacuity: a fresh window accepts counter 5 once and refuses it after.
proof fn witness() {
    let zero = Seq::new(REPLAY_WINDOW as nat, |i: int| 0u32);
    let cs1 = seq![5u64];
    let cs2 = cs1.push(5u64);
    reveal_with_fuel(run, 2);
    assert(cs1.drop_last() =~= Seq::<u64>::empty());
    assert(cs2.drop_last() =~= cs1);
    assert(!too_old_spec(0, 5));
    assert(run(zero, 0, cs1).2 =~= seq![5u64]);
    assert(run(zero, 0, cs1).0[5] == 1);
    assert(run(zero, 0, cs2).2 =~= seq![5u64]);
}

/// The window, sequentially: [`step`] in executable form, shared with
/// `clawbula-core`'s tests as the reference for its lock-free window.
pub struct ReplayModel {
    slots: Vec<u32>,
    top: u32,
}

impl ReplayModel {
    pub closed spec fn slots(&self) -> Seq<u32> {
        self.slots@
    }

    pub closed spec fn top(&self) -> u32 {
        self.top
    }

    pub fn new() -> (m: ReplayModel)
        ensures
            m.slots() == Seq::new(REPLAY_WINDOW as nat, |i: int| 0u32),
            m.top() == 0,
    {
        let mut slots = Vec::new();
        while slots.len() < REPLAY_WINDOW as usize
            invariant
                slots@.len() <= REPLAY_WINDOW,
                forall|i: int| 0 <= i < slots@.len() ==> slots@[i] == 0,
            decreases REPLAY_WINDOW - slots@.len(),
        {
            slots.push(0);
        }
        ReplayModel { slots, top: 0 }
    }

    pub fn take(&mut self, c: u64) -> (r: Option<bool>)
        requires
            old(self).slots().len() == REPLAY_WINDOW,
        ensures
            (final(self).slots(), final(self).top(), r) == step(old(self).slots(), old(self).top(), c),
            final(self).slots().len() == REPLAY_WINDOW,
    {
        if c >= LIMIT || too_old(self.top, c) {
            return None;
        }
        let i = slot_index(c);
        let m = slot_mark(c);
        let old = self.slots[i];
        self.slots.set(i, if old > m { old } else { m });
        if old >= m {
            return None;
        }
        let raised = raises(self.top, c);
        if raised {
            self.top = c as u32;
        }
        Some(raised)
    }
}

} // verus!

impl Default for ReplayModel {
    fn default() -> Self {
        ReplayModel::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_takes_once() {
        let mut m = ReplayModel::new();
        assert_eq!(m.take(5), Some(true));
        assert_eq!(m.take(5), None);
        assert_eq!(m.take(3), Some(false));
        assert_eq!(m.take(5 + REPLAY_WINDOW), Some(true));
        assert_eq!(m.take(5), None, "a window behind");
        assert_eq!(m.take(LIMIT), None);
        assert!(too_old(REPLAY_WINDOW as u32, 0) && !too_old(REPLAY_WINDOW as u32 - 1, 0));
        assert!(raises(u32::MAX, 1u64 << 32) && !raises(0, 0));
    }
}
