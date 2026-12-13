//! Session ordinals: a sequential allocator whose values never repeat.
//!
//! Every session the node creates takes an ordinal from one [`Ordinals`]
//! (process-wide, behind a mutex in `clawbula-core`). A data-path verdict
//! names the session that opened a packet by its ordinal, and the commit
//! takes the packet only if that session still holds its index; the seam is
//! sound because an ordinal is never handed out twice, so it names exactly
//! one session and, through it, exactly one set of keys.
//!
//! Verus verifies for all allocator states that:
//! - [`Ordinals::take`] returns the allocator's next value and advances it
//!   by one (or refuses at `u64::MAX`, changing nothing);
//! - any run of takes from one allocator ([`taken`]) hands out strictly
//!   increasing ordinals ([`ordinals_never_repeat`]), so no two takes share
//!   one, and any record binding each taken ordinal to the keys of the
//!   session that took it binds every ordinal to one set of keys
//!   ([`keys_follow_ordinals`]).

use vstd::prelude::*;

verus! {

/// Hands out session ordinals, each greater than every one before.
#[derive(Debug)]
pub struct Ordinals {
    next: u64,
}

impl Ordinals {
    /// The ordinal the next [`Ordinals::take`] hands out.
    pub closed spec fn next_spec(self) -> u64 {
        self.next
    }

    /// A fresh allocator: ordinals start at 1 (0 names no session).
    pub const fn new() -> (r: Ordinals)
        ensures
            r.next_spec() == 1,
    {
        Ordinals { next: 1 }
    }

    /// The next ordinal, `None` once every `u64` is spent.
    pub fn take(&mut self) -> (r: Option<u64>)
        ensures
            match r {
                Some(o) => o == old(self).next_spec() && final(self).next_spec() == o + 1,
                None => final(self).next_spec() == old(self).next_spec() && old(self).next_spec()
                    == u64::MAX,
            },
    {
        if self.next == u64::MAX {
            return None;
        }
        let o = self.next;
        self.next = o + 1;
        Some(o)
    }
}

/// `seen` is strictly increasing, and every element is below `next`.
pub open spec fn increasing_below(seen: Seq<u64>, next: u64) -> bool {
    &&& forall|i: int, j: int| 0 <= i < j < seen.len() ==> seen[i] < seen[j]
    &&& forall|i: int| 0 <= i < seen.len() ==> seen[i] < next
}

/// `seen` is what a run of successful takes handed out, starting from an
/// allocator at `start` and ending at one at `next`: the values
/// `start, start + 1, ..., next - 1`.
pub open spec fn taken(seen: Seq<u64>, start: u64, next: u64) -> bool {
    &&& start <= next
    &&& seen.len() == next - start
    &&& forall|i: int| 0 <= i < seen.len() ==> seen[i] == start + i
}

/// One more take extends a run.
pub proof fn taken_step(seen: Seq<u64>, start: u64, a: Ordinals, b: Ordinals, o: u64)
    requires
        taken(seen, start, a.next_spec()),
        o == a.next_spec(),
        b.next_spec() == o + 1,
    ensures
        taken(seen.push(o), start, b.next_spec()),
{
}

/// Ordinals never repeat: a run of takes hands out strictly increasing
/// values, all below the allocator's next one.
pub proof fn ordinals_never_repeat(seen: Seq<u64>, start: u64, next: u64)
    requires
        taken(seen, start, next),
    ensures
        increasing_below(seen, next),
        forall|i: int, j: int| 0 <= i < seen.len() && 0 <= j < seen.len() && i != j ==> seen[i]
            != seen[j],
{
}

/// Keys are a function of the ordinal: if the `i`-th take was by a session
/// with keys `keys[i]`, two records with one ordinal have the same keys
/// (they are the same record).
pub proof fn keys_follow_ordinals<K>(seen: Seq<u64>, keys: Seq<K>, start: u64, next: u64)
    requires
        taken(seen, start, next),
        keys.len() == seen.len(),
    ensures
        forall|i: int, j: int|
            #![trigger keys[i], keys[j]]
            0 <= i < seen.len() && 0 <= j < seen.len() && seen[i] == seen[j] ==> keys[i]
                == keys[j],
{
    ordinals_never_repeat(seen, start, next);
}

} // verus!

impl Default for Ordinals {
    fn default() -> Ordinals {
        Ordinals::new()
    }
}
