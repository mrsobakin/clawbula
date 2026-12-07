//! A table keyed by [`Addr`]: a vector sorted by address rank with one entry
//! per address, proved to refine a finite `Map<Addr, V>` for any number of
//! addresses.

// Verus verifies index loops over `Vec`s, not iterators over slices.
#![allow(clippy::needless_range_loop, clippy::ptr_arg)]

use alloc::vec::Vec;
use core::cmp::Ordering;

use vstd::prelude::*;

use super::addr::{Addr, order, same};
#[cfg(verus_keep_ghost)]
use super::addr::{rank, rank_injective};

verus! {

/// Entries sorted by strictly increasing address rank.
pub(crate) open spec fn wf_seq<V>(s: Seq<(Addr, V)>) -> bool {
    forall|i: int, j: int| #![auto] 0 <= i < j < s.len() ==> rank(s[i].0) < rank(s[j].0)
}

pub(crate) open spec fn has<V>(s: Seq<(Addr, V)>, a: Addr) -> bool {
    exists|i: int| #![auto] 0 <= i < s.len() && s[i].0 == a
}

pub(crate) open spec fn keys<V>(s: Seq<(Addr, V)>) -> Seq<Addr> {
    s.map_values(|e: (Addr, V)| e.0)
}

/// The abstraction function: the map the sorted entries represent.
pub(crate) open spec fn to_map<V>(s: Seq<(Addr, V)>) -> Map<Addr, V> {
    Map::new(
        keys(s).to_set(),
        |a: Addr| s[choose|i: int| #![auto] 0 <= i < s.len() && s[i].0 == a].1,
    )
}

pub(crate) proof fn lemma_dom<V>(s: Seq<(Addr, V)>, a: Addr)
    ensures
        to_map(s).contains_key(a) <==> has(s, a),
{
    if has(s, a) {
        let i = choose|i: int| #![auto] 0 <= i < s.len() && s[i].0 == a;
        assert(keys(s)[i] == a);
    }
    if keys(s).to_set().contains(a) {
        let i = choose|i: int| 0 <= i < keys(s).len() && keys(s)[i] == a;
    }
}

pub(crate) proof fn lemma_at<V>(s: Seq<(Addr, V)>, i: int)
    requires
        wf_seq(s),
        0 <= i < s.len(),
    ensures
        to_map(s).contains_key(s[i].0),
        to_map(s)[s[i].0] == s[i].1,
{
    lemma_dom(s, s[i].0);
    let j = choose|j: int| #![auto] 0 <= j < s.len() && s[j].0 == s[i].0;
}

/// Extensionality: well-formed entries that agree with `m` and cover it
/// represent `m`.
pub(crate) proof fn lemma_ext<V>(s: Seq<(Addr, V)>, m: Map<Addr, V>)
    requires
        wf_seq(s),
        forall|i: int|
            0 <= i < s.len() ==> m.contains_key(#[trigger] s[i].0) && m[s[i].0] == s[i].1,
        forall|a: Addr| #![auto] m.contains_key(a) ==> has(s, a),
    ensures
        to_map(s) == m,
{
    assert forall|a: Addr| #![auto] to_map(s).contains_key(a) <==> m.contains_key(a) by {
        lemma_dom(s, a);
    }
    assert forall|a: Addr| #[trigger] m.contains_key(a) implies to_map(s)[a] == m[a] by {
        let i = choose|i: int| #![auto] 0 <= i < s.len() && s[i].0 == a;
        lemma_at(s, i);
    }
}

/// The map has as many entries as the vector, so it is finite.
pub(crate) proof fn lemma_len<V>(s: Seq<(Addr, V)>)
    requires
        wf_seq(s),
    ensures
        to_map(s).len() == s.len(),
{
    keys(s).unique_seq_to_set();
}

pub(crate) proof fn lemma_absent<V>(s: Seq<(Addr, V)>, a: Addr)
    requires
        forall|i: int| 0 <= i < s.len() ==> rank((#[trigger] s[i]).0) != rank(a),
    ensures
        !to_map(s).contains_key(a),
{
    lemma_dom(s, a);
}

/// Overwriting one entry's value keeps the keys and updates the map pointwise.
pub(crate) proof fn lemma_set<V>(s: Seq<(Addr, V)>, i: int, p: V)
    requires
        wf_seq(s),
        0 <= i < s.len(),
    ensures
        wf_seq(s.update(i, (s[i].0, p))),
        to_map(s.update(i, (s[i].0, p))) == to_map(s).insert(s[i].0, p),
{
    let t = s.update(i, (s[i].0, p));
    let m = to_map(s).insert(s[i].0, p);
    assert forall|j: int| 0 <= j < t.len() implies m.contains_key(#[trigger] t[j].0) && m[t[j].0]
        == t[j].1 by {
        lemma_at(s, j);
    }
    assert forall|a: Addr| #![auto] m.contains_key(a) implies has(t, a) by {
        lemma_dom(s, a);
        if a != s[i].0 {
            let j = choose|j: int| #![auto] 0 <= j < s.len() && s[j].0 == a;
            assert(t[j].0 == a);
        } else {
            assert(t[i].0 == a);
        }
    }
    lemma_ext(t, m);
}

/// Inserting a new key at its sorted position inserts it into the map.
pub(crate) proof fn lemma_insert<V>(s: Seq<(Addr, V)>, i: int, a: Addr, p: V)
    requires
        wf_seq(s),
        0 <= i <= s.len(),
        forall|j: int| 0 <= j < i ==> rank((#[trigger] s[j]).0) < rank(a),
        forall|j: int| i <= j < s.len() ==> rank((#[trigger] s[j]).0) > rank(a),
    ensures
        wf_seq(s.insert(i, (a, p))),
        to_map(s.insert(i, (a, p))) == to_map(s).insert(a, p),
{
    let t = s.insert(i, (a, p));
    let m = to_map(s).insert(a, p);
    assert forall|x: int, y: int| #![auto] 0 <= x < y < t.len() implies rank(t[x].0) < rank(
        t[y].0,
    ) by {
        if y < i {
        } else if y == i {
        } else if x < i {
        }
    }
    assert forall|j: int| 0 <= j < t.len() implies m.contains_key(#[trigger] t[j].0) && m[t[j].0]
        == t[j].1 by {
        if j < i {
            lemma_at(s, j);
        } else if j > i {
            lemma_at(s, j - 1);
        }
    }
    assert forall|b: Addr| #![auto] m.contains_key(b) implies has(t, b) by {
        if b == a {
            assert(t[i].0 == b);
        } else {
            lemma_dom(s, b);
            let j = choose|j: int| #![auto] 0 <= j < s.len() && s[j].0 == b;
            if j < i {
                assert(t[j].0 == b);
            } else {
                assert(t[j + 1].0 == b);
            }
        }
    }
    lemma_ext(t, m);
}

pub(crate) proof fn lemma_remove<V>(s: Seq<(Addr, V)>, i: int)
    requires
        wf_seq(s),
        0 <= i < s.len(),
    ensures
        wf_seq(s.remove(i)),
        to_map(s.remove(i)) == to_map(s).remove(s[i].0),
{
    let t = s.remove(i);
    let m = to_map(s).remove(s[i].0);
    assert forall|j: int| 0 <= j < t.len() implies m.contains_key(#[trigger] t[j].0) && m[t[j].0]
        == t[j].1 by {
        if j < i {
            lemma_at(s, j);
        } else {
            lemma_at(s, j + 1);
        }
    }
    assert forall|b: Addr| #![auto] m.contains_key(b) implies has(t, b) by {
        lemma_dom(s, b);
        let j = choose|j: int| #![auto] 0 <= j < s.len() && s[j].0 == b;
        if j < i {
            assert(t[j].0 == b);
        } else {
            assert(t[j - 1].0 == b);
        }
    }
    lemma_ext(t, m);
}

/// Sorted tables are canonical: two that represent the same map are equal.
pub(crate) proof fn lemma_canonical<V>(s: Seq<(Addr, V)>, t: Seq<(Addr, V)>)
    requires
        wf_seq(s),
        wf_seq(t),
        to_map(s) == to_map(t),
    ensures
        s == t,
    decreases s.len(),
{
    lemma_len(s);
    lemma_len(t);
    if s.len() > 0 {
        lemma_at(s, 0);
        lemma_at(t, 0);
        lemma_dom(t, s[0].0);
        lemma_dom(s, t[0].0);
        let j = choose|j: int| #![auto] 0 <= j < t.len() && t[j].0 == s[0].0;
        let k = choose|k: int| #![auto] 0 <= k < s.len() && s[k].0 == t[0].0;
        lemma_remove(s, 0);
        lemma_remove(t, 0);
        lemma_canonical(s.remove(0), t.remove(0));
        assert(t =~= seq![t[0]] + t.remove(0));
    }
}

/// One entry per address, sorted by `rank`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table<V> {
    pub(crate) v: Vec<(Addr, V)>,
}

impl<V: Copy> Table<V> {
    pub(crate) open spec fn wf(&self) -> bool {
        wf_seq(self.v@)
    }

    pub(crate) open spec fn m(&self) -> Map<Addr, V> {
        to_map(self.v@)
    }

    pub(crate) fn new() -> (r: Self)
        ensures
            r.wf(),
            r.m() == Map::<Addr, V>::empty(),
            r.v@.len() == 0,
    {
        Table { v: Vec::new() }
    }

    /// Binary search: the index of `a`, or where it would be inserted.
    pub(crate) fn find(&self, a: &Addr) -> (r: Result<usize, usize>)
        requires
            self.wf(),
        ensures
            match r {
                Ok(i) => i < self.v.len() && self.v@[i as int].0 == *a,
                Err(i) => i <= self.v.len() && (forall|j: int|
                    0 <= j < i ==> rank((#[trigger] self.v@[j]).0) < rank(*a)) && (forall|j: int|
                    i <= j < self.v.len() ==> rank((#[trigger] self.v@[j]).0) > rank(*a)),
            },
    {
        let mut lo: usize = 0;
        let mut hi: usize = self.v.len();
        while lo < hi
            invariant
                wf_seq(self.v@),
                lo <= hi <= self.v.len(),
                forall|j: int| 0 <= j < lo ==> rank((#[trigger] self.v@[j]).0) < rank(*a),
                forall|j: int|
                    hi <= j < self.v.len() ==> rank((#[trigger] self.v@[j]).0) > rank(*a),
            decreases hi - lo,
        {
            let mid = lo + (hi - lo) / 2;
            match order(&self.v[mid].0, a) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => {
                    proof {
                        rank_injective(self.v@[mid as int].0, *a);
                    }
                    return Ok(mid);
                },
            }
        }
        Err(lo)
    }

    pub(crate) fn index(&self, a: &Addr) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            self.m().contains_key(*a) == r.is_some(),
            match r {
                Some(i) => i < self.v.len() && self.v@[i as int].0 == *a && self.m()[*a]
                    == self.v@[i as int].1,
                None => true,
            },
    {
        match self.find(a) {
            Ok(i) => {
                proof {
                    lemma_at(self.v@, i as int);
                }
                Some(i)
            },
            Err(_) => {
                proof {
                    lemma_absent(self.v@, *a);
                }
                None
            },
        }
    }

    pub(crate) fn get(&self, a: &Addr) -> (r: Option<V>)
        requires
            self.wf(),
        ensures
            r == if self.m().contains_key(*a) {
                Some(self.m()[*a])
            } else {
                None::<V>
            },
    {
        self.index(a).map(
            |i: usize| -> (p: V)
                requires
                    i < self.v.len(),
                ensures
                    p == self.v@[i as int].1,
                { self.v[i].1 },
        )
    }

    /// Sets `a`'s value, inserting it if missing; returns its index and
    /// whether it was inserted.
    pub(crate) fn put(&mut self, a: Addr, p: V) -> (r: (usize, bool))
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().insert(a, p),
            r.0 < final(self).v.len(),
            r.1 == !old(self).m().contains_key(a),
            r.1 ==> r.0 <= old(self).v.len() && final(self).v@ == old(self).v@.insert(
                r.0 as int,
                (a, p),
            ),
            !r.1 ==> r.0 < old(self).v.len() && old(self).v@[r.0 as int].0 == a && final(self).v@
                == old(self).v@.update(r.0 as int, (a, p)),
    {
        match self.find(&a) {
            Ok(i) => {
                proof {
                    lemma_at(self.v@, i as int);
                    lemma_set(self.v@, i as int, p);
                }
                self.v.set(i, (a, p));
                (i, false)
            },
            Err(i) => {
                proof {
                    lemma_absent(self.v@, a);
                    lemma_insert(self.v@, i as int, a, p);
                }
                self.v.insert(i, (a, p));
                (i, true)
            },
        }
    }

    pub(crate) fn set(&mut self, i: usize, p: V)
        requires
            old(self).wf(),
            i < old(self).v.len(),
        ensures
            final(self).wf(),
            final(self).v@ == old(self).v@.update(i as int, (old(self).v@[i as int].0, p)),
            final(self).m() == old(self).m().insert(old(self).v@[i as int].0, p),
    {
        proof {
            lemma_set(self.v@, i as int, p);
        }
        let a = self.v[i].0;
        self.v.set(i, (a, p));
    }

    pub(crate) fn remove_at(&mut self, i: usize)
        requires
            old(self).wf(),
            i < old(self).v.len(),
        ensures
            final(self).wf(),
            final(self).v@ == old(self).v@.remove(i as int),
            final(self).m() == old(self).m().remove(old(self).v@[i as int].0),
    {
        proof {
            lemma_remove(self.v@, i as int);
        }
        self.v.remove(i);
    }

    /// Removes `a`'s entry; returns its former index.
    pub(crate) fn remove(&mut self, a: &Addr) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().remove(*a),
            r.is_some() == old(self).m().contains_key(*a),
            match r {
                Some(i) => i < old(self).v.len() && old(self).v@[i as int].0 == *a && final(self).v@
                    == old(self).v@.remove(i as int),
                None => final(self).v@ == old(self).v@,
            },
    {
        match self.index(a) {
            Some(i) => {
                self.remove_at(i);
                Some(i)
            },
            None => {
                None
            },
        }
    }

    pub(crate) fn len(&self) -> (r: usize)
        requires
            self.wf(),
        ensures
            r == self.m().len(),
            r == self.v@.len(),
    {
        proof {
            lemma_len(self.v@);
        }
        self.v.len()
    }

    /// Rewrites every value with `f`, keeping the keys.
    pub(crate) fn map(&mut self, f: impl Fn(Addr, V) -> V, Ghost(g): Ghost<spec_fn(Addr, V) -> V>)
        requires
            old(self).wf(),
            forall|a: Addr, p: V| f.requires((a, p)),
            forall|a: Addr, p: V, q: V| f.ensures((a, p), q) ==> q == g(a, p),
        ensures
            final(self).wf(),
            final(self).m() == Map::new(old(self).m().dom(), |k: Addr| g(k, old(self).m()[k])),
            final(self).v@.len() == old(self).v@.len(),
            forall|j: int|
                0 <= j < old(self).v@.len() ==> (#[trigger] final(self).v@[j]) == (
                    old(self).v@[j].0,
                    g(old(self).v@[j].0, old(self).v@[j].1),
                ),
    {
        let ghost s = self.v@;
        let n = self.v.len();
        for i in 0..n
            invariant
                n == self.v.len() == s.len(),
                wf_seq(s),
                forall|j: int|
                    0 <= j < i ==> (#[trigger] self.v@[j]) == (s[j].0, g(s[j].0, s[j].1)),
                forall|j: int| i <= j < n ==> (#[trigger] self.v@[j]) == s[j],
                forall|a: Addr, p: V| f.requires((a, p)),
                forall|a: Addr, p: V, q: V| f.ensures((a, p), q) ==> q == g(a, p),
        {
            let (a, p) = self.v[i];
            let q = f(a, p);
            self.v.set(i, (a, q));
        }
        proof {
            let t = self.v@;
            let m = Map::new(to_map(s).dom(), |k: Addr| g(k, to_map(s)[k]));
            assert(wf_seq(t));
            assert forall|j: int| 0 <= j < t.len() implies m.contains_key(#[trigger] t[j].0)
                && m[t[j].0] == t[j].1 by {
                lemma_at(s, j);
            }
            assert forall|a: Addr| #![auto] m.contains_key(a) implies has(t, a) by {
                lemma_dom(s, a);
                let j = choose|j: int| #![auto] 0 <= j < s.len() && s[j].0 == a;
                assert(t[j].0 == a);
            }
            lemma_ext(t, m);
        }
    }

    pub(crate) fn keys(&self) -> (r: Vec<Addr>)
        requires
            self.wf(),
        ensures
            r@ == keys(self.v@),
    {
        let mut r: Vec<Addr> = Vec::new();
        let n = self.v.len();
        for i in 0..n
            invariant
                n == self.v.len(),
                r@ == keys(self.v@.take(i as int)),
        {
            r.push(self.v[i].0);
            assert(keys(self.v@.take(i + 1)) =~= keys(self.v@.take(i as int)).push(
                self.v@[i as int].0,
            ));
        }
        r
    }
}

pub(crate) proof fn lemma_unit_ext(a: Map<Addr, ()>, b: Map<Addr, ()>)
    requires
        a.dom() == b.dom(),
    ensures
        a == b,
{
}

impl Table<()> {
    pub(crate) open spec fn keyset(&self) -> Set<Addr> {
        self.m().dom()
    }

    pub(crate) fn insert(&mut self, a: Addr)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).keyset() == old(self).keyset().insert(a),
    {
        self.put(a, ());
    }

    pub(crate) fn union(&mut self, o: &Table<()>)
        requires
            old(self).wf(),
            o.wf(),
        ensures
            final(self).wf(),
            final(self).keyset() == old(self).keyset() + o.keyset(),
    {
        let n = o.v.len();
        for i in 0..n
            invariant
                n == o.v.len(),
                o.wf(),
                self.wf(),
                self.keyset() == old(self).keyset() + to_map(o.v@.take(i as int)).dom(),
        {
            self.insert(o.v[i].0);
            proof {
                let t0 = o.v@.take(i as int);
                let t1 = o.v@.take(i + 1);
                assert forall|a: Addr| has(t1, a) <==> has(t0, a) || a == o.v@[i as int].0 by {
                    if has(t1, a) {
                        let j = choose|j: int| #![auto] 0 <= j < t1.len() && t1[j].0 == a;
                    }
                    if has(t0, a) {
                        let j = choose|j: int| #![auto] 0 <= j < t0.len() && t0[j].0 == a;
                    }
                    if a == o.v@[i as int].0 {
                        assert(t1[i as int].0 == a);
                    }
                }
                assert forall|a: Addr|
                    to_map(t1).dom().contains(a) <==> to_map(t0).dom().contains(a) || a
                        == o.v@[i as int].0 by {
                    lemma_dom(t1, a);
                    lemma_dom(t0, a);
                }
            }
        }
        proof {
            assert(o.v@.take(n as int) =~= o.v@);
        }
    }

    pub(crate) fn same_set(&self, o: &Table<()>) -> (r: bool)
        requires
            self.wf(),
            o.wf(),
        ensures
            r == (self.keyset() == o.keyset()),
    {
        proof {
            if self.keyset() == o.keyset() {
                lemma_unit_ext(self.m(), o.m());
                lemma_canonical(self.v@, o.v@);
            }
        }
        if self.v.len() != o.v.len() {
            return false;
        }
        let n = self.v.len();
        for i in 0..n
            invariant
                n == self.v.len() == o.v.len(),
                self.keyset() == o.keyset() ==> self.v@ == o.v@,
                forall|j: int| 0 <= j < i ==> (#[trigger] self.v@[j]) == o.v@[j],
        {
            if !same(&self.v[i].0, &o.v[i].0) {
                return false;
            }
        }
        assert(self.v@ =~= o.v@);
        true
    }
}

} // verus!

impl<T: core::hash::Hash> core::hash::Hash for Table<T> {
    fn hash<H: core::hash::Hasher>(&self, h: &mut H) {
        self.v.hash(h)
    }
}

impl<V> Default for Table<V> {
    fn default() -> Self {
        Table { v: Vec::new() }
    }
}
