//! Per-address path state table ([`Paths`]), sorted by address.
//!
//! Verus verifies that every operation refines `Map<Addr, Info>`, keeps entries
//! sorted and unique, grows the proven set only via [`PathTable::prove`], and
//! bounds [`PathTable::prune`] to at most `max` entries while preserving
//! `protect`.

// Verus verifies index loops over `Vec`s, not iterators over slices.
#![allow(clippy::needless_range_loop, clippy::ptr_arg)]

use alloc::vec::Vec;
use core::net::SocketAddr;

use vstd::prelude::*;

use crate::Instant;

use super::Addrs;
use super::addr::{Addr, same};
use super::kernel::MAX_PATHS;
use super::table::Table;

verus! {

/// Path metadata for one address; `T` is the clock's instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Info<T> {
    /// Last successful probe proof; cleared when the remote changes.
    pub proven_at: Option<T>,
    /// Last time this address sent us a probe (makes it a reflexive candidate).
    pub reflexive_at: Option<T>,
    pub failures: u32,
    pub retry_at: Option<T>,
    /// The size of the reply that set `proven_at` (the smaller of the probe
    /// and its reply): a path is promoted to only at full size.
    pub size: u16,
    /// When we last answered a small probe (at most `PROBE_SMALL`) from this
    /// address, on the advice's nanosecond clock (0: never).
    pub replied_small: u64,
    /// When we last answered a larger probe from this address (0: never).
    pub replied_big: u64,
}

/// The least spacing of our answers to probes from one address within one
/// size class (small or big, split at `PROBE_SMALL`), in nanoseconds
/// (150 ms): a replayed or raced probe flood earns at most one answer per gap
/// per address and class, while a climb's full-size step two right after its
/// small step one is still answered.
pub const REPLY_GAP: u64 = 150_000_000;

/// The entry `entry`-style operations insert.
pub(crate) open spec fn blank<T>() -> Info<T> {
    Info {
        proven_at: None,
        reflexive_at: None,
        failures: 0,
        retry_at: None,
        size: 0,
        replied_small: 0,
        replied_big: 0,
    }
}

/// `p` with an answer to a `small` (else big) probe recorded at `at`.
pub(crate) open spec fn answered<T>(p: Info<T>, at: u64, small: bool) -> Info<T> {
    if small {
        Info { replied_small: at, ..p }
    } else {
        Info { replied_big: at, ..p }
    }
}

/// `a`'s entry, or the blank one an insertion would start from.
pub(crate) open spec fn info<T>(m: Map<Addr, Info<T>>, a: Addr) -> Info<T> {
    if m.contains_key(a) {
        m[a]
    } else {
        blank()
    }
}

pub(crate) open spec fn proven<T>(m: Map<Addr, Info<T>>) -> Set<Addr> {
    m.dom().filter(|a: Addr| m[a].proven_at is Some)
}

pub(crate) open spec fn saturating_inc(x: u32) -> u32 {
    if x < u32::MAX {
        (x + 1) as u32
    } else {
        x
    }
}

pub(crate) open spec fn cleared<T>(p: Info<T>) -> Info<T> {
    Info { failures: 0, retry_at: None, ..p }
}

pub(crate) open spec fn unproven<T>(p: Info<T>) -> Info<T> {
    Info { proven_at: None, ..p }
}

/// Changing an entry without touching its proof keeps the proven set.
pub(crate) proof fn lemma_proven_insert<T>(m: Map<Addr, Info<T>>, a: Addr, p: Info<T>)
    requires
        p.proven_at is Some <==> info(m, a).proven_at is Some,
    ensures
        proven(m.insert(a, p)) == proven(m),
{
}

/// A table of [`Info`] by address.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PathTable<T> {
    pub(crate) t: Table<Info<T>>,
}

impl<T: Copy> PathTable<T> {
    pub(crate) open spec fn wf(&self) -> bool {
        self.t.wf()
    }

    pub(crate) open spec fn m(&self) -> Map<Addr, Info<T>> {
        self.t.m()
    }

    pub(crate) fn new() -> (r: Self)
        ensures
            r.wf(),
            r.m() == Map::<Addr, Info<T>>::empty(),
    {
        PathTable { t: Table::new() }
    }

    pub(crate) fn info(&self, a: &Addr) -> (r: Info<T>)
        requires
            self.wf(),
        ensures
            r == info(self.m(), *a),
    {
        match self.t.get(a) {
            Some(p) => p,
            None => Info {
                proven_at: None,
                reflexive_at: None,
                failures: 0,
                retry_at: None,
                size: 0,
                replied_small: 0,
                replied_big: 0,
            },
        }
    }

    pub(crate) fn is_proven(&self, a: &Addr) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == proven(self.m()).contains(*a),
    {
        self.info(a).proven_at.is_some()
    }

    pub(crate) fn prove(&mut self, a: Addr, at: T, size: u16)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().insert(
                a,
                Info { proven_at: Some(at), size, ..info(old(self).m(), a) },
            ),
            proven(final(self).m()) == proven(old(self).m()).insert(a),
    {
        let p = self.info(&a);
        self.t.put(a, Info { proven_at: Some(at), size, ..p });
    }

    /// The size `a` was proven at (0 if unproven).
    pub(crate) fn size(&self, a: &Addr) -> (r: u16)
        requires
            self.wf(),
        ensures
            r == info(self.m(), *a).size,
    {
        self.info(a).size
    }

    /// Records an answer to a `small` (else big) probe from `a` at `at`
    /// (nanoseconds).
    pub(crate) fn answer(&mut self, a: Addr, at: u64, small: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().insert(a, answered(info(old(self).m(), a), at, small)),
            proven(final(self).m()) == proven(old(self).m()),
    {
        let p = self.info(&a);
        let q = if small {
            Info { replied_small: at, ..p }
        } else {
            Info { replied_big: at, ..p }
        };
        self.t.put(a, q);
        proof {
            lemma_proven_insert(old(self).m(), a, q);
        }
    }

    pub(crate) fn reflect(&mut self, a: Addr, at: T)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().insert(
                a,
                Info { reflexive_at: Some(at), ..info(old(self).m(), a) },
            ),
            proven(final(self).m()) == proven(old(self).m()),
    {
        let p = self.info(&a);
        self.t.put(a, Info { reflexive_at: Some(at), ..p });
        proof {
            lemma_proven_insert(old(self).m(), a, Info { reflexive_at: Some(at), ..p });
        }
    }

    pub(crate) fn back_off(&mut self, a: Addr, at: T)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().insert(
                a,
                Info { retry_at: Some(at), ..info(old(self).m(), a) },
            ),
            proven(final(self).m()) == proven(old(self).m()),
    {
        let p = self.info(&a);
        self.t.put(a, Info { retry_at: Some(at), ..p });
        proof {
            lemma_proven_insert(old(self).m(), a, Info { retry_at: Some(at), ..p });
        }
    }

    /// Increments `a`'s failure count (saturating) and returns the new count.
    pub(crate) fn fail(&mut self, a: Addr) -> (r: u32)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == saturating_inc(info(old(self).m(), a).failures),
            final(self).m() == old(self).m().insert(
                a,
                Info { failures: r, ..info(old(self).m(), a) },
            ),
            proven(final(self).m()) == proven(old(self).m()),
    {
        let p = self.info(&a);
        let n = p.failures.saturating_add(1);
        self.t.put(a, Info { failures: n, ..p });
        proof {
            lemma_proven_insert(old(self).m(), a, Info { failures: n, ..p });
        }
        n
    }

    pub(crate) fn fail_once(&mut self, a: Addr)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().insert(
                a,
                Info { failures: 1, ..info(old(self).m(), a) },
            ),
            proven(final(self).m()) == proven(old(self).m()),
    {
        let p = self.info(&a);
        self.t.put(a, Info { failures: 1, ..p });
        proof {
            lemma_proven_insert(old(self).m(), a, Info { failures: 1, ..p });
        }
    }

    /// Forgets that `a` probed us (no entry is added).
    pub(crate) fn unreflect(&mut self, a: Addr)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == if old(self).m().contains_key(a) {
                old(self).m().insert(a, Info { reflexive_at: None, ..old(self).m()[a] })
            } else {
                old(self).m()
            },
            proven(final(self).m()) == proven(old(self).m()),
    {
        if let Some(i) = self.t.index(&a) {
            let p = self.t.v[i].1;
            self.t.set(i, Info { reflexive_at: None, ..p });
            proof {
                lemma_proven_insert(old(self).m(), a, Info { reflexive_at: None, ..p });
            }
        }
    }

    /// Clears every proof but `keep`'s.
    pub(crate) fn forget_proofs(&mut self, keep: Option<Addr>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == Map::new(
                old(self).m().dom(),
                |k: Addr|
                    if keep == Some(k) {
                        old(self).m()[k]
                    } else {
                        unproven(old(self).m()[k])
                    },
            ),
            forall|a: Addr|
                #![trigger proven(final(self).m()).contains(a)]
                proven(final(self).m()).contains(a) <==> proven(old(self).m()).contains(a) && keep
                    == Some(a),
    {
        self.t.map(
            |a: Addr, p: Info<T>| -> (q: Info<T>)
                ensures
                    q == (if keep == Some(a) {
                        p
                    } else {
                        unproven(p)
                    }),
                {
                    let kept = match keep {
                        Some(k) => same(&k, &a),
                        None => false,
                    };
                    if kept {
                        p
                    } else {
                        Info { proven_at: None, ..p }
                    }
                },
            Ghost(
                |a: Addr, p: Info<T>|
                    if keep == Some(a) {
                        p
                    } else {
                        unproven(p)
                    },
            ),
        );
    }

    /// Resets the failure count and backoff of `a`, or of every entry.
    pub(crate) fn clear_failures(&mut self, a: Option<Addr>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m().dom() == old(self).m().dom(),
            forall|k: Addr|
                #![trigger final(self).m()[k]]
                old(self).m().contains_key(k) ==> final(self).m()[k] == if a is None || a == Some(
                    k,
                ) {
                    cleared(old(self).m()[k])
                } else {
                    old(self).m()[k]
                },
            proven(final(self).m()) == proven(old(self).m()),
    {
        match a {
            Some(a) => {
                if let Some(i) = self.t.index(&a) {
                    let p = self.t.v[i].1;
                    self.t.set(i, Info { failures: 0, retry_at: None, ..p });
                    proof {
                        lemma_proven_insert(old(self).m(), a, cleared(p));
                    }
                }
            },
            None => {
                self.t.map(
                    |_a: Addr, p: Info<T>| -> (q: Info<T>)
                        ensures
                            q == cleared(p),
                        { Info { failures: 0, retry_at: None, ..p } },
                    Ghost(|_a: Addr, p: Info<T>| cleared(p)),
                );
            },
        }
    }

    pub(crate) fn any_failing(&self) -> (r: bool)
        requires
            self.wf(),
    {
        let n = self.t.v.len();
        for i in 0..n
            invariant
                n == self.t.v.len(),
        {
            if self.t.v[i].1.failures > 0 {
                return true;
            }
        }
        false
    }

    pub(crate) fn remove(&mut self, a: &Addr)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().remove(*a),
            proven(final(self).m()) == proven(old(self).m()).remove(*a),
    {
        self.t.remove(a);
    }

    pub(crate) fn count(&self) -> (r: usize)
        requires
            self.wf(),
        ensures
            r == self.m().len(),
    {
        self.t.len()
    }

    pub(crate) fn crowded(&self) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == (self.m().len() > MAX_PATHS),
    {
        self.count() > MAX_PATHS
    }

    /// Bounds the table: removes the entries in `drop`, then, while more than
    /// `max` remain, evicts the first entry that is not `protect`.
    pub(crate) fn prune(&mut self, drop: &Vec<Addr>, protect: Option<Addr>, max: usize)
        requires
            old(self).wf(),
            max >= 1,
        ensures
            final(self).wf(),
            final(self).m().submap_of(old(self).m()),
            final(self).m().len() <= max,
            ({
                let kept = minus(old(self).m(), drop@);
                if kept.len() <= max {
                    final(self).m() == kept
                } else {
                    final(self).m().submap_of(kept) && final(self).m().len() == max
                }
            }),
            forall|a: Addr|
                protect == Some(a) && #[trigger] minus(old(self).m(), drop@).contains_key(a)
                    ==> final(self).m().contains_key(a),
            proven(final(self).m()).subset_of(proven(old(self).m())),
    {
        let ghost m0 = self.m();
        let n = drop.len();
        for i in 0..n
            invariant
                n == drop.len(),
                self.wf(),
                self.m() == minus(m0, drop@.take(i as int)),
        {
            self.remove(&drop[i]);
            proof {
                let d0 = drop@.take(i as int);
                let d = drop@.take(i + 1);
                assert forall|a: Addr|
                    d.contains(a) <==> (d0.contains(a) || a == drop@[i as int]) by {
                    if d.contains(a) {
                        let k = choose|k: int| 0 <= k < d.len() && d[k] == a;
                    }
                    if d0.contains(a) {
                        let k = choose|k: int| 0 <= k < d0.len() && d0[k] == a;
                    }
                    if a == drop@[i as int] {
                        assert(d[i as int] == a);
                    }
                }
            }
        }
        proof {
            assert(drop@.take(n as int) =~= drop@);
        }
        let ghost kept = self.m();
        while self.t.len() > max
            invariant
                self.wf(),
                max >= 1,
                forall|a: Addr| #[trigger]
                    self.m().contains_key(a) ==> kept.contains_key(a) && self.m()[a] == kept[a],
                kept.len() > max ==> self.m().len() >= max,
                kept.len() <= max ==> self.m() == kept,
                forall|a: Addr|
                    protect == Some(a) && #[trigger] kept.contains_key(a) ==> self.m().contains_key(
                        a,
                    ),
            decreases self.t.v.len(),
        {
            // The first entry, or the second if the first is protected.
            let i: usize = match protect {
                Some(p) if same(&self.t.v[0].0, &p) => 1,
                _ => 0,
            };
            proof {
                if i == 1 {
                    assert(crate::path::addr::rank(self.t.v@[0].0) < crate::path::addr::rank(
                        self.t.v@[1].0,
                    ));
                }
            }
            self.t.remove_at(i);
        }
    }
}

/// `m` without the addresses in `d`.
pub(crate) open spec fn minus<V>(m: Map<Addr, V>, d: Seq<Addr>) -> Map<Addr, V> {
    m.restrict(m.dom().filter(|a: Addr| !d.contains(a)))
}

} // verus!

/// Path metadata for one address.
pub type PathInfo = Info<Instant>;

/// Per-address path metadata (proof timestamps, reflexive probe times,
/// failure counts, and retry backoffs), sorted by address.
pub type Paths = PathTable<Instant>;

impl<T> Default for PathTable<T> {
    fn default() -> Self {
        PathTable {
            t: Table::default(),
        }
    }
}

impl<T: core::fmt::Debug> core::fmt::Debug for PathTable<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_map()
            .entries(self.t.v.iter().map(|(a, p)| (a.socket(), p)))
            .finish()
    }
}

impl Paths {
    pub fn get(&self, a: &SocketAddr) -> Option<PathInfo> {
        let k = Addr::of(*a);
        self.t.v.iter().find(|(b, _)| *b == k).map(|(_, p)| *p)
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, a: &SocketAddr) -> bool {
        self.get(a).is_some()
    }

    /// Returns a mutable reference to `a`'s entry, inserting a blank one if
    /// missing (tests set up state with it).
    #[cfg(test)]
    pub(super) fn entry(&mut self, a: SocketAddr) -> &mut PathInfo {
        let k = Addr::of(a);
        let i = match self
            .t
            .v
            .binary_search_by(|(b, _)| super::addr::order(b, &k))
        {
            Ok(i) => i,
            Err(i) => {
                let blank = PathInfo {
                    proven_at: None,
                    reflexive_at: None,
                    failures: 0,
                    retry_at: None,
                    size: 0,
                    replied_small: 0,
                    replied_big: 0,
                };
                self.t.v.insert(i, (k, blank));
                i
            }
        };
        &mut self.t.v[i].1
    }

    /// `(addr, info)` entries of direct paths in address order.
    pub fn iter(&self) -> impl Iterator<Item = (SocketAddr, PathInfo)> + '_ {
        self.t
            .v
            .iter()
            .filter(|(a, _)| !a.is_relay())
            .map(|(a, p)| (a.socket(), *p))
    }

    /// `(path, info)` entries, relay paths included, in path order.
    pub fn entries(&self) -> impl Iterator<Item = (Addr, PathInfo)> + '_ {
        self.t.v.iter().copied()
    }

    /// The entry of path `a` (direct or relay).
    pub fn of(&self, a: Addr) -> Option<PathInfo> {
        self.t.v.iter().find(|(b, _)| *b == a).map(|(_, p)| *p)
    }

    fn those(&self, f: impl Fn(&PathInfo) -> bool) -> Addrs {
        Addrs::sorted(
            self.t
                .v
                .iter()
                .filter(|(a, p)| !a.is_relay() && f(p))
                .map(|(a, _)| a.socket())
                .collect(),
        )
    }

    /// Entries, relay paths included.
    pub fn len(&self) -> usize {
        self.t.v.len()
    }

    pub fn is_empty(&self) -> bool {
        self.t.v.is_empty()
    }

    pub fn proof(&self, a: SocketAddr) -> Option<Instant> {
        self.get(&a).and_then(|p| p.proven_at)
    }

    /// `(addr, proven_at)` entries of direct paths in address order.
    pub fn proofs(&self) -> impl Iterator<Item = (SocketAddr, Instant)> + '_ {
        self.t
            .v
            .iter()
            .filter(|(a, _)| !a.is_relay())
            .filter_map(|(a, p)| p.proven_at.map(|t| (a.socket(), t)))
    }

    pub fn reflexive(&self, a: SocketAddr) -> Option<Instant> {
        self.get(&a).and_then(|p| p.reflexive_at)
    }

    pub fn reflexives(&self) -> Addrs {
        self.those(|p| p.reflexive_at.is_some())
    }

    pub fn failing(&self, a: SocketAddr) -> bool {
        self.get(&a).is_some_and(|p| p.failures > 0)
    }

    pub fn retry(&self, a: SocketAddr) -> Option<Instant> {
        self.get(&a).and_then(|p| p.retry_at)
    }

    pub fn addrs(&self) -> Addrs {
        self.those(|_| true)
    }
}
