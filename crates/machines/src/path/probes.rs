//! In-flight candidate probes ([`ProbeList`]), sorted with at most one probe
//! per address.
//!
//! Verus verifies uniqueness, the [`MAX_PROBES`] cap, distinct tokens,
//! `1..=`[`PROBE_TRIES`] attempt counts, exact token lookup, and that
//! `ProbeTable::left` decreases on every retry or removal.

// Verus verifies index loops over `Vec`s, not iterators over slices.
#![allow(clippy::needless_range_loop, clippy::ptr_arg)]

use alloc::vec::Vec;
use core::net::SocketAddr;

use vstd::prelude::*;

use crate::Instant;

use super::Addrs;
use super::addr::{Addr, same};
use super::table::Table;
#[cfg(verus_keep_ghost)]
use super::table::{keys, lemma_at, lemma_dom, wf_seq};

verus! {

pub const PROBE_TRIES: u8 = 3;

/// At most this many probes are in flight; more are not started.
pub const MAX_PROBES: usize = 32;

/// In-flight probe state for a single candidate address (remote challenges are
/// tracked separately in [`Challenge`](super::Challenge)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Probe<T> {
    /// Token sent on the most recent attempt.
    pub token: u128,
    pub tries: u8,
    pub sent_at: T,
    /// Scheduled time for the next retry, or timeout after the final attempt.
    pub next_at: T,
    /// True if the most recent attempt was sent after a local network change.
    pub after_move: bool,
    /// True if an incoming peer probe already reset this probe's retry count once.
    pub renewed: bool,
    /// The probe's size in bytes (every attempt has the same).
    pub size: u16,
}

/// Attempts still to come for a probe (at least one while it is in flight).
pub(crate) open spec fn rest<T>(p: Probe<T>) -> int {
    PROBE_TRIES + 1 - p.tries
}

/// Attempts still to come for every probe.
pub(crate) open spec fn left<T>(s: Seq<(Addr, Probe<T>)>) -> int
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        left(s.drop_last()) + rest(s.last().1)
    }
}

/// Every probe has between one and `PROBE_TRIES` attempts to come.
pub(crate) proof fn lemma_left_bounds<T>(s: Seq<(Addr, Probe<T>)>)
    requires
        forall|i: int| 0 <= i < s.len() ==> 1 <= (#[trigger] s[i]).1.tries <= PROBE_TRIES,
    ensures
        0 <= left(s) <= PROBE_TRIES * s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        let t = s.drop_last();
        lemma_left_bounds(t);
    }
}

pub(crate) proof fn lemma_left_update<T>(s: Seq<(Addr, Probe<T>)>, i: int, x: (Addr, Probe<T>))
    requires
        0 <= i < s.len(),
    ensures
        left(s.update(i, x)) == left(s) - rest(s[i].1) + rest(x.1),
    decreases s.len(),
{
    let t = s.update(i, x);
    if i < s.len() - 1 {
        assert(t.drop_last() =~= s.drop_last().update(i, x));
        lemma_left_update(s.drop_last(), i, x);
    } else {
        assert(t.drop_last() =~= s.drop_last());
    }
}

pub(crate) proof fn lemma_left_remove<T>(s: Seq<(Addr, Probe<T>)>, i: int)
    requires
        0 <= i < s.len(),
    ensures
        left(s.remove(i)) == left(s) - rest(s[i].1),
    decreases s.len(),
{
    let t = s.remove(i);
    if i < s.len() - 1 {
        assert(t.drop_last() =~= s.drop_last().remove(i));
        lemma_left_remove(s.drop_last(), i);
    }
}

pub(crate) proof fn lemma_left_insert<T>(s: Seq<(Addr, Probe<T>)>, i: int, x: (Addr, Probe<T>))
    requires
        0 <= i <= s.len(),
    ensures
        left(s.insert(i, x)) == left(s) + rest(x.1),
    decreases s.len(),
{
    let t = s.insert(i, x);
    if i < s.len() {
        assert(t.drop_last() =~= s.drop_last().insert(i, x));
        lemma_left_insert(s.drop_last(), i, x);
    } else {
        assert(t.drop_last() =~= s);
    }
}

/// Probes that never retry or re-target change no remaining attempts.
pub(crate) proof fn lemma_left_same_tries<T>(s: Seq<(Addr, Probe<T>)>, t: Seq<(Addr, Probe<T>)>)
    requires
        s.len() == t.len(),
        forall|j: int| 0 <= j < s.len() ==> (#[trigger] s[j]).1.tries == t[j].1.tries,
    ensures
        left(s) == left(t),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_left_same_tries(s.drop_last(), t.drop_last());
    }
}

/// A new probe whose token no other carries keeps tokens distinct and tries
/// in range, adding its attempts.
proof fn lemma_start_inserted<T>(
    s0: Seq<(Addr, Probe<T>)>,
    s: Seq<(Addr, Probe<T>)>,
    i: int,
    a: Addr,
    p: Probe<T>,
)
    requires
        0 <= i <= s0.len(),
        s == s0.insert(i, (a, p)),
        p.tries == 1,
        forall|j: int| 0 <= j < s0.len() ==> 1 <= (#[trigger] s0[j]).1.tries <= PROBE_TRIES,
        forall|j: int| 0 <= j < s0.len() ==> (#[trigger] s0[j]).0 != a,
        forall|j: int| 0 <= j < s0.len() && (#[trigger] s0[j]).0 != a ==> s0[j].1.token != p.token,
        forall|x: int, y: int|
            0 <= x < s0.len() && 0 <= y < s0.len() && x != y ==> (#[trigger] s0[x]).1.token != (
            #[trigger] s0[y]).1.token,
    ensures
        left(s) == left(s0) + PROBE_TRIES,
        forall|j: int| 0 <= j < s.len() ==> 1 <= (#[trigger] s[j]).1.tries <= PROBE_TRIES,
        forall|x: int, y: int|
            0 <= x < s.len() && 0 <= y < s.len() && x != y ==> (#[trigger] s[x]).1.token != (
            #[trigger] s[y]).1.token,
{
    lemma_left_insert(s0, i, (a, p));
    assert forall|x: int, y: int| 0 <= x < s.len() && 0 <= y < s.len() && x != y implies (
    #[trigger] s[x]).1.token != (#[trigger] s[y]).1.token by {
        let x0 = if x < i {
            x
        } else {
            x - 1
        };
        let y0 = if y < i {
            y
        } else {
            y - 1
        };
    }
}

/// Replacing entry `i` with one whose token no other carries keeps tokens
/// distinct.
proof fn lemma_tokens_update<T>(
    s0: Seq<(Addr, Probe<T>)>,
    s: Seq<(Addr, Probe<T>)>,
    i: int,
    x: (Addr, Probe<T>),
)
    requires
        0 <= i < s0.len(),
        s == s0.update(i, x),
        x.0 == s0[i].0,
        1 <= x.1.tries <= PROBE_TRIES,
        forall|j: int| 0 <= j < s0.len() ==> 1 <= (#[trigger] s0[j]).1.tries <= PROBE_TRIES,
        forall|j: int|
            0 <= j < s0.len() && (#[trigger] s0[j]).0 != x.0 ==> s0[j].1.token != x.1.token,
        forall|x: int, y: int|
            0 <= x < s0.len() && 0 <= y < s0.len() && x != y ==> (#[trigger] s0[x]).1.token != (
            #[trigger] s0[y]).1.token,
        wf_seq(s0),
    ensures
        forall|j: int| 0 <= j < s.len() ==> 1 <= (#[trigger] s[j]).1.tries <= PROBE_TRIES,
        forall|x: int, y: int|
            0 <= x < s.len() && 0 <= y < s.len() && x != y ==> (#[trigger] s[x]).1.token != (
            #[trigger] s[y]).1.token,
{
}

/// A table of in-flight [`Probe`]s by target address.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProbeTable<T> {
    pub(crate) t: Table<Probe<T>>,
}

impl<T: Copy> ProbeTable<T> {
    pub(crate) open spec fn s(&self) -> Seq<(Addr, Probe<T>)> {
        self.t.v@
    }

    pub(crate) open spec fn m(&self) -> Map<Addr, Probe<T>> {
        self.t.m()
    }

    pub(crate) open spec fn wf(&self) -> bool {
        &&& self.t.wf()
        &&& self.s().len() <= MAX_PROBES
        &&& forall|i: int|
            0 <= i < self.s().len() ==> 1 <= (#[trigger] self.s()[i]).1.tries <= PROBE_TRIES
        &&& forall|i: int, j: int|
            0 <= i < self.s().len() && 0 <= j < self.s().len() && i != j ==> (
            #[trigger] self.s()[i]).1.token != (#[trigger] self.s()[j]).1.token
    }

    pub(crate) open spec fn left(&self) -> int {
        left(self.s())
    }

    pub(crate) open spec fn carries(&self, a: Addr, token: u128) -> bool {
        self.m().contains_key(a) && self.m()[a].token == token
    }

    pub(crate) fn new() -> (r: Self)
        ensures
            r.wf(),
            r.s().len() == 0,
            r.left() == 0,
    {
        ProbeTable { t: Table::new() }
    }

    pub(crate) fn at(&self, a: &Addr) -> (r: Option<Probe<T>>)
        requires
            self.wf(),
        ensures
            r == if self.m().contains_key(*a) {
                Some(self.m()[*a])
            } else {
                None::<Probe<T>>
            },
    {
        self.t.get(a)
    }

    pub(crate) fn probing(&self, a: &Addr) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.m().contains_key(*a),
    {
        self.t.index(a).is_some()
    }

    /// The target whose latest attempt carried `token`.
    pub(crate) fn find(&self, token: u128) -> (r: Option<Addr>)
        requires
            self.wf(),
        ensures
            match r {
                Some(a) => self.carries(a, token),
                None => forall|a: Addr| !self.carries(a, token),
            },
    {
        let n = self.t.v.len();
        for i in 0..n
            invariant
                n == self.t.v.len(),
                self.wf(),
                forall|j: int| 0 <= j < i ==> (#[trigger] self.s()[j]).1.token != token,
        {
            if self.t.v[i].1.token == token {
                proof {
                    lemma_at(self.s(), i as int);
                }
                return Some(self.t.v[i].0);
            }
        }
        proof {
            assert forall|a: Addr| !self.carries(a, token) by {
                lemma_dom(self.s(), a);
                if self.m().contains_key(a) {
                    let j = choose|j: int| #![auto] 0 <= j < n && self.s()[j].0 == a;
                    lemma_at(self.s(), j);
                }
            }
        }
        None
    }

    /// Stops any probe other than `a`'s that carries `token`, so the newest
    /// probe owns its token (tokens are random, so this happens only with a
    /// colliding or test random source).
    fn release(&mut self, a: &Addr, token: u128)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).left() <= old(self).left(),
            final(self).m().contains_key(*a) == old(self).m().contains_key(*a),
            old(self).m().contains_key(*a) ==> final(self).m()[*a] == old(self).m()[*a],
            forall|j: int|
                0 <= j < final(self).s().len() && (#[trigger] final(self).s()[j]).0 != *a
                    ==> final(self).s()[j].1.token != token,
    {
        let n = self.t.v.len();
        for i in 0..n
            invariant
                n == self.t.v.len(),
                *self == *old(self),
                self.wf(),
                forall|j: int|
                    0 <= j < i && (#[trigger] self.s()[j]).0 != *a ==> self.s()[j].1.token != token,
        {
            if self.t.v[i].1.token == token && !same(&self.t.v[i].0, a) {
                let ghost s0 = self.s();
                proof {
                    lemma_at(s0, i as int);
                }
                self.cut(i);
                proof {
                    let s = self.s();
                    assert forall|j: int|
                        0 <= j < s.len() && (#[trigger] s[j]).0 != *a implies s[j].1.token
                        != token by {
                        let j0 = if j < i {
                            j
                        } else {
                            j + 1
                        };
                    }
                }
                return;
            }
        }
    }

    /// Starts a probe of `a` at attempt 1, replacing any probe of `a` (and
    /// any other carrying `token`). Does nothing more (returns false) if
    /// [`MAX_PROBES`] others are in flight.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        &mut self,
        a: Addr,
        token: u128,
        sent: T,
        next: T,
        after: bool,
        size: u16,
    ) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).carries(a, token),
            final(self).left() <= old(self).left() + PROBE_TRIES,
    {
        self.release(&a, token);
        let present = self.probing(&a);
        if !present && self.t.v.len() >= MAX_PROBES {
            return false;
        }
        let p = Probe {
            token,
            tries: 1,
            sent_at: sent,
            next_at: next,
            after_move: after,
            renewed: false,
            size,
        };
        let ghost s0 = self.s();
        proof {
            assert forall|j: int| 0 <= j < s0.len() && !present implies (#[trigger] s0[j]).0
                != a by {
                lemma_at(s0, j);
            }
        }
        let (_i, _inserted) = self.t.put(a, p);
        proof {
            if _inserted {
                lemma_start_inserted(s0, self.s(), _i as int, a, p);
            } else {
                lemma_left_update(s0, _i as int, (a, p));
                lemma_tokens_update(s0, self.s(), _i as int, (a, p));
            }
        }
        true
    }

    /// Records the next attempt at `a`: one more try with a new `token`
    /// (which any other probe carrying it loses). Does nothing (returns
    /// false) if `a` is not probed or has used its [`PROBE_TRIES`].
    pub(crate) fn again(&mut self, a: &Addr, token: u128, sent: T, next: T, after: bool) -> (r:
        bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).carries(*a, token),
            r ==> final(self).left() < old(self).left(),
            !r ==> *final(self) == *old(self),
    {
        match self.t.index(a) {
            Some(i) => {
                if self.t.v[i].1.tries >= PROBE_TRIES {
                    return false;
                }
            },
            None => return false,
        }
        self.release(a, token);
        let i = match self.t.index(a) {
            Some(i) => i,
            None => return false,
        };
        let p = self.t.v[i].1;
        let q = Probe {
            token,
            tries: p.tries + 1,
            sent_at: sent,
            next_at: next,
            after_move: after,
            ..p
        };
        let ghost s0 = self.s();
        self.t.set(i, q);
        proof {
            lemma_left_update(s0, i as int, (*a, q));
            lemma_tokens_update(s0, self.s(), i as int, (*a, q));
        }
        true
    }

    /// Resets `a`'s attempt count to 1 and marks it renewed.
    pub(crate) fn renew(&mut self, a: &Addr)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m().dom() == old(self).m().dom(),
    {
        if let Some(i) = self.t.index(a) {
            let p = self.t.v[i].1;
            let ghost s0 = self.s();
            self.t.set(i, Probe { tries: 1, renewed: true, ..p });
            proof {
                let s = self.s();
            }
        }
    }

    fn cut(&mut self, i: usize)
        requires
            old(self).wf(),
            i < old(self).s().len(),
        ensures
            final(self).wf(),
            final(self).s() == old(self).s().remove(i as int),
            final(self).m() == old(self).m().remove(old(self).s()[i as int].0),
            final(self).left() < old(self).left(),
    {
        let ghost s0 = self.s();
        self.t.remove_at(i);
        proof {
            let s = self.s();
            lemma_left_remove(s0, i as int);
            assert forall|j: int| 0 <= j < s.len() implies 1 <= (#[trigger] s[j]).1.tries
                <= PROBE_TRIES by {
                if j < i {
                    assert(s[j] == s0[j]);
                }
            }
            assert forall|x: int, y: int| 0 <= x < s.len() && 0 <= y < s.len() && x != y implies (
            #[trigger] s[x]).1.token != (#[trigger] s[y]).1.token by {
                let x0 = if x < i {
                    x
                } else {
                    x + 1
                };
                let y0 = if y < i {
                    y
                } else {
                    y + 1
                };
            }
        }
    }

    pub(crate) fn drop(&mut self, a: &Addr)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m() == old(self).m().remove(*a),
            final(self).left() <= old(self).left(),
            old(self).m().contains_key(*a) ==> final(self).left() < old(self).left(),
    {
        if let Some(i) = self.t.index(a) {
            self.cut(i);
        }
    }

    pub(crate) fn clear_after_move(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).m().dom() == old(self).m().dom(),
            final(self).left() == old(self).left(),
            forall|a: Addr, token: u128|
                final(self).carries(a, token) == old(self).carries(a, token),
    {
        let ghost s0 = self.s();
        self.t.map(
            |_a: Addr, p: Probe<T>| -> (q: Probe<T>)
                ensures
                    q == (Probe { after_move: false, ..p }),
                { Probe { after_move: false, ..p } },
            Ghost(|_a: Addr, p: Probe<T>| Probe { after_move: false, ..p }),
        );
        proof {
            let s = self.s();
            lemma_left_same_tries(s0, s);
        }
    }

    pub(crate) fn targets(&self) -> (r: Vec<Addr>)
        requires
            self.wf(),
        ensures
            r@ == keys(self.s()),
    {
        self.t.keys()
    }
}

} // verus!

/// Sorted list of in-flight probes.
pub type ProbeList = ProbeTable<Instant>;

impl<T> Default for ProbeTable<T> {
    fn default() -> Self {
        ProbeTable {
            t: Table::default(),
        }
    }
}

impl<T: core::fmt::Debug> core::fmt::Debug for ProbeTable<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_map()
            .entries(self.t.v.iter().map(|(a, p)| (a.socket(), p)))
            .finish()
    }
}

impl ProbeList {
    fn get(&self, a: SocketAddr) -> Option<&Probe<Instant>> {
        self.of(Addr::of(a))
    }

    /// The probe of path `a` (direct or relay).
    pub fn of(&self, a: Addr) -> Option<&Probe<Instant>> {
        self.t.v.iter().find(|(b, _)| *b == a).map(|(_, p)| p)
    }

    /// `(path, probe)` pairs, relay paths included, in path order.
    pub fn entries(&self) -> impl Iterator<Item = (Addr, &Probe<Instant>)> {
        self.t.v.iter().map(|(a, p)| (*a, p))
    }

    /// `(target, probe)` pairs of direct paths in address order.
    pub fn iter(&self) -> impl Iterator<Item = (SocketAddr, &Probe<Instant>)> {
        self.t
            .v
            .iter()
            .filter(|(a, _)| !a.is_relay())
            .map(|(a, p)| (a.socket(), p))
    }

    /// Sets `a`'s attempt count (tests stage exhausted probes with it).
    #[cfg(test)]
    pub(super) fn set_tries(&mut self, a: SocketAddr, tries: u8) {
        let k = Addr::of(a);
        if let Some((_, p)) = self.t.v.iter_mut().find(|(b, _)| *b == k) {
            p.tries = tries;
        }
    }

    /// Inserts a probe even if `to` is already probed (tests break the
    /// invariants with it).
    #[cfg(test)]
    pub(super) fn put(&mut self, to: SocketAddr, p: Probe<Instant>) {
        let k = Addr::of(to);
        let i = self
            .t
            .v
            .partition_point(|(b, _)| super::addr::order(b, &k).is_lt());
        self.t.v.insert(i, (k, p));
    }

    pub fn len(&self) -> usize {
        self.t.v.len()
    }

    pub fn is_empty(&self) -> bool {
        self.t.v.is_empty()
    }

    /// The probed direct addresses.
    pub fn out(&self) -> Addrs {
        Addrs::sorted(
            self.t
                .v
                .iter()
                .filter(|(a, _)| !a.is_relay())
                .map(|(a, _)| a.socket())
                .collect(),
        )
    }

    pub fn has(&self, a: SocketAddr) -> bool {
        self.get(a).is_some()
    }

    pub fn tries(&self, a: SocketAddr) -> u8 {
        self.get(a).map_or(0, |p| p.tries)
    }

    pub fn after_move(&self, a: SocketAddr) -> bool {
        self.get(a).is_some_and(|p| p.after_move)
    }

    pub fn renewed(&self, a: SocketAddr) -> bool {
        self.get(a).is_some_and(|p| p.renewed)
    }

    pub fn sent_at(&self, a: SocketAddr) -> Option<Instant> {
        self.get(a).map(|p| p.sent_at)
    }

    pub fn next_at(&self, a: SocketAddr) -> Option<Instant> {
        self.get(a).map(|p| p.next_at)
    }

    /// Returns the first address matching `bad(tries, sent_at, next_at)`.
    pub fn find_bad(&self, bad: impl Fn(u8, Instant, Instant) -> bool) -> Option<SocketAddr> {
        self.t
            .v
            .iter()
            .find(|(_, p)| bad(p.tries, p.sent_at, p.next_at))
            .map(|(a, _)| a.socket())
    }

    /// Returns an address probed twice (an invariant violation).
    pub fn twice(&self) -> Option<SocketAddr> {
        self.t
            .v
            .windows(2)
            .find(|w| w[0].0 == w[1].0)
            .map(|w| w[0].0.socket())
    }
}
