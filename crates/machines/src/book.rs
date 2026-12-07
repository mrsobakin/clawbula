//! The address book kernel: admission, ranking, merging, and resolution of
//! book entries, shared with `clawbula-core`'s `Book`.
//!
//! A book is partitioned per CA: `book[ca][ip]` holds the winning entry for
//! `ip` among the certificates and key-less revocations `ca` signed. Each
//! entry is summarized by [`EntryMeta`]; the winner of a slot is the
//! greatest entry under [`order`] (`nb`, then `keyless`, then `fp32`, then
//! `na`), so a revocation outranks a certificate with the same `nb`.
//!
//! Verus verifies, over the executable functions and over the spec-level
//! [`BookSpec`] (`Map<ca, Map<ip, EntryMeta>>`), that:
//!
//! - [`order`] is a strict total order on [`EntryMeta`] ([`lemma_strict_total`]);
//! - [`merge_entry`] and book merging ([`merge_book`]) are commutative,
//!   associative, and idempotent, and merging never lowers a slot;
//! - admission ([`admissible`]) and the book operations are timeless: an
//!   entry is admitted under a CA iff its window lies inside the CA's, so a
//!   usable entry proves its CA active ([`lemma_usable_ca_active`]), and
//!   peers with different clocks admit and keep the same entries;
//! - reconciling against the CA pool ([`reconcile`]) keeps a CA's partition
//!   whole for as long as the CA is in the pool, expired or not, and drops
//!   it only once the CA leaves the pool;
//! - a shadowing entry stays in the book, outranking the entry it shadows,
//!   for as long as its CA stays in the pool ([`lemma_no_resurrection`]), so
//!   [`resolve_slice`] never resolves to the shadowed entry, even once the
//!   shadowed entry's own CA has expired or left the pool.
//!
//! Trust boundary: `fp32` is the certificate fingerprint
//! `SHA-256(raw_details || public_key || signature)` (as
//! `Certificate::fingerprint_bytes` computes it), so two distinct
//! certificates are assumed (by collision resistance, not by any proof
//! here) never to share it. The proofs need no such assumption: `na` breaks
//! the remaining ties, making the order total on every field of
//! [`EntryMeta`].

use core::cmp::Ordering;

use vstd::prelude::*;

verus! {

/// What the book kernel knows of an entry: its validity `[nb, na)` in unix
/// seconds, whether it is a key-less revocation, and its fingerprint
/// `fp32 = SHA-256(raw_details || public_key || signature)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryMeta {
    pub nb: i64,
    pub na: i64,
    pub keyless: bool,
    pub fp32: [u8; 32],
}

/// What the book kernel knows of a CA: its validity `[nb, na)` in unix
/// seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CaBounds {
    pub nb: i64,
    pub na: i64,
}

// -------------------------------------------------------------------
// Admission and use
// -------------------------------------------------------------------

/// `e` may enter `ca`'s partition: a valid window inside the CA's life.
/// Timeless: neither the clock, `e`'s expiry, the CA's expiry, nor any
/// blocklist matters here, so every peer admits the same entries.
pub open spec fn admissible_spec(ca: CaBounds, e: EntryMeta) -> bool {
    &&& 0 <= e.nb
    &&& ca.nb <= e.nb
    &&& e.nb < e.na
    &&& e.na <= ca.na
}

/// `ca` is inside its validity window at `now`.
pub open spec fn ca_active_spec(ca: CaBounds, now: i64) -> bool {
    ca.nb <= now && now < ca.na
}

pub open spec fn usable_spec(e: EntryMeta, now: i64) -> bool {
    !e.keyless && e.nb <= now && now < e.na
}

/// Whether `e` may enter `ca`'s partition (see [`admissible_spec`]).
pub fn admissible(ca: CaBounds, e: EntryMeta) -> (r: bool)
    ensures
        r == admissible_spec(ca, e),
{
    0 <= e.nb && ca.nb <= e.nb && e.nb < e.na && e.na <= ca.na
}

/// Whether a resolved entry `e` may be used at `now`: a certificate (not a
/// revocation) inside its validity window.
pub fn usable(e: EntryMeta, now: i64) -> (r: bool)
    ensures
        r == usable_spec(e, now),
{
    !e.keyless && e.nb <= now && now < e.na
}

/// A usable entry vouches for its CA: an entry admissible under `ca` and
/// usable at `now` has `ca` inside its validity window at `now`. So time
/// gates only the resolved winner ([`usable`]); no check of the CA's own
/// window is needed at resolution.
pub proof fn lemma_usable_ca_active(ca: CaBounds, e: EntryMeta, now: i64)
    requires
        admissible_spec(ca, e),
        usable_spec(e, now),
    ensures
        ca_active_spec(ca, now),
{
}

// -------------------------------------------------------------------
// The order
// -------------------------------------------------------------------

/// Lexicographic comparison of `a` and `b` from index `i`.
pub open spec fn lex(a: Seq<u8>, b: Seq<u8>, i: int) -> Ordering
    decreases a.len() - i,
{
    if i < 0 || i >= a.len() || i >= b.len() {
        Ordering::Equal
    } else if a[i] < b[i] {
        Ordering::Less
    } else if a[i] > b[i] {
        Ordering::Greater
    } else {
        lex(a, b, i + 1)
    }
}

pub open spec fn cmp_int(a: int, b: int) -> Ordering {
    if a < b {
        Ordering::Less
    } else if a > b {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

pub open spec fn cmp_bool(a: bool, b: bool) -> Ordering {
    if !a && b {
        Ordering::Less
    } else if a && !b {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// `first`, unless it is `Equal`: then `next`.
pub open spec fn then(first: Ordering, next: Ordering) -> Ordering {
    if first == Ordering::Equal {
        next
    } else {
        first
    }
}

/// The order of entries: by `nb`, then `keyless` (a revocation is greater),
/// then `fp32` (bytewise), then `na`.
pub open spec fn order_spec(a: EntryMeta, b: EntryMeta) -> Ordering {
    then(
        cmp_int(a.nb as int, b.nb as int),
        then(
            cmp_bool(a.keyless, b.keyless),
            then(lex(a.fp32@, b.fp32@, 0), cmp_int(a.na as int, b.na as int)),
        ),
    )
}

/// `a` outranks `b`: it supersedes `b` in a slot.
pub open spec fn outranks(a: EntryMeta, b: EntryMeta) -> bool {
    order_spec(a, b) == Ordering::Greater
}

pub open spec fn flip(o: Ordering) -> Ordering {
    match o {
        Ordering::Less => Ordering::Greater,
        Ordering::Greater => Ordering::Less,
        Ordering::Equal => Ordering::Equal,
    }
}

fn fp_cmp(a: &[u8; 32], b: &[u8; 32]) -> (r: Ordering)
    ensures
        r == lex(a@, b@, 0),
{
    let mut i: usize = 0;
    while i < 32
        invariant
            i <= 32,
            a@.len() == 32,
            b@.len() == 32,
            lex(a@, b@, 0) == lex(a@, b@, i as int),
        decreases 32 - i,
    {
        if a[i] < b[i] {
            return Ordering::Less;
        }
        if a[i] > b[i] {
            return Ordering::Greater;
        }
        i += 1;
    }
    Ordering::Equal
}

fn int_cmp(a: i64, b: i64) -> (r: Ordering)
    ensures
        r == cmp_int(a as int, b as int),
{
    if a < b {
        Ordering::Less
    } else if a > b {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Compares two entries: `Greater` if `a` supersedes `b` (see
/// [`order_spec`]).
pub fn order(a: &EntryMeta, b: &EntryMeta) -> (r: Ordering)
    ensures
        r == order_spec(*a, *b),
{
    if let o @ (Ordering::Less | Ordering::Greater) = int_cmp(a.nb, b.nb) {
        return o;
    }
    if !a.keyless && b.keyless {
        return Ordering::Less;
    }
    if a.keyless && !b.keyless {
        return Ordering::Greater;
    }
    if let o @ (Ordering::Less | Ordering::Greater) = fp_cmp(&a.fp32, &b.fp32) {
        return o;
    }
    int_cmp(a.na, b.na)
}

proof fn lemma_lex_flip(a: Seq<u8>, b: Seq<u8>, i: int)
    ensures
        lex(b, a, i) == flip(lex(a, b, i)),
    decreases a.len() - i,
{
    if 0 <= i < a.len() && i < b.len() && a[i] == b[i] {
        lemma_lex_flip(a, b, i + 1);
    }
}

proof fn lemma_lex_refl(a: Seq<u8>, i: int)
    ensures
        lex(a, a, i) == Ordering::Equal,
    decreases a.len() - i,
{
    if 0 <= i < a.len() {
        lemma_lex_refl(a, i + 1);
    }
}

/// Equal-length sequences compare `Equal` from `i` only if they agree from
/// `i` on.
proof fn lemma_lex_equal(a: Seq<u8>, b: Seq<u8>, i: int)
    requires
        a.len() == b.len(),
        0 <= i,
        lex(a, b, i) == Ordering::Equal,
    ensures
        forall|j: int| i <= j < a.len() ==> a[j] == b[j],
    decreases a.len() - i,
{
    if i < a.len() {
        lemma_lex_equal(a, b, i + 1);
    }
}

proof fn lemma_lex_trans(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>, i: int)
    requires
        lex(a, b, i) == Ordering::Greater,
        lex(b, c, i) == Ordering::Greater,
    ensures
        lex(a, c, i) == Ordering::Greater,
    decreases a.len() - i,
{
    if a[i] == b[i] && b[i] == c[i] {
        lemma_lex_trans(a, b, c, i + 1);
    }
}

/// Entries comparing `Equal` are the same entry.
pub proof fn lemma_equal_same(a: EntryMeta, b: EntryMeta)
    requires
        order_spec(a, b) == Ordering::Equal,
    ensures
        a == b,
{
    lemma_lex_equal(a.fp32@, b.fp32@, 0);
    assert(a.fp32 =~= b.fp32);
}

pub proof fn lemma_order_flip(a: EntryMeta, b: EntryMeta)
    ensures
        order_spec(b, a) == flip(order_spec(a, b)),
{
    lemma_lex_flip(a.fp32@, b.fp32@, 0);
}

pub proof fn lemma_order_trans(a: EntryMeta, b: EntryMeta, c: EntryMeta)
    requires
        outranks(a, b),
        outranks(b, c),
    ensures
        outranks(a, c),
{
    if a.nb == b.nb && b.nb == c.nb && a.keyless == b.keyless && b.keyless == c.keyless {
        let (fa, fb, fc) = (a.fp32@, b.fp32@, c.fp32@);
        if lex(fa, fb, 0) == Ordering::Equal {
            lemma_lex_equal(fa, fb, 0);
            assert(a.fp32 =~= b.fp32);
        } else if lex(fb, fc, 0) == Ordering::Equal {
            lemma_lex_equal(fb, fc, 0);
            assert(b.fp32 =~= c.fp32);
        } else {
            lemma_lex_trans(fa, fb, fc, 0);
        }
    }
}

pub proof fn lemma_irreflexive(a: EntryMeta)
    ensures
        !outranks(a, a),
{
    lemma_lex_refl(a.fp32@, 0);
}

/// Distinct entries are comparable, one way only.
pub proof fn lemma_total(a: EntryMeta, b: EntryMeta)
    ensures
        a != b ==> outranks(a, b) || outranks(b, a),
        outranks(a, b) ==> !outranks(b, a),
{
    lemma_order_flip(a, b);
    if order_spec(a, b) == Ordering::Equal {
        lemma_equal_same(a, b);
    }
}

/// [`order`] is a strict total order on [`EntryMeta`]: irreflexive,
/// asymmetric, transitive, and total (distinct entries are comparable).
pub proof fn lemma_strict_total()
    ensures
        forall|a: EntryMeta| !#[trigger] outranks(a, a),
        forall|a: EntryMeta, b: EntryMeta| #[trigger]
            outranks(a, b) ==> !#[trigger] outranks(b, a),
        forall|a: EntryMeta, b: EntryMeta, c: EntryMeta|
            #[trigger] outranks(a, b) && #[trigger] outranks(b, c) ==> outranks(a, c),
        forall|a: EntryMeta, b: EntryMeta|
            a != b ==> #[trigger] outranks(a, b) || #[trigger] outranks(b, a),
{
    assert forall|a: EntryMeta| !#[trigger] outranks(a, a) by {
        lemma_irreflexive(a);
    }
    assert forall|a: EntryMeta, b: EntryMeta| #[trigger] outranks(a, b) implies !#[trigger] outranks(
        b,
        a,
    ) by {
        lemma_total(a, b);
    }
    assert forall|a: EntryMeta, b: EntryMeta, c: EntryMeta|
        #[trigger] outranks(a, b) && #[trigger] outranks(b, c) implies outranks(a, c) by {
        lemma_order_trans(a, b, c);
    }
    assert forall|a: EntryMeta, b: EntryMeta|
        a != b implies #[trigger] outranks(a, b) || #[trigger] outranks(b, a) by {
        lemma_total(a, b);
    }
}

// -------------------------------------------------------------------
// Merging entries
// -------------------------------------------------------------------

/// The greater of `a` and `b`.
pub open spec fn max_entry(a: EntryMeta, b: EntryMeta) -> EntryMeta {
    if outranks(b, a) {
        b
    } else {
        a
    }
}

/// The winner of two entries for one slot: the greater under [`order`].
pub fn merge_entry(a: &EntryMeta, b: &EntryMeta) -> (r: EntryMeta)
    ensures
        r == max_entry(*a, *b),
{
    match order(b, a) {
        Ordering::Greater => *b,
        _ => *a,
    }
}

/// `m` is a greatest element of `s`.
pub open spec fn is_max(m: EntryMeta, s: Set<EntryMeta>) -> bool {
    s.contains(m) && forall|x: EntryMeta| #[trigger] s.contains(x) ==> !outranks(x, m)
}

/// A set has at most one greatest element.
proof fn lemma_max_unique(m1: EntryMeta, m2: EntryMeta, s: Set<EntryMeta>)
    requires
        is_max(m1, s),
        is_max(m2, s),
    ensures
        m1 == m2,
{
    if m1 != m2 {
        lemma_strict_total();
        assert(!outranks(m1, m2) && !outranks(m2, m1));
    }
}

proof fn lemma_max_entry_is_max(a: EntryMeta, b: EntryMeta)
    ensures
        is_max(max_entry(a, b), set![a, b]),
{
    lemma_strict_total();
    assert(set![a, b].contains(a) && set![a, b].contains(b));
}

/// [`max_entry`] is commutative, idempotent, and an upper bound of both.
pub proof fn lemma_max_entry_comm(a: EntryMeta, b: EntryMeta)
    ensures
        max_entry(a, b) == max_entry(b, a),
        max_entry(a, a) == a,
        !outranks(a, max_entry(a, b)),
        !outranks(b, max_entry(a, b)),
        max_entry(a, b) == a || max_entry(a, b) == b,
{
    lemma_strict_total();
}

pub proof fn lemma_max_entry_assoc(a: EntryMeta, b: EntryMeta, c: EntryMeta)
    ensures
        max_entry(max_entry(a, b), c) == max_entry(a, max_entry(b, c)),
{
    let s = set![a, b, c];
    lemma_strict_total();
    let l = max_entry(max_entry(a, b), c);
    let r = max_entry(a, max_entry(b, c));
    assert(s.contains(a) && s.contains(b) && s.contains(c));
    assert(is_max(l, s));
    assert(is_max(r, s));
    lemma_max_unique(l, r, s);
}

// -------------------------------------------------------------------
// Books
// -------------------------------------------------------------------

/// One CA's partition: overlay address to its winning entry.
pub type PartSpec = Map<nat, EntryMeta>;

/// A book: CA to its partition.
pub type BookSpec = Map<nat, PartSpec>;

/// The trusted CAs: CA to its bounds.
pub type PoolSpec = Map<nat, CaBounds>;

pub open spec fn merge_part(a: PartSpec, b: PartSpec) -> PartSpec {
    Map::new(
        a.dom() + b.dom(),
        |k: nat|
            if a.contains_key(k) && b.contains_key(k) {
                max_entry(a[k], b[k])
            } else if a.contains_key(k) {
                a[k]
            } else {
                b[k]
            },
    )
}

/// Merges two books slot by slot.
pub open spec fn merge_book(a: BookSpec, b: BookSpec) -> BookSpec {
    Map::new(
        a.dom() + b.dom(),
        |c: nat|
            if a.contains_key(c) && b.contains_key(c) {
                merge_part(a[c], b[c])
            } else if a.contains_key(c) {
                a[c]
            } else {
                b[c]
            },
    )
}

/// `ca`'s partition is kept under `pool`: the CA is in the pool, expired or
/// not.
pub open spec fn retained(pool: PoolSpec, ca: nat) -> bool {
    pool.contains_key(ca)
}

/// Drops the partitions of CAs no longer in the pool; every other partition
/// is kept whole.
pub open spec fn reconcile(book: BookSpec, pool: PoolSpec) -> BookSpec {
    Map::new(book.dom().filter(|c: nat| retained(pool, c)), |c: nat| book[c])
}

pub proof fn lemma_merge_part_laws(a: PartSpec, b: PartSpec, c: PartSpec)
    ensures
        merge_part(a, b) == merge_part(b, a),
        merge_part(merge_part(a, b), c) == merge_part(a, merge_part(b, c)),
        merge_part(a, a) == a,
{
    assert forall|k: nat| a.contains_key(k) && b.contains_key(k) implies #[trigger] max_entry(
        a[k],
        b[k],
    ) == max_entry(b[k], a[k]) by {
        lemma_max_entry_comm(a[k], b[k]);
    }
    assert(merge_part(a, b) =~= merge_part(b, a));
    lemma_merge_part_assoc(a, b, c);
    assert forall|k: nat| a.contains_key(k) implies #[trigger] max_entry(a[k], a[k]) == a[k] by {
        lemma_max_entry_comm(a[k], a[k]);
    }
    assert(merge_part(a, a) =~= a);
}

proof fn lemma_merge_part_assoc(a: PartSpec, b: PartSpec, c: PartSpec)
    ensures
        merge_part(merge_part(a, b), c) == merge_part(a, merge_part(b, c)),
{
    let l = merge_part(merge_part(a, b), c);
    let r = merge_part(a, merge_part(b, c));
    assert forall|k: nat| #[trigger] l.contains_key(k) implies l[k] == r[k] by {
        if a.contains_key(k) && b.contains_key(k) && c.contains_key(k) {
            lemma_max_entry_assoc(a[k], b[k], c[k]);
        }
    }
    assert(l =~= r);
}

/// Book merging is commutative, associative, and idempotent.
pub proof fn lemma_merge_book_laws(a: BookSpec, b: BookSpec, c: BookSpec)
    ensures
        merge_book(a, b) == merge_book(b, a),
        merge_book(merge_book(a, b), c) == merge_book(a, merge_book(b, c)),
        merge_book(a, a) == a,
{
    assert forall|k: nat| a.contains_key(k) && b.contains_key(k) implies #[trigger] merge_part(
        a[k],
        b[k],
    ) == merge_part(b[k], a[k]) by {
        lemma_merge_part_laws(a[k], b[k], a[k]);
    }
    assert(merge_book(a, b) =~= merge_book(b, a));
    lemma_merge_book_assoc(a, b, c);
    assert forall|k: nat| a.contains_key(k) implies #[trigger] merge_part(a[k], a[k]) == a[k] by {
        lemma_merge_part_laws(a[k], a[k], a[k]);
    }
    assert(merge_book(a, a) =~= a);
}

proof fn lemma_merge_book_assoc(a: BookSpec, b: BookSpec, c: BookSpec)
    ensures
        merge_book(merge_book(a, b), c) == merge_book(a, merge_book(b, c)),
{
    let l = merge_book(merge_book(a, b), c);
    let r = merge_book(a, merge_book(b, c));
    assert forall|k: nat| #[trigger] l.contains_key(k) implies l[k] == r[k] by {
        if a.contains_key(k) && b.contains_key(k) && c.contains_key(k) {
            lemma_merge_part_laws(a[k], b[k], c[k]);
        }
    }
    assert(l =~= r);
}

/// `a`'s slot `(ca, ip)` survives in `b`, at the same or a greater entry.
pub open spec fn kept(a: BookSpec, b: BookSpec, ca: nat, ip: nat) -> bool {
    a.contains_key(ca) && a[ca].contains_key(ip) ==> {
        &&& b.contains_key(ca)
        &&& b[ca].contains_key(ip)
        &&& !outranks(a[ca][ip], b[ca][ip])
    }
}

/// Merging never drops or lowers a slot.
pub proof fn lemma_merge_monotone(a: BookSpec, other: BookSpec, ca: nat, ip: nat)
    ensures
        kept(a, merge_book(a, other), ca, ip),
{
    if a.contains_key(ca) && a[ca].contains_key(ip) {
        lemma_irreflexive(a[ca][ip]);
        if other.contains_key(ca) && other[ca].contains_key(ip) {
            lemma_max_entry_comm(a[ca][ip], other[ca][ip]);
        }
    }
}

/// Per-CA no-resurrection: reconciling keeps the whole partition of a CA in
/// the pool.
pub proof fn lemma_reconcile_keeps(book: BookSpec, pool: PoolSpec, ca: nat)
    requires
        book.contains_key(ca),
        retained(pool, ca),
    ensures
        reconcile(book, pool).contains_key(ca),
        reconcile(book, pool)[ca] == book[ca],
{
}

// -------------------------------------------------------------------
// Book histories and resolution
// -------------------------------------------------------------------

/// A book mutation: a merge with another book (local admissions and sync
/// alike), or a reconcile against a pool.
pub enum BookOp {
    Merge(BookSpec),
    Reconcile(PoolSpec),
}

pub open spec fn apply(book: BookSpec, op: BookOp) -> BookSpec {
    match op {
        BookOp::Merge(other) => merge_book(book, other),
        BookOp::Reconcile(pool) => reconcile(book, pool),
    }
}

/// `books[i + 1]` is `ops[i]` applied to `books[i]`. No clock: the book
/// operations do not read one, so a history holds whatever the clocks did.
pub open spec fn history(books: Seq<BookSpec>, ops: Seq<BookOp>) -> bool {
    &&& books.len() == ops.len() + 1
    &&& forall|i: int| 0 <= i < ops.len() ==> books[i + 1] == apply(books[i], #[trigger] ops[i])
}

/// Every reconcile in `ops` keeps `ca` in the pool (expired or not).
pub open spec fn keeps_trusting(ops: Seq<BookOp>, ca: nat) -> bool {
    forall|i: int|
        0 <= i < ops.len() ==> (#[trigger] ops[i] matches BookOp::Reconcile(pool) ==> pool.contains_key(
            ca,
        ))
}

/// `book` still holds, under `ca`, an entry for `ip` outranking `old`.
pub open spec fn shadows(book: BookSpec, ca: nat, ip: nat, old: EntryMeta) -> bool {
    &&& book.contains_key(ca)
    &&& book[ca].contains_key(ip)
    &&& outranks(book[ca][ip], old)
}

proof fn lemma_step_shadows(book: BookSpec, op: BookOp, ca: nat, ip: nat, old: EntryMeta)
    requires
        shadows(book, ca, ip, old),
        op matches BookOp::Reconcile(pool) ==> pool.contains_key(ca),
    ensures
        shadows(apply(book, op), ca, ip, old),
{
    match op {
        BookOp::Merge(other) => {
            lemma_merge_monotone(book, other, ca, ip);
            let next = merge_book(book, other)[ca][ip];
            if next != book[ca][ip] {
                lemma_strict_total();
                assert(outranks(next, book[ca][ip]));
            }
        },
        BookOp::Reconcile(pool) => {
            lemma_reconcile_keeps(book, pool, ca);
        },
    }
}

/// No resurrection: an entry for `ip` under `ca` outranking `old` stays in
/// the book, outranking `old`, after every later merge and reconcile, for as
/// long as the pool keeps `ca` (expired or not). Nothing is required of
/// `old` or its CA: the shadow holds across CA rotations, after `old`'s CA
/// expires or leaves the pool, and whatever the clocks did. With
/// [`lemma_resolve_shadowed`], `old` is never resolved.
pub proof fn lemma_no_resurrection(
    books: Seq<BookSpec>,
    ops: Seq<BookOp>,
    ca: nat,
    ip: nat,
    old: EntryMeta,
)
    requires
        history(books, ops),
        keeps_trusting(ops, ca),
        shadows(books[0], ca, ip, old),
    ensures
        forall|i: int| 0 <= i < books.len() ==> shadows(#[trigger] books[i], ca, ip, old),
    decreases ops.len(),
{
    if ops.len() > 0 {
        let n = ops.len() - 1;
        let (b0, o0) = (books.drop_last(), ops.drop_last());
        assert(history(b0, o0)) by {
            assert forall|i: int| 0 <= i < o0.len() implies b0[i + 1] == apply(
                b0[i],
                #[trigger] o0[i],
            ) by {
                assert(books[i + 1] == apply(books[i], ops[i]));
            }
        }
        assert(keeps_trusting(o0, ca)) by {
            assert forall|i: int| 0 <= i < o0.len() implies (#[trigger] o0[i] matches BookOp::Reconcile(
                pool,
            ) ==> pool.contains_key(ca)) by {
                assert(o0[i] == ops[i]);
            }
        }
        lemma_no_resurrection(b0, o0, ca, ip, old);
        assert(shadows(books[n], ca, ip, old)) by {
            assert(b0[n] == books[n]);
        }
        assert(ops[n] matches BookOp::Reconcile(pool) ==> pool.contains_key(ca));
        lemma_step_shadows(books[n], ops[n], ca, ip, old);
        assert forall|i: int| 0 <= i < books.len() implies shadows(
            #[trigger] books[i],
            ca,
            ip,
            old,
        ) by {
            if i < n + 1 {
                assert(b0[i] == books[i]);
            }
        }
    }
}

/// The greatest entry of a slice (the winners of one address across the
/// CAs of the pool), `None` if it is empty.
pub fn resolve_slice(entries: &[EntryMeta]) -> (r: Option<EntryMeta>)
    ensures
        r is None <==> entries@.len() == 0,
        r matches Some(w) ==> {
            &&& entries@.contains(w)
            &&& forall|i: int| 0 <= i < entries@.len() ==> !outranks(#[trigger] entries@[i], w)
        },
{
    if entries.is_empty() {
        return None;
    }
    let mut best = entries[0];
    proof {
        lemma_irreflexive(best);
    }
    let mut i: usize = 1;
    while i < entries.len()
        invariant
            1 <= i <= entries@.len(),
            entries@.contains(best),
            forall|j: int| 0 <= j < i ==> !outranks(#[trigger] entries@[j], best),
        decreases entries@.len() - i,
    {
        let e = entries[i];
        if let Ordering::Greater = order(&e, &best) {
            proof {
                assert forall|j: int| 0 <= j <= i implies !outranks(#[trigger] entries@[j], e) by {
                    lemma_irreflexive(e);
                    if outranks(entries@[j], e) {
                        lemma_order_trans(entries@[j], e, best);
                    }
                }
            }
            best = e;
        }
        i += 1;
    }
    Some(best)
}

/// If some entry of a slice outranks `old`, so does its resolution: `old` is
/// never resolved while a retained partition shadows it.
pub proof fn lemma_resolve_shadowed(entries: Seq<EntryMeta>, w: EntryMeta, old: EntryMeta, i: int)
    requires
        0 <= i < entries.len(),
        outranks(entries[i], old),
        forall|j: int| 0 <= j < entries.len() ==> !outranks(#[trigger] entries[j], w),
    ensures
        outranks(w, old),
        w != old,
{
    lemma_irreflexive(old);
    lemma_total(w, entries[i]);
    if w != entries[i] {
        lemma_order_trans(w, entries[i], old);
    }
}

} // verus!
#[cfg(test)]
mod tests {
    use super::*;

    fn e(nb: i64, na: i64, keyless: bool, fp: u8) -> EntryMeta {
        EntryMeta {
            nb,
            na,
            keyless,
            fp32: [fp; 32],
        }
    }

    #[test]
    fn order_ranks_nb_then_keyless_then_fp() {
        assert_eq!(
            order(&e(2, 9, false, 0), &e(1, 9, true, 9)),
            Ordering::Greater
        );
        assert_eq!(
            order(&e(1, 9, true, 0), &e(1, 9, false, 9)),
            Ordering::Greater
        );
        assert_eq!(
            order(&e(1, 9, false, 1), &e(1, 9, false, 2)),
            Ordering::Less
        );
        assert_eq!(
            order(&e(1, 9, false, 1), &e(1, 8, false, 1)),
            Ordering::Greater
        );
        assert_eq!(
            order(&e(1, 9, false, 1), &e(1, 9, false, 1)),
            Ordering::Equal
        );
        let mut a = e(1, 9, false, 1);
        a.fp32[31] = 2;
        assert_eq!(order(&a, &e(1, 9, false, 1)), Ordering::Greater);
    }

    #[test]
    fn merge_and_resolve_pick_the_greatest() {
        let (a, b, c) = (e(1, 9, false, 1), e(1, 9, true, 0), e(0, 9, false, 9));
        assert_eq!(merge_entry(&a, &b), b);
        assert_eq!(merge_entry(&b, &a), b);
        assert_eq!(resolve_slice(&[a, c, b]), Some(b));
        assert_eq!(resolve_slice(&[]), None);
    }

    #[test]
    fn admission_and_use() {
        let ca = CaBounds { nb: 50, na: 1000 };
        assert!(admissible(ca, e(100, 900, false, 1)));
        // Timeless: a far-future `nb` inside the CA's window is admitted.
        assert!(admissible(ca, e(999, 1000, false, 1)));
        assert!(!admissible(ca, e(49, 900, false, 1)));
        assert!(admissible(ca, e(50, 900, false, 1)));
        assert!(!admissible(ca, e(100, 1001, false, 1)));
        assert!(!admissible(
            CaBounds { nb: -5, na: 1000 },
            e(-1, 900, false, 1)
        ));
        assert!(!admissible(ca, e(9, 9, false, 1)));
        let big = CaBounds {
            nb: 0,
            na: i64::MAX,
        };
        assert!(admissible(big, e(i64::MAX - 1, i64::MAX, false, 1)));
        assert!(usable(e(100, 900, false, 1), 100) && !usable(e(100, 900, false, 1), 900));
        assert!(!usable(e(100, 900, true, 1), 500) && !usable(e(100, 900, false, 1), 99));
    }
}
