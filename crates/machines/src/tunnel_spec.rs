//! Spec vocabulary for [`Tunnel`]'s contracts (`tunnel.rs`) and top-level
//! theorems (`tunnel_theorems.rs`): what a step reads about sessions, the slot
//! invariant, the action ledger, and the calm budget. Everything here is ghost
//! code, erased from ordinary builds.

use vstd::prelude::*;

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::Instant;

verus! {

// ---- time and session facts ---------------------------------------------

pub open spec fn plus(a: u64, d: u64) -> u64 {
    if a + d > u64::MAX {
        u64::MAX
    } else {
        (a + d) as u64
    }
}

pub open spec fn ns(t: Option<Instant>) -> Option<u64> {
    match t {
        Some(t) => Some(t.nanos()),
        None => None,
    }
}

pub open spec fn lookup<A, C>(s: Seq<Facts<A, C>>, id: u32) -> Option<Facts<A, C>>
    decreases s.len(),
{
    if s.len() == 0 {
        None
    } else if s[0].id == id {
        Some(s[0])
    } else {
        lookup(s.skip(1), id)
    }
}

pub open spec fn project<A, C>(f: Facts<A, C>) -> Seen {
    Seen {
        initiator: f.initiator,
        created: f.created.nanos(),
        last_rx: ns(f.last_rx),
        expires: ns(f.expires),
        spent: f.spent,
        invalid: f.invalid,
        counter_rekey: f.counter_rekey,
    }
}

/// What a step assumes about a session the snapshot lacks (a caller bug):
/// already expired and spent, so it is dropped rather than sent on.
pub open spec fn gone() -> Seen {
    Seen {
        initiator: false,
        created: 0,
        last_rx: None,
        expires: Some(0),
        spent: true,
        invalid: None,
        counter_rekey: false,
    }
}

/// What a step reads about session `id` ([`Snapshot::seen`]).
pub open spec fn seen<A, C>(v: Snapshot<A, C>, id: u32) -> Seen {
    match lookup(v.sessions@, id) {
        Some(f) => project(f),
        None => gone(),
    }
}

pub open spec fn live(f: Seen, now: u64) -> bool {
    match f.expires {
        Some(e) => now < e,
        None => true,
    }
}

/// The peer has sent on the session.
pub open spec fn proven(f: Seen) -> bool {
    f.last_rx is Some
}

/// A responder session the initiator has not used yet.
pub open spec fn unconfirmed(f: Seen) -> bool {
    !f.initiator && !proven(f)
}

/// Younger than [`UNCONFIRMED_TIMEOUT`].
pub open spec fn young(f: Seen, now: u64) -> bool {
    now < f.created + UNCONFIRMED_NS
}

/// `o` received traffic at least [`UNCONFIRMED_TIMEOUT`] after `s` was created.
pub open spec fn heard_late(s: Seen, o: Seen) -> bool {
    match o.last_rx {
        Some(r) => r >= s.created + UNCONFIRMED_NS,
        None => false,
    }
}

/// Every session in the snapshot is valid and unspent (the outage lemmas'
/// world: certificates and counters outlast the run).
pub open spec fn lasting<A, C>(v: Snapshot<A, C>) -> bool {
    forall|x: u32| #[trigger] lookup(v.sessions@, x) is Some ==> {
        &&& seen(v, x).invalid is None
        &&& !seen(v, x).spent
    }
}

// ---- slots ----------------------------------------------------------------

/// Session `x` sits in one of the three slots.
pub open(crate) spec fn held(t: Tunnel, x: u32) -> bool {
    t.current == Some(x) || t.previous == Some(x) || t.next == Some(x)
}

pub open(crate) spec fn holds(t: Tunnel) -> bool {
    t.current is Some || t.previous is Some || t.next is Some
}

pub open(crate) spec fn round_of(t: Tunnel) -> Option<Round> {
    match t.attempt {
        Some(a) => a.round,
        None => None,
    }
}

pub open(crate) spec fn open_round(t: Tunnel) -> Option<u32> {
    match round_of(t) {
        Some(r) => Some(r.index),
        None => None,
    }
}

pub open(crate) spec fn open_order(t: Tunnel) -> Option<Order> {
    match round_of(t) {
        Some(r) => r.order,
        None => None,
    }
}

pub open(crate) spec fn timing_of(t: Tunnel) -> Timing {
    t.timing
}

pub open(crate) spec fn tries(t: Tunnel) -> Option<u8> {
    match t.attempt {
        Some(a) => Some(a.tries),
        None => None,
    }
}

/// No round was opened (an existing one may have been shut).
pub open(crate) spec fn no_new_round(t0: Tunnel, t1: Tunnel) -> bool {
    open_round(t1) is Some ==> open_round(t1) == open_round(t0)
}

pub open spec fn differ(a: Option<u32>, b: Option<u32>) -> bool {
    a is Some && b is Some ==> a != b
}

/// Held sessions are pairwise distinct and distinct from the open round.
pub open(crate) spec fn distinct(t: Tunnel) -> bool {
    &&& differ(t.current, t.previous)
    &&& differ(t.current, t.next)
    &&& differ(t.previous, t.next)
    &&& match open_round(t) {
        Some(r) => !held(t, r),
        None => true,
    }
}

pub open(crate) spec fn inv_core(t: Tunnel) -> bool {
    &&& distinct(t)
    // Our open round and the peer's pending session exclude each other.
    &&& (round_of(t) is Some ==> t.next is None)
    &&& (t.attempt is Some ==> t.attempt.unwrap().tries <= t.timing.retries)
}

/// The confirmation targets a held session (or `y`, just taken from a slot).
pub open(crate) spec fn confirm_ok_or(t: Tunnel, y: u32) -> bool {
    match t.confirm {
        Some(k) => (held(t, k.index) || k.index == y) && 0 < k.left <= CONFIRM_TRIES,
        None => true,
    }
}

pub open(crate) spec fn confirm_ok(t: Tunnel) -> bool {
    match t.confirm {
        Some(k) => held(t, k.index) && 0 < k.left <= CONFIRM_TRIES,
        None => true,
    }
}

/// The structural slot invariant ([`Tunnel::check_invariants`] checks it at
/// run time, with the snapshot-dependent `published` check that `step`
/// proves directly).
pub open(crate) spec fn inv(t: Tunnel) -> bool {
    &&& inv_core(t)
    &&& confirm_ok(t)
    &&& (t.check_at is Some <==> holds(t))
}

/// The state right after session `y` was taken out of its slot.
pub open(crate) spec fn taken(t: Tunnel, y: u32) -> bool {
    &&& inv_core(t)
    &&& !held(t, y)
    &&& confirm_ok_or(t, y)
    &&& t.check_at is Some
}

/// The confirmation only ever ends when its session is removed.
pub open(crate) spec fn confirm_kept(t0: Tunnel, t1: Tunnel) -> bool {
    t1.confirm == t0.confirm || (t1.confirm is None && !held(t1, t0.confirm.unwrap().index))
}

/// The active sending session: `current`, if live.
pub open(crate) spec fn primary<A, C>(t: Tunnel, v: Snapshot<A, C>, now: u64) -> Option<
    u32,
> {
    match t.current {
        Some(s) => if live(seen(v, s), now) {
            Some(s)
        } else {
            None
        },
        None => None,
    }
}

/// The newest live peer-proven session: `current`, else `previous`.
pub open(crate) spec fn top<A, C>(t: Tunnel, v: Snapshot<A, C>, now: u64) -> Option<u32> {
    let ok = |s: u32| live(seen(v, s), now) && proven(seen(v, s));
    if t.current is Some && ok(t.current.unwrap()) {
        t.current
    } else if t.previous is Some && ok(t.previous.unwrap()) {
        t.previous
    } else {
        None
    }
}

/// The published primary and top are untouched.
pub open(crate) spec fn same_pub(t0: Tunnel, t1: Tunnel) -> bool {
    t1.published == t0.published && t1.published_top == t0.published_top
}

/// Every change of the published primary or top from `t0` to `t1` is
/// announced in `out`.
pub open(crate) spec fn announced(t0: Tunnel, t1: Tunnel, out: Seq<Action>) -> bool {
    &&& t1.published != t0.published ==> out.contains(Action::Primary(t1.published))
    &&& t1.published_top != t0.published_top ==> out.contains(Action::Top(t1.published_top))
}

/// No active attempt is superseded by a proven primary session.
pub open(crate) spec fn settled<A, C>(t: Tunnel, v: Snapshot<A, C>, now: u64) -> bool {
    t.attempt is Some && primary(t, v, now) is Some && proven(seen(v, primary(t, v, now).unwrap()))
        ==> t.attempt.unwrap().from == primary(t, v, now)
}

/// Some held session is unproven and young: a new round must wait.
pub open(crate) spec fn waits<A, C>(t: Tunnel, v: Snapshot<A, C>, now: u64) -> bool {
    exists|x: u32| #[trigger]
        held(t, x) && !proven(seen(v, x)) && young(seen(v, x), now)
}

pub open(crate) spec fn check_due(t: Tunnel, now: u64) -> bool {
    t.check_at is Some && now >= t.check_at.unwrap().nanos()
}

// ---- crossing order -----------------------------------------------------

pub open spec fn key_lt(a: Seq<u8>, b: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < 32 && a.subrange(0, i) == b.subrange(0, i) && #[trigger] a[i] < b[i]
}

/// [`Order`]'s derived order: timestamp, then key bytes.
pub open spec fn order_lt(a: Order, b: Order) -> bool {
    a.time < b.time || (a.time == b.time && key_lt(a.initiator@, b.initiator@))
}

/// Whether the tunnel answers a message 1 with order `theirs`.
pub open(crate) spec fn answers(t: Tunnel, theirs: Order) -> bool {
    match open_order(t) {
        Some(o) => order_lt(o, theirs),
        None => true,
    }
}

// ---- the action log -------------------------------------------------------

pub open spec fn removed_id(a: Action) -> Option<u32> {
    match a {
        Action::Removed { s, .. } => Some(s),
        _ => None,
    }
}

pub open spec fn removes(s: Seq<Action>, x: u32) -> bool {
    exists|i: int| 0 <= i < s.len() && #[trigger] removed_id(s[i]) == Some(x)
}

/// No session is reported `Removed` twice (opaque; [`lemma_pushed`] reveals it).
#[verifier::opaque]
pub open spec fn once(s: Seq<Action>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < s.len() && (#[trigger] removed_id(s[i])) is Some ==> removed_id(s[i])
            != #[trigger] removed_id(s[j])
}

/// The last session went down (`Down` is in the log; opaque, [`lemma_pushed`]
/// reveals it).
#[verifier::opaque]
pub open spec fn downs(s: Seq<Action>) -> bool {
    exists|i: int| 0 <= i < s.len() && #[trigger] s[i] is Down
}

/// Some session was reported `Removed` (opaque, like [`downs`]).
#[verifier::opaque]
pub open spec fn removes_any(s: Seq<Action>) -> bool {
    exists|i: int| 0 <= i < s.len() && #[trigger] s[i] is Removed
}

/// The log reports `Removed` at most once per session, never for a held one.
pub open(crate) spec fn ledger_ok(t: Tunnel, s: Seq<Action>) -> bool {
    &&& once(s)
    &&& forall|x: u32| #![trigger held(t, x)] #![trigger removes(s, x)] held(t, x) ==> !removes(s, x)
}

/// [`ledger_ok`], and the log reports `Down` exactly when the step emptied
/// the slots: only with nothing held, and whenever a removal left nothing.
pub open(crate) spec fn clean(t: Tunnel, s: Seq<Action>) -> bool {
    &&& ledger_ok(t, s)
    &&& (downs(s) ==> !holds(t))
    &&& (!holds(t) && removes_any(s) ==> downs(s))
}

/// The log right after a held session was taken from its slot: a held
/// session means no `Down` yet.
pub open(crate) spec fn clean_taken(t: Tunnel, s: Seq<Action>) -> bool {
    &&& ledger_ok(t, s)
    &&& !downs(s)
}

/// `s1` extends `s0` (opaque; its lemmas reveal it).
#[verifier::opaque]
pub open spec fn prefix(s0: Seq<Action>, s1: Seq<Action>) -> bool {
    s0.len() <= s1.len() && forall|i: int| 0 <= i < s0.len() ==> #[trigger] s1[i] == s0[i]
}

/// Each session is either held or reported removed.
pub open(crate) spec fn ledger(t: Tunnel, s: Seq<Action>, x: u32) -> bool {
    held(t, x) || removes(s, x)
}

pub open(crate) spec fn same_ledger(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
) -> bool {
    forall|x: u32| #[trigger] ledger(t1, s1, x) == ledger(t0, s0, x)
}

pub open(crate) spec fn gains(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
    y: u32,
) -> bool {
    forall|x: u32| #[trigger] ledger(t1, s1, x) == (ledger(t0, s0, x) || x == y)
}

/// Like `gains`, but `y` may or may not have been installed.
pub open(crate) spec fn grows(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
    y: u32,
) -> bool {
    forall|x: u32|
        #![trigger ledger(t1, s1, x)]
        #![trigger ledger(t0, s0, x)]
        (ledger(t1, s1, x) ==> ledger(t0, s0, x) || x == y) && (ledger(t0, s0, x) ==> ledger(
            t1,
            s1,
            x,
        ))
}

/// Removals that need a reason the snapshot shows.
pub open spec fn judged(why: Why) -> bool {
    why is NeverConfirmed || why is Replaced
}

/// An orphan: an unconfirmed, old responder session whose peer has since
/// sent on another session.
pub open spec fn orphan<A, C>(v: Snapshot<A, C>, s: u32, now: u64) -> bool {
    &&& unconfirmed(seen(v, s))
    &&& !young(seen(v, s), now)
    &&& exists|o: u32| o != s && #[trigger] heard_late(seen(v, s), seen(v, o))
}

/// A removal's reason holds: only orphans are `NeverConfirmed`, and only
/// young sessions are `Replaced`.
pub open spec fn just<A, C>(a: Action, v: Snapshot<A, C>, now: u64) -> bool {
    match a {
        Action::Removed { s, why: Why::NeverConfirmed } => orphan(v, s, now),
        Action::Removed { s, why: Why::Replaced } => young(seen(v, s), now),
        _ => true,
    }
}

/// Every removal's reason holds (opaque to keep contracts cheap; its lemmas
/// reveal it).
#[verifier::opaque]
pub open spec fn fair<A, C>(s: Seq<Action>, v: Snapshot<A, C>, now: u64) -> bool {
    forall|i: int| 0 <= i < s.len() ==> just(#[trigger] s[i], v, now)
}

/// Action kinds the contracts count.
pub enum Kind {
    Send,
    Keepalive,
    Disarm,
    Data,
    Touch,
    Judged,
    Build,
}

/// Handing the attempt's queued packets to a session.
pub open spec fn is_data(a: Action) -> bool {
    match a {
        Action::Done { on, .. } => on is Some,
        _ => false,
    }
}

/// Sends spend the calm budget: handshake rounds (`Build` requests one,
/// `Send` transmits it), confirmation tests, keepalives, and queued data.
pub open spec fn is_kind(a: Action, k: Kind) -> bool {
    match k {
        Kind::Send => a is Build || a is Send || a is Test || a is Keepalive || is_data(a),
        Kind::Keepalive => a is Keepalive,
        Kind::Disarm => a == Action::Dead { disarm: true },
        Kind::Data => is_data(a),
        // Packets on a session (they may arm the dead-peer timer).
        Kind::Touch => a is Test || a is Keepalive || is_data(a),
        Kind::Judged => match a {
            Action::Removed { why, .. } => judged(why),
            _ => false,
        },
        Kind::Build => a is Build,
    }
}

pub open spec fn bit(a: Action, k: Kind) -> nat {
    if is_kind(a, k) {
        1
    } else {
        0
    }
}

/// How many actions of each [`Kind`] (in declaration order).
pub type Tally = (nat, nat, nat, nat, nat, nat, nat);

pub open spec fn bits(a: Action) -> Tally {
    (
        bit(a, Kind::Send),
        bit(a, Kind::Keepalive),
        bit(a, Kind::Disarm),
        bit(a, Kind::Data),
        bit(a, Kind::Touch),
        bit(a, Kind::Judged),
        bit(a, Kind::Build),
    )
}

pub open spec fn sum(a: Tally, b: Tally) -> Tally {
    (a.0 + b.0, a.1 + b.1, a.2 + b.2, a.3 + b.3, a.4 + b.4, a.5 + b.5, a.6 + b.6)
}

pub open spec fn tally(s: Seq<Action>) -> Tally
    decreases s.len(),
{
    if s.len() == 0 {
        (0, 0, 0, 0, 0, 0, 0)
    } else {
        sum(tally(s.drop_last()), bits(s.last()))
    }
}

pub open spec fn count(s: Seq<Action>, k: Kind) -> nat {
    let t = tally(s);
    match k {
        Kind::Send => t.0,
        Kind::Keepalive => t.1,
        Kind::Disarm => t.2,
        Kind::Data => t.3,
        Kind::Touch => t.4,
        Kind::Judged => t.5,
        Kind::Build => t.6,
    }
}

pub open spec fn quiet(s0: Seq<Action>, s1: Seq<Action>) -> bool {
    tally(s1) == tally(s0)
}

pub open spec fn adds(s0: Seq<Action>, s1: Seq<Action>, a: Action) -> bool {
    tally(s1) == sum(tally(s0), bits(a))
}

pub open spec fn judged_only(s0: Seq<Action>, s1: Seq<Action>) -> bool {
    let (a, b) = (tally(s0), tally(s1));
    &&& b.0 == a.0 && b.1 == a.1 && b.2 == a.2 && b.3 == a.3 && b.4 == a.4 && b.6 == a.6
    &&& b.5 >= a.5
}

/// Postcondition of `emit` for appending one action.
pub open spec fn pushed(s0: Seq<Action>, s1: Seq<Action>, a: Action) -> bool {
    &&& s1 == s0.push(a)
    &&& prefix(s0, s1)
    &&& adds(s0, s1, a)
    &&& forall|x: u32| #[trigger] removes(s1, x) == (removes(s0, x) || removed_id(a) == Some(x))
    &&& downs(s1) == (downs(s0) || a is Down)
    &&& removes_any(s1) == (removes_any(s0) || a is Removed)
    &&& (once(s0) && (removed_id(a) is Some ==> !removes(s0, removed_id(a).unwrap())) ==> once(s1))
}

pub open(crate) spec fn emptied(t0: Tunnel, t1: Tunnel) -> bool {
    &&& t1.current == t0.current || t1.current is None
    &&& t1.previous == t0.previous || t1.previous is None
    &&& t1.next == t0.next || t1.next is None
}

/// Removal-only change: slots shrink, nothing else moves, nothing counted
/// but judged removals is added.
pub open(crate) spec fn shrinks(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
) -> bool {
    &&& t1.timing == t0.timing
    &&& t1.attempt == t0.attempt
    &&& confirm_kept(t0, t1)
    &&& (holds(t1) ==> holds(t0))
    &&& (t1.looked_at == t0.looked_at || !holds(t1))
    &&& (t1.check_at == t0.check_at || !holds(t1))
    &&& t1.published == t0.published
    &&& t1.published_top == t0.published_top
    &&& emptied(t0, t1)
    &&& judged_only(s0, s1)
}

// ---- the calm budget ------------------------------------------------------

/// The data path's timestamps are not in the future.
pub open spec fn wf<A, C>(v: Snapshot<A, C>, now: u64) -> bool {
    &&& (v.last_tx is Some ==> v.last_tx.unwrap().nanos() <= now)
    &&& (v.last_peer_rx is Some ==> v.last_peer_rx.unwrap().nanos() <= now)
}

pub open spec fn fresher(a: Option<Instant>, than: Option<Instant>) -> bool {
    a is Some && (than is None || a.unwrap().nanos() > than.unwrap().nanos())
}

/// Traffic passed in either direction since `than`.
pub open spec fn newer<A, C>(v: Snapshot<A, C>, than: Option<Instant>) -> bool {
    fresher(v.last_tx, than) || fresher(v.last_peer_rx, than)
}

pub type B6 = (int, int, int, int, int, int);

/// The calm budget after the actions `s` of the current step, most
/// significant first: `(owed_keepalive, confirm_left, flushable,
/// unanswered, unchecked_traffic, 2 * tries_left + awaiting)`.
///
/// `flushable` is an attempt that a proven `current` other than the one it
/// rekeys could still supersede (handing it queued packets).
pub open(crate) spec fn b6<A, C>(t: Tunnel, v: Snapshot<A, C>, s: Seq<Action>) -> B6 {
    (
        if v.keepalive_since is Some && count(s, Kind::Keepalive) == 0 {
            1
        } else {
            0
        },
        match t.confirm {
            Some(k) => k.left as int,
            None => 0,
        },
        if t.attempt is Some && t.current is Some && t.attempt.unwrap().from != t.current {
            1
        } else {
            0
        },
        if v.dead_since is Some && count(s, Kind::Disarm) == 0 {
            1
        } else {
            0
        },
        if holds(t) && newer(v, t.looked_at) {
            1
        } else {
            0
        },
        match t.attempt {
            Some(a) => 2 * (t.timing.retries as int + 1 - a.tries as int) + if a.awaiting {
                1int
            } else {
                0int
            },
            None => 0,
        },
    )
}

pub open spec fn lex_lt(a: B6, b: B6) -> bool {
    a.0 < b.0 || (a.0 == b.0 && (a.1 < b.1 || (a.1 == b.1 && (a.2 < b.2 || (a.2 == b.2 && (a.3
        < b.3 || (a.3 == b.3 && (a.4 < b.4 || (a.4 == b.4 && a.5 < b.5)))))))))
}

pub open spec fn lex_le(a: B6, b: B6) -> bool {
    lex_lt(a, b) || a == b
}

/// The three most significant components, which packets on a session spend.
pub open spec fn hi_lt(a: B6, b: B6) -> bool {
    a.0 < b.0 || (a.0 == b.0 && (a.1 < b.1 || (a.1 == b.1 && a.2 < b.2)))
}

pub open spec fn hi_le(a: B6, b: B6) -> bool {
    hi_lt(a, b) || (a.0 == b.0 && a.1 == b.1 && a.2 == b.2)
}

/// Sub-step calmness: the budget never rises, every send lowers it, and
/// every packet on a session lowers its most significant part (opaque; the
/// functions that take one step reveal it).
#[verifier::opaque]
pub open(crate) spec fn calm<A, C>(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
    v: Snapshot<A, C>,
) -> bool {
    &&& count(s1, Kind::Send) >= count(s0, Kind::Send)
    &&& count(s1, Kind::Touch) >= count(s0, Kind::Touch)
    &&& lex_le(b6(t1, v, s1), b6(t0, v, s0))
    &&& (count(s1, Kind::Send) > count(s0, Kind::Send) ==> lex_lt(b6(t1, v, s1), b6(t0, v, s0)))
    &&& hi_le(b6(t1, v, s1), b6(t0, v, s0))
    &&& (count(s1, Kind::Touch) > count(s0, Kind::Touch) ==> hi_lt(b6(t1, v, s1), b6(t0, v, s0)))
}

/// No keepalive or dead-peer disarm has happened yet in this step.
pub open spec fn fresh(s: Seq<Action>) -> bool {
    count(s, Kind::Keepalive) == 0 && count(s, Kind::Disarm) == 0
}

// ---- what the parts of a step do ------------------------------------------
//
// Plumbing between the functions' contracts and the theorems: each predicate
// is what one function guarantees beyond the shared invariants.

pub open spec fn scope_of(a: Attempt) -> Scope {
    if a.rekey && a.tries <= REKEY_DIRECT_TRIES {
        Scope::Remote
    } else {
        Scope::All
    }
}

/// The attempt `a` is due, will not wait, and is out of tries.
pub open(crate) spec fn gives_up<A, C>(t: Tunnel, v: Snapshot<A, C>, now: u64) -> bool {
    t.attempt is Some && now >= t.attempt.unwrap().next_at.nanos() && !waits(t, v, now)
        && t.attempt.unwrap().tries >= t.timing.retries
}

/// A held session the periodic check keeps (when nothing is invalid).
pub open spec fn stays<A, C>(v: Snapshot<A, C>, x: u32, now: u64) -> bool {
    &&& live(seen(v, x), now)
    &&& seen(v, x).invalid is None
    &&& !seen(v, x).spent
    &&& (unconfirmed(seen(v, x)) ==> young(seen(v, x), now))
}

pub open spec fn dead_due<A, C>(v: Snapshot<A, C>, now: u64) -> bool {
    v.dead_since is Some && now >= v.dead_since.unwrap().nanos() + DEAD_PEER_NS
}

/// The confirmation of `index` was retried: one try fewer, the next a gap later.
pub open(crate) spec fn retried_confirm(t: Tunnel, index: u32, left: u8, now: u64) -> bool {
    &&& t.confirm is Some
    &&& t.confirm.unwrap().index == index
    &&& t.confirm.unwrap().left == left
    &&& t.confirm.unwrap().next_at.nanos() == plus(now, CONFIRM_GAP_NS)
}

/// A new attempt left by a step: a rekey of the live `current`, not yet tried.
pub open(crate) spec fn new_rekey<A, C>(t: Tunnel, v: Snapshot<A, C>, now: u64) -> bool {
    &&& t.attempt is Some
    &&& t.current is Some
    &&& t.attempt.unwrap().from == t.current
    &&& primary(t, v, now) == t.current
    &&& t.attempt.unwrap().tries == 0
    &&& t.attempt.unwrap().rekey
}

/// Displacing `d` from `next`: a young one is reported replaced, an old one
/// moves to `previous`.
pub open(crate) spec fn displaced<A, C>(
    d: u32,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    &&& young(seen(v, d), now) ==> out.contains(Action::Removed { s: d, why: Why::Replaced })
    &&& !young(seen(v, d), now) ==> t1.previous == Some(d)
}

/// Completing the open round with `s` makes it `current` (confirming it if
/// we initiated it) and ends the attempt, handing it the queued packets.
pub open(crate) spec fn completes<A, C>(
    s: u32,
    v: Snapshot<A, C>,
    now: Instant,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    &&& t1.current == Some(s)
    &&& t1.attempt is None
    &&& out.contains(Action::Done { on: Some(s), end: End::Completed })
    &&& seen(v, s).initiator ==> t1.confirm == Some(
        Confirm { index: s, left: CONFIRM_TRIES, next_at: now },
    )
}

/// `Built` for the awaited try opens its round and sends it.
pub open(crate) spec fn builds(
    t0: Tunnel,
    tries: u8,
    round: Option<Built>,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    round is Some && t0.attempt is Some && t0.attempt.unwrap().tries == tries
        && t0.attempt.unwrap().awaiting ==> {
        let (r, a) = (round.unwrap(), t0.attempt.unwrap());
        &&& t1.attempt == Some(
            Attempt { round: Some(Round { index: r.index, order: r.order }), awaiting: false, ..a },
        )
        &&& out.contains(Action::Opened(r.index))
        &&& out.contains(Action::Send { round: r.index, tries, scope: scope_of(a) })
    }
}

/// One due try: wait for a young unproven session, give up, or build a round.
pub open(crate) spec fn tried<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    s0: Seq<Action>,
    s1: Seq<Action>,
) -> bool {
    match t0.attempt {
        None => t1 == t0 && s1 == s0,
        Some(a) => if waits(t0, v, now) {
            &&& t1.attempt is Some
            &&& t1.attempt.unwrap() == (Attempt { next_at: t1.attempt.unwrap().next_at, ..a })
            &&& s1 == s0
        } else if a.tries >= t0.timing.retries {
            &&& t1.attempt is None
            &&& s1.len() > s0.len()
            &&& s1.last() == (Action::Done {
                on: None,
                end: End::GaveUp { tries: a.tries, started: a.started, rekey: a.rekey },
            })
        } else {
            &&& t1.attempt is Some
            &&& t1.attempt.unwrap() == (Attempt {
                tries: (a.tries + 1) as u8,
                awaiting: true,
                next_at: t1.attempt.unwrap().next_at,
                ..a
            })
            &&& s1 == s0.push(Action::Build { tries: (a.tries + 1) as u8 })
        },
    }
}

/// A due confirmation of an unproven held session sends `Test` and counts
/// down.
pub open(crate) spec fn confirmed<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    &&& (t1.confirm is Some ==> t0.confirm is Some && t1.confirm.unwrap().index
        == t0.confirm.unwrap().index)
    &&& t0.confirm is Some && now >= t0.confirm.unwrap().next_at.nanos() && held(
        t0,
        t0.confirm.unwrap().index,
    ) && !proven(seen(v, t0.confirm.unwrap().index)) ==> {
        let k = t0.confirm.unwrap();
        &&& out.contains(Action::Test(k.index))
        &&& k.left > 1 ==> retried_confirm(t1, k.index, (k.left - 1) as u8, now)
        &&& k.left <= 1 ==> t1.confirm is None
    }
}

/// With nothing invalid, the check keeps a live `current` and a young or
/// confirmed `next`.
pub open(crate) spec fn kept<A, C>(t0: Tunnel, v: Snapshot<A, C>, now: u64, t1: Tunnel) -> bool {
    &&& t0.current is Some && stays(v, t0.current.unwrap(), now) ==> t1.current == t0.current
    &&& t0.next is Some && stays(v, t0.next.unwrap(), now) ==> t1.next == t0.next
}

/// The primary's checks: only a rekey of it starts an attempt, and a due
/// dead-peer timer fires into one.
pub open(crate) spec fn primaried<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    &&& t1.attempt != t0.attempt ==> t0.attempt is None && new_rekey(t1, v, now)
    &&& primary(t0, v, now) is Some && dead_due(v, now) ==> out.contains(
        Action::Dead { disarm: true },
    ) && t1.attempt is Some
}

/// The primary's timers: at most a keepalive, a dead-peer disarm, and a
/// rekey of `p`, which a disarm or new traffic pays for.
pub open(crate) spec fn lived<A, C>(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
    v: Snapshot<A, C>,
    p: u32,
) -> bool {
    let (a, b) = (tally(s0), tally(s1));
    &&& t0.current == Some(p)
    &&& t1 == (Tunnel { attempt: t1.attempt, ..t0 })
    &&& t1.attempt == t0.attempt || {
        &&& t0.attempt is None
        &&& t1.attempt is Some
        &&& t1.attempt.unwrap().from == Some(p)
        &&& t1.attempt.unwrap().tries == 0
        &&& t1.attempt.unwrap().rekey
        &&& !t1.attempt.unwrap().awaiting
        &&& t1.attempt.unwrap().round is None
        &&& b.2 == a.2 + 1 || newer(v, t0.looked_at)
    }
    // Data, judged removals, builds: none.
    &&& b.3 == a.3 && b.5 == a.5 && b.6 == a.6
    // At most a keepalive (a send, and a packet on the session).
    &&& (b.0 == a.0 && b.1 == a.1 && b.4 == a.4) || (b.0 == a.0 + 1 && b.1 == a.1 + 1 && b.4 == a.4
        + 1 && v.keepalive_since is Some)
    // At most a dead-peer disarm.
    &&& b.2 == a.2 || (b.2 == a.2 + 1 && v.dead_since is Some)
}

/// The periodic check: survivors, rekeys, and the dead-peer timer.
pub open(crate) spec fn checked<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    &&& lasting(v) ==> kept(t0, v, now, t1)
    &&& t1.attempt != t0.attempt ==> t0.attempt is None && new_rekey(t1, v, now)
    &&& t1.current == t0.current && primary(t0, v, now) is Some && dead_due(v, now) ==> out.contains(
        Action::Dead { disarm: true },
    ) && t1.attempt is Some
    &&& settled(t0, v, now) ==> settled(t1, v, now)
}

// What each of the timers does, as `timers` composes them.

pub open(crate) spec fn attempt_due(t: Tunnel, now: u64) -> bool {
    t.attempt is Some && now >= t.attempt.unwrap().next_at.nanos()
}

#[verifier::opaque]
pub open(crate) spec fn try_part<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    s0: Seq<Action>,
    s1: Seq<Action>,
) -> bool {
    if attempt_due(t0, now) {
        &&& t1 == (Tunnel { attempt: t1.attempt, ..t0 })
        &&& tried(t0, v, now, t1, s0, s1)
        &&& prefix(s0, s1)
    } else {
        t1 == t0 && s1 == s0
    }
}

#[verifier::opaque]
pub open(crate) spec fn confirm_part<A, C>(
    t1: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t2: Tunnel,
    s1: Seq<Action>,
    s2: Seq<Action>,
) -> bool {
    &&& t2 == (Tunnel { confirm: t2.confirm, ..t1 })
    &&& confirmed(t1, v, now, t2, s2)
    &&& prefix(s1, s2)
    &&& count(s2, Kind::Build) == count(s1, Kind::Build)
}

#[verifier::opaque]
pub open(crate) spec fn check_part<A, C>(
    t2: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t3: Tunnel,
    s2: Seq<Action>,
    s3: Seq<Action>,
) -> bool {
    if check_due(t2, now) {
        &&& checked(t2, v, now, t3, s3)
        &&& confirm_kept(t2, t3)
        &&& emptied(t2, t3)
        &&& prefix(s2, s3)
        &&& count(s3, Kind::Build) == count(s2, Kind::Build)
    } else {
        t3 == t2 && s3 == s2
    }
}

#[verifier::opaque]
pub open(crate) spec fn supersede_part<A, C>(
    t3: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t4: Tunnel,
    s3: Seq<Action>,
    s4: Seq<Action>,
) -> bool {
    &&& t4 == (Tunnel { attempt: t4.attempt, ..t3 })
    &&& settled(t3, v, now) ==> t4 == t3 && s4 == s3
    &&& prefix(s3, s4)
    &&& count(s4, Kind::Build) == count(s3, Kind::Build)
}

#[verifier::opaque]
pub open(crate) spec fn publish_part(t4: Tunnel, t5: Tunnel, s4: Seq<Action>, s5: Seq<Action>) -> bool {
    &&& t5 == (Tunnel { published: t5.published, published_top: t5.published_top, ..t4 })
    &&& prefix(s4, s5)
    &&& count(s5, Kind::Build) == count(s4, Kind::Build)
}

/// The states and logs between the timers' parts (`timers`).
pub struct Run {
    pub t0: Tunnel,
    pub t1: Tunnel,
    pub t2: Tunnel,
    pub t3: Tunnel,
    pub s0: Seq<Action>,
    pub s1: Seq<Action>,
    pub s2: Seq<Action>,
    pub s3: Seq<Action>,
}

/// The timers' parts, in order: a due try, the confirmation, a due check.
pub open(crate) spec fn parts<A, C>(r: Run, v: Snapshot<A, C>, now: u64) -> bool {
    &&& inv(r.t0)
    &&& try_part(r.t0, v, now, r.t1, r.s0, r.s1)
    &&& confirm_part(r.t1, v, now, r.t2, r.s1, r.s2)
    &&& check_part(r.t2, v, now, r.t3, r.s2, r.s3)
}

/// Slots only empty; the confirmation only counts down or ends; survivors.
pub open(crate) spec fn ran_slots<A, C>(t0: Tunnel, v: Snapshot<A, C>, now: u64, t1: Tunnel) -> bool {
    &&& emptied(t0, t1)
    &&& (t1.confirm is Some ==> t0.confirm is Some && t1.confirm.unwrap().index
        == t0.confirm.unwrap().index)
    &&& lasting(v) && t0.current is Some && stays(v, t0.current.unwrap(), now) ==> t1.current
        == t0.current
    &&& lasting(v) && t0.next is Some && stays(v, t0.next.unwrap(), now) ==> t1.next == t0.next
}

/// Attempts end only by giving up (when settled), and only rekeys start.
pub open(crate) spec fn ran_attempt<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    s0: Seq<Action>,
    s1: Seq<Action>,
) -> bool {
    &&& settled(t0, v, now) && t0.attempt is Some && !gives_up(t0, v, now) ==> t1.attempt is Some
    &&& settled(t0, v, now) && t0.attempt is Some && !attempt_due(t0, now) ==> t1.attempt
        == t0.attempt
    &&& t0.attempt is None ==> t1.attempt is None || new_rekey(t1, v, now)
    &&& settled(t0, v, now) && attempt_due(t0, now) ==> {
        let a = t0.attempt.unwrap();
        &&& waits(t0, v, now) ==> tries(t1) == Some(a.tries) && count(s1, Kind::Build) == count(
            s0,
            Kind::Build,
        )
        &&& !waits(t0, v, now) && a.tries >= t0.timing.retries ==> s1.contains(
            Action::Done {
                on: None,
                end: End::GaveUp { tries: a.tries, started: a.started, rekey: a.rekey },
            },
        ) && (t1.attempt is None || new_rekey(t1, v, now))
        &&& !waits(t0, v, now) && a.tries < t0.timing.retries ==> tries(t1) == Some(
            (a.tries + 1) as u8,
        ) && s1.contains(Action::Build { tries: (a.tries + 1) as u8 })
    }
}

/// A due confirmation is sent and rescheduled.
pub open(crate) spec fn ran_confirm<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    s1: Seq<Action>,
) -> bool {
    t0.confirm is Some && now >= t0.confirm.unwrap().next_at.nanos() && held(
        t0,
        t0.confirm.unwrap().index,
    ) && !proven(seen(v, t0.confirm.unwrap().index)) ==> {
        let k = t0.confirm.unwrap();
        &&& s1.contains(Action::Test(k.index))
        &&& k.left > 1 && held(t1, k.index) ==> retried_confirm(t1, k.index, (k.left - 1) as u8, now)
    }
}

/// A due dead-peer timer fires into an attempt.
pub open(crate) spec fn ran_dead<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    s1: Seq<Action>,
) -> bool {
    primary(t0, v, now) is Some && check_due(t0, now) && dead_due(v, now) && settled(t0, v, now)
        ==> t1.current is None || (s1.contains(Action::Dead { disarm: true }) && t1.attempt is Some)
}

/// The timers' part of a step (`run`).
pub open(crate) spec fn ran<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    s0: Seq<Action>,
    s1: Seq<Action>,
) -> bool {
    &&& ran_slots(t0, v, now, t1)
    &&& ran_attempt(t0, v, now, t1, s0, s1)
    &&& ran_confirm(t0, v, now, t1, s1)
    &&& ran_dead(t0, v, now, t1, s1)
}

/// The event's part of a step (`event`).
pub open(crate) spec fn evented<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: Instant,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    let n = now.nanos();
    match ev {
        Event::Want => t0.attempt is None && primary(t0, v, n) is None ==> {
            &&& t1.attempt == Some(
                Attempt {
                    rekey: false,
                    from: None,
                    started: now,
                    tries: 0,
                    awaiting: false,
                    next_at: now,
                    round: None,
                },
            )
            &&& primary(t1, v, n) is None
        },
        Event::Answered(s) => !held(t0, s) ==> {
            &&& t1.next == Some(s)
            &&& open_round(t1) is None
            &&& t0.next is Some ==> displaced(t0.next.unwrap(), v, n, t1, out)
        },
        Event::Completed { round, answer: Answer::Peer(s) } => open_round(t0) == Some(round)
            && !held(t0, s) ==> completes(s, v, now, t1, out),
        Event::FirstRx(x) => {
            &&& t0.next == Some(x) ==> t1.current == Some(x)
            &&& t0.current == Some(x) ==> t1.current == Some(x)
            &&& t1.confirm is Some ==> t1.confirm.unwrap().index != x
        },
        Event::Retry => {
            &&& t1.current == t0.current && t1.previous == t0.previous && t1.next == t0.next
            &&& t1.confirm == t0.confirm
            &&& out.len() == 0
            &&& t0.attempt is Some ==> {
                let a = t0.attempt.unwrap();
                let last = if t0.timing.retries > 0 {
                    (t0.timing.retries - 1) as u8
                } else {
                    0u8
                };
                t1.attempt == Some(
                    Attempt { tries: if a.tries < last { a.tries } else { last }, next_at: now, ..a },
                )
            }
            &&& t1.timing == t0.timing
        },
        Event::Built { tries, round } => {
            &&& builds(t0, tries, round, t1, out)
            &&& settled(t0, v, n) ==> settled(t1, v, n)
        },
        _ => true,
    }
}

// ---- lemmas -------------------------------------------------------------

pub proof fn lemma_pushed(s0: Seq<Action>, a: Action)
    ensures
        pushed(s0, s0.push(a), a),
{
    reveal(prefix);
    reveal(once);
    reveal(downs);
    reveal(removes_any);
    let s1 = s0.push(a);
    assert(s1.drop_last() =~= s0);
    assert forall|x: u32| #[trigger] removes(s1, x) == (removes(s0, x) || removed_id(a) == Some(x)) by {
        if removes(s0, x) {
            let i = choose|i: int| 0 <= i < s0.len() && #[trigger] removed_id(s0[i]) == Some(x);
        }
        if removes(s1, x) {
            let i = choose|i: int| 0 <= i < s1.len() && #[trigger] removed_id(s1[i]) == Some(x);
        }
    }
    assert(s1[s0.len() as int] == a);
    if downs(s0) {
        let i = choose|i: int| 0 <= i < s0.len() && #[trigger] s0[i] is Down;
    }
    if downs(s1) {
        let i = choose|i: int| 0 <= i < s1.len() && #[trigger] s1[i] is Down;
    }
    if removes_any(s0) {
        let i = choose|i: int| 0 <= i < s0.len() && #[trigger] s0[i] is Removed;
    }
    if removes_any(s1) {
        let i = choose|i: int| 0 <= i < s1.len() && #[trigger] s1[i] is Removed;
    }
}

pub proof fn lemma_count_empty(s: Seq<Action>, k: Kind)
    requires
        s.len() == 0,
    ensures
        count(s, k) == 0,
{
}

pub proof fn lemma_count_prefix(s0: Seq<Action>, s1: Seq<Action>, k: Kind)
    requires
        prefix(s0, s1),
    ensures
        count(s0, k) <= count(s1, k),
    decreases s1.len(),
{
    reveal(prefix);
    if s1.len() > s0.len() {
        let s = s1.drop_last();
        lemma_count_prefix(s0, s, k);
    } else {
        assert(s0 =~= s1);
    }
}

pub proof fn lemma_fair_empty<A, C>(s: Seq<Action>, v: Snapshot<A, C>, now: u64)
    requires
        s.len() == 0,
    ensures
        fair(s, v, now),
{
    reveal(fair);
}

/// A removal's reason holds for every removal in a fair log.
pub proof fn lemma_fair_at<A, C>(s: Seq<Action>, v: Snapshot<A, C>, now: u64, i: int)
    requires
        fair(s, v, now),
        0 <= i < s.len(),
    ensures
        just(s[i], v, now),
{
    reveal(fair);
}

/// A log that grew without judged removals stays fair.
pub proof fn lemma_fair<A, C>(s0: Seq<Action>, s1: Seq<Action>, v: Snapshot<A, C>, now: u64)
    requires
        prefix(s0, s1),
        fair(s0, v, now),
        count(s1, Kind::Judged) == count(s0, Kind::Judged),
    ensures
        fair(s1, v, now),
    decreases s1.len(),
{
    reveal(fair);
    reveal(prefix);
    if s1.len() > s0.len() {
        let s = s1.drop_last();
        lemma_count_prefix(s0, s, Kind::Judged);
        lemma_fair(s0, s, v, now);
        assert forall|i: int| 0 <= i < s1.len() implies just(#[trigger] s1[i], v, now) by {
            if i < s.len() {
                assert(s1[i] == s[i]);
            }
        }
    }
}

/// A removal with its reason (and any `Down`) keeps the log fair.
pub proof fn lemma_fair_removed<A, C>(
    s0: Seq<Action>,
    s1: Seq<Action>,
    x: u32,
    why: Why,
    v: Snapshot<A, C>,
    now: u64,
)
    requires
        fair(s0, v, now),
        just(Action::Removed { s: x, why }, v, now),
        s1 == s0.push(Action::Removed { s: x, why }) || s1 == s0.push(
            Action::Removed { s: x, why },
        ).push(Action::Down { why }),
    ensures
        fair(s1, v, now),
{
    reveal(fair);
}

pub proof fn lemma_prefix_at(s0: Seq<Action>, s1: Seq<Action>, i: int)
    requires
        prefix(s0, s1),
        0 <= i < s0.len(),
    ensures
        s1[i] == s0[i],
        s0.len() <= s1.len(),
{
    reveal(prefix);
}

pub broadcast proof fn lemma_prefix_refl(s: Seq<Action>)
    ensures
        #[trigger] prefix(s, s),
{
    reveal(prefix);
}

pub broadcast proof fn lemma_prefix_chain(s0: Seq<Action>, s1: Seq<Action>, s2: Seq<Action>)
    requires
        prefix(s0, s1),
        prefix(s1, s2),
    ensures
        #![trigger prefix(s0, s1), prefix(s1, s2)]
        prefix(s0, s2),
{
    reveal(prefix);
}

pub broadcast group prefixes {
    lemma_prefix_refl,
    lemma_prefix_chain,
}

pub proof fn lemma_once_empty(s: Seq<Action>)
    requires
        s.len() == 0,
    ensures
        once(s),
        !downs(s),
        !removes_any(s),
{
    reveal(once);
    reveal(downs);
    reveal(removes_any);
}

/// A session reported removed is a removal.
pub proof fn lemma_removes_any(s: Seq<Action>, x: u32)
    requires
        removes(s, x),
    ensures
        removes_any(s),
{
    reveal(removes_any);
    let i = choose|i: int| 0 <= i < s.len() && #[trigger] removed_id(s[i]) == Some(x);
}

pub proof fn lemma_contains_prefix(s0: Seq<Action>, s1: Seq<Action>, a: Action)
    requires
        prefix(s0, s1),
        s0.contains(a),
    ensures
        s1.contains(a),
{
    reveal(prefix);
    let i = choose|i: int| 0 <= i < s0.len() && s0[i] == a;
    assert(s1[i] == s0[i]);
}

pub proof fn lemma_ledger_trans(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
    t2: Tunnel,
    s2: Seq<Action>,
)
    requires
        same_ledger(t0, s0, t1, s1),
        same_ledger(t1, s1, t2, s2),
    ensures
        same_ledger(t0, s0, t2, s2),
{
}

pub proof fn lemma_prefix_trans(s0: Seq<Action>, s1: Seq<Action>, s2: Seq<Action>)
    requires
        prefix(s0, s1),
        prefix(s1, s2),
    ensures
        prefix(s0, s2),
{
    reveal(prefix);
}

/// The timers keep `settled`.
pub proof fn lemma_parts_settled<A, C>(r: Run, v: Snapshot<A, C>, now: u64)
    requires
        parts(r, v, now),
        settled(r.t0, v, now),
    ensures
        settled(r.t1, v, now),
        settled(r.t2, v, now),
        settled(r.t3, v, now),
{
    reveal(try_part);
    reveal(confirm_part);
    reveal(check_part);
}

pub proof fn lemma_parts_settled_opt<A, C>(r: Run, v: Snapshot<A, C>, now: u64)
    requires
        parts(r, v, now),
    ensures
        settled(r.t0, v, now) ==> settled(r.t3, v, now),
{
    if settled(r.t0, v, now) {
        lemma_parts_settled(r, v, now);
    }
}

pub proof fn lemma_parts_prefix<A, C>(r: Run, v: Snapshot<A, C>, now: u64)
    requires
        parts(r, v, now),
    ensures
        prefix(r.s1, r.s3),
        prefix(r.s2, r.s3),
        prefix(r.s0, r.s3),
        count(r.s3, Kind::Build) == count(r.s1, Kind::Build),
{
    reveal(try_part);
    reveal(confirm_part);
    reveal(check_part);
    lemma_prefix_refl(r.s0);
    lemma_prefix_refl(r.s2);
    lemma_prefix_trans(r.s1, r.s2, r.s3);
    if attempt_due(r.t0, now) {
        lemma_prefix_trans(r.s0, r.s1, r.s3);
    }
}

pub proof fn lemma_ran_slots<A, C>(r: Run, v: Snapshot<A, C>, now: u64)
    requires
        parts(r, v, now),
    ensures
        ran_slots(r.t0, v, now, r.t3),
{
    reveal(try_part);
    reveal(confirm_part);
    reveal(check_part);
}

pub proof fn lemma_ran_attempt<A, C>(r: Run, v: Snapshot<A, C>, now: u64)
    requires
        parts(r, v, now),
    ensures
        ran_attempt(r.t0, v, now, r.t3, r.s0, r.s3),
{
    reveal(try_part);
    reveal(confirm_part);
    reveal(check_part);
    lemma_parts_prefix(r, v, now);
    if settled(r.t0, v, now) {
        lemma_parts_settled(r, v, now);
        if attempt_due(r.t0, now) {
            let a = r.t0.attempt.unwrap();
            if !waits(r.t0, v, now) && a.tries >= r.t0.timing.retries {
                let d = Action::Done {
                    on: None,
                    end: End::GaveUp { tries: a.tries, started: a.started, rekey: a.rekey },
                };
                lemma_contains_prefix(r.s1, r.s3, d);
            } else if !waits(r.t0, v, now) {
                let b = Action::Build { tries: (a.tries + 1) as u8 };
                lemma_contains_prefix(r.s1, r.s3, b);
            }
        }
    }
}

pub proof fn lemma_ran_confirm<A, C>(r: Run, v: Snapshot<A, C>, now: u64)
    requires
        parts(r, v, now),
    ensures
        ran_confirm(r.t0, v, now, r.t3, r.s3),
{
    reveal(try_part);
    reveal(confirm_part);
    reveal(check_part);
    lemma_parts_prefix(r, v, now);
    let k = r.t0.confirm.unwrap();
    if r.t0.confirm is Some && now >= k.next_at.nanos() && held(r.t0, k.index) && !proven(
        seen(v, k.index),
    ) {
        lemma_contains_prefix(r.s2, r.s3, Action::Test(k.index));
    }
}

pub proof fn lemma_ran_dead<A, C>(r: Run, v: Snapshot<A, C>, now: u64)
    requires
        parts(r, v, now),
    ensures
        ran_dead(r.t0, v, now, r.t3, r.s3),
{
    reveal(try_part);
    reveal(confirm_part);
    reveal(check_part);
    lemma_parts_prefix(r, v, now);
    if primary(r.t0, v, now) is Some && check_due(r.t0, now) && dead_due(v, now) && settled(
        r.t0,
        v,
        now,
    ) {
        lemma_parts_settled(r, v, now);
    }
}

/// `supersede` and `publish` after the timers keep what the timers did.
pub proof fn lemma_ran_tail<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
    t3: Tunnel,
    t4: Tunnel,
    t5: Tunnel,
    s0: Seq<Action>,
    s3: Seq<Action>,
    s4: Seq<Action>,
    s5: Seq<Action>,
)
    requires
        ran(t0, v, now, t3, s0, s3),
        settled(t0, v, now) ==> settled(t3, v, now),
        supersede_part(t3, v, now, t4, s3, s4),
        publish_part(t4, t5, s4, s5),
    ensures
        ran(t0, v, now, t5, s0, s5),
{
    reveal(supersede_part);
    reveal(publish_part);
    lemma_prefix_trans(s3, s4, s5);
    let k = t0.confirm.unwrap();
    if t0.confirm is Some && now >= k.next_at.nanos() && held(t0, k.index) && !proven(seen(v, k.index)) {
        lemma_contains_prefix(s3, s5, Action::Test(k.index));
    }
    if primary(t0, v, now) is Some && check_due(t0, now) && dead_due(v, now) && settled(t0, v, now)
        && t3.current is Some {
        lemma_contains_prefix(s3, s5, Action::Dead { disarm: true });
    }
    if settled(t0, v, now) && attempt_due(t0, now) {
        let a = t0.attempt.unwrap();
        if !waits(t0, v, now) && a.tries >= t0.timing.retries {
            lemma_contains_prefix(
                s3,
                s5,
                Action::Done {
                    on: None,
                    end: End::GaveUp { tries: a.tries, started: a.started, rekey: a.rekey },
                },
            );
        } else if !waits(t0, v, now) {
            lemma_contains_prefix(s3, s5, Action::Build { tries: (a.tries + 1) as u8 });
        }
    }
}

/// The primary's timers, then marking the check done, are calm.
pub(super) proof fn lemma_check_calm<A, C>(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
    t2: Tunnel,
    v: Snapshot<A, C>,
    now: u64,
)
    requires
        fresh(s0),
        wf(v, now),
        holds(t0),
        (exists|p: u32| lived(t0, s0, t1, s1, v, p)) || (t1 == t0 && s1 == s0),
        t2 == (Tunnel { looked_at: t2.looked_at, check_at: t2.check_at, ..t1 }),
        t2.looked_at is Some && t2.looked_at.unwrap().nanos() == now,
    ensures
        calm(t0, s0, t2, s1, v),
{
    reveal(calm);
}

pub proof fn lemma_shrinks_calm<A, C>(t0: Tunnel, s0: Seq<Action>, t1: Tunnel, s1: Seq<Action>, v: Snapshot<A, C>)
    requires
        shrinks(t0, s0, t1, s1),
    ensures
        calm(t0, s0, t1, s1, v),
{
    reveal(calm);
}

pub proof fn lemma_calm_trans<A, C>(
    t0: Tunnel,
    s0: Seq<Action>,
    t1: Tunnel,
    s1: Seq<Action>,
    t2: Tunnel,
    s2: Seq<Action>,
    v: Snapshot<A, C>,
)
    requires
        calm(t0, s0, t1, s1, v),
        calm(t1, s1, t2, s2, v),
    ensures
        calm(t0, s0, t2, s2, v),
{
    reveal(calm);
}

pub proof fn lemma_calm_refl<A, C>(t: Tunnel, s: Seq<Action>, v: Snapshot<A, C>)
    ensures
        calm(t, s, t, s, v),
{
    reveal(calm);
}

} // verus!
