//! Reviewer-facing guarantees proved for [`Tunnel::handle`].
//!
//! From any state satisfying `inv`, for any [`Snapshot`], any jitter draw, and
//! any event meeting the caller `contract`, [`Tunnel::step`] proves `stepped`,
//! which bundles:
//!
//! 1. `slot_safety`: slot invariant, removal ledger, orphan/displacement rules
//!    (`fair`), `settled`, up-to-date published `Primary`/`Top` with change
//!    announcements, `Installed` for every new session, `Down` iff the last
//!    session left, and at most [`MAX_ACTIONS`] emitted actions.
//! 2. `crossing_shut`: the loser of a crossing handshake shuts its open round.
//! 3. `calm_tick`: `Tick`/`Built` steps never raise the calm budget and lower
//!    it on any send (lifted to arbitrary runs by `calm_forever`).
//! 4. `outage`: single-tunnel outage progress steps (`fires_dead`, `starts`,
//!    `try_progress`, `built_sends`, `retries`, `r2_answers`, `r3_completes`,
//!    `r4_takes_up`, `r5_answered`), plus `confirm_repeats` and `displacement`.
//!
//! `crossing_complementarity` and `calm_forever` lift these to two peers and
//! unbounded calm runs. Spec vocabulary lives in `tunnel_spec.rs`.
//!
//! Scope notes: `Tunnel::handle` checks `contract` via [`Tunnel::contract_ok`]
//! and drops violating events unchanged; `calm_env` models data-path updates
//! between calm steps; outage progress assumes its antecedents (`lasting`,
//! `stays`, `settled`). Jitter is clamped to its range, so the random source is
//! untrusted. [`Tunnel::new`] establishes `inv` and every step preserves it.

use vstd::prelude::*;

#[allow(unused_imports)]
use super::spec::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::Instant;

verus! {

broadcast use prefixes;

// ===================================================================
// The caller's side
// ===================================================================

/// What callers promise: newly allocated indices are unused, and a local
/// close is never reported as an orphan or a replacement.
pub open(crate) spec fn contract(t: Tunnel, ev: Event) -> bool {
    match ev {
        Event::Install(s) => open_round(t) != Some(s),
        Event::Built { round: Some(r), .. } => !held(t, r.index),
        Event::Close { why } => !judged(why),
        _ => true,
    }
}

/// The session an event hands to the tunnel, if any.
pub open spec fn ev_session(ev: Event) -> Option<u32> {
    match ev {
        Event::Answered(s) => Some(s),
        Event::Install(s) => Some(s),
        Event::Completed { answer: Answer::Peer(s), .. } => Some(s),
        _ => None,
    }
}

// ===================================================================
// 1. Message 1 verdicts (`message1` ensures this)
// ===================================================================

pub open spec fn message1_verdict(copy: bool, waiting: bool, ours_wins: bool, m: Message1) -> bool {
    &&& (m == Message1::Again) == (copy && waiting)
    &&& (m == Message1::Replayed) == (copy && !waiting)
    &&& (m == Message1::Answer) == (!copy && !ours_wins)
    &&& (m == Message1::Crossed) == (!copy && ours_wins)
}

// ===================================================================
// 2. Slot safety
// ===================================================================

pub open(crate) spec fn slot_safety<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    // Distinct IDs, round/next exclusion, tries <= retries, confirm on a held
    // session, check iff held.
    &&& inv(t1)
    // No session is reported removed twice ...
    &&& once(out)
    // ... and each one reported came from a held slot (or this event).
    &&& forall|x: u32| #[trigger] removes(out, x) ==> held(t0, x) || ev_session(ev) == Some(x)
    // No session appears from nowhere ...
    &&& forall|x: u32| #[trigger] held(t1, x) ==> held(t0, x) || ev_session(ev) == Some(x)
    // ... or vanishes without a `Removed` ...
    &&& forall|x: u32| #[trigger] held(t0, x) ==> held(t1, x) || removes(out, x)
    // ... or stays held after one.
    &&& forall|x: u32| #[trigger] held(t1, x) ==> !removes(out, x)
    // Every session that appeared (held now, or removed again within the
    // step) was announced `Installed`.
    &&& forall|x: u32| #[trigger] ledger(t1, out, x) && !held(t0, x) ==> out.contains(Action::Installed(x))
    // `Down` is reported exactly when the step emptied the slots: never
    // while a session is left (sound), always when the last one went
    // (complete).
    &&& (downs(out) ==> !holds(t1))
    &&& (holds(t0) && !holds(t1) ==> downs(out))
    // Only orphans are `NeverConfirmed`, only young sessions `Replaced`.
    &&& fair(out, v, now)
    &&& settled(t1, v, now)
    // The published primary and top are the current ones, and every change
    // of either was announced (`Primary`, `Top`).
    &&& t1.published == primary(t1, v, now)
    &&& t1.published_top == top(t1, v, now)
    &&& announced(t0, t1, out)
    &&& out.len() <= MAX_ACTIONS
}

// ===================================================================
// 3. Crossing handshakes
// ===================================================================

/// The loser, answering the winner's message 1, shuts its own open round
/// and keeps none open.
pub open(crate) spec fn crossing_shut(t0: Tunnel, ev: Event, t1: Tunnel, out: Seq<Action>) -> bool {
    ev is Answered && !held(t0, ev->Answered_0) ==> {
        &&& open_round(t1) is None
        &&& (open_round(t0) is Some ==> out.contains(Action::Shut(open_round(t0).unwrap())))
    }
}

/// Two peers with crossing ordered rounds and distinct static keys give
/// complementary verdicts: exactly one of them answers the other.
pub proof fn crossing_complementarity(t1: Tunnel, t2: Tunnel, o1: Order, o2: Order)
    requires
        open_order(t1) == Some(o1),
        open_order(t2) == Some(o2),
        o1.initiator@ != o2.initiator@,
    ensures
        answers(t1, o2) != answers(t2, o1),
{
    assert(o1.initiator@.subrange(0, 0) =~= o2.initiator@.subrange(0, 0));
    lemma_key_total(o1.initiator@, o2.initiator@, 0);
    lemma_key_asym(o1.initiator@, o2.initiator@);
}

// ===================================================================
// 4. The outage steps and the timers' rules
// ===================================================================

/// `fires_dead`: a due dead-peer check on a primary declares the peer dead
/// and leaves an attempt (unless the check dropped `current`).
pub open(crate) spec fn fires_dead<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    ev is Tick && primary(t0, v, now) is Some && check_due(t0, now) && dead_due(v, now) && settled(
        t0,
        v,
        now,
    ) ==> t1.current is None || (out.contains(Action::Dead { disarm: true }) && t1.attempt is Some)
}

/// `fires_send`/`after_giving_up`: wanting a session with none to send on
/// and no attempt starts one (and tries it at most once).
pub open(crate) spec fn starts<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
) -> bool {
    ev is Want && t0.attempt is None && primary(t0, v, now) is None && t0.timing.retries >= 1
        ==> t1.attempt is Some && t1.attempt.unwrap().tries <= 1
}

/// `r1_builds`: a due try waits for a young unproven session, gives up when
/// out of tries, or asks for the next round (retries are capped by `inv`).
pub open(crate) spec fn try_progress<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    ev is Tick && t0.attempt is Some && now >= t0.attempt.unwrap().next_at.nanos() && settled(
        t0,
        v,
        now,
    ) ==> {
        let a = t0.attempt.unwrap();
        &&& waits(t0, v, now) ==> tries(t1) == Some(a.tries) && count(out, Kind::Build) == 0
        &&& !waits(t0, v, now) && a.tries >= t0.timing.retries ==> out.contains(
            Action::Done {
                on: None,
                end: End::GaveUp { tries: a.tries, started: a.started, rekey: a.rekey },
            },
        ) && (t1.attempt is None || new_rekey(t1, v, now))
        &&& !waits(t0, v, now) && a.tries < t0.timing.retries ==> tries(t1) == Some(
            (a.tries + 1) as u8,
        ) && out.contains(Action::Build { tries: (a.tries + 1) as u8 })
    }
}

/// `r1_builds`, second half: the awaited round opens and is sent (a
/// duplicate `Built` is shut instead, so no send goes unfunded).
pub open(crate) spec fn built_sends<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    match ev {
        Event::Built { tries, round: Some(r) } => t0.attempt is Some && t0.attempt.unwrap().tries
            == tries && t0.attempt.unwrap().awaiting && now < t0.attempt.unwrap().next_at.nanos()
            && settled(t0, v, now) ==> {
            let a = t0.attempt.unwrap();
            &&& open_round(t1) == Some(r.index)
            &&& open_order(t1) == r.order
            &&& out.contains(Action::Opened(r.index))
            &&& out.contains(Action::Send { round: r.index, tries, scope: scope_of(a) })
        },
        _ => true,
    }
}

/// `r1c_reply`: `Retry` reclaims the last try if spent and tries at once
/// (unless a young unproven session makes it wait).
pub open(crate) spec fn retries<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    ev is Retry && t0.attempt is Some && t0.timing.retries >= 1 && settled(t0, v, now) ==> {
        let a = t0.attempt.unwrap();
        let last = (t0.timing.retries - 1) as u8;
        let n = if a.tries < last {
            a.tries
        } else {
            last
        };
        &&& waits(t0, v, now) ==> tries(t1) == Some(n) && count(out, Kind::Build) == 0
        &&& !waits(t0, v, now) ==> tries(t1) == Some((n + 1) as u8) && out.contains(
            Action::Build { tries: (n + 1) as u8 },
        )
    }
}

/// `r2_answers`: answering a message 1 makes the session pending in `next`
/// and shuts any open round.
pub open(crate) spec fn r2_answers<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    ev is Answered && !held(t0, ev->Answered_0) && lasting(v) && stays(v, ev->Answered_0, now) ==> {
        &&& t1.next == Some(ev->Answered_0)
        &&& open_round(t1) is None
        &&& open_round(t0) is Some ==> out.contains(Action::Shut(open_round(t0).unwrap()))
    }
}

/// `r3_completes`: completing our round with a session we initiated makes it
/// primary, tests it, and ends the attempt (a fresh rekey may start).
pub open(crate) spec fn r3_completes<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    match ev {
        Event::Completed { round, answer: Answer::Peer(s) } => open_round(t0) == Some(round)
            && !held(t0, s) && seen(v, s).initiator && !proven(seen(v, s)) && lasting(v) && stays(
            v,
            s,
            now,
        ) ==> {
            &&& primary(t1, v, now) == Some(s)
            &&& out.contains(Action::Test(s))
            &&& out.contains(Action::Done { on: Some(s), end: End::Completed })
            &&& t1.attempt is None || new_rekey(t1, v, now)
        },
        _ => true,
    }
}

/// `r4_takes_up`: the initiator's first packet on the pending session makes
/// it primary.
pub open(crate) spec fn r4_takes_up<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
) -> bool {
    ev is FirstRx && t0.next == Some(ev->FirstRx_0) && proven(seen(v, ev->FirstRx_0)) && lasting(v)
        && stays(v, ev->FirstRx_0, now) ==> primary(t1, v, now) == Some(ev->FirstRx_0)
}

/// `r5_answered`: the responder's first packet on our session ends its
/// confirmation tests and keeps it primary.
pub open(crate) spec fn r5_answered<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
) -> bool {
    ev is FirstRx && t0.current == Some(ev->FirstRx_0) ==> {
        &&& t1.confirm is Some ==> t1.confirm.unwrap().index != ev->FirstRx_0
        &&& lasting(v) && stays(v, ev->FirstRx_0, now) ==> primary(t1, v, now) == Some(
            ev->FirstRx_0,
        )
    }
}

/// Confirmation repeats: a due test of an unproven session is sent and,
/// while tries remain, scheduled again a gap later.
pub open(crate) spec fn confirm_repeats<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    ev is Tick && t0.confirm is Some && now >= t0.confirm.unwrap().next_at.nanos() && held(
        t0,
        t0.confirm.unwrap().index,
    ) && !proven(seen(v, t0.confirm.unwrap().index)) ==> {
        let k = t0.confirm.unwrap();
        &&& out.contains(Action::Test(k.index))
        &&& k.left > 1 && held(t1, k.index) ==> retried_confirm(t1, k.index, (k.left - 1) as u8, now)
    }
}

/// Displacement: a newer answered handshake drops a young pending session
/// (a retry of the same attempt) but keeps an old one, which may still be in
/// use, in `previous` (or removes it only for another reason).
pub open(crate) spec fn displacement<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    ev is Answered && !held(t0, ev->Answered_0) && t0.next is Some ==> {
        let d = t0.next.unwrap();
        &&& young(seen(v, d), now) ==> out.contains(Action::Removed { s: d, why: Why::Replaced })
        &&& !young(seen(v, d), now) ==> (t1.previous == Some(d) || removes(out, d)) && !out.contains(
            Action::Removed { s: d, why: Why::Replaced },
        )
    }
}

pub open(crate) spec fn outage<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    &&& fires_dead(t0, ev, v, now, t1, out)
    &&& starts(t0, ev, v, now, t1)
    &&& try_progress(t0, ev, v, now, t1, out)
    &&& built_sends(t0, ev, v, now, t1, out)
    &&& retries(t0, ev, v, now, t1, out)
    &&& r2_answers(t0, ev, v, now, t1, out)
    &&& r3_completes(t0, ev, v, now, t1, out)
    &&& r4_takes_up(t0, ev, v, now, t1)
    &&& r5_answered(t0, ev, v, now, t1)
    &&& confirm_repeats(t0, ev, v, now, t1, out)
    &&& displacement(t0, ev, v, now, t1, out)
}

// ===================================================================
// 5. Calmness: without peer input, sends are finite
// ===================================================================

/// What the data path may do between calm steps: no traffic arrives, our
/// packets on a session (tests, keepalives, flushed data) may send and arm
/// the dead-peer timer, a keepalive stays owed only if not sent, and the
/// dead-peer timer stays armed only if not disarmed. Session facts may
/// change arbitrarily. After `Down` the data path may also forget either
/// traffic time (the node drops the tunnel's shared state): a forgotten
/// time only lowers the budget.
pub open spec fn calm_env<A, C>(v: Snapshot<A, C>, out: Seq<Action>, v2: Snapshot<A, C>) -> bool {
    &&& v2.last_peer_rx == v.last_peer_rx || (downs(out) && v2.last_peer_rx is None)
    &&& v2.last_tx == v.last_tx || count(out, Kind::Touch) > 0 || (downs(out) && v2.last_tx is None)
    &&& v2.keepalive_since is Some ==> v.keepalive_since is Some && count(out, Kind::Keepalive) == 0
    &&& v2.dead_since is Some ==> (v.dead_since is Some && count(out, Kind::Disarm) == 0) || count(
        out,
        Kind::Touch,
    ) > 0
}

pub open(crate) spec fn budget<A, C>(t: Tunnel, v: Snapshot<A, C>) -> B6 {
    b6(t, v, Seq::empty())
}

pub open(crate) spec fn calm_tick<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    forall|v2: Snapshot<A, C>| #[trigger]
        calm_env(v, out, v2) ==> {
            &&& lex_le(budget(t1, v2), budget(t0, v))
            &&& (count(out, Kind::Send) > 0 ==> lex_lt(budget(t1, v2), budget(t0, v)))
        }
}

/// Everything one step guarantees (opaque, to keep the peer's proofs light:
/// `reveal(stepped)`, or `lemma_stepped_peer` for what the peer reads).
#[verifier::opaque]
pub open(crate) spec fn stepped<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: Instant,
    t1: Tunnel,
    out: Seq<Action>,
) -> bool {
    &&& slot_safety(t0, ev, v, now.nanos(), t1, out)
    &&& t1.timing == t0.timing
    &&& crossing_shut(t0, ev, t1, out)
    &&& (ev is Tick || ev is Built) && wf(v, now.nanos()) ==> calm_tick(t0, v, t1, out)
    &&& stays_unsendable(t0, ev, v, now.nanos(), t1)
    &&& outage(t0, ev, v, now.nanos(), t1, out)
}

/// What the peer's proofs read from a step.
pub proof fn lemma_stepped_peer<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: Instant,
    t1: Tunnel,
    out: Seq<Action>,
)
    requires
        stepped(t0, ev, v, now, t1, out),
    ensures
        inv(t1),
        stays_unsendable(t0, ev, v, now.nanos(), t1),
        (ev is Tick || ev is Built) && wf(v, now.nanos()) ==> calm_tick(t0, v, t1, out),
{
    reveal(stepped);
}

/// Without peer input (`Tick`/`Built`), a tunnel with no sendable session
/// gets none.
pub open(crate) spec fn stays_unsendable<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: u64,
    t1: Tunnel,
) -> bool {
    (ev is Tick || ev is Built) && primary(t0, v, now) is None ==> primary(t1, v, now) is None
}

/// Between calm steps with no packet on a session, the calm budget of a
/// tunnel that did not step never rises.
pub proof fn calm_env_quiet<A, C>(t: Tunnel, v: Snapshot<A, C>, v2: Snapshot<A, C>)
    requires
        calm_env(v, Seq::empty(), v2),
    ensures
        lex_le(budget(t, v2), budget(t, v)),
{
    assert(count(Seq::<Action>::empty(), Kind::Touch) == 0) by {
        lemma_count_empty(Seq::<Action>::empty(), Kind::Touch);
    }
    lemma_count_empty(Seq::<Action>::empty(), Kind::Keepalive);
    lemma_count_empty(Seq::<Action>::empty(), Kind::Disarm);
}

/// Sends in a run of steps.
pub open spec fn sends(outs: Seq<Seq<Action>>) -> int
    decreases outs.len(),
{
    if outs.len() == 0 {
        0
    } else {
        sends(outs.drop_last()) + count(outs.last(), Kind::Send)
    }
}

/// Any calm run of `Tick`/`Built` steps, of any length, sends at most
/// `rank(budget(start))` times in total: every send is paid for.
pub proof fn calm_forever<A, C>(ts: Seq<Tunnel>, vs: Seq<Snapshot<A, C>>, outs: Seq<Seq<Action>>)
    requires
        ts.len() == outs.len() + 1,
        vs.len() == outs.len() + 1,
        forall|i: int| 0 <= i < ts.len() ==> inv(#[trigger] ts[i]),
        forall|i: int|
            0 <= i < outs.len() ==> #[trigger] calm_tick(ts[i], vs[i], ts[i + 1], outs[i])
                && calm_env(vs[i], outs[i], vs[i + 1]) && outs[i].len() <= MAX_ACTIONS,
    ensures
        sends(outs) + rank(budget(ts.last(), vs.last())) <= rank(budget(ts[0], vs[0])),
        sends(outs) <= rank(budget(ts[0], vs[0])),
    decreases outs.len(),
{
    lemma_budget_bounded(ts.last(), vs.last());
    if outs.len() > 0 {
        let n = outs.len() - 1;
        let (ts0, vs0, outs0) = (ts.drop_last(), vs.drop_last(), outs.drop_last());
        assert forall|i: int| 0 <= i < ts0.len() implies inv(#[trigger] ts0[i]) by {
            assert(ts0[i] == ts[i]);
        }
        assert forall|i: int| 0 <= i < outs0.len() implies #[trigger] calm_tick(
            ts0[i],
            vs0[i],
            ts0[i + 1],
            outs0[i],
        ) && calm_env(vs0[i], outs0[i], vs0[i + 1]) && outs0[i].len() <= MAX_ACTIONS by {
            assert(ts0[i] == ts[i] && ts0[i + 1] == ts[i + 1] && outs0[i] == outs[i]);
            assert(vs0[i] == vs[i] && vs0[i + 1] == vs[i + 1]);
            assert(calm_tick(ts[i], vs[i], ts[i + 1], outs[i]));
        }
        calm_forever(ts0, vs0, outs0);
        assert(calm_tick(ts[n], vs[n], ts[n + 1], outs[n]));
        assert(calm_env(vs[n], outs[n], vs[n + 1]));
        assert(inv(ts[n]) && inv(ts[n + 1]));
        lemma_budget_bounded(ts[n], vs[n]);
        lemma_budget_bounded(ts[n + 1], vs[n + 1]);
        lemma_rank(budget(ts[n + 1], vs[n + 1]), budget(ts[n], vs[n]));
        lemma_count_len(outs[n], Kind::Send);
    }
}

// ===================================================================
// Supporting lemmas (proved, not trusted)
// ===================================================================

pub open spec fn bounded(b: B6) -> bool {
    &&& 0 <= b.0 <= 1
    &&& 0 <= b.1 <= CONFIRM_TRIES
    &&& 0 <= b.2 <= 1
    &&& 0 <= b.3 <= 1
    &&& 0 <= b.4 <= 1
    &&& 0 <= b.5 <= 513
}

/// Mixed-radix encoding of the lexicographic budget as one natural number.
pub open spec fn enc(b: B6) -> int {
    b.0 * 24672 + b.1 * 4112 + b.2 * 2056 + b.3 * 1028 + b.4 * 514 + b.5
}

/// Each step sends at most `MAX_ACTIONS` times, so ranks scale by it.
pub open spec fn rank(b: B6) -> int {
    MAX_ACTIONS * enc(b)
}

pub proof fn lemma_budget_bounded<A, C>(t: Tunnel, v: Snapshot<A, C>)
    requires
        inv(t),
    ensures
        bounded(budget(t, v)),
{
}

pub proof fn lemma_rank(a: B6, b: B6)
    requires
        bounded(a),
        bounded(b),
        lex_le(a, b),
    ensures
        enc(a) <= enc(b),
        lex_lt(a, b) ==> enc(a) < enc(b),
        rank(a) <= rank(b),
        lex_lt(a, b) ==> rank(a) + MAX_ACTIONS <= rank(b),
{
}

pub proof fn lemma_count_len(s: Seq<Action>, k: Kind)
    ensures
        count(s, k) <= s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_count_len(s.drop_last(), k);
    }
}

pub proof fn lemma_key_total(a: Seq<u8>, b: Seq<u8>, i: int)
    requires
        a.len() == 32,
        b.len() == 32,
        0 <= i <= 32,
        a.subrange(0, i) == b.subrange(0, i),
        a != b,
    ensures
        key_lt(a, b) || key_lt(b, a),
    decreases 32 - i,
{
    if i == 32 {
        assert(a =~= a.subrange(0, 32));
        assert(b =~= b.subrange(0, 32));
    } else if a[i] != b[i] {
        assert(b.subrange(0, i) == a.subrange(0, i));
        if a[i] < b[i] {
            assert(key_lt(a, b));
        } else {
            assert(key_lt(b, a));
        }
    } else {
        assert(a.subrange(0, i + 1) =~= a.subrange(0, i).push(a[i]));
        assert(b.subrange(0, i + 1) =~= b.subrange(0, i).push(b[i]));
        lemma_key_total(a, b, i + 1);
    }
}

pub proof fn lemma_key_asym(a: Seq<u8>, b: Seq<u8>)
    requires
        a.len() == 32,
        b.len() == 32,
    ensures
        !(key_lt(a, b) && key_lt(b, a)),
{
    if key_lt(a, b) && key_lt(b, a) {
        let i = choose|i: int| 0 <= i < 32 && a.subrange(0, i) == b.subrange(0, i) && #[trigger] a[i] < b[i];
        let j = choose|j: int| 0 <= j < 32 && b.subrange(0, j) == a.subrange(0, j) && #[trigger] b[j] < a[j];
        if i < j {
            assert(a.subrange(0, j)[i] == a[i] && b.subrange(0, j)[i] == b[i]);
        } else if j < i {
            assert(a.subrange(0, i)[j] == a[j] && b.subrange(0, i)[j] == b[j]);
        }
    }
}

/// `step`'s proof: the event's and the timers' guarantees compose.
pub(super) proof fn lemma_stepped<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: Instant,
    t1: Tunnel,
    s1: Seq<Action>,
    t2: Tunnel,
    s2: Seq<Action>,
)
    requires
        inv(t0),
        contract(t0, ev),
        // `event`
        inv(t1),
        clean(t1, s1),
        fair(s1, v, now.nanos()),
        t1.timing == t0.timing,
        forall|x: u32| #[trigger] ledger(t1, s1, x) ==> held(t0, x) || ev_session(ev) == Some(x),
        forall|x: u32| #[trigger] held(t0, x) ==> ledger(t1, s1, x),
        crossing_shut(t0, ev, t1, s1),
        ev is Tick ==> t1 == t0 && s1.len() == 0,
        ev is Built ==> fresh(s1) && calm(t0, Seq::empty(), t1, s1, v),
        ev is Built ==> t1.current == t0.current,
        evented(t0, ev, v, now, t1, s1),
        s1.len() <= 6,
        same_pub(t0, t1),
        forall|x: u32| #[trigger] ledger(t1, s1, x) && !held(t0, x) ==> s1.contains(Action::Installed(x)),
        // `run`
        t2.timing == t1.timing,
        no_new_round(t1, t2),
        inv(t2),
        clean(t2, s2),
        prefix(s1, s2),
        same_ledger(t1, s1, t2, s2),
        fair(s2, v, now.nanos()),
        settled(t2, v, now.nanos()),
        t2.published == primary(t2, v, now.nanos()),
        t2.published_top == top(t2, v, now.nanos()),
        announced(t1, t2, s2),
        fresh(s1) && wf(v, now.nanos()) ==> calm(t1, s1, t2, s2, v),
        ran(t1, v, now.nanos(), t2, s1, s2),
        s2.len() <= s1.len() + 16,
    ensures
        stepped(t0, ev, v, now, t2, s2),
{
    reveal(stepped);
    let n = now.nanos();
    assert forall|x: u32|
        #![trigger removes(s2, x)]
        #![trigger held(t2, x)]
        #![trigger held(t0, x)]
        ledger(t2, s2, x) == ledger(t1, s1, x) by {}
    assert forall|x: u32| #[trigger] ledger(t2, s2, x) && !held(t0, x) implies s2.contains(
        Action::Installed(x),
    ) by {
        assert(ledger(t1, s1, x));
        lemma_contains_prefix(s1, s2, Action::Installed(x));
    }
    if holds(t0) && !holds(t2) {
        let x = if t0.current is Some {
            t0.current.unwrap()
        } else if t0.previous is Some {
            t0.previous.unwrap()
        } else {
            t0.next.unwrap()
        };
        assert(held(t0, x));
        assert(ledger(t1, s1, x));
        assert(ledger(t2, s2, x));
        assert(!held(t2, x));
        lemma_removes_any(s2, x);
    }
    assert(slot_safety(t0, ev, v, n, t2, s2));
    // The loser's round stays shut.
    if ev is Answered && !held(t0, ev->Answered_0) {
        if open_round(t0) is Some {
            lemma_contains_prefix(s1, s2, Action::Shut(open_round(t0).unwrap()));
        }
    }
    if (ev is Tick || ev is Built) && wf(v, n) {
        if ev is Tick {
            assert(s1 =~= Seq::<Action>::empty());
            lemma_calm_refl(t0, s1, v);
        }
        lemma_calm_tick(t0, v, t1, s1, t2, s2);
    }
    lemma_outage(t0, ev, v, now, t1, s1, t2, s2);
    if (ev is Tick || ev is Built) && primary(t0, v, n) is None {
        assert(t1.current == t0.current);
    }
}

pub(super) proof fn lemma_calm_tick<A, C>(
    t0: Tunnel,
    v: Snapshot<A, C>,
    t1: Tunnel,
    s1: Seq<Action>,
    t2: Tunnel,
    s2: Seq<Action>,
)
    requires
        fresh(s1),
        calm(t0, Seq::empty(), t1, s1, v),
        calm(t1, s1, t2, s2, v),
    ensures
        calm_tick(t0, v, t2, s2),
{
    lemma_calm_trans(t0, Seq::empty(), t1, s1, t2, s2, v);
    reveal(calm);
    assert(count(Seq::<Action>::empty(), Kind::Send) == 0);
    assert(count(Seq::<Action>::empty(), Kind::Touch) == 0);
    assert(count(Seq::<Action>::empty(), Kind::Keepalive) == 0);
    assert(count(Seq::<Action>::empty(), Kind::Disarm) == 0);
    assert forall|v2: Snapshot<A, C>| #[trigger] calm_env(v, s2, v2) implies {
        &&& lex_le(budget(t2, v2), budget(t0, v))
        &&& (count(s2, Kind::Send) > 0 ==> lex_lt(budget(t2, v2), budget(t0, v)))
    } by {}
}

pub(super) proof fn lemma_outage<A, C>(
    t0: Tunnel,
    ev: Event,
    v: Snapshot<A, C>,
    now: Instant,
    t1: Tunnel,
    s1: Seq<Action>,
    t2: Tunnel,
    s2: Seq<Action>,
)
    requires
        inv(t0),
        inv(t1),
        t1.timing == t0.timing,
        ev is Tick ==> t1 == t0 && s1.len() == 0,
        evented(t0, ev, v, now, t1, s1),
        crossing_shut(t0, ev, t1, s1),
        fair(s2, v, now.nanos()),
        prefix(s1, s2),
        same_ledger(t1, s1, t2, s2),
        ran(t1, v, now.nanos(), t2, s1, s2),
        no_new_round(t1, t2),
    ensures
        outage(t0, ev, v, now.nanos(), t2, s2),
{
    let n = now.nanos();
    if ev is Tick {
        lemma_count_empty(s1, Kind::Build);
        assert(fires_dead(t0, ev, v, n, t2, s2));
        assert(try_progress(t0, ev, v, n, t2, s2));
        assert(confirm_repeats(t0, ev, v, n, t2, s2));
    }
    if let Event::Built { tries, round: Some(r) } = ev {
        let a = t0.attempt.unwrap();
        if t0.attempt is Some && a.tries == tries && a.awaiting && n < a.next_at.nanos() && settled(
            t0,
            v,
            n,
        ) {
            lemma_contains_prefix(s1, s2, Action::Opened(r.index));
            lemma_contains_prefix(s1, s2, Action::Send { round: r.index, tries, scope: scope_of(a) });
        }
    }
    if ev is Retry {
        lemma_count_empty(s1, Kind::Build);
        if t0.attempt is Some {
            assert forall|x: u32| #[trigger] held(t1, x) == held(t0, x) by {}
            if waits(t0, v, n) {
                let x = choose|x: u32| #[trigger]
                    held(t0, x) && !proven(seen(v, x)) && young(seen(v, x), n);
                assert(held(t1, x));
            }
            if waits(t1, v, n) {
                let x = choose|x: u32| #[trigger]
                    held(t1, x) && !proven(seen(v, x)) && young(seen(v, x), n);
                assert(held(t0, x));
            }
            assert(primary(t1, v, n) == primary(t0, v, n));
            assert(attempt_due(t1, n));
        }
        assert(retries(t0, ev, v, n, t2, s2));
    }
    if ev is Answered && !held(t0, ev->Answered_0) && t0.next is Some {
        let d = t0.next.unwrap();
        if young(seen(v, d), n) {
            lemma_contains_prefix(s1, s2, Action::Removed { s: d, why: Why::Replaced });
        } else {
            if s2.contains(Action::Removed { s: d, why: Why::Replaced }) {
                let i = choose|i: int|
                    0 <= i < s2.len() && s2[i] == Action::Removed { s: d, why: Why::Replaced };
                lemma_fair_at(s2, v, n, i);
            }
            assert(ledger(t1, s1, d));
            assert(ledger(t2, s2, d));
        }
        assert(displacement(t0, ev, v, n, t2, s2));
    }
    if ev is Answered && !held(t0, ev->Answered_0) && open_round(t0) is Some {
        lemma_contains_prefix(s1, s2, Action::Shut(open_round(t0).unwrap()));
    }
    assert(r2_answers(t0, ev, v, n, t2, s2));
    if let Event::Completed { round, answer: Answer::Peer(s) } = ev {
        if open_round(t0) == Some(round) && !held(t0, s) {
            lemma_contains_prefix(s1, s2, Action::Done { on: Some(s), end: End::Completed });
            if seen(v, s).initiator && !proven(seen(v, s)) && lasting(v) && stays(v, s, n) {
                assert(t1.confirm.unwrap().next_at.nanos() == n);
                assert(held(t1, s));
                assert(t2.current == Some(s));
            }
        }
        assert(r3_completes(t0, ev, v, n, t2, s2));
    }
    if let Event::FirstRx(x) = ev {
        if lasting(v) && stays(v, x, n) && (t0.next == Some(x) || t0.current == Some(x)) {
            assert(t1.current == Some(x));
            assert(t2.current == Some(x));
        }
    }
    if ev is Want && t0.attempt is None && primary(t0, v, n) is None && t0.timing.retries >= 1 {
        assert(settled(t1, v, n));
        assert(!gives_up(t1, v, n));
    }
    assert(starts(t0, ev, v, n, t2));
    assert(r4_takes_up(t0, ev, v, n, t2));
    assert(r5_answered(t0, ev, v, n, t2));
}

} // verus!
