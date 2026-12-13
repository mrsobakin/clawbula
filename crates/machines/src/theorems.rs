//! Reviewer-facing statement of the crate's top-level theorems.
//!
//! Every theorem below is proved by `cargo xtask verus` at `--rlimit 1` with no
//! trusted assumptions, so proof bodies can be read as black boxes. Their
//! premises are the postconditions of the verified entry points:
//! `Tunnel::handle` ensures `stepped` (`tunnel_theorems.rs`) for events meeting
//! the caller `contract` (dropping all others), and `Peer::step` (called by
//! `Peer::handle`) ensures `tracks`, `handed`, and `peer_calm` (`peer.rs`) over
//! its ghost sub-step trace `fed`. Section 6 witnesses that these premises are
//! reached by real runs.
//!
//! Glossary (definitions in `peer.rs`, `tunnel_spec.rs`, `tunnel_theorems.rs`,
//! and `path/kernel.rs`):
//!
//! - `Fed`: one sub-step of a peer step (a tunnel step `Fed::Tunnel`, path
//!   creation `Fed::Start`, or a path step `Fed::Path`), recording states
//!   before/after and outputs. `fed` is the ordered trace, `outs(fed)` its
//!   concatenated outputs.
//! - `tracks(p1, t0, c0, out0, fed, out, ..)`: every sub-step of `fed` is a
//!   verified step (`stepped` for tunnel, `kstep` for path) executed in the
//!   state left by preceding sub-steps from `(t0, c0)`, ending in `p1` with
//!   `out == out0 + outs(fed)`.
//! - `allowed`: per-step address allow-list oracle (always false below
//!   `Level::Direct`). `aimed(e, allowed)`: probes and replies target an
//!   allowed address; punch requests (which disclose local candidates) are sent
//!   only when some address is allowed.
//! - `Core::carries(a, token)`: the latest probe or remote challenge of `a`
//!   carried `token`. `Core::known()`: what the path knows, its proofs and
//!   remembered sources (the remote, the last source acted on, the fallback,
//!   and the live source).
//! - Relays are paths: a relay path is an `Addr` of `RELAY_TIER`
//!   (`Addr::relayed`), `Way::Relay`, probed and promoted like a direct one.
//! - `RouteTag`: the route word of a session header, the sender's 12-bit
//!   decision epoch `E` with its `F` (followed) and `P` (poll) bits.
//! - `held(t, x)`: a slot of tunnel `t` holds session `x`. `ledger(t, out, x)`:
//!   held in `t` or reported `Removed` in `out`. `primary(t, v, now)`: active
//!   sending session (`current`, if live). `top`: newest live session the peer
//!   has sent on.
//! - `Snapshot` (`v`): data-path view of session facts and timers. `wf(v, now)`:
//!   no timestamp lies in the future (clamped by `tunnel_snapshot`).
//!   `lasting(v)`: every session is valid and unspent. `stays(v, x, now)`:
//!   session `x` is live, valid, unspent, and (if unconfirmed) young.
//! - `calm_in(ev)`: event with no peer input (either machine's tick, or a built
//!   round). `calm_env(v, acts, v2)`: permitted data-path transitions between
//!   calm tunnel steps (no inbound traffic; outbound packets may advance
//!   `last_tx` and arm the dead-peer timer; sending a keepalive or disarm
//!   clears its debt; `Down` may clear traffic timestamps). `peer_env` extends
//!   this to peer steps where a path send may also advance `last_tx` and arm
//!   the timer.
//! - `Facts` (`s`): non-oracle node facts read by the path kernel: `hub`,
//!   `leads`, unanswered data (`dead`), whether the running challenge passed
//!   its deadline (`late`), an allowed direct witness address (`may_punch`,
//!   `None` below `Level::Direct`), and the size a promotion target must
//!   carry (`need`).
//!
//! Additional guarantees proved directly on the functions themselves:
//! - `isolation::{takes, shares_candidates}` match the policy table;
//! - `node::replay` (message 1 replays), `node::then` (punch requests only at
//!   `Level::Direct`), `node::round_direct` (no direct targets below
//!   `Level::Direct`), `node::session` (no transmit on unconfirmed sessions),
//!   and `node::sent` / `Kind::{is_data, roams}` (probes never count as data).
//!
//! Address book (section 5, definitions in `book.rs`): `book::order` computes
//! `order_spec`, a strict total order on `EntryMeta` (`outranks(a, b)`: `a`
//! supersedes `b`); `merge_entry` computes `max_entry`; `resolve_slice`
//! returns a greatest entry. `BookSpec` is `Map<ca, Map<ip, EntryMeta>>`,
//! `merge_book` merges slot by slot, and `reconcile` drops the partitions of
//! CAs no longer `retained` (in the pool; a CA's expiry drops nothing).
//! Admission (`admissible`), merging and reconciling read no clock; only
//! `usable` (of a resolved winner) does. Trust boundary: `fp32` is a
//! SHA-256 fingerprint, and that distinct certificates never share one rests
//! on SHA-256 collision resistance; the proofs themselves need no such
//! assumption, since `na` breaks the remaining ties.

#[cfg(verus_keep_ghost)]
use alloc::vec::Vec;
#[cfg(verus_keep_ghost)]
use core::cmp::Ordering;

use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use crate::Instant;
#[cfg(verus_keep_ghost)]
use crate::book::{
    BookOp, BookSpec, CaBounds, EntryMeta, PoolSpec, admissible, admissible_spec, apply,
    ca_active_spec, history, keeps_trusting, kept, max_entry, merge_book, merge_entry, merge_part,
    outranks, reconcile, resolve_slice, retained, shadows, usable, usable_spec,
};
#[cfg(verus_keep_ghost)]
use crate::path::kernel::{
    Core, Effect, Ev, Facts, aimed, at_of, full, lands, newer, probe_size, prober, promoted,
    roamed, spaced, way_of,
};
#[cfg(verus_keep_ghost)]
use crate::path::{Addr, RouteTag, Way};
#[cfg(verus_keep_ghost)]
use crate::peer::*;
#[cfg(verus_keep_ghost)]
use crate::prefix::{Prefix, lemma_mask_v4, lemma_mask_v6, mask_v4, mask_v6, top as top_bits};
#[cfg(verus_keep_ghost)]
use crate::ratelimit::{Bucket, Op, Rate, TOKEN};
#[cfg(verus_keep_ghost)]
use crate::relay::{Forward, Reach, Why as RelayWhy, accepts, among, destination, forwarded};
#[cfg(verus_keep_ghost)]
use crate::replay::{LIMIT, REPLAY_WINDOW};
#[cfg(verus_keep_ghost)]
use crate::tunnel::spec::*;
#[cfg(verus_keep_ghost)]
use crate::tunnel::theorems::*;
#[cfg(verus_keep_ghost)]
use crate::tunnel::{
    Action, Answer, Attempt, Built, Event, Facts as TFacts, Jitter, Order, Round, Snapshot, Timing,
    Tunnel,
};

verus! {

// ===================================================================
// 1. Isolation and the security rules
// ===================================================================

/// What the path learns in a peer step from `p0` to `p1`:
/// - `ProbeDenied`: probes and replies target allowed addresses; punches go
///   out only if some direct address is allowed.
/// - Known remotes: the path knows only what it knew or heard in this step,
///   and any new remote was known or sent a packet in this step (and is
///   allowed if direct).
/// - `ReplyProvesSource`: every newly proven address `a` is the source of an
///   allowed reply sub-step carrying the token of the path's latest probe or
///   challenge of `a`.
pub(crate) proof fn peer_learns<A, C, F: Fn(Addr) -> bool>(
    p0: Peer,
    p1: Peer,
    fed: Seq<Fed>,
    out0: Seq<Out>,
    out: Seq<Out>,
    v: Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed),
    ensures
        forall|i: int|
            out0.len() <= i < out.len() ==> match #[trigger] out[i] {
                Out::Path(e) => aimed(e, allowed),
                _ => true,
            },
        learned(core_of(p0.path), fed, core_of(p1.path), allowed),
        p1.path is Some ==> forall|a: Addr|
            #[trigger] p1.path.unwrap().core.proofs().contains(a) && !proofs_of(
                core_of(p0.path),
            ).contains(a) ==> exists|i: int| 0 <= i < fed.len() && #[trigger] replied_at(fed[i], a, allowed),
{
    lemma_tracks_inv(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed);
    lemma_outs_aimed(p0.tunnel, core_of(p0.path), fed, v, now, s, view, allowed);
    lemma_learned(p0.tunnel, core_of(p0.path), fed, v, now, s, view, allowed);
    if p1.path is Some {
        let k = p1.path.unwrap().core;
        assert forall|a: Addr| #[trigger] k.proofs().contains(a) && !proofs_of(
            core_of(p0.path),
        ).contains(a) implies exists|i: int| 0 <= i < fed.len() && #[trigger] replied_at(
            fed[i],
            a,
            allowed,
        ) by {
            lemma_replied_witness(fed, allowed, a);
        }
    }
}

/// Decision-epoch roaming, for every path sub-step of a peer step:
/// - `NoYank`, `Roam0RTT`, `LooseNatStops`, `FollowEpoch` (`roamed`): a
///   roaming packet with an older epoch never moves the remote, the epoch,
///   or the last source acted on; a new source at our epoch is followed on
///   that very packet (unless the policy refuses the source: `refuses`; one
///   it denies is never followed), unless the packet is the second hop of a
///   mutual follow (it is the first to acknowledge our follow and is itself
///   marked followed), which never moves us; a newer epoch is adopted on
///   that very packet, with its source (same policy proviso).
/// - `SideLaneIsolation`, `PromotionSound`: a probe or reply moves the
///   remote only by a sound promotion (`promoted`: onto a path it proved at
///   the size `Facts::need`, capped at `RELAY_FULL` for a relay path
///   (`full`), while leading or pathless, at a newer epoch of ours) and
///   otherwise leaves the roaming state (`Core::lane`: the last source acted
///   on, the live source, the move mark, and the epoch) as
///   it was.
/// - Answer spacing (`spaced`): every probe reply goes back to the probe's
///   source at the probe's size, at least `REPLY_GAP` after the last recorded
///   answer to that path in the probe's size class (`small`: at most
///   `PROBE_SMALL`, or larger). Spacing is measured on the advice clock
///   (`Advice::nanos`, the node's monotonic clock in production): the kernel
///   trusts it only to be what the reply's `at` stamp records, so the
///   guarantee is relative to that clock.
/// - Epoch monotonicity: every path sub-step, ticks included (which may
///   move more than once), leaves our decision epoch or makes it serially
///   newer, but a handshake adopting the peer's epoch while we have no path
///   (epoch sync).
pub(crate) proof fn peer_roams<A, C, F: Fn(Addr) -> bool>(
    p0: Peer,
    p1: Peer,
    fed: Seq<Fed>,
    out0: Seq<Out>,
    out: Seq<Out>,
    v: Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed),
    ensures
        forall|i: int|
            0 <= i < fed.len() ==> match #[trigger] fed[i] {
                Fed::Path { ev, c0, c1, effs, .. } => {
                    &&& ev matches Ev::Rx { from, tag, first_ack } ==> roamed(
                        c0,
                        c1,
                        from,
                        tag,
                        first_ack,
                        allowed,
                    )
                    &&& ev is Probe || ev is Reply ==> if c1.way() != c0.way() {
                        promoted(c0, c1, s)
                    } else {
                        c1.lane() == c0.lane()
                    }
                    &&& ev is Probe ==> spaced(c0, Seq::empty(), effs, prober(ev), probe_size(ev))
                    &&& c1.epoch_of() == c0.epoch_of() || newer(c1.epoch_of(), c0.epoch_of()) || (
                    ev is Handshake && c0.way() == Way::None)
                },
                _ => true,
            },
{
    lemma_tracks_inv(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed);
    lemma_path_steps(p0.tunnel, core_of(p0.path), fed, v, now, s, view, allowed);
    assert forall|i: int| 0 <= i < fed.len() implies match #[trigger] fed[i] {
        Fed::Path { ev, c0, c1, effs, .. } => {
            &&& ev matches Ev::Rx { from, tag, first_ack } ==> roamed(c0, c1, from, tag, first_ack, allowed)
            &&& ev is Probe || ev is Reply ==> if c1.way() != c0.way() {
                promoted(c0, c1, s)
            } else {
                c1.lane() == c0.lane()
            }
            &&& ev is Probe ==> spaced(c0, Seq::empty(), effs, prober(ev), probe_size(ev))
            &&& c1.epoch_of() == c0.epoch_of() || newer(c1.epoch_of(), c0.epoch_of()) || (
            ev is Handshake && c0.way() == Way::None)
        },
        _ => true,
    } by {
        assert(path_kept(fed[i], s, allowed));
    }
}

/// Isolation: when no direct address is allowed (below `Level::Direct`), a
/// peer step emits no punches and no probes or replies to direct addresses,
/// adopts no new direct remote, and proves no new direct address (relay
/// paths stay available).
pub(crate) proof fn peer_isolation<A, C, F: Fn(Addr) -> bool>(
    p0: Peer,
    p1: Peer,
    fed: Seq<Fed>,
    out0: Seq<Out>,
    out: Seq<Out>,
    v: Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed),
        forall|a: Addr, b: bool| !a.relayed() && allowed.ensures((a,), b) ==> !b,
    ensures
        forall|i: int|
            out0.len() <= i < out.len() ==> !(#[trigger] out[i] is Path && (out[i]->Path_0 is Punch
                || out[i]->Path_0 is Probe && !out[i]->Path_0->Probe_to.relayed()
                || out[i]->Path_0 is Reply && !out[i]->Path_0->Reply_to.relayed())),
        p1.path is Some ==> {
            let k = p1.path.unwrap().core;
            &&& k.way() is Direct ==> p0.path is Some && k.way() == p0.path.unwrap().core.way()
            &&& forall|a: Addr|
                #[trigger] k.proofs().contains(a) && !a.relayed() ==> proofs_of(
                    core_of(p0.path),
                ).contains(a)
        },
{
    peer_learns(p0, p1, fed, out0, out, v, now, s, view, allowed);
    lemma_nothing_replied(fed, allowed);
    lemma_tracks_inv(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed);
    if p1.path is Some {
        p1.path.unwrap().core.lemma_way_ok();
    }
    assert forall|i: int| out0.len() <= i < out.len() implies !(#[trigger] out[i] is Path && (
    out[i]->Path_0 is Punch || out[i]->Path_0 is Probe && !out[i]->Path_0->Probe_to.relayed()
        || out[i]->Path_0 is Reply && !out[i]->Path_0->Reply_to.relayed())) by {
        if out[i] is Path && out[i]->Path_0 is Punch {
            let a = choose|a: Addr| !a.relayed() && #[trigger] allowed.ensures((a,), true);
        }
    }
}

/// The session-packet anti-replay window accepts each counter at most once
/// and none at or above `LIMIT`, from any state. Proved of the sequential
/// model (`replay::run`, the window math `clawbula-core`'s `ReplayWindow`
/// shares), not of the concurrent window itself (see
/// `docs/KNOWN-ISSUES.md`).
pub(crate) proof fn replay_at_most_once(slots: Seq<u32>, top: u32, cs: Seq<u64>)
    requires
        slots.len() == REPLAY_WINDOW,
    ensures
        crate::replay::run(slots, top, cs).2.no_duplicates(),
        forall|j: int|
            0 <= j < crate::replay::run(slots, top, cs).2.len() ==> #[trigger] crate::replay::run(
                slots,
                top,
                cs,
            ).2[j] < LIMIT,
{
    crate::replay::at_most_once(slots, top, cs);
}

/// A token bucket within its burst grants at most `burst + per_sec * dt`
/// tokens over any `dt` nanoseconds.
pub(crate) proof fn ratelimit_window(b: Bucket, r: Rate, ops: Seq<Op>, dt: nat)
    requires
        b.credit <= r.cap_spec(),
        b.at + dt <= u64::MAX,
        forall|i: int|
            0 <= i < ops.len() ==> (#[trigger] ops[i] matches Op::Refill(t) ==> t <= b.at + dt),
    ensures
        crate::ratelimit::run(b, r, ops).1 * TOKEN <= r.burst * TOKEN + r.per_sec * dt,
{
    crate::ratelimit::granted_within_window(b, r, ops, dt);
}

/// Relay forwarding and acceptance rules (`relay::{forward, accept}`; the
/// relay is stateless and sends nothing back):
/// 1. forwards stamp the authenticated sender (`sender[0]`), never `dest`;
/// 2. only a relay forwards;
/// 3. `dest` is in the relay's networks,
/// 4. not the relay itself,
/// 5. and not the sender;
/// 6. forwarding requires a direct path;
/// 7. budget is charged iff `dest` is valid and directly reachable, and
///    forwarding requires the charge to succeed;
/// 8. a valid destination without a direct path is dropped (`Unreachable`)
///    without charging budget;
/// 9. destinations accept only from a trusted relay stamping one of the peer's
///    addresses.
pub(crate) proof fn relay_rules<A, F: FnOnce() -> bool>(
    am_relay: bool,
    in_networks: bool,
    is_me: bool,
    reach: Reach,
    sender: Seq<A>,
    dest: A,
    b0: Option<F>,
    b1: Option<F>,
    r: Forward<A>,
    own: bool,
    ours_for_peer: bool,
    stamp: A,
    peer_addrs: Seq<A>,
)
    requires
        forwarded(am_relay, in_networks, is_me, reach, sender, dest, b0, b1, r),
    ensures
        r is Send ==> {
            &&& r->stamp == sender[0] && r->stamp != dest  // 1
            &&& am_relay  // 2
            &&& in_networks  // 3
            &&& !is_me  // 4
            &&& !among(sender, dest)  // 5
            &&& reach == Reach::Direct  // 6
            &&& b1 is None && b0.unwrap().ensures((), true)  // 7
        },
        (b1 is None) == (destination(am_relay, in_networks, is_me, sender, dest) && reach
            == Reach::Direct),  // 7
        destination(am_relay, in_networks, is_me, sender, dest) && reach != Reach::Direct ==> r
            == Forward::<A>::Drop(RelayWhy::Unreachable) && b1 == b0,  // 8
        accepts(own, ours_for_peer, stamp, peer_addrs) == ((own || ours_for_peer) && among(
            peer_addrs,
            stamp,
        )),  // 9
{
}

/// Three-party relay soundness (sender `A`, relay `R`, destination `B`):
/// - No spoofing: if `R` forwards from an authenticated `sender` session and
///   `B` accepts it for peer `P`, the stamp is `sender[0]`, one of `P`'s
///   addresses, and `dest` is not `sender`.
/// - Delivery: a relay with a direct path to a valid destination and available
///   budget stamps `sender[0]`, which a trusting destination accepts.
pub(crate) proof fn relay_three_party<A, F: FnOnce() -> bool>(
    in_networks: bool,
    is_me: bool,
    reach: Reach,
    sender: Seq<A>,
    dest: A,
    b0: Option<F>,
    b1: Option<F>,
    r: Forward<A>,
    own: bool,
    ours_for_peer: bool,
    peer_addrs: Seq<A>,
)
    requires
        forwarded(true, in_networks, is_me, reach, sender, dest, b0, b1, r),
    ensures
        // No spoofing.
        r is Send && accepts(own, ours_for_peer, r->stamp, peer_addrs) ==> {
            &&& r->stamp == sender[0]
            &&& among(peer_addrs, sender[0])
            &&& own || ours_for_peer
            &&& !among(sender, dest)
        },
        // Delivery.
        destination(true, in_networks, is_me, sender, dest) && reach == Reach::Direct && b0 is Some
            && b0.unwrap().ensures((), true) && !b0.unwrap().ensures((), false) && (own
            || ours_for_peer) && among(peer_addrs, sender[0]) ==> r == (Forward::<A>::Send {
            stamp: sender[0],
        }) && accepts(own, ours_for_peer, sender[0], peer_addrs),
{
}

/// CIDR: a prefix `ip/len` holds exactly the addresses sharing the top `len`
/// bits of `ip` (`Prefix::new_v4` and `new_v6` build `new_v4_spec` and
/// `new_v6_spec`).
pub(crate) proof fn prefix_cidr(ip4: u32, len4: u8, a4: u32, ip6: u128, len6: u8, a6: u128)
    requires
        len4 <= 32,
        len6 <= 128,
    ensures
        Prefix::new_v4_spec(ip4, len4).has_v4(a4) == (top_bits(a4 as nat, 32, len4 as nat)
            == top_bits(ip4 as nat, 32, len4 as nat)),
        !Prefix::new_v4_spec(ip4, len4).has_v6(a6),
        Prefix::new_v6_spec(ip6, len6).has_v6(a6) == (top_bits(a6 as nat, 128, len6 as nat)
            == top_bits(ip6 as nat, 128, len6 as nat)),
        !Prefix::new_v6_spec(ip6, len6).has_v4(a4),
{
    let (m4, m6) = (mask_v4(len4), mask_v6(len6));
    lemma_mask_v4(a4, ip4, len4);
    lemma_mask_v6(a6, ip6, len6);
}

// ===================================================================
// 2. The peer's hand-offs
// ===================================================================

/// Peer hand-offs for any accepted event `ev`:
/// - `NoRehandshake`: the tunnel runs on `ev` (if a tunnel event) and then
///   only on `NoPath`, once per path `Rehandshake`.
/// - `NoHandshakeNews`: a newly held handshake session creates the path (if
///   absent) on its source and feeds it `Ev::Handshake`.
/// - `EarlyFirstRound`: `TrafficCheck` starts the first probe round exactly
///   when the tunnel transitions from no primary session to having one;
///   `TrafficCheck` and `NetworkChange` are not delivered before then.
/// - Held network changes: `NetworkChange` without a primary session is held,
///   then cleared and replayed right before `TrafficCheck` once a primary
///   exists (unless the last session was dropped meanwhile).
pub(crate) proof fn peer_hand_offs<A, C, H: Fn(u32) -> (Option<Addr>, Vec<Addr>, u16)>(
    p0: Peer,
    ev: In,
    v: Snapshot<A, C>,
    now: Instant,
    dead: bool,
    hs: H,
    fed: Seq<Fed>,
    p1: Peer,
)
    requires
        handed(p0, ev, v, now, dead, hs, fed, p1),
    ensures
        tunnels(fed) == rehandshakes(outs(fed)) + if ev is Tunnel {
            1nat
        } else {
            0
        },
        forall|i: int|
            1 <= i < fed.len() && (#[trigger] tunnel_ev(fed[i])) is Some ==> tunnel_ev(fed[i])
                == Some(Event::NoPath),
        ev matches In::Tunnel(e) ==> newsy(p0, e, dead, hs, fed),
        early(fed, p0.tunnel, v, now.nanos()),
        ev is Tunnel && primary(p0.tunnel, v, now.nanos()) is None && primary(
            p1.tunnel,
            v,
            now.nanos(),
        ) is Some && p1.path is Some ==> exists|i: int|
            1 <= i < fed.len() && #[trigger] path_ev(fed[i]) == Some(Ev::TrafficCheck),
        ev == In::Path(Ev::NetworkChange) && p0.path is Some && primary(p0.tunnel, v, now.nanos())
            is None ==> fed.len() == 0 && p1.held,
        ev is Tunnel && primary(p0.tunnel, v, now.nanos()) is None && primary(
            p1.tunnel,
            v,
            now.nanos(),
        ) is Some ==> !p1.held,
        ev is Tunnel && p0.held && primary(p0.tunnel, v, now.nanos()) is None && primary(
            p1.tunnel,
            v,
            now.nanos(),
        ) is Some && p1.path is Some && !dropped(fed) ==> replays(fed),
{
}

/// Outage recovery (path half): any path step expiring a remote is a tick
/// starting on that challenged remote (direct or relayed) and leaving it for
/// a path it had proven (allowed if direct) at the full size `Facts::need`
/// (capped at `RELAY_FULL` for a relay path: `full`), or none
/// (`tunnel_outage` is the tunnel half).
/// Non-vacuous: `Core::step` sets `expired` whenever `Facts::late` holds
/// (`witness_expiry`).
pub(crate) proof fn peer_recovers<A, C, F: Fn(Addr) -> bool>(
    p0: Peer,
    p1: Peer,
    fed: Seq<Fed>,
    out0: Seq<Out>,
    out: Seq<Out>,
    v: Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed),
    ensures
        forall|i: int|
            0 <= i < fed.len() ==> match #[trigger] fed[i] {
                Fed::Path { ev, c0, c1, expired: Some(r), .. } => {
                    &&& ev is Tick
                    &&& at_of(c0.way()) == Some(r)
                    &&& at_of(c1.way()) != Some(r)
                    &&& lands(c1.way(), c0.proofs(), allowed)
                    &&& full(c1, s)
                },
                _ => true,
            },
{
    lemma_tracks_inv(p1, p0.tunnel, core_of(p0.path), out0, fed, out, v, now, s, view, allowed);
    lemma_path_steps(p0.tunnel, core_of(p0.path), fed, v, now, s, view, allowed);
    assert forall|i: int| 0 <= i < fed.len() implies match #[trigger] fed[i] {
        Fed::Path { ev, c0, c1, expired: Some(r), .. } => {
            &&& ev is Tick
            &&& at_of(c0.way()) == Some(r)
            &&& at_of(c1.way()) != Some(r)
            &&& lands(c1.way(), c0.proofs(), allowed)
            &&& full(c1, s)
        },
        _ => true,
    } by {
        assert(path_kept(fed[i], s, allowed));
    }
}

// ===================================================================
// 3. Slot safety, outages, and calmness
// ===================================================================

/// Tunnel safety: preserves the slot invariant, removal ledger, `Installed`
/// announcements, current published `Primary`/`Top`, exact `Down` reporting,
/// crossing-handshake shutdown (`BothYield`), and displacement rules.
pub(crate) proof fn tunnel_safe<A, C>(t0: Tunnel, ev: Event, v: Snapshot<A, C>, now: Instant, t1: Tunnel, out: Seq<Action>)
    requires
        stepped(t0, ev, v, now, t1, out),
    ensures
        slot_safety(t0, ev, v, now.nanos(), t1, out),
        forall|x: u32| #[trigger] ledger(t1, out, x) && !held(t0, x) ==> out.contains(Action::Installed(x)),
        t1.published != t0.published ==> out.contains(Action::Primary(t1.published)),
        t1.published_top != t0.published_top ==> out.contains(Action::Top(t1.published_top)),
        t1.published_top == top(t1, v, now.nanos()),
        // `Down` is sound (no session is left) and complete (the last went).
        downs(out) ==> !holds(t1),
        holds(t0) && !holds(t1) ==> downs(out),
        crossing_shut(t0, ev, t1, out),
        displacement(t0, ev, v, now.nanos(), t1, out),
{
    reveal(stepped);
}

/// Outage recovery (tunnel half): each step satisfies its progress rule
/// (`fires_dead`, `starts`, `try_progress`, `built_sends`, `retries`,
/// `r2_answers`, `r3_completes`, `r4_takes_up`, `r5_answered`,
/// `confirm_repeats`, `displacement`) under its stated antecedents.
pub(crate) proof fn tunnel_outage<A, C>(t0: Tunnel, ev: Event, v: Snapshot<A, C>, now: Instant, t1: Tunnel, out: Seq<Action>)
    requires
        stepped(t0, ev, v, now, t1, out),
    ensures
        fires_dead(t0, ev, v, now.nanos(), t1, out),
        starts(t0, ev, v, now.nanos(), t1),
        try_progress(t0, ev, v, now.nanos(), t1, out),
        built_sends(t0, ev, v, now.nanos(), t1, out),
        retries(t0, ev, v, now.nanos(), t1, out),
        r2_answers(t0, ev, v, now.nanos(), t1, out),
        r3_completes(t0, ev, v, now.nanos(), t1, out),
        r4_takes_up(t0, ev, v, now.nanos(), t1),
        r5_answered(t0, ev, v, now.nanos(), t1),
        confirm_repeats(t0, ev, v, now.nanos(), t1, out),
        displacement(t0, ev, v, now.nanos(), t1, out),
{
    reveal(stepped);
}

/// Without peer input (`Tick`/`Built`), a tunnel step on a well-formed
/// snapshot never raises the calm budget for whatever the data path does
/// next (`calm_env`), lowers it if it sends, and gives no sendable session
/// to a tunnel without one.
pub(crate) proof fn tunnel_calm<A, C>(t0: Tunnel, ev: Event, v: Snapshot<A, C>, now: Instant, t1: Tunnel, out: Seq<Action>)
    requires
        stepped(t0, ev, v, now, t1, out),
        ev is Tick || ev is Built,
    ensures
        wf(v, now.nanos()) ==> forall|v2: Snapshot<A, C>| #[trigger]
            calm_env(v, out, v2) ==> {
                &&& lex_le(budget(t1, v2), budget(t0, v))
                &&& count(out, Kind::Send) > 0 ==> lex_lt(budget(t1, v2), budget(t0, v))
            },
        primary(t0, v, now.nanos()) is None ==> primary(t1, v, now.nanos()) is None,
{
    lemma_stepped_peer(t0, ev, v, now, t1, out);
}

/// Unbounded peer calmness: over any calm run (`peer_calm` + `peer_env` with
/// fixed candidate `view`), at most `peer_rank(start)` steps emit any send.
/// Each send decreases `peer_budget` (held change, path budget, tunnel budget),
/// which no calm step raises.
pub(crate) proof fn peer_calm_forever<A, C>(
    ps: Seq<Peer>,
    vs: Seq<Snapshot<A, C>>,
    outs: Seq<Seq<Out>>,
    view: Set<Addr>,
)
    requires
        ps.len() == outs.len() + 1,
        vs.len() == outs.len() + 1,
        forall|i: int| 0 <= i < ps.len() ==> (#[trigger] ps[i]).inv(),
        forall|i: int|
            0 <= i < outs.len() ==> #[trigger] peer_calm(ps[i], vs[i], view, ps[i + 1], outs[i])
                && peer_env(vs[i], outs[i], vs[i + 1]),
    ensures
        sending_steps(outs) <= peer_rank(peer_budget(ps[0], vs[0], view), moves_bound(ps[0])),
{
    lemma_calm_run(ps, vs, outs, view);
    let (b, m) = (peer_budget(ps.last(), vs.last(), view), moves_bound(ps[0]));
    assert(peer_rank(b, m) >= 0) by {
        lemma_rank_nonneg(ps.last(), vs.last(), view, m, ps[0]);
    }
}

// ===================================================================
// 4. Two peers
// ===================================================================

/// Crossing handshakes between peers with distinct static keys resolve:
/// exactly one answers the other (and, answering, shuts its own round).
pub(crate) proof fn crossing(t1: Tunnel, t2: Tunnel, o1: Order, o2: Order)
    requires
        open_order(t1) == Some(o1),
        open_order(t2) == Some(o2),
        o1.initiator@ != o2.initiator@,
    ensures
        answers(t1, o2) != answers(t2, o1),
{
    crossing_complementarity(t1, t2, o1, o2);
}

/// One clean round between initiator `a` and responder `b`:
///
/// 1. `a` opens and sends round `r` (`oa[0]`: `Opened`, `Send`);
/// 2. `b` answers that round's message 1 (it answers `r`'s order) with a new
///    session `sb`; had `b` a crossing round of its own open, `a` does not
///    answer it (exactly one side answers);
/// 3. `a` completes `r` with a new session `sa` it initiated, makes it
///    primary, and tests it (`oa[1]`: `Test(sa)`);
/// 4. `a`'s first packet reaches `b`, then `b`'s reaches `a`.
///
/// Both end on the round's sessions as their primaries; `a` stops testing
/// `sa`, whose peer has sent on it, so it is `a`'s published top session.
pub(crate) proof fn clean_handshake<A, C>(
    a: Seq<Tunnel>,
    b: Seq<Tunnel>,
    va: Seq<Snapshot<A, C>>,
    vb: Seq<Snapshot<A, C>>,
    na: Seq<Instant>,
    nb: Seq<Instant>,
    oa: Seq<Seq<Action>>,
    ob: Seq<Seq<Action>>,
    tries: u8,
    r: Built,
    sa: u32,
    sb: u32,
)
    requires
        a.len() == 4 && va.len() == 3 && na.len() == 3 && oa.len() == 3,
        b.len() == 3 && vb.len() == 2 && nb.len() == 2 && ob.len() == 2,
        // a's awaited try is built, before its deadline.
        a[0].attempt matches Some(t) && t.tries == tries && t.awaiting && na[0].nanos()
            < t.next_at.nanos(),
        settled(a[0], va[0], na[0].nanos()),
        stepped(a[0], Event::Built { tries, round: Some(r) }, va[0], na[0], a[1], oa[0]),
        // b answers a's message 1 of round r with a new session.
        r.order matches Some(o) ==> answers(b[0], o),
        !held(b[0], sb),
        stepped(b[0], Event::Answered(sb), vb[0], nb[0], b[1], ob[0]),
        // a completes the round with a new session it initiated.
        !held(a[1], sa) && seen(va[1], sa).initiator && !proven(seen(va[1], sa)),
        stepped(
            a[1],
            Event::Completed { round: r.index, answer: Answer::Peer(sa) },
            va[1],
            na[1],
            a[2],
            oa[1],
        ),
        // a's first packet reaches b; then b's reaches a.
        proven(seen(vb[1], sb)),
        stepped(b[1], Event::FirstRx(sb), vb[1], nb[1], b[2], ob[1]),
        proven(seen(va[2], sa)),
        stepped(a[2], Event::FirstRx(sa), va[2], na[2], a[3], oa[2]),
        // The sessions stay usable meanwhile.
        forall|i: int| 0 <= i < 3 ==> lasting(#[trigger] va[i]) && stays(va[i], sa, na[i].nanos()),
        forall|i: int| 0 <= i < 2 ==> lasting(#[trigger] vb[i]) && stays(vb[i], sb, nb[i].nanos()),
    ensures
        oa[0].contains(Action::Opened(r.index)),
        oa[0].contains(Action::Send { round: r.index, tries, scope: scope_of(a[0].attempt.unwrap()) }),
        open_round(a[1]) == Some(r.index) && open_order(a[1]) == r.order,
        r.order is Some && open_order(b[0]) is Some && r.order.unwrap().initiator@ != open_order(
            b[0],
        ).unwrap().initiator@ ==> !answers(a[1], open_order(b[0]).unwrap()),
        oa[1].contains(Action::Test(sa)),
        primary(a[3], va[2], na[2].nanos()) == Some(sa),
        primary(b[2], vb[1], nb[1].nanos()) == Some(sb),
        a[3].confirm is Some ==> a[3].confirm.unwrap().index != sa,
        top(a[3], va[2], na[2].nanos()) == Some(sa) && a[3].published_top == Some(sa),
{
    reveal(stepped);
    if let Some(o) = r.order {
        if let Some(o2) = open_order(b[0]) {
            if o.initiator@ != o2.initiator@ {
                crossing_complementarity(a[1], b[0], o, o2);
            }
        }
    }
}

// ===================================================================
// 5. The address book
// ===================================================================

/// The entry order is a strict total order, and merging (of entries and of
/// whole books) is commutative, associative, and idempotent, so peers
/// merging the same entries in any order and any number of times agree.
pub(crate) proof fn book_order_and_merge(
    a: EntryMeta,
    b: EntryMeta,
    c: EntryMeta,
    x: BookSpec,
    y: BookSpec,
    z: BookSpec,
)
    ensures
        !outranks(a, a),
        outranks(a, b) ==> !outranks(b, a),
        outranks(a, b) && outranks(b, c) ==> outranks(a, c),
        a != b ==> outranks(a, b) || outranks(b, a),
        max_entry(a, b) == max_entry(b, a),
        max_entry(max_entry(a, b), c) == max_entry(a, max_entry(b, c)),
        max_entry(a, a) == a,
        merge_book(x, y) == merge_book(y, x),
        merge_book(merge_book(x, y), z) == merge_book(x, merge_book(y, z)),
        merge_book(x, x) == x,
{
    crate::book::lemma_irreflexive(a);
    crate::book::lemma_total(a, b);
    if outranks(a, b) && outranks(b, c) {
        crate::book::lemma_order_trans(a, b, c);
    }
    crate::book::lemma_max_entry_comm(a, b);
    crate::book::lemma_max_entry_assoc(a, b, c);
    crate::book::lemma_merge_book_laws(x, y, z);
}

/// Per-CA no-resurrection: a merge never drops or lowers a slot, and
/// reconciling keeps the whole partition of a CA exactly while the CA is in
/// the pool (its expiry drops nothing) and drops every other one.
pub(crate) proof fn book_per_ca(
    book: BookSpec,
    other: BookSpec,
    pool: PoolSpec,
    ca: nat,
    ip: nat,
)
    ensures
        kept(book, merge_book(book, other), ca, ip),
        book.contains_key(ca) && retained(pool, ca) ==> reconcile(book, pool).contains_key(ca)
            && reconcile(book, pool)[ca] == book[ca],
        reconcile(book, pool).contains_key(ca) <==> book.contains_key(ca) && retained(pool, ca),
{
    crate::book::lemma_merge_monotone(book, other, ca, ip);
}

/// A usable winner is under an active CA: an entry admitted under `ca` and
/// usable at `now` has `ca.nb <= now < ca.na`. So resolution gates on the
/// winner's own window alone, and ranking every CA of the pool, expired or
/// not, never makes an entry of an inactive CA usable.
pub(crate) proof fn book_usable_ca_active(ca: CaBounds, e: EntryMeta, now: i64)
    requires
        admissible_spec(ca, e),
        usable_spec(e, now),
    ensures
        ca_active_spec(ca, now),
{
    crate::book::lemma_usable_ca_active(ca, e, now);
}

/// No resurrection: once an entry for `ip` under `ca` outranks `old`, then
/// through any later merges and reconciles in which the pool keeps `ca`
/// (expired or not), `ca`'s entry for `ip` still outranks `old` at every
/// step. Nothing is required of `old` or its CA, and no clock is read: the
/// shadow (a cross-CA revocation included) holds after `old`'s CA expires or
/// leaves the pool. With `book_resolve_hides`, resolution (the greatest of
/// the per-CA entries) never yields `old`.
pub(crate) proof fn book_no_resurrection(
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
{
    crate::book::lemma_no_resurrection(books, ops, ca, ip, old);
}

/// A resolution `w` of `entries` (as `resolve_slice` returns) outranks every
/// entry that some entry of `entries` outranks, so it is never that entry.
pub(crate) proof fn book_resolve_hides(entries: Seq<EntryMeta>, w: EntryMeta, old: EntryMeta, i: int)
    requires
        0 <= i < entries.len(),
        outranks(entries[i], old),
        forall|j: int| 0 <= j < entries.len() ==> !outranks(#[trigger] entries[j], w),
    ensures
        outranks(w, old),
        w != old,
{
    crate::book::lemma_resolve_shadowed(entries, w, old, i);
}

// ===================================================================
// 6. Witnesses: the premises above are reached
// ===================================================================

struct NoJitter;

impl Jitter for NoJitter {
    fn jitter_nanos(&mut self, d: u64, per_mille: u16) -> u64 {
        d
    }
}

fn facts(id: u32, initiator: bool, t0: Instant, rx: Option<Instant>) -> (f: TFacts<(), ()>)
    ensures
        f.id == id && f.initiator == initiator && f.created == t0 && f.last_rx == rx,
        f.expires is None && f.invalid is None && !f.spent,
{
    TFacts {
        id,
        initiator,
        created: t0,
        from: (),
        cands: (),
        epoch: 0,
        last_rx: rx,
        expires: None,
        spent: false,
        invalid: None,
    }
}

fn snap(f: TFacts<(), ()>) -> (v: Snapshot<(), ()>)
    ensures
        v.sessions@ == seq![f],
        v.dead_since is None && v.keepalive_since is None,
        v.last_tx is None && v.last_peer_rx is None,
{
    let mut sessions = Vec::new();
    sessions.push(f);
    Snapshot { sessions, dead_since: None, keepalive_since: None, last_tx: None, last_peer_rx: None }
}

proof fn lemma_snap_seen(v: Snapshot<(), ()>, f: TFacts<(), ()>)
    requires
        v.sessions@ == seq![f],
        f.expires is None && f.invalid is None && !f.spent,
    ensures
        seen(v, f.id) == crate::tunnel::spec::project(f),
        lasting(v),
{
    assert forall|x: u32| #[trigger] lookup(v.sessions@, x) is Some implies {
        &&& seen(v, x).invalid is None
        &&& !seen(v, x).spent
    } by {
        assert(lookup(v.sessions@.skip(1), x) is None);
    }
}

/// `clean_handshake`'s premises hold of a real run, crossing included:
/// initiator `a`, with an awaited try, builds ordered round 7 and completes
/// it with session 1; responder `b`, whose own round 9 crosses it with a
/// lower order (another key), answers with session 2 and shuts round 9, and
/// `a` does not answer round 9; the first packets cross.
#[allow(dead_code)]
fn witness_clean_handshake() {
    let t = Instant::from_nanos(1_000_000_000);
    let timing = Timing { try_interval: 1_000_000_000, retries: 10 };
    let mut a = Tunnel {
        timing,
        current: None,
        previous: None,
        next: None,
        attempt: Some(
            Attempt {
                rekey: false,
                from: None,
                started: t,
                tries: 1,
                awaiting: true,
                next_at: Instant::from_nanos(2_000_000_000),
                round: None,
            },
        ),
        confirm: None,
        check_at: None,
        published: None,
        published_top: None,
    };
    let oa = order(2, 1);
    let ob = order(1, 2);
    let r = Built { index: 7, order: Some(oa) };
    let (sa, sb) = (1u32, 2u32);
    let ghost a0 = a;
    let mut rng = NoJitter;
    // a: built.
    let va0 = snap(facts(sa, true, t, None));
    let mut oa0 = Vec::new();
    a.handle(t, Event::Built { tries: 1, round: Some(r) }, &va0, &mut rng, &mut oa0);
    let ghost a1 = a;
    proof {
        assert(oa0@.subrange(0, oa0@.len() as int) =~= oa0@);
        lemma_stepped_peer(a0, Event::Built { tries: 1, round: Some(r) }, va0, t, a1, oa0@);
    }
    // b: answered, with its own crossing round open.
    let vb0 = snap(facts(sb, false, t, None));
    let mut b = Tunnel {
        timing,
        current: None,
        previous: None,
        next: None,
        attempt: Some(
            Attempt {
                rekey: false,
                from: None,
                started: t,
                tries: 1,
                awaiting: false,
                next_at: Instant::from_nanos(2_000_000_000),
                round: Some(Round { index: 9, order: Some(ob) }),
            },
        ),
        confirm: None,
        check_at: None,
        published: None,
        published_top: None,
    };
    let ghost b0 = b;
    proof {
        assert(ob.initiator@ != oa.initiator@) by {
            assert(ob.initiator@[0] != oa.initiator@[0]);
        }
    }
    let mut ob0 = Vec::new();
    b.handle(t, Event::Answered(sb), &vb0, &mut rng, &mut ob0);
    let ghost b1 = b;
    proof {
        assert(ob0@.subrange(0, ob0@.len() as int) =~= ob0@);
        lemma_stepped_peer(b0, Event::Answered(sb), vb0, t, b1, ob0@);
    }
    // a: completed.
    let va1 = snap(facts(sa, true, t, None));
    let mut oa1 = Vec::new();
    a.handle(t, Event::Completed { round: 7, answer: Answer::Peer(sa) }, &va1, &mut rng, &mut oa1);
    let ghost a2 = a;
    proof {
        assert(oa1@.subrange(0, oa1@.len() as int) =~= oa1@);
        let e = Event::Completed { round: 7, answer: Answer::Peer(sa) };
        lemma_stepped_peer(a1, e, va1, t, a2, oa1@);
    }
    // b hears a; a hears b.
    let vb1 = snap(facts(sb, false, t, Some(t)));
    let mut ob1 = Vec::new();
    b.handle(t, Event::FirstRx(sb), &vb1, &mut rng, &mut ob1);
    let ghost b2 = b;
    proof {
        assert(ob1@.subrange(0, ob1@.len() as int) =~= ob1@);
    }
    let va2 = snap(facts(sa, true, t, Some(t)));
    let mut oa2 = Vec::new();
    a.handle(t, Event::FirstRx(sa), &va2, &mut rng, &mut oa2);
    let ghost a3 = a;
    proof {
        assert(oa2@.subrange(0, oa2@.len() as int) =~= oa2@);
    }
    proof {
        lemma_snap_seen(va0, va0.sessions@[0]);
        lemma_snap_seen(va1, va1.sessions@[0]);
        lemma_snap_seen(va2, va2.sessions@[0]);
        lemma_snap_seen(vb0, vb0.sessions@[0]);
        lemma_snap_seen(vb1, vb1.sessions@[0]);
        tunnel_safe(a0, Event::Built { tries: 1, round: Some(r) }, va0, t, a1, oa0@);
        assert(!held(a1, sa)) by {
            if held(a1, sa) {
                assert(held(a0, sa));
            }
        }
        tunnel_safe(b0, Event::Answered(sb), vb0, t, b1, ob0@);
        let sa_ = seq![a0, a1, a2, a3];
        let sb_ = seq![b0, b1, b2];
        let va_ = seq![va0, va1, va2];
        let vb_ = seq![vb0, vb1];
        let na_ = seq![t, t, t];
        let nb_ = seq![t, t];
        let oa_ = seq![oa0@, oa1@, oa2@];
        let ob_ = seq![ob0@, ob1@];
        assert(oa1@.subrange(0, 0) =~= Seq::<Action>::empty());
        clean_handshake(sa_, sb_, va_, vb_, na_, nb_, oa_, ob_, 1, r, sa, sb);
        lemma_crossed(a1, b0, b1, ob0@, oa, ob, sb);
    }
}

fn order(time: u64, byte: u8) -> (o: Order)
    ensures
        o.time == time,
        o.initiator@.len() == 32 && o.initiator@[0] == byte,
{
    let initiator = [byte; 32];
    Order { time, initiator }
}

/// The crossing resolved: `b` answered `a`'s round (and shut its own), and
/// `a` does not answer `b`'s.
proof fn lemma_crossed(a1: Tunnel, b0: Tunnel, b1: Tunnel, ob: Seq<Action>, oa: Order, o: Order, sb: u32)
    requires
        open_order(a1) == Some(oa),
        open_round(b0) == Some(9u32) && open_order(b0) == Some(o),
        o.time < oa.time,
        o.initiator@ != oa.initiator@,
        oa.initiator@.len() == 32 && o.initiator@.len() == 32,
        !held(b0, sb),
        crossing_shut(b0, Event::Answered(sb), b1, ob),
    ensures
        answers(b0, oa),
        ob.contains(Action::Shut(9)),
        !answers(a1, o),
{
    crossing_complementarity(a1, b0, oa, o);
}

/// Heuristics that advise nothing and a clock stuck at `now`.
struct Still {
    now: Instant,
}

impl crate::path::kernel::Advice<Instant> for Still {
    fn now(&self) -> Instant {
        self.now
    }

    fn nanos(&self) -> u64 {
        self.now.as_nanos()
    }

    fn held(&self, c: &Core<Instant>, a: Addr) -> bool {
        false
    }

    fn size(&self, c: &Core<Instant>, a: Addr) -> u16 {
        0
    }

    fn revert_due(&self, ch: &crate::path::kernel::Challenge<Instant>, live: Instant) -> bool {
        false
    }

    fn strike(&mut self, a: Addr) {
    }

    fn token(&mut self) -> u128 {
        1
    }

    fn public(&self, a: Addr) -> bool {
        false
    }

    fn on_link(&self, a: Addr) -> bool {
        false
    }

    fn below(&self, to: Way, from: Way) -> bool {
        false
    }

    fn class(&self, c: &Core<Instant>) -> Option<crate::path::Class> {
        None
    }

    fn best(&self, c: &Core<Instant>, except: Way) -> Option<Addr> {
        None
    }

    fn climb(&mut self, c: &Core<Instant>) -> Option<Addr> {
        None
    }

    fn probe_back(&self, c: &Core<Instant>, s: Addr) -> bool {
        false
    }

    fn hint(&self, c: &Core<Instant>, a: Addr) -> bool {
        false
    }

    fn round_targets(&self, c: &Core<Instant>) -> Vec<Addr> {
        Vec::new()
    }

    fn recover_targets(&self, c: &Core<Instant>) -> Vec<Addr> {
        Vec::new()
    }

    fn usable(&self, a: Addr) -> bool {
        false
    }

    fn trim(&self, c: &Core<Instant>) -> Vec<Addr> {
        Vec::new()
    }

    fn prune(&self, c: &Core<Instant>) -> Vec<Addr> {
        Vec::new()
    }

    fn spacing_next(&self) -> Instant {
        self.now
    }

    fn backoff_at(&mut self, failures: u32) -> Instant {
        self.now
    }

    fn challenge_start(&self) -> (Instant, Instant) {
        (self.now, self.now)
    }

    fn challenge_next(&self, ch: &crate::path::kernel::Challenge<Instant>) -> Instant {
        self.now
    }

    fn climb_back(&self) -> Instant {
        self.now
    }

    fn poll_next(&mut self) -> Instant {
        self.now
    }

    fn check_next(&mut self) -> Instant {
        self.now
    }

    fn suspicion(&mut self, c: &Core<Instant>) -> crate::path::kernel::Suspicion<Instant> {
        crate::path::kernel::Suspicion::Idle
    }

    fn round_due(&self, c: &Core<Instant>) -> bool {
        false
    }

    fn probe_due(&self, c: &Core<Instant>, a: Addr) -> bool {
        false
    }

    fn work_due(&self, c: &Core<Instant>) -> bool {
        false
    }

    fn deadline(&self, ch: &crate::path::kernel::Challenge<Instant>) -> bool {
        false
    }

    fn try_due(&self, ch: &crate::path::kernel::Challenge<Instant>) -> bool {
        false
    }

    fn check_due(&self, c: &Core<Instant>) -> bool {
        false
    }

    fn in_use(&self) -> bool {
        false
    }

    fn took_move(&mut self) {
    }

    fn punch_room(&mut self) -> bool {
        false
    }

    fn measured(&mut self, a: Addr, at: Instant) {
    }
}

impl Jitter for Still {
    fn jitter_nanos(&mut self, d: u64, per_mille: u16) -> u64 {
        d
    }
}

impl Env for Still {
    fn swap(&mut self, h: &mut crate::path::Heur) {
    }

    fn fresh(&mut self) -> crate::path::Heur {
        crate::path::Heur::empty()
    }
}

/// `peer_hand_offs`' and `peer_learns`' premises hold of a real peer step,
/// which reaches the hand-offs: a new peer answers a handshake from no known
/// path
/// (session 1), so the tunnel holds the session, a path starts, and the path
/// hears the session's `Handshake`.
#[allow(dead_code)]
fn witness_peer_step() {
    let t = Instant::from_nanos(1_000_000_000);
    let timing = Timing { try_interval: 1_000_000_000, retries: 10 };
    let mut p = Peer::new(timing);
    let ghost p0 = p;
    let v = snap(facts(1, false, t, None));
    let sight = Sight {
        facts: Facts { hub: false, leads: false, dead: false, late: false, may_punch: None, need: 0 },
        view: Vec::new(),
    };
    let allowed = |a: Addr| -> (r: bool) { true };
    let hs = |s: u32| -> (r: (Option<Addr>, Vec<Addr>, u16)) { (None, Vec::new(), 0) };
    let mut env = Still { now: t };
    let mut out: Vec<Out> = Vec::new();
    let ev = In::Tunnel(Event::Answered(1));
    let ghost e = ev;
    let Ghost(fed) = p.step(t, ev, &v, &sight, false, &allowed, &hs, &mut env, &mut out);
    proof {
        let view = sight.view@.to_set();
        lemma_snap_seen(v, v.sessions@[0]);
        assert(accepted(p0, e));
        peer_hand_offs(p0, e, v, t, false, hs, fed, p);
        peer_learns(p0, p, fed, Seq::empty(), out@, v, t, sight.facts, view, allowed);
        // The hand-offs were reached: the tunnel answered (and holds) the
        // session, so the path heard its handshake.
        lemma_tracks_inv(p, p0.tunnel, core_of(p0.path), Seq::empty(), fed, out@, v, t, sight.facts, view, allowed);
        assert(fits(fed[0], p0.tunnel, None, v, t, sight.facts, view, allowed));
        assert(fed.take(1) =~= seq![fed[0]]);
        assert(seq![fed[0]].drop_last() =~= Seq::<Fed>::empty());
        reveal(stepped);
        assert(tunnel_ev(fed[0]) == Some(Event::Answered(1)));
        if let Fed::Tunnel { ev: e0, t0, t1, acts } = fed[0] {
            assert(stays(v, 1, t.nanos()));
            assert(r2_answers(t0, e0, v, t.nanos(), t1, acts));
            assert(held(t1, 1));
            assert(tunnel_after(p0.tunnel, fed.take(1)) == t1);
        }
        assert(held(tunnel_after(p0.tunnel, fed.take(1)), 1));
        assert(exists|i: int| 0 <= i < fed.len() && #[trigger] path_ev(fed[i]) matches Some(Ev::Handshake { .. }));
    }
}

/// `peer_recovers`' expiry is reached, and complete: a path on a direct
/// remote `a` that a handshake from elsewhere challenged expires on the
/// first tick past the challenge's deadline (`Facts::late`), and leaves `a`.
#[allow(dead_code)]
fn witness_expiry() {
    let t = Instant::from_nanos(1_000_000_000);
    let a = Addr { tier: 1, ip: 1, port: 1, flow: 0, scope: 0 };
    let b = Addr { tier: 1, ip: 2, port: 1, flow: 0, scope: 0 };
    let allowed = |x: Addr| -> (r: bool)
        ensures
            r,
        { true };
    let mut c: Core<Instant> = Core::new(t);
    let mut out: Vec<Effect> = Vec::new();
    c.start(t, Some(a), 0, &mut out, &allowed);
    let mut adv = Still { now: t };
    let view: Vec<Addr> = Vec::new();
    let calm = Facts { hub: false, leads: false, dead: false, late: false, may_punch: None, need: 0 };
    let hs = Ev::Handshake {
        from: Some(b),
        message2: false,
        cands: Vec::new(),
        dead: false,
        epoch: 0,
    };
    c.step(hs, calm, &view, &mut adv, &allowed, &mut out);
    let ghost c1 = c;
    let late = Facts { late: true, ..calm };
    let Ghost(expired) = c.step(Ev::Tick, late, &view, &mut adv, &allowed, &mut out);
    proof {
        assert(c1.expiry() is Some && c1.expiry().unwrap().0 == a);
        assert(expired == Some(a));
        assert(at_of(c.way()) != Some(a));
    }
}

/// `peer_roams`' roaming cases are reached (`roamed`), each on its strong
/// branch: on a path to `a` at epoch 2, an older epoch from `b` is held
/// (`NoYank`); a new source `b` at our epoch is followed on that very packet
/// (`Roam0RTT`), and a newer epoch from `b` is adopted with its source on
/// that very packet (`FollowEpoch`), since the policy admits `b`; a source
/// the policy denies is not followed; with no path, an allowed source is
/// adopted as a followed move, and the first acknowledgement of it from
/// another source, itself marked followed, is the second hop of a mutual
/// follow, which never moves us (`LooseNatStops`).
#[allow(dead_code)]
fn witness_roam() {
    let t = Instant::from_nanos(1_000_000_000);
    let a = Addr { tier: 1, ip: 1, port: 1, flow: 0, scope: 0 };
    let b = Addr { tier: 1, ip: 2, port: 1, flow: 0, scope: 0 };
    let allowed = |x: Addr| -> (r: bool)
        ensures
            r,
        { true };
    let only_a = |x: Addr| -> (r: bool)
        ensures
            r == (x == a),
        { x == a };
    let mut adv = Still { now: t };
    let view: Vec<Addr> = Vec::new();
    let calm = Facts { hub: false, leads: false, dead: false, late: false, may_punch: None, need: 0 };
    let mut out: Vec<Effect> = Vec::new();
    let old_tag = RouteTag { epoch: 1, followed: false, poll: false };
    let our_tag = RouteTag { epoch: 2, followed: false, poll: false };
    let new_tag = RouteTag { epoch: 5, followed: false, poll: false };
    // NoYank.
    let mut c: Core<Instant> = Core::new(t);
    c.start(t, Some(a), 2, &mut out, &allowed);
    let ghost c0 = c;
    c.step(Ev::Rx { from: Some(b), tag: old_tag, first_ack: false }, calm, &view, &mut adv, &allowed, &mut out);
    let ghost c1 = c;
    // Roam0RTT, followed now.
    let mut e: Core<Instant> = Core::new(t);
    e.start(t, Some(a), 2, &mut out, &allowed);
    let ghost e0 = e;
    e.step(Ev::Rx { from: Some(b), tag: our_tag, first_ack: false }, calm, &view, &mut adv, &allowed, &mut out);
    let ghost e1 = e;
    // FollowEpoch, adopted with its source now.
    let mut d: Core<Instant> = Core::new(t);
    d.start(t, Some(a), 2, &mut out, &allowed);
    let ghost d0 = d;
    d.step(Ev::Rx { from: Some(b), tag: new_tag, first_ack: false }, calm, &view, &mut adv, &allowed, &mut out);
    let ghost d1 = d;
    // A source the policy denies: not followed.
    let mut g: Core<Instant> = Core::new(t);
    g.start(t, Some(a), 2, &mut out, &only_a);
    let ghost g0 = g;
    g.step(Ev::Rx { from: Some(b), tag: our_tag, first_ack: false }, calm, &view, &mut adv, &only_a, &mut out);
    let ghost g1 = g;
    // Adopt, then LooseNatStops.
    let mut f: Core<Instant> = Core::new(t);
    f.step(Ev::Rx { from: Some(a), tag: our_tag, first_ack: false }, calm, &view, &mut adv, &allowed, &mut out);
    let ghost f1 = f;
    let hop_tag = RouteTag { epoch: 2, followed: true, poll: false };
    f.step(Ev::Rx { from: Some(b), tag: hop_tag, first_ack: true }, calm, &view, &mut adv, &allowed, &mut out);
    let ghost f2 = f;
    proof {
        assert(c0.way() == Way::Direct(a) && c0.epoch_of() == 2 && c0.heard_of() == Some(a));
        assert(!newer(1, 2));
        assert(c1.way() == c0.way() && c1.epoch_of() == 2 && c1.heard_of() == Some(a));
        assert(e0.way() == Way::Direct(a) && e0.epoch_of() == 2 && e0.heard_of() == Some(a));
        assert(e1.way() == Way::Direct(b));
        assert(d0.way() == Way::Direct(a) && d0.epoch_of() == 2);
        assert(newer(5, 2));
        assert(d1.epoch_of() == 5 && d1.way() == Way::Direct(b));
        assert(g0.way() == Way::Direct(a) && g0.epoch_of() == 2);
        assert(g1.way() == Way::Direct(a));
        assert(newer(2, 0));
        assert(f1.way() == Way::Direct(a) && f1.heard_of() == Some(a) && f1.epoch_of() == 2);
        assert(f1.marked_of() && !f1.mine_of());
        assert(f2.way() == Way::Direct(a));
    }
}

/// `peer_calm_forever`'s premises hold of a real run with a sending step: a
/// new tunnel wants a session (it starts an attempt and tries it at most
/// once); then the peer's calm tick, past the try's deadline, asks for the
/// next round (`Build`, a send), and the data path stays still.
#[allow(dead_code)]
fn witness_calm_forever() {
    let t = Instant::from_nanos(1_000_000_000);
    let timing = Timing { try_interval: 1_000_000_000, retries: 10 };
    let v = snap(facts(1, false, t, None));
    let mut tunnel = Tunnel::new(timing);
    let ghost t0 = tunnel;
    let mut rng = NoJitter;
    let mut acts = Vec::new();
    tunnel.handle(t, Event::Want, &v, &mut rng, &mut acts);
    let mut p = Peer { tunnel, path: None, held: false };
    let ghost p1 = p;
    proof {
        assert(acts@.subrange(0, acts@.len() as int) =~= acts@);
        lemma_wanted(t0, v, t, p1.tunnel, acts@);
    }
    let later = Instant::from_nanos(u64::MAX);
    let sight = Sight {
        facts: Facts { hub: false, leads: false, dead: false, late: false, may_punch: None, need: 0 },
        view: Vec::new(),
    };
    let allowed = |a: Addr| -> (r: bool) { true };
    let hs = |s: u32| -> (r: (Option<Addr>, Vec<Addr>, u16)) { (None, Vec::new(), 0) };
    let mut env = Still { now: later };
    let mut out: Vec<Out> = Vec::new();
    let Ghost(fed) = p.step(
        later,
        In::Tunnel(Event::Tick),
        &v,
        &sight,
        false,
        &allowed,
        &hs,
        &mut env,
        &mut out,
    );
    let ghost p2 = p;
    proof {
        let view = sight.view@.to_set();
        assert(shaped(fed, Event::Tick));
        lemma_calm_send(p1, p2, v, later, fed, out@, sight.facts, view, allowed);
    }
}

/// One real calm peer tick that sends, with the data path still: a calm run
/// of one sending step.
proof fn lemma_calm_send<A, C, F: Fn(Addr) -> bool>(
    p1: Peer,
    p2: Peer,
    v: Snapshot<A, C>,
    now: Instant,
    fed: Seq<Fed>,
    out: Seq<Out>,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        p1.inv(),
        p1.path is None,
        !holds(p1.tunnel),
        p1.tunnel.attempt is Some && p1.tunnel.attempt.unwrap().tries < p1.tunnel.timing.retries,
        now.nanos() >= p1.tunnel.attempt.unwrap().next_at.nanos(),
        v.keepalive_since is None && v.dead_since is None,
        tracks(p2, p1.tunnel, None, Seq::empty(), fed, out, v, now, s, view, allowed),
        shaped(fed, Event::Tick),
        peer_calm(p1, v, view, p2, outs(fed)),
    ensures
        sending(outs(fed)),
        sending_steps(seq![outs(fed)]) == 1,
{
    lemma_tracks_inv(p2, p1.tunnel, None, Seq::empty(), fed, out, v, now, s, view, allowed);
    lemma_tick_builds(p1.tunnel, v, now, fed[0]);
    lemma_sends_first(fed);
    let o = outs(fed);
    let (ps, vs, os) = (seq![p1, p2], seq![v, v], seq![o]);
    assert(os.drop_last() =~= Seq::<Seq<Out>>::empty());
    assert(sending_steps(Seq::<Seq<Out>>::empty()) == 0);
    peer_calm_forever(ps, vs, os, view);
}

/// A new tunnel that wants a session holds none and has an attempt tried
/// at most once.
proof fn lemma_wanted<A, C>(t0: Tunnel, v: Snapshot<A, C>, now: Instant, t1: Tunnel, out: Seq<Action>)
    requires
        inv(t0),
        !holds(t0),
        tries(t0) is None,
        timing_of(t0).retries == 10,
        stepped(t0, Event::Want, v, now, t1, out),
    ensures
        inv(t1),
        !holds(t1),
        t1.attempt is Some && t1.attempt.unwrap().tries <= 1,
        t1.timing.retries == 10,
{
    reveal(stepped);
    if holds(t1) {
        let x = if t1.current is Some {
            t1.current.unwrap()
        } else if t1.previous is Some {
            t1.previous.unwrap()
        } else {
            t1.next.unwrap()
        };
        assert(held(t1, x));
    }
}

/// A tick past the try's deadline of a tunnel holding nothing, with tries
/// left, asks for the next round: a send.
proof fn lemma_tick_builds<A, C>(t: Tunnel, v: Snapshot<A, C>, now: Instant, f: Fed)
    requires
        inv(t),
        !holds(t),
        t.attempt is Some && t.attempt.unwrap().tries < t.timing.retries,
        now.nanos() >= t.attempt.unwrap().next_at.nanos(),
        f matches Fed::Tunnel { ev, t0, t1, acts } && ev == Event::Tick && t0 == t && stepped(
            t0,
            ev,
            v,
            now,
            t1,
            acts,
        ),
    ensures
        f matches Fed::Tunnel { acts, .. } && count(acts, Kind::Send) > 0,
{
    if let Fed::Tunnel { ev, t0, t1, acts } = f {
        let n = now.nanos();
        reveal(stepped);
        let k = (t0.attempt.unwrap().tries + 1) as u8;
        lemma_count_contains(acts, Action::Build { tries: k }, Kind::Send);
    }
}

proof fn lemma_count_contains(s: Seq<Action>, a: Action, k: Kind)
    requires
        s.contains(a),
        is_kind(a, k),
    ensures
        count(s, k) > 0,
    decreases s.len(),
{
    if s.last() != a {
        let i = choose|i: int| 0 <= i < s.len() && s[i] == a;
        assert(s.drop_last()[i] == a);
        lemma_count_contains(s.drop_last(), a, k);
    }
}

proof fn lemma_tacts_cat(x: Seq<Out>, y: Seq<Out>)
    ensures
        tacts(x + y) == tacts(x) + tacts(y),
    decreases y.len(),
{
    if y.len() > 0 {
        assert((x + y).drop_last() =~= x + y.drop_last());
        lemma_tacts_cat(x, y.drop_last());
        if let Out::Tunnel(a) = y.last() {
            assert(tacts(x) + tacts(y.drop_last()).push(a) =~= (tacts(x) + tacts(
                y.drop_last(),
            )).push(a));
        }
    }
}

proof fn lemma_sends_first(fed: Seq<Fed>)
    requires
        fed.len() >= 1,
        fed[0] matches Fed::Tunnel { acts, .. } && count(acts, Kind::Send) > 0,
    ensures
        count(tacts(outs(fed)), Kind::Send) > 0,
    decreases fed.len(),
{
    let (head, last) = (fed.drop_last(), fed.last());
    lemma_tacts_cat(outs(head), emitted(last));
    if fed.len() == 1 {
        if let Fed::Tunnel { acts, .. } = fed[0] {
            lemma_tacts_t(acts);
        }
    } else {
        lemma_sends_first(head);
        let (a, b) = (tacts(outs(head)), tacts(emitted(last)));
        assert(crate::tunnel::spec::prefix(a, a + b)) by {
            reveal(crate::tunnel::spec::prefix);
        }
        lemma_count_prefix(a, a + b, Kind::Send);
    }
}

/// The address book theorems' premises and interesting cases are reached: a
/// real certificate (with `nb` far past the time it is admitted at, which
/// admission does not read) is admissible and later usable, under a CA then
/// active; an entry outside its CA's window is not admissible; a revocation
/// at the same `nb` outranks it despite a lower fingerprint, so merging
/// changes the slot's winner; a reconcile keeps an expired CA's partition and
/// drops a removed CA's; and through a CA rotation, after the old CA expired
/// and left the pool, a newer CA's revocation shadows the certificate while
/// it would otherwise be usable, so resolution picks the revocation.
#[allow(dead_code)]
fn witness_book() {
    let ca_old = CaBounds { nb: 0, na: 1000 };
    let ca_new = CaBounds { nb: 150, na: 2000 };
    let cert = EntryMeta { nb: 100, na: 900, keyless: false, fp32: [7u8; 32] };
    let rev = EntryMeta { nb: 100, na: 1000, keyless: true, fp32: [0u8; 32] };
    let newer = EntryMeta { nb: 200, na: 2000, keyless: true, fp32: [0u8; 32] };
    let early = EntryMeta { nb: 100, na: 900, keyless: true, fp32: [0u8; 32] };
    let admitted = admissible(ca_old, cert);
    let in_use = usable(cert, 500);
    let rev_admitted = admissible(ca_old, rev);
    let newer_admitted = admissible(ca_new, newer);
    let early_refused = !admissible(ca_new, early);
    assert(admitted && in_use && rev_admitted && newer_admitted && early_refused);
    let o = crate::book::order(&rev, &cert);
    let m = merge_entry(&cert, &rev);
    assert(o == Ordering::Greater && m == rev && m != cert);
    let mut winners: Vec<EntryMeta> = Vec::new();
    winners.push(cert);
    winners.push(newer);
    let r = resolve_slice(winners.as_slice());
    proof {
        book_usable_ca_active(ca_old, cert, 500);
        assert(ca_active_spec(ca_old, 500) && !ca_active_spec(ca_old, 1000));
        witness_reconcile(cert, ca_old);
        witness_rotation(cert, newer, ca_new);
        witness_rotation_merge(
            cert,
            newer,
            EntryMeta { nb: 300, na: 2000, keyless: true, fp32: newer.fp32 },
            ca_old,
            ca_new,
        );
        assert(winners@[1] == newer);
        assert(outranks(newer, cert));
        book_resolve_hides(winners@, r.unwrap(), cert, 1);
    }
}

/// A CA's partition is kept by a pool holding the CA (whatever its
/// validity: the reconcile reads no clock), and dropped by a pool without
/// it.
proof fn witness_reconcile(cert: EntryMeta, ca: CaBounds)
    requires
        ca.na == 1000,
{
    let book: BookSpec = map![0nat => map![5nat => cert]];
    let pool: PoolSpec = map![0nat => ca];
    let other: PoolSpec = map![1nat => ca];
    book_per_ca(book, book, pool, 0, 5);
    assert(retained(pool, 0));
    assert(reconcile(book, pool).contains_key(0));
    assert(reconcile(book, pool)[0nat] == book[0nat]);
    assert(!reconcile(book, other).contains_key(0)) by {
        book_per_ca(book, book, other, 0, 5);
    }
}

/// `book_no_resurrection`'s premises hold of a real rotation, and its
/// shadowing case is reached: the old CA (ending at 1000) left the pool, yet
/// at time 500, where the old certificate would be usable, the newer CA's
/// revocation, kept by the reconcile, still shadows it.
proof fn witness_rotation(cert: EntryMeta, newer: EntryMeta, ca_new: CaBounds)
    requires
        cert == (EntryMeta { nb: 100, na: 900, keyless: false, fp32: cert.fp32 }),
        newer == (EntryMeta { nb: 200, na: 2000, keyless: true, fp32: newer.fp32 }),
        ca_new.nb == 150,
        ca_new.na == 2000,
{
    let b0: BookSpec = map![1nat => map![5nat => cert], 2nat => map![5nat => newer]];
    let pool: PoolSpec = map![2nat => ca_new];
    let op = BookOp::Reconcile(pool);
    let b1 = reconcile(b0, pool);
    let (books, ops) = (seq![b0, b1], seq![op]);
    assert(admissible_spec(ca_new, newer));
    assert(b0[2nat][5nat] == newer);
    assert(outranks(newer, cert));
    assert(history(books, ops));
    assert(keeps_trusting(ops, 2)) by {
        assert(ops[0] == op);
    }
    book_no_resurrection(books, ops, 2, 5, cert);
    assert(usable_spec(cert, 500));
    assert(shadows(books[1], 2, 5, cert));
    // The old CA's partition is gone; the shadow is not.
    assert(!b1.contains_key(1));
}

/// `book_no_resurrection` over a two-step history whose first step is a
/// merge (its `Merge` case, with the shadowing slot replaced by a newer
/// revocation) and whose second is a reconcile keeping the expired old CA:
/// the certificate stays shadowed after each step.
proof fn witness_rotation_merge(
    cert: EntryMeta,
    newer: EntryMeta,
    newest: EntryMeta,
    ca_old: CaBounds,
    ca_new: CaBounds,
)
    requires
        cert == (EntryMeta { nb: 100, na: 900, keyless: false, fp32: cert.fp32 }),
        newer == (EntryMeta { nb: 200, na: 2000, keyless: true, fp32: newer.fp32 }),
        newest == (EntryMeta { nb: 300, na: 2000, keyless: true, fp32: newer.fp32 }),
        ca_old.na == 1000,
        ca_new.na == 2000,
{
    let b0: BookSpec = map![1nat => map![5nat => cert], 2nat => map![5nat => newer]];
    let other: BookSpec = map![2nat => map![5nat => newest]];
    let pool: PoolSpec = map![1nat => ca_old, 2nat => ca_new];
    let (merge, reconcile_op) = (BookOp::Merge(other), BookOp::Reconcile(pool));
    let b1 = merge_book(b0, other);
    let b2 = reconcile(b1, pool);
    let books = seq![b0, b1, b2];
    let ops = seq![merge, reconcile_op];
    assert(b0[2nat][5nat] == newer);
    assert(outranks(newer, cert));
    assert(outranks(newest, newer));
    assert(history(books, ops)) by {
        assert(books[1] == apply(books[0], ops[0]));
        assert(books[2] == apply(books[1], ops[1]));
    }
    assert(keeps_trusting(ops, 2)) by {
        assert(ops[1] == reconcile_op);
    }
    book_no_resurrection(books, ops, 2, 5, cert);
    assert(shadows(books[1], 2, 5, cert));
    assert(shadows(books[2], 2, 5, cert));
    // The merge replaced the shadowing slot.
    assert(b1[2nat][5nat] != b0[2nat][5nat]) by {
        assert(merge_part(b0[2nat], other[2nat])[5nat] == max_entry(newer, newest));
    }
    // The reconcile kept the old CA's partition: it is still in the pool.
    assert(b2.contains_key(1) && b2[1nat] == b1[1nat]);
}

// ---------------------------------------------------------------------------
// Session ordinals: the data-path seam
// ---------------------------------------------------------------------------
//
// `clawbula-core` splits the node into a control lock and one lock per peer
// (`node::cells`). A worker opens a session packet without any lock and
// gets a verdict naming the session by its local index and its *ordinal*
// (`Ordinals::take`, one process-wide allocator behind a mutex); the commit,
// under the peer cell's mutex, takes the packet only if the cell is live
// and still holds a live session with that index and that ordinal, and
// drops it otherwise. Proved here: ordinals never repeat, so an ordinal
// names one session and one set of keys. Assumed, not modelled: mutex
// mutual exclusion and `Arc` liveness make the check and the commit one
// atomic step against the control side's installs and removals (which
// mutate the cell before republishing the table).

use crate::ordinal::{Ordinals, keys_follow_ordinals, ordinals_never_repeat, taken};

/// Ordinals never repeat, and keys are a function of the ordinal.
proof fn session_ordinals<K>(seen: Seq<u64>, keys: Seq<K>, start: u64, next: u64)
    requires
        taken(seen, start, next),
        keys.len() == seen.len(),
    ensures
        forall|i: int, j: int|
            0 <= i < seen.len() && 0 <= j < seen.len() && i != j ==> seen[i] != seen[j],
        forall|i: int, j: int|
            #![trigger keys[i], keys[j]]
            0 <= i < seen.len() && 0 <= j < seen.len() && seen[i] == seen[j] ==> keys[i]
                == keys[j],
{
    ordinals_never_repeat(seen, start, next);
    keys_follow_ordinals(seen, keys, start, next);
}

/// Witness: three takes from a fresh allocator (1, 2, 3) meet the premise,
/// and the theorem tells their ordinals apart.
proof fn witness_session_ordinals(a: Ordinals)
    requires
        a.next_spec() == 1,
{
    let seen = seq![1u64, 2u64, 3u64];
    let keys = seq![10int, 20int, 30int];
    assert(taken(seen, a.next_spec(), 4));
    session_ordinals(seen, keys, 1, 4);
    assert(seen[0] != seen[2]);
}

// ---------------------------------------------------------------------------
// Concurrency seams: stale snapshots, per-peer cells, relays, released jobs
// ---------------------------------------------------------------------------
//
// `seam.rs` models arbitrary interleavings of stale `KeyTable` snapshots,
// `PeerCell` locks, `ControlLock` installs/removals/pruning/shutdown/reload,
// data-to-control hints, two-cell relay handoffs, and released handshake jobs.

use crate::seam::{
    HintTok, Issued, OpenedTok, RelayTok, SeamOp, SeamState, TailTok, apply_hint, commit_on_cell,
    commit_tail_ok, init_state, lemma_hint_sound, lemma_released_sound, lemma_stale_commit_sound,
    lemma_trace_inv, lemma_two_cell_relay_sound, relay_egress, step, trace,
};

/// Over any reachable concurrency-seam trace (including reloads, pruning,
/// and local-index reuse):
/// - every issued ordinal maps permanently to one `(node, cell, keys)`;
/// - every opened packet passing `commit_on_cell` commits to an unretired
///   cell of an unretired node and the exact live session that opened it;
/// - every hint passing `apply_hint` applies to an unretired node and its
///   originating session;
/// - `relay_egress` returns `Some((hid, ord))` only for an unretired
///   destination cell with a live direct hop bound to that cell.
proof fn seam_interleaving_sound<K>(states: Seq<SeamState<K>>, ops: Seq<SeamOp<K>>, at: int)
    requires
        trace(states, ops),
        0 <= at < states.len(),
    ensures
        forall|i: int, j: int, o: nat|
            #![trigger states[i].issued.contains_key(o), states[j]]
            0 <= i <= j < states.len() && states[i].issued.contains_key(o) ==> {
                &&& states[j].issued.contains_key(o)
                &&& states[j].issued[o] == states[i].issued[o]
            },
        forall|tok: OpenedTok<K>|
            #![trigger states[at].opened.contains(tok)]
            states[at].opened.contains(tok) && commit_on_cell(states[at], tok) ==> {
                let c = states[at].cells[tok.cell];
                &&& !c.retired
                &&& !states[at].nodes[c.owner].retired
                &&& c.sessions[tok.idx].live
                &&& c.sessions[tok.idx].ord == tok.ord
                &&& c.sessions[tok.idx].keys == tok.keys
                &&& states[at].issued[tok.ord] == Issued {
                    node: c.owner,
                    cell: tok.cell,
                    keys: tok.keys,
                }
            },
        forall|h: HintTok|
            #![trigger states[at].hints.contains(h)]
            states[at].hints.contains(h) && apply_hint(states[at], h) ==> {
                &&& !states[at].nodes[h.node].retired
                &&& states[at].nodes[h.node].hostmap[h.idx].ord == h.ord
                &&& states[at].issued[h.ord].node == h.node
            },
        forall|r: RelayTok|
            #![trigger states[at].relays.contains(r)]
            states[at].relays.contains(r) ==> match relay_egress(states[at], r) {
                Some((hid, ord)) => {
                    let c = states[at].cells[r.dest_cell];
                    &&& !c.retired
                    &&& !states[at].nodes[c.owner].retired
                    &&& c.hop == Some(hid)
                    &&& c.sessions[hid].live
                    &&& c.sessions[hid].ord == ord
                    &&& states[at].issued[ord].cell == r.dest_cell
                },
                None => true,
            },
{
    lemma_trace_inv(states, ops);
    let s = states[at];
    assert forall|tok: OpenedTok<K>|
        #![trigger s.opened.contains(tok)]
        s.opened.contains(tok) && commit_on_cell(s, tok) implies {
        let c = s.cells[tok.cell];
        &&& !c.retired
        &&& !s.nodes[c.owner].retired
        &&& c.sessions[tok.idx].live
        &&& c.sessions[tok.idx].ord == tok.ord
        &&& c.sessions[tok.idx].keys == tok.keys
        &&& s.issued[tok.ord] == Issued { node: c.owner, cell: tok.cell, keys: tok.keys }
    } by {
        lemma_stale_commit_sound(s, tok);
    }
    assert forall|h: HintTok|
        #![trigger s.hints.contains(h)]
        s.hints.contains(h) && apply_hint(s, h) implies {
        &&& !s.nodes[h.node].retired
        &&& s.nodes[h.node].hostmap[h.idx].ord == h.ord
        &&& s.issued[h.ord].node == h.node
    } by {
        lemma_hint_sound(s, h);
    }
    assert forall|r: RelayTok| #![trigger s.relays.contains(r)] s.relays.contains(r) implies match relay_egress(
        s,
        r,
    ) {
        Some((hid, ord)) => {
            let c = s.cells[r.dest_cell];
            &&& !c.retired
            &&& !s.nodes[c.owner].retired
            &&& c.hop == Some(hid)
            &&& c.sessions[hid].live
            &&& c.sessions[hid].ord == ord
            &&& s.issued[ord].cell == r.dest_cell
        },
        None => true,
    } by {
        lemma_two_cell_relay_sound(s, r);
    }
}

/// Concurrent duplicate `TailJob`s for the same waiting head: the first
/// commit atomically consumes the head and releases its reserved index, so
/// the second cannot commit.
proof fn seam_tail_commit_once<K>(
    states: Seq<SeamState<K>>,
    ops: Seq<SeamOp<K>>,
    at: int,
    job1: TailTok,
    job2: TailTok,
)
    requires
        trace(states, ops),
        0 <= at < ops.len(),
        ops[at] == (SeamOp::<K>::CommitTail { tail: job1 }),
        states[at].tail_jobs.contains(job2),
        job1.node == job2.node,
        job1.tail_id == job2.tail_id,
        job1.head_tok == job2.head_tok,
        commit_tail_ok(states[at], job1),
    ensures
        !states[at + 1].nodes[job1.node].reserved.contains(job1.local_idx),
        !commit_tail_ok(states[at + 1], job2),
{
    lemma_trace_inv(states, ops);
    lemma_released_sound(states[at], job1, job2, states[at + 1]);
}

/// Witness: index reuse and reload retirement across stale snapshots.
/// 1. Install session 1 (index 7, key 100), publish, classify -> valid commit.
/// 2. Remove index 7 and reinstall index 7 (key 200, ordinal 2) -> stale token
///    from snapshot 1 is rejected (`!commit_on_cell`).
/// 3. Reload -> old cell is retired, rejecting even a token for ordinal 2.
proof fn witness_seam_index_reuse_and_reload() {
    let s0 = init_state::<int>();
    let op0 = SeamOp::Install { vpn: 1, idx: 7, keys: 100 };
    let s1 = SeamState {
        next_ord: 2,
        next_cell: 1,
        nodes: s0.nodes.insert(
            0nat,
            crate::seam::NodeState {
                hostmap: s0.nodes[0nat].hostmap.insert(
                    7u32,
                    crate::seam::HostEntry { cell: 0nat, vpn: 1nat, ord: 1nat, keys: 100int },
                ),
                peer_cells: s0.nodes[0nat].peer_cells.insert(1nat, 0nat),
                ..s0.nodes[0nat]
            },
        ),
        cells: s0.cells.insert(
            0nat,
            crate::seam::CellState {
                owner: 0nat,
                retired: false,
                sessions: Map::empty().insert(
                    7u32,
                    crate::seam::CellSession { ord: 1nat, keys: 100int, live: true },
                ),
                hop: None,
            },
        ),
        issued: s0.issued.insert(1nat, Issued { node: 0nat, cell: 0nat, keys: 100int }),
        ..s0
    };
    assert(step(s0, op0, s1));

    let op1 = SeamOp::Publish;
    let s2 = SeamState {
        tables: s1.tables.push(crate::seam::snap_of(0nat, s1.nodes[0nat])),
        ..s1
    };
    assert(step(s1, op1, s2));

    let tok1 = OpenedTok { cell: 0nat, idx: 7u32, ord: 1nat, keys: 100int };
    let op2 = SeamOp::Classify { tid: 1, idx: 7u32 };
    let s3 = SeamState { opened: s2.opened.insert(tok1), ..s2 };
    assert(step(s2, op2, s3));
    assert(commit_on_cell(s3, tok1));

    let op3 = SeamOp::Remove { idx: 7u32 };
    let s4 = SeamState {
        nodes: s3.nodes.insert(
            0nat,
            crate::seam::NodeState {
                hostmap: s3.nodes[0nat].hostmap.remove(7u32),
                ..s3.nodes[0nat]
            },
        ),
        cells: s3.cells.insert(
            0nat,
            crate::seam::CellState {
                sessions: s3.cells[0nat].sessions.insert(
                    7u32,
                    crate::seam::CellSession { live: false, ..s3.cells[0nat].sessions[7u32] },
                ),
                ..s3.cells[0nat]
            },
        ),
        ..s3
    };
    assert(step(s3, op3, s4));

    let op4 = SeamOp::Install { vpn: 1, idx: 7, keys: 200 };
    let s5 = SeamState {
        next_ord: 3,
        nodes: s4.nodes.insert(
            0nat,
            crate::seam::NodeState {
                hostmap: s4.nodes[0nat].hostmap.insert(
                    7u32,
                    crate::seam::HostEntry { cell: 0nat, vpn: 1nat, ord: 2nat, keys: 200int },
                ),
                peer_cells: s4.nodes[0nat].peer_cells.insert(1nat, 0nat),
                ..s4.nodes[0nat]
            },
        ),
        cells: s4.cells.insert(
            0nat,
            crate::seam::CellState {
                sessions: s4.cells[0nat].sessions.insert(
                    7u32,
                    crate::seam::CellSession { ord: 2nat, keys: 200int, live: true },
                ),
                ..s4.cells[0nat]
            },
        ),
        issued: s4.issued.insert(2nat, Issued { node: 0nat, cell: 0nat, keys: 200int }),
        ..s4
    };
    assert(step(s4, op4, s5));
    // Stale token from snapshot 1 is rejected after index 7 was reused.
    assert(!commit_on_cell(s5, tok1));

    let op5 = SeamOp::Reload;
    let new_n = crate::seam::empty_node::<int>();
    let s6 = SeamState {
        next_node: 2,
        active: 1,
        nodes: s5.nodes.insert(
            0nat,
            crate::seam::NodeState { retired: true, ..s5.nodes[0nat] },
        ).insert(1nat, new_n),
        cells: crate::seam::retire_cells(s5.cells, 0nat),
        tables: s5.tables.push(crate::seam::snap_of(1nat, new_n)),
        ..s5
    };
    assert(step(s5, op5, s6));
    let tok2 = OpenedTok { cell: 0nat, idx: 7u32, ord: 2nat, keys: 200int };
    // After reload, the old cell is retired so even ordinal 2 cannot commit.
    assert(!commit_on_cell(s6, tok2));

    let states = seq![s0, s1, s2, s3, s4, s5, s6];
    let ops = seq![op0, op1, op2, op3, op4, op5];
    assert(trace(states, ops));
    seam_interleaving_sound(states, ops, 3);
    seam_interleaving_sound(states, ops, 6);
}

/// Witness: two concurrent `TailJob`s for the same head; the first commits
/// and unreserves its index, leaving the second unable to commit.
proof fn witness_seam_concurrent_tail() {
    let s0 = init_state::<int>();
    let op0 = SeamOp::RegisterHead { tail_id: 42u32 };
    let s1 = SeamState {
        next_tok: 2,
        nodes: s0.nodes.insert(
            0nat,
            crate::seam::NodeState {
                pending_heads: s0.nodes[0nat].pending_heads.insert(42u32, 1nat),
                ..s0.nodes[0nat]
            },
        ),
        ..s0
    };
    assert(step(s0, op0, s1));

    let job1 = TailTok { node: 0nat, tail_id: 42u32, head_tok: 1nat, local_idx: 10u32 };
    let op1 = SeamOp::PlanTail { tail_id: 42u32, local_idx: 10u32 };
    let s2 = SeamState {
        nodes: s1.nodes.insert(
            0nat,
            crate::seam::NodeState {
                reserved: s1.nodes[0nat].reserved.insert(10u32),
                ..s1.nodes[0nat]
            },
        ),
        tail_jobs: s1.tail_jobs.insert(job1),
        ..s1
    };
    assert(step(s1, op1, s2));

    let job2 = TailTok { node: 0nat, tail_id: 42u32, head_tok: 1nat, local_idx: 11u32 };
    let op2 = SeamOp::PlanTail { tail_id: 42u32, local_idx: 11u32 };
    let s3 = SeamState {
        nodes: s2.nodes.insert(
            0nat,
            crate::seam::NodeState {
                reserved: s2.nodes[0nat].reserved.insert(11u32),
                ..s2.nodes[0nat]
            },
        ),
        tail_jobs: s2.tail_jobs.insert(job2),
        ..s2
    };
    assert(step(s2, op2, s3));
    assert(commit_tail_ok(s3, job1));
    assert(commit_tail_ok(s3, job2));

    let op3 = SeamOp::CommitTail { tail: job1 };
    let s4 = SeamState {
        nodes: s3.nodes.insert(
            0nat,
            crate::seam::NodeState {
                reserved: s3.nodes[0nat].reserved.remove(10u32),
                pending_heads: s3.nodes[0nat].pending_heads.remove(42u32),
                ..s3.nodes[0nat]
            },
        ),
        tail_jobs: s3.tail_jobs.remove(job1),
        ..s3
    };
    assert(step(s3, op3, s4));

    let states = seq![s0, s1, s2, s3, s4];
    let ops = seq![op0, op1, op2, op3];
    assert(trace(states, ops));
    seam_tail_commit_once(states, ops, 3, job1, job2);
}

// ---------------------------------------------------------------------------
// Timer-hold budget and relay-connect slot scheduling (shipped exec code)
// ---------------------------------------------------------------------------

use crate::schedule::{Budget, RelaySlots, lemma_budget_sum};

/// Across any sequence of `Budget::take` calls starting from `limit` (promotes,
/// path wheel, tunnel wheel), total work granted in one hold never exceeds
/// `limit`.
proof fn schedule_budget_bounded(limit: nat, grants: Seq<nat>, rems: Seq<nat>)
    requires
        rems.len() == grants.len() + 1,
        rems[0] == limit,
        forall|i: int|
            0 <= i < grants.len() ==> #[trigger] grants[i] <= rems[i] && rems[i + 1] == rems[i]
                - grants[i],
    ensures
        grants.fold_left(0nat, |acc: nat, x: nat| acc + x) <= limit,
        rems[grants.len() as int] + grants.fold_left(0nat, |acc: nat, x: nat| acc + x) == limit,
{
    lemma_budget_sum(limit, grants, rems);
}

/// Witness: a 32-peer hold spending 12 promotes, 20 path ticks, and 0 tunnel
/// ticks exhausts the budget at 32 without exceeding it.
proof fn witness_schedule_budget() {
    let grants = seq![12nat, 20nat, 0nat];
    let rems = seq![32nat, 20nat, 0nat, 0nat];
    schedule_budget_bounded(32, grants, rems);
    assert(grants.fold_left(0nat, |acc: nat, x: nat| acc + x) == 32);
}

/// No timer busy-loop: when `RelaySlots` is saturated at `now` (`limit > 0`,
/// all active slots expire strictly after `now`), and only relay connects are
/// queued (`!has_immediate && has_relays`), `next_eligible` returns `Some(t)`
/// with `t > now` (never `now`).
proof fn schedule_no_busy_loop(slots: RelaySlots, now: Instant, next: Option<Instant>)
    requires
        slots.wf(),
        slots.limit_spec() > 0,
        slots.expiries_spec().len() == slots.limit_spec(),
        slots.all_active_at(now),
        next is Some,
        exists|i: int|
            0 <= i < slots.expiries_spec().len() && #[trigger] slots.expiries_spec()[i]
                == next.unwrap(),
    ensures
        now.nanos() < next.unwrap().nanos(),
{
    let i = choose|i: int|
        0 <= i < slots.expiries_spec().len() && #[trigger] slots.expiries_spec()[i]
            == next.unwrap();
    assert(now.nanos() < slots.expiries_spec()[i].nanos());
}

/// Witness: filling a 2-slot `RelaySlots` at `t = 100` (window 1000) yields
/// `next_eligible == Some(1100)` strictly after `100`.
fn witness_schedule_relay_slots() {
    let mut s = RelaySlots::new(2);
    let t0 = Instant::from_nanos(100);
    let g1 = s.take(t0, 1000);
    let g2 = s.take(t0, 1000);
    let g3 = s.take(t0, 1000);
    assert(g1 && g2 && !g3);
    let next = s.next_eligible(t0, false, true);
    proof {
        schedule_no_busy_loop(s, t0, next);
    }
    assert(next is Some && t0.nanos() < next.unwrap().nanos());
}

} // verus!
