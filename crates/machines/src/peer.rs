//! Combined per-peer state machine pairing [`Tunnel`] (sessions and handshakes)
//! with [`PeerPath`] (underlay path selection and liveness).
//!
//! Hand-offs between the two machines live in the verified [`Peer::step`] over
//! [`Tunnel::handle`] and `Core::step`; [`Peer::handle`] only converts socket
//! addresses, tokens, and actions around it. Each step returns a ghost sub-step
//! trace (`Fed`), whose guarantees are stated in `crate::theorems`.

// Verus verifies index loops over `Vec`s, not iterators over slices; the
// steps take the trace's ghost state as extra arguments.
#![allow(
    clippy::needless_range_loop,
    clippy::ptr_arg,
    clippy::too_many_arguments
)]

use alloc::vec::Vec;

use vstd::prelude::*;

use crate::Instant;
#[cfg(verus_keep_ghost)]
use crate::path::Way;
use crate::path::kernel::{Advice, Core, Effect, Ev, Facts};
#[cfg(verus_keep_ghost)]
use crate::path::kernel::{
    Budget, aimed, at_of, calm, full, heard, is_send, lands, le, lt, newer, opt, out_ok,
    probe_size, prober, promoted, quiet, replied, roamed, spaced, token_of, way_of,
};
use crate::path::{self, Addr, Heur, PeerPath, Random};
#[cfg(verus_keep_ghost)]
use crate::tunnel::spec::{B5, Kind, count, downs, held, inv, lex_le, lex_lt, primary, wf};
#[cfg(verus_keep_ghost)]
use crate::tunnel::theorems::{
    bounded, budget, calm_env, calm_env_quiet, calm_tick, contract, enc, lemma_budget_bounded,
    lemma_rank, lemma_stepped_peer, stays_unsendable, stepped,
};
use crate::tunnel::{self, Jitter, Tunnel};

verus! {

/// Combined tunnel and path state for one peer.
///
/// `path` is created when the first session is installed and cleared when the
/// last session is removed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Peer {
    pub(crate) tunnel: Tunnel,
    pub(crate) path: Option<PeerPath>,
    /// Deferred `NetworkChange` received while no sendable session existed.
    pub(crate) held: bool,
}

/// A peer event with kernel addresses ([`Event`]).
pub(crate) enum In {
    Tunnel(tunnel::Event),
    Path(Ev),
}

/// A peer action with kernel addresses ([`Action`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Out {
    Tunnel(tunnel::Action),
    Path(Effect),
}

/// What a path step reads from the path snapshot.
pub(crate) struct Sight {
    pub(crate) facts: Facts,
    pub(crate) view: Vec<Addr>,
}

/// The heuristics and the random source of one peer step. Nothing here is
/// trusted (no method has a contract): the proofs hold for any answers.
pub(crate) trait Env: Advice<Instant> + Jitter {
    /// Exchanges the heuristics' state with the path's `h` (around a path step).
    fn swap(&mut self, h: &mut Heur);

    /// The heuristics' state of a new path.
    fn fresh(&mut self) -> Heur;
}

// ---- the trace ---------------------------------------------------------

/// One sub-step of a peer step, with the states and outputs of the machine
/// that stepped (ghost: what the theorems are stated over).
#[allow(inconsistent_fields)]
#[allow(clippy::large_enum_variant)]
pub ghost enum Fed {
    /// The tunnel stepped on `ev` from `t0` to `t1`, emitting `acts`.
    Tunnel { ev: tunnel::Event, t0: Tunnel, t1: Tunnel, acts: Seq<tunnel::Action> },
    /// A new path machine started on the handshake source `from`.
    Start { from: Option<Addr>, c: Core<Instant>, effs: Seq<Effect> },
    /// The path machine stepped on `ev` from `c0` to `c1`, emitting `effs`,
    /// while the tunnel was `t`; `expired` is the challenged direct remote
    /// whose deadline passed in the step, if any.
    Path {
        ev: Ev,
        t: Tunnel,
        c0: Core<Instant>,
        c1: Core<Instant>,
        effs: Seq<Effect>,
        expired: Option<Addr>,
    },
}

pub(crate) open spec fn core_of(p: Option<PeerPath>) -> Option<Core<Instant>> {
    match p {
        Some(p) => Some(p.core),
        None => None,
    }
}

pub(crate) open spec fn wrap_t(acts: Seq<tunnel::Action>) -> Seq<Out> {
    acts.map_values(|a: tunnel::Action| Out::Tunnel(a))
}

pub(crate) open spec fn wrap_p(effs: Seq<Effect>) -> Seq<Out> {
    effs.map_values(|e: Effect| Out::Path(e))
}

pub(crate) open spec fn emitted(f: Fed) -> Seq<Out> {
    match f {
        Fed::Tunnel { acts, .. } => wrap_t(acts),
        Fed::Start { effs, .. } => wrap_p(effs),
        Fed::Path { effs, .. } => wrap_p(effs),
    }
}

pub(crate) open spec fn outs(fed: Seq<Fed>) -> Seq<Out>
    decreases fed.len(),
{
    if fed.len() == 0 {
        Seq::empty()
    } else {
        outs(fed.drop_last()) + emitted(fed.last())
    }
}

pub(crate) open spec fn tunnel_after(t: Tunnel, fed: Seq<Fed>) -> Tunnel
    decreases fed.len(),
{
    if fed.len() == 0 {
        t
    } else {
        match fed.last() {
            Fed::Tunnel { t1, .. } => t1,
            _ => tunnel_after(t, fed.drop_last()),
        }
    }
}

pub(crate) open spec fn path_after(c: Option<Core<Instant>>, fed: Seq<Fed>) -> Option<
    Core<Instant>,
>
    decreases fed.len(),
{
    if fed.len() == 0 {
        c
    } else {
        match fed.last() {
            Fed::Tunnel { acts, .. } => if downs(acts) {
                None
            } else {
                path_after(c, fed.drop_last())
            },
            Fed::Start { c, .. } => Some(c),
            Fed::Path { c1, .. } => Some(c1),
        }
    }
}

/// What `Core::start` on a new kernel guarantees.
#[verifier::prophetic]
pub(crate) open spec fn kstart<F: Fn(Addr) -> bool>(
    from: Option<Addr>,
    allowed: F,
    c: Core<Instant>,
    effs: Seq<Effect>,
) -> bool {
    &&& c.inv()
    &&& out_ok(Seq::empty(), effs, allowed)
    &&& quiet(effs, 0)
    &&& c.way() == Way::None || (from is Some && c.way() == way_of(from.unwrap()))
    &&& lands(c.way(), opt(from), allowed)
    &&& c.proofs() == Set::<Addr>::empty()
    &&& c.known().subset_of(opt(from))
}

/// What `Core::step` guarantees (its postcondition).
#[verifier::prophetic]
pub(crate) open spec fn kstep<F: Fn(Addr) -> bool>(
    c0: Core<Instant>,
    ev: Ev,
    v: Facts,
    view: Set<Addr>,
    allowed: F,
    c1: Core<Instant>,
    effs: Seq<Effect>,
    expired: Option<Addr>,
) -> bool {
    &&& c1.inv()
    &&& out_ok(Seq::empty(), effs, allowed)
    &&& c1.way() != c0.way() ==> lands(c1.way(), c0.known() + heard(ev), allowed)
    &&& c1.known().subset_of(c0.known() + heard(ev))
    &&& forall|a: Addr|
        #![trigger c1.proofs().contains(a)]
        c1.proofs().contains(a) && !c0.proofs().contains(a) ==> replied(ev, a) && allowed.ensures(
            (a,),
            true,
        ) && c0.carries(a, token_of(ev))
    &&& ev matches Ev::Rx { from, tag, first_ack } ==> roamed(c0, c1, from, tag, first_ack, allowed)
    &&& ev is Probe || ev is Reply ==> if c1.way() != c0.way() {
        promoted(c0, c1, v)
    } else {
        c1.lane() == c0.lane()
    }
    &&& ev is Probe ==> spaced(c0, Seq::empty(), effs, prober(ev), probe_size(ev))
    &&& c1.epoch_of() == c0.epoch_of() || newer(c1.epoch_of(), c0.epoch_of()) || (ev is Handshake
        && c0.way() == Way::None)
    &&& ev is Tick ==> calm(c0.budget(view), c1.budget(view), Seq::empty(), effs)
    &&& expired matches Some(r) ==> {
        &&& ev is Tick
        &&& at_of(c0.way()) == Some(r)
        &&& at_of(c1.way()) != Some(r)
        &&& lands(c1.way(), c0.proofs(), allowed)
        &&& full(c1, v)
    }
}

/// Sub-step `f`, taken in state `(t, c)`, is a verified step of its machine.
#[verifier::prophetic]
pub(crate) open spec fn fits<A, C, F: Fn(Addr) -> bool>(
    f: Fed,
    t: Tunnel,
    c: Option<Core<Instant>>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
) -> bool {
    match f {
        Fed::Tunnel { ev, t0, t1, acts } => t0 == t && stepped(t0, ev, v, now, t1, acts),
        Fed::Start { from, c: k, effs } => c is None && kstart(from, allowed, k, effs),
        Fed::Path { ev, t: t2, c0, c1, effs, expired } => t2 == t && c == Some(c0) && kstep(
            c0,
            ev,
            s,
            view,
            allowed,
            c1,
            effs,
            expired,
        ),
    }
}

/// Every sub-step of `fed` from `(t, c)` is a verified step of its machine,
/// taken in the state the earlier ones left.
#[verifier::prophetic]
pub(crate) open spec fn wired<A, C, F: Fn(Addr) -> bool>(
    t: Tunnel,
    c: Option<Core<Instant>>,
    fed: Seq<Fed>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
) -> bool {
    forall|i: int|
        0 <= i < fed.len() ==> fits(
            #[trigger] fed[i],
            tunnel_after(t, fed.take(i)),
            path_after(c, fed.take(i)),
            v,
            now,
            s,
            view,
            allowed,
        )
}

pub(crate) open spec fn tunnels(fed: Seq<Fed>) -> nat
    decreases fed.len(),
{
    if fed.len() == 0 {
        0
    } else {
        tunnels(fed.drop_last()) + if fed.last() is Tunnel {
            1nat
        } else {
            0
        }
    }
}

pub(crate) open spec fn rehandshakes(s: Seq<Out>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        rehandshakes(s.drop_last()) + if s.last() == Out::Path(Effect::Rehandshake) {
            1nat
        } else {
            0
        }
    }
}

/// The session a tunnel event hands over, and whether it came by message 2.
pub open spec fn news_spec(e: tunnel::Event) -> Option<(u32, bool)> {
    match e {
        tunnel::Event::Answered(s) => Some((s, false)),
        tunnel::Event::Install(s) => Some((s, true)),
        tunnel::Event::Completed { answer: tunnel::Answer::Peer(s), .. } => Some((s, true)),
        _ => None,
    }
}

pub(crate) open spec fn tunnel_ev(f: Fed) -> Option<tunnel::Event> {
    match f {
        Fed::Tunnel { ev, .. } => Some(ev),
        _ => None,
    }
}

pub(crate) open spec fn path_ev(f: Fed) -> Option<Ev> {
    match f {
        Fed::Path { ev, .. } => Some(ev),
        _ => None,
    }
}

/// The tunnel a path sub-step saw.
pub(crate) open spec fn seen_tunnel(f: Fed) -> Tunnel {
    match f {
        Fed::Path { t, .. } => t,
        Fed::Tunnel { t0, .. } => t0,
        Fed::Start { .. } => arbitrary(),
    }
}

/// The tunnel steps of `fed` are its first sub-step, on `e`, and then only
/// `NoPath`s, one per path `Rehandshake`.
pub(crate) open spec fn shaped(fed: Seq<Fed>, e: tunnel::Event) -> bool {
    &&& fed.len() >= 1
    &&& tunnel_ev(fed[0]) == Some(e)
    &&& forall|i: int|
        1 <= i < fed.len() && (#[trigger] tunnel_ev(fed[i])) is Some ==> tunnel_ev(fed[i]) == Some(
            tunnel::Event::NoPath,
        )
    &&& tunnels(fed) == rehandshakes(outs(fed)) + 1
}

/// The path steps on `e` first (if there is a path), and the tunnel then
/// only on `NoPath`s, one per path `Rehandshake`.
pub(crate) open spec fn path_shaped(fed: Seq<Fed>, e: Ev) -> bool {
    &&& fed.len() >= 1 ==> path_ev(fed[0]) == Some(e)
    &&& forall|i: int|
        1 <= i < fed.len() ==> #[trigger] tunnel_ev(fed[i]) == Some(tunnel::Event::NoPath)
    &&& tunnels(fed) == rehandshakes(outs(fed))
}

/// A tunnel event `e` handing over session `s`, which the tunnel then holds,
/// starts the path machine on the session's source if there is none, and
/// then feeds it the session's `Handshake` (source, candidates, deadness).
#[verifier::prophetic]
pub(crate) open spec fn newsy<H: Fn(u32) -> (Option<Addr>, Vec<Addr>, u16)>(
    p0: Peer,
    e: tunnel::Event,
    dead: bool,
    hs: H,
    fed: Seq<Fed>,
) -> bool {
    match news_spec(e) {
        Some((s, m2)) => fed.len() >= 1 && held(tunnel_after(p0.tunnel, fed.take(1)), s) ==> {
            let i = if fed.len() > 1 && fed[1] is Start {
                2int
            } else {
                1int
            };
            &&& i < fed.len()
            &&& (fed[1] is Start ==> path_after(core_of(p0.path), fed.take(1)) is None)
            &&& match path_ev(fed[i]) {
                Some(Ev::Handshake { from, message2, cands, dead: d, epoch }) => {
                    &&& message2 == m2 && d == dead
                    &&& hs.ensures((s,), (from, cands, epoch))
                    &&& match fed[1] {
                        Fed::Start { from: f, .. } => f == from,
                        _ => true,
                    }
                },
                _ => false,
            }
        },
        None => true,
    }
}

/// After the input, the path gets `TrafficCheck` or `NetworkChange` only
/// when the tunnel just became sendable: it had no primary session before
/// the step, and has one then.
pub(crate) open spec fn early<A, C>(
    fed: Seq<Fed>,
    t0: Tunnel,
    v: tunnel::Snapshot<A, C>,
    n: u64,
) -> bool {
    forall|i: int|
        1 <= i < fed.len() && (#[trigger] path_ev(fed[i]) == Some(Ev::TrafficCheck) || path_ev(
            fed[i],
        ) == Some(Ev::NetworkChange)) ==> primary(t0, v, n) is None && primary(
            seen_tunnel(fed[i]),
            v,
            n,
        ) is Some
}

/// A tunnel sub-step that dropped the last session (and with it the path
/// and any held network change).
pub(crate) open spec fn drops(f: Fed) -> bool {
    match f {
        Fed::Tunnel { acts, .. } => downs(acts),
        _ => false,
    }
}

/// Some tunnel sub-step of the trace dropped the last session (opaque:
/// `lemma_dropped_push`, `lemma_dropped_prefix`, `lemma_dropped_at`).
#[verifier::opaque]
pub(crate) open spec fn dropped(fed: Seq<Fed>) -> bool {
    exists|i: int| 0 <= i < fed.len() && #[trigger] drops(fed[i])
}

/// A held `NetworkChange` was replayed directly before `TrafficCheck`: the
/// path steps on `NetworkChange`, then the tunnel only on the `NoPath`s it
/// caused, then the path on `TrafficCheck` (opaque: `lemma_replays`).
#[verifier::opaque]
pub(crate) open spec fn replays(fed: Seq<Fed>) -> bool {
    exists|i: int, j: int|
        1 <= i < j < fed.len() && #[trigger] path_ev(fed[i]) == Some(Ev::NetworkChange)
            && #[trigger] path_ev(fed[j]) == Some(Ev::TrafficCheck) && forall|k: int|
            i < k < j ==> #[trigger] tunnel_ev(fed[k]) == Some(tunnel::Event::NoPath)
}

/// The event keeps the tunnel's caller `contract` (`Peer::step` drops it
/// otherwise).
pub(crate) open spec fn accepted(p0: Peer, ev: In) -> bool {
    match ev {
        In::Tunnel(e) => contract(p0.tunnel, e),
        In::Path(_) => true,
    }
}

/// Hand-off specification for [`Peer::step`] (matching [`Peer::handle`]):
/// - `NoRehandshake` (`shaped`, `path_shaped`): tunnel runs on the input event
///   (if a tunnel event), then only on `NoPath`, once per path `Rehandshake`.
/// - `NoHandshakeNews` (`newsy`).
/// - `EarlyFirstRound` (`early`): `TrafficCheck` (and any held `NetworkChange`)
///   fires only when the tunnel transitions to having a primary session, and
///   always does so when a path exists.
/// - Held network changes: a `NetworkChange` without a primary session is held,
///   then replayed right before `TrafficCheck` (`replays`) and cleared once a
///   primary exists (unless the last session was dropped meanwhile).
#[verifier::prophetic]
pub(crate) open spec fn handed<A, C, H: Fn(u32) -> (Option<Addr>, Vec<Addr>, u16)>(
    p0: Peer,
    ev: In,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    dead: bool,
    hs: H,
    fed: Seq<Fed>,
    p1: Peer,
) -> bool {
    let n = now.nanos();
    &&& match ev {
        In::Tunnel(e) => shaped(fed, e) && newsy(p0, e, dead, hs, fed),
        In::Path(e) => path_shaped(fed, e),
    }
    &&& early(fed, p0.tunnel, v, n)
    &&& ev is Tunnel && primary(p0.tunnel, v, n) is None && primary(p1.tunnel, v, n) is Some
        && p1.path is Some ==> exists|i: int|
        1 <= i < fed.len() && #[trigger] path_ev(fed[i]) == Some(Ev::TrafficCheck)
    &&& ev == In::Path(Ev::NetworkChange) && p0.path is Some && primary(p0.tunnel, v, n) is None
        ==> fed.len() == 0 && p1.held
    &&& ev is Tunnel && primary(p0.tunnel, v, n) is None && primary(p1.tunnel, v, n) is Some
        ==> !p1.held
    &&& ev is Tunnel && p0.held && primary(p0.tunnel, v, n) is None && primary(p1.tunnel, v, n) is Some
        && p1.path is Some && !dropped(fed) ==> replays(fed)
}

// ---- what the path learned -------------------------------------------

pub(crate) open spec fn proofs_of(c: Option<Core<Instant>>) -> Set<Addr> {
    match c {
        Some(k) => k.proofs(),
        None => Set::empty(),
    }
}

pub(crate) open spec fn known_of(c: Option<Core<Instant>>) -> Set<Addr> {
    match c {
        Some(k) => k.known(),
        None => Set::empty(),
    }
}

/// The addresses packets in a trace came from: path events' sources and
/// started paths' handshake sources.
pub(crate) open spec fn heard_all(fed: Seq<Fed>) -> Set<Addr>
    decreases fed.len(),
{
    if fed.len() == 0 {
        Set::empty()
    } else {
        heard_all(fed.drop_last()) + match fed.last() {
            Fed::Path { ev, .. } => heard(ev),
            Fed::Start { from, .. } => opt(from),
            Fed::Tunnel { .. } => Set::empty(),
        }
    }
}

/// The sources of the probe replies in a trace that were allowed and
/// carried the token of the path's latest probe or challenge of their source
/// (`Core::carries`, in the state the reply found).
#[verifier::prophetic]
pub(crate) open spec fn replied_all<F: Fn(Addr) -> bool>(fed: Seq<Fed>, allowed: F) -> Set<Addr>
    decreases fed.len(),
{
    if fed.len() == 0 {
        Set::empty()
    } else {
        replied_all(fed.drop_last(), allowed) + match fed.last() {
            Fed::Path { ev: Ev::Reply { from: Some(a), token, .. }, c0, .. } => if allowed.ensures(
                (a,),
                true,
            ) && c0.carries(a, token) {
                set![a]
            } else {
                Set::empty()
            },
            _ => Set::empty(),
        }
    }
}

/// What a path `k` that a trace led to from `c` learned: its proofs are
/// `c`'s or replied ones, it knows only what `c` knew or heard, and a remote
/// it moved to was known or heard from (and is allowed if direct).
#[verifier::prophetic]
pub(crate) open spec fn learned<F: Fn(Addr) -> bool>(
    c: Option<Core<Instant>>,
    fed: Seq<Fed>,
    k: Option<Core<Instant>>,
    allowed: F,
) -> bool {
    match k {
        Some(k) => {
            &&& k.proofs().subset_of(proofs_of(c) + replied_all(fed, allowed))
            &&& k.known().subset_of(known_of(c) + heard_all(fed))
            &&& c is None || k.way() != c.unwrap().way() ==> lands(
                k.way(),
                known_of(c) + heard_all(fed),
                allowed,
            )
        },
        None => true,
    }
}

// ---- calmness ----------------------------------------------------------

/// Events without peer input: either machine's tick, and a built round.
pub(crate) open spec fn calm_in(ev: In) -> bool {
    match ev {
        In::Tunnel(e) => e is Tick || e is Built,
        In::Path(e) => e is Tick,
    }
}

pub(crate) open spec fn tacts(out: Seq<Out>) -> Seq<tunnel::Action>
    decreases out.len(),
{
    if out.len() == 0 {
        Seq::empty()
    } else {
        match out.last() {
            Out::Tunnel(a) => tacts(out.drop_last()).push(a),
            Out::Path(_) => tacts(out.drop_last()),
        }
    }
}

/// The path sent a packet among the outputs: a probe, reply, punch request,
/// rehandshake, or keepalive.
pub(crate) open spec fn path_sends(out: Seq<Out>) -> bool {
    exists|i: int|
        0 <= i < out.len() && match #[trigger] out[i] {
            Out::Path(e) => is_send(e),
            _ => false,
        }
}

/// The outputs send a packet: a path send, or a tunnel `Kind::Send`.
pub(crate) open spec fn sending(out: Seq<Out>) -> bool {
    count(tacts(out), Kind::Send) > 0 || path_sends(out)
}

/// Permitted data-path changes between calm peer steps (`v` -> `v2` after
/// `out`): everything [`calm_env`] allows for the tunnel actions, plus when the
/// path sent (e.g., a path `Keepalive` sent as a `TestRequest` on the primary),
/// advancing `last_tx` and arming `dead_since`. No traffic arrives and no
/// keepalive becomes owed.
pub(crate) open spec fn peer_env<A, C>(
    v: tunnel::Snapshot<A, C>,
    out: Seq<Out>,
    v2: tunnel::Snapshot<A, C>,
) -> bool {
    ||| calm_env(v, tacts(out), v2)
    ||| {
        &&& path_sends(out)
        &&& v2.last_peer_rx == v.last_peer_rx || (downs(tacts(out)) && v2.last_peer_rx is None)
        &&& v2.keepalive_since is Some ==> v.keepalive_since is Some && count(
            tacts(out),
            Kind::Keepalive,
        ) == 0
    }
}

pub open spec fn zero() -> Budget {
    (0, 0, 0, 0, 0)
}

pub(crate) open spec fn path_budget(p: Peer, view: Set<Addr>) -> Budget {
    match p.path {
        Some(q) => q.core.budget(view),
        None => zero(),
    }
}

/// The peer's calm budget, most significant first: a held network change,
/// the path's budget, and the tunnel's.
pub(crate) open spec fn peer_budget<A, C>(p: Peer, v: tunnel::Snapshot<A, C>, view: Set<Addr>) -> (
    int,
    Budget,
    B5,
) {
    (
        if p.held {
            1int
        } else {
            0
        },
        path_budget(p, view),
        budget(p.tunnel, v),
    )
}

pub open spec fn peer_lt(a: (int, Budget, B5), b: (int, Budget, B5)) -> bool {
    a.0 < b.0 || (a.0 == b.0 && (lt(a.1, b.1) || (a.1 == b.1 && lex_lt(a.2, b.2))))
}

pub open spec fn peer_le(a: (int, Budget, B5), b: (int, Budget, B5)) -> bool {
    peer_lt(a, b) || a == b
}

/// A calm peer step from `p0` to `p1` emitting `out`: for whatever the data
/// path does next (`peer_env`), the peer's budget never rises, and falls if
/// the step sent anything; no path appears and no proof is added.
pub(crate) open spec fn peer_calm<A, C>(
    p0: Peer,
    v: tunnel::Snapshot<A, C>,
    view: Set<Addr>,
    p1: Peer,
    out: Seq<Out>,
) -> bool {
    &&& forall|v2: tunnel::Snapshot<A, C>| #[trigger]
        peer_env(v, out, v2) ==> {
            &&& peer_le(peer_budget(p1, v2, view), peer_budget(p0, v, view))
            &&& sending(out) ==> peer_lt(peer_budget(p1, v2, view), peer_budget(p0, v, view))
        }
    &&& p1.path is Some ==> p0.path is Some && p1.path.unwrap().core.proofs().subset_of(
        p0.path.unwrap().core.proofs(),
    )
}

/// A path tick from `p0` to `p1` emitting `out` (with the tunnel's
/// `NoPath`s it caused): the path's budget never rises, falls if anything
/// was sent, and unless it fell, the tunnel and the held change are untouched
/// and nothing of the tunnel's was emitted; the tick adds no proof.
pub(crate) open spec fn path_tick(p0: Peer, p1: Peer, out: Seq<Out>, view: Set<Addr>) -> bool {
    let b0 = path_budget(p0, view);
    &&& p1.held ==> p0.held
    &&& le(path_budget(p1, view), b0)
    &&& sending(out) ==> lt(path_budget(p1, view), b0)
    &&& !lt(path_budget(p1, view), b0) ==> p1.tunnel == p0.tunnel && tacts(out) == Seq::<
        tunnel::Action,
    >::empty() && p1.held == p0.held
    &&& p1.path is Some ==> p0.path is Some && p1.path.unwrap().core.proofs().subset_of(
        p0.path.unwrap().core.proofs(),
    )
}

/// Calm steps that sent something, in a run.
pub(crate) open spec fn sending_steps(outs: Seq<Seq<Out>>) -> int
    decreases outs.len(),
{
    if outs.len() == 0 {
        0
    } else {
        sending_steps(outs.drop_last()) + if sending(outs.last()) {
            1int
        } else {
            0
        }
    }
}

/// A bound on the path's moves along a calm run from `p` (calm steps add no
/// proofs): each proof counts two, a direct remote one.
pub(crate) open spec fn moves_bound(p: Peer) -> int {
    match p.path {
        Some(q) => (3 * q.core.proofs().len() + 2) as int,
        None => 0,
    }
}

pub open spec fn dig(h: int, x: int, r: int) -> int {
    h * r + x
}

/// The peer's budget as one natural number, its components mixed-radix
/// digits (`m` bounds the moves).
pub(crate) open spec fn peer_rank(b: (int, Budget, B5), m: int) -> int {
    let p = b.1;
    dig(
        dig(dig(dig(dig(dig(b.0, p.0, 6), p.1, m + 1), p.2, 5), p.3, 4), p.4, 97),
        enc(b.2),
        24672,
    )
}

/// The peer budget's digits fit their radices.
pub(crate) open spec fn ranked(b: (int, Budget, B5), m: int) -> bool {
    &&& 0 <= b.0 <= 1
    &&& 0 <= b.1.0 <= 5
    &&& 0 <= b.1.1 <= m
    &&& 0 <= b.1.2 <= 4
    &&& 0 <= b.1.3 <= 3
    &&& 0 <= b.1.4 <= 96
    &&& bounded(b.2)
}

/// A peer step so far: `p` is where the sub-steps `fed`, each a verified
/// step of its machine, led from tunnel `t` and path kernel `c`, and `out`
/// is `out0` followed by their outputs in order.
#[verifier::prophetic]
#[verifier::opaque]
pub(crate) open spec fn tracks<A, C, F: Fn(Addr) -> bool>(
    p: Peer,
    t: Tunnel,
    c: Option<Core<Instant>>,
    out0: Seq<Out>,
    fed: Seq<Fed>,
    out: Seq<Out>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
) -> bool {
    &&& p.inv()
    &&& out == out0 + outs(fed)
    &&& wired(t, c, fed, v, now, s, view, allowed)
    &&& p.tunnel == tunnel_after(t, fed)
    &&& core_of(p.path) == path_after(c, fed)
}

impl Peer {
    pub open(crate) spec fn inv(&self) -> bool {
        &&& inv(self.tunnel)
        &&& match self.path {
            Some(p) => p.core.inv(),
            None => true,
        }
        // A held network change belongs to a path.
        &&& self.held ==> self.path is Some
    }

    pub open(crate) spec fn is_new(&self) -> bool {
        !crate::tunnel::spec::holds(self.tunnel) && self.path is None
    }
}

// ---- the step ----------------------------------------------------------

fn news(e: tunnel::Event) -> (r: Option<(u32, bool)>)
    ensures
        r == news_spec(e),
{
    match e {
        tunnel::Event::Answered(s) => Some((s, false)),
        tunnel::Event::Install(s) => Some((s, true)),
        tunnel::Event::Completed { answer: tunnel::Answer::Peer(s), .. } => Some((s, true)),
        _ => None,
    }
}

fn is_rehandshake(e: &Effect) -> (r: bool)
    ensures
        r == (*e == Effect::Rehandshake),
{
    matches!(e, Effect::Rehandshake)
}

fn emit_path(effs: Vec<Effect>, out: &mut Vec<Out>)
    ensures
        final(out)@ == old(out)@ + wrap_p(effs@),
{
    let ghost all = effs@;
    let mut effs = effs;
    let ghost mut i: int = 0;
    while !effs.is_empty()
        invariant
            0 <= i && i + effs@.len() == all.len(),
            effs@ == all.skip(i),
            out@ == old(out)@ + wrap_p(all.take(i)),
        decreases effs@.len(),
    {
        let e = effs.remove(0);
        out.push(Out::Path(e));
        proof {
            i = i + 1;
        }
    }
}

impl Peer {
    pub fn new(timing: tunnel::Timing) -> (p: Peer)
        ensures
            p.inv(),
            p.is_new(),
    {
        Peer { tunnel: Tunnel::new(timing), path: None, held: false }
    }

    /// One tunnel step, then drops the path machine if the last session went.
    fn tunnel_step<A, C, E: Env>(
        &mut self,
        now: Instant,
        ev: tunnel::Event,
        v: &tunnel::Snapshot<A, C>,
        env: &mut E,
        out: &mut Vec<Out>,
    ) -> (f: Ghost<Fed>)
        requires
            old(self).inv(),
            contract(old(self).tunnel, ev),
        ensures
            final(self).inv(),
            final(out)@ == old(out)@ + emitted(f@),
            match f@ {
                Fed::Tunnel { ev: e, t0, t1, acts } => {
                    &&& e == ev && t0 == old(self).tunnel && t1 == final(self).tunnel
                    &&& stepped(t0, ev, *v, now, t1, acts)
                    &&& final(self).path == if downs(acts) {
                        None
                    } else {
                        old(self).path
                    }
                    &&& final(self).held == (old(self).held && !downs(acts))
                },
                _ => false,
            },
    {
        let mut acts: Vec<tunnel::Action> = Vec::new();
        self.tunnel.handle(now, ev, v, env, &mut acts);
        let ghost all = acts@;
        let ghost t1 = self.tunnel;
        let ghost (p0, h0) = (self.path, self.held);
        proof {
            assert(all.subrange(0, all.len() as int) =~= all);
            lemma_stepped_peer(old(self).tunnel, ev, *v, now, t1, all);
        }
        let n = acts.len();
        let mut i: usize = 0;
        proof {
            tunnel::spec::lemma_once_empty(all.take(0));
        }
        while i < n
            invariant
                n == acts.len(),
                acts@ == all,
                i <= n,
                self.tunnel == t1,
                inv(t1),
                stepped(old(self).tunnel, ev, *v, now, t1, all),
                p0 == old(self).path,
                h0 == old(self).held,
                old(self).inv(),
                out@ == old(out)@ + wrap_t(all.take(i as int)),
                self.path == if downs(all.take(i as int)) {
                    None
                } else {
                    p0
                },
                self.held == (h0 && !downs(all.take(i as int))),
            decreases n - i,
        {
            let a = acts[i];
            if let tunnel::Action::Down { .. } = a {
                self.path = None;
                self.held = false;
            }
            out.push(Out::Tunnel(a));
            proof {
                let (s0, s1) = (all.take(i as int), all.take(i + 1));
                assert(s1 =~= s0.push(a));
                tunnel::spec::lemma_pushed(s0, a);
            }
            i += 1;
        }
        let ghost f = Fed::Tunnel { ev, t0: old(self).tunnel, t1: self.tunnel, acts: all };
        Ghost(f)
    }

    /// One path step (if there is a path), then one tunnel `NoPath` per
    /// `Rehandshake` it emitted, extending the trace `fed` of the peer step
    /// that started at `(t, c, out0)`.
    fn path_step<A, C, E: Env, F: Fn(Addr) -> bool>(
        &mut self,
        now: Instant,
        ev: Ev,
        sight: &Sight,
        v: &tunnel::Snapshot<A, C>,
        allowed: &F,
        env: &mut E,
        out: &mut Vec<Out>,
        Ghost(t): Ghost<Tunnel>,
        Ghost(c): Ghost<Option<Core<Instant>>>,
        Ghost(out0): Ghost<Seq<Out>>,
        Ghost(fed): Ghost<Seq<Fed>>,
    ) -> (r: Ghost<Seq<Fed>>)
        requires
            forall|x: Addr| allowed.requires((x,)),
            tracks(
                *old(self),
                t,
                c,
                out0,
                fed,
                old(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
        ensures
            tracks(
                *final(self),
                t,
                c,
                out0,
                r@,
                final(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            r@.take(fed.len() as int) == fed,
            fed.len() <= r@.len(),
            final(self).held ==> old(self).held,
            !dropped(r@) ==> final(self).held == old(self).held,
            old(self).path is None ==> r@ == fed && *final(self) == *old(self) && final(out)@
                == old(out)@,
            old(self).path is Some ==> r@.len() > fed.len() && path_ev(r@[fed.len() as int]) == Some(
                ev,
            ) && seen_tunnel(r@[fed.len() as int]) == old(self).tunnel,
            forall|i: int| fed.len() < i < r@.len() ==> tunnel_ev(#[trigger] r@[i]) == Some(
                tunnel::Event::NoPath,
            ),
            tunnels(r@) + rehandshakes(outs(fed)) == tunnels(fed) + rehandshakes(outs(r@)),
            final(self).path is Some ==> old(self).path is Some,
            ev is Tick && old(self).path is Some ==> path_tick(
                *old(self),
                *final(self),
                final(out)@.subrange(old(out)@.len() as int, final(out)@.len() as int),
                sight.view@.to_set(),
            ),
    {
        let ghost view = sight.view@.to_set();
        let ghost e = ev;
        let ghost (p00, o00) = (*self, out@);
        if self.path.is_none() {
            return Ghost(fed);
        }
        let ghost p0 = *self;
        proof {
            lemma_tracks_light(*self, t, c, out0, fed, out@, *v, now, sight.facts, view, *allowed);
        }
        let (effs, Ghost(f)) = self.kernel_step(ev, sight, allowed, env);
        let n = count_rehandshakes(&effs);
        let ghost o1 = out@;
        let ghost (p1, es) = (*self, effs@);
        emit_path(effs, out);
        let ghost oe = out@;
        proof {
            lemma_track(p0, *self, t, c, out0, fed, o1, out@, f, *v, now, sight.facts, view, *allowed);
        }
        let Ghost(r) = self.feed_nopaths(
            n,
            now,
            sight,
            v,
            allowed,
            env,
            out,
            Ghost(t),
            Ghost(c),
            Ghost(out0),
            Ghost(fed.push(f)),
        );
        proof {
            if e is Tick {
                let k = oe.len() as int;
                assert(out@.subrange(o00.len() as int, k) =~= oe.subrange(o00.len() as int, k));
                assert(oe.subrange(o00.len() as int, k) =~= wrap_p(es));
                lemma_tick(p0, p1, *self, es, n as nat, k, o00, out@, view);
            }
        }
        Ghost(r)
    }

    /// The path kernel's step (there is a path).
    fn kernel_step<E: Env, F: Fn(Addr) -> bool>(
        &mut self,
        ev: Ev,
        sight: &Sight,
        allowed: &F,
        env: &mut E,
    ) -> (r: (Vec<Effect>, Ghost<Fed>))
        requires
            old(self).inv(),
            old(self).path is Some,
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).tunnel == old(self).tunnel,
            final(self).held == old(self).held,
            final(self).path is Some,
            r.1@ == (Fed::Path {
                ev,
                t: old(self).tunnel,
                c0: old(self).path.unwrap().core,
                c1: final(self).path.unwrap().core,
                effs: r.0@,
                expired: r.1@->Path_expired,
            }),
            kstep(
                old(self).path.unwrap().core,
                ev,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
                final(self).path.unwrap().core,
                r.0@,
                r.1@->Path_expired,
            ),
            final(self).inv(),
            ev is Tick ==> kstep_tick(
                old(self).path.unwrap().core,
                final(self).path.unwrap().core,
                r.0@,
                sight.view@.to_set(),
            ),
    {
        let ghost e = ev;
        let mut effs: Vec<Effect> = Vec::new();
        let ghost c0 = self.path.unwrap().core;
        let ghost mut expired: Option<Addr> = None;
        if let Some(p) = &mut self.path {
            env.swap(&mut p.heur);
            let Ghost(x) = p.core.step(ev, sight.facts, &sight.view, env, allowed, &mut effs);
            proof {
                expired = x;
            }
            env.swap(&mut p.heur);
        }
        let ghost f = Fed::Path {
            ev: e,
            t: self.tunnel,
            c0,
            c1: self.path.unwrap().core,
            effs: effs@,
            expired,
        };
        proof {
            let c1 = self.path.unwrap().core;
            if e is Tick {
                assert forall|a: Addr| #[trigger] c1.proofs().contains(a) implies c0.proofs().contains(a) by {}
            }
        }
        (effs, Ghost(f))
    }

    /// Feeds the tunnel `n` `NoPath`s, extending the trace `fed`.
    #[allow(unused_variables)]  // `sight` and `allowed` are ghost: the trace's.
    fn feed_nopaths<A, C, E: Env, F: Fn(Addr) -> bool>(
        &mut self,
        n: usize,
        now: Instant,
        sight: &Sight,
        v: &tunnel::Snapshot<A, C>,
        allowed: &F,
        env: &mut E,
        out: &mut Vec<Out>,
        Ghost(t): Ghost<Tunnel>,
        Ghost(c): Ghost<Option<Core<Instant>>>,
        Ghost(out0): Ghost<Seq<Out>>,
        Ghost(fed): Ghost<Seq<Fed>>,
    ) -> (r: Ghost<Seq<Fed>>)
        requires
            tracks(
                *old(self),
                t,
                c,
                out0,
                fed,
                old(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
        ensures
            tracks(
                *final(self),
                t,
                c,
                out0,
                r@,
                final(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            r@.len() == fed.len() + n,
            r@.take(fed.len() as int) == fed,
            forall|i: int| fed.len() <= i < r@.len() ==> tunnel_ev(#[trigger] r@[i]) == Some(
                tunnel::Event::NoPath,
            ),
            tunnels(r@) == tunnels(fed) + n,
            rehandshakes(outs(r@)) == rehandshakes(outs(fed)),
            final(self).held ==> old(self).held,
            !dropped(r@) ==> final(self).held == old(self).held,
            final(self).path is Some ==> final(self).path == old(self).path,
            n == 0 ==> *final(self) == *old(self) && final(out)@ == old(out)@,
            old(out)@.len() <= final(out)@.len(),
            final(out)@.subrange(0, old(out)@.len() as int) == old(out)@,
    {
        let ghost view = sight.view@.to_set();
        let ghost fed0 = fed;
        let ghost mut fed = fed;
        let mut j: usize = 0;
        while j < n
            invariant
                j <= n,
                tracks(*self, t, c, out0, fed, out@, *v, now, sight.facts, view, *allowed),
                fed.len() == fed0.len() + j,
                fed.take(fed0.len() as int) == fed0,
                forall|i: int| fed0.len() <= i < fed.len() ==> tunnel_ev(#[trigger] fed[i]) == Some(
                    tunnel::Event::NoPath,
                ),
                tunnels(fed) == tunnels(fed0) + j,
                rehandshakes(outs(fed)) == rehandshakes(outs(fed0)),
                self.held ==> old(self).held,
                !dropped(fed) ==> self.held == old(self).held,
                self.path is Some ==> self.path == old(self).path,
                j == 0 ==> *self == *old(self) && out@ == old(out)@,
                old(out)@.len() <= out@.len(),
                out@.subrange(0, old(out)@.len() as int) == old(out)@,
            decreases n - j,
        {
            let ghost (p0, o1) = (*self, out@);
            proof {
                lemma_tracks_light(*self, t, c, out0, fed, out@, *v, now, sight.facts, view, *allowed);
            }
            let Ghost(g) = self.tunnel_step(now, tunnel::Event::NoPath, v, env, out);
            proof {
                assert(out@.subrange(0, old(out)@.len() as int) =~= o1.subrange(
                    0,
                    old(out)@.len() as int,
                ));
                lemma_track(p0, *self, t, c, out0, fed, o1, out@, g, *v, now, sight.facts, view, *allowed);
                match g {
                    Fed::Tunnel { acts, .. } => lemma_rehandshakes_t(acts),
                    _ => {},
                }
                lemma_dropped_push(fed, g);
                fed = fed.push(g);
            }
            j += 1;
        }
        Ghost(fed)
    }
}

fn count_rehandshakes(effs: &Vec<Effect>) -> (n: usize)
    ensures
        n == rehandshakes(wrap_p(effs@)),
{
    let mut n: usize = 0;
    let mut i: usize = 0;
    while i < effs.len()
        invariant
            i <= effs@.len(),
            n == rehandshakes(wrap_p(effs@.take(i as int))),
            n <= i,
        decreases effs@.len() - i,
    {
        proof {
            let (s0, s1) = (effs@.take(i as int), effs@.take(i + 1));
            assert(wrap_p(s1).drop_last() =~= wrap_p(s0));
        }
        if is_rehandshake(&effs[i]) {
            n += 1;
        }
        i += 1;
    }
    proof {
        assert(effs@.take(i as int) =~= effs@);
    }
    n
}

impl Peer {
    /// Processes one event and runs the hand-offs between the tunnel and
    /// path machines (see [`Peer::handle`]); `fed` is its trace.
    pub(crate) fn step<A, C, E: Env, F: Fn(Addr) -> bool, H: Fn(u32) -> (Option<Addr>, Vec<Addr>, u16)>(
        &mut self,
        now: Instant,
        ev: In,
        v: &tunnel::Snapshot<A, C>,
        sight: &Sight,
        dead: bool,
        allowed: &F,
        hs: &H,
        env: &mut E,
        out: &mut Vec<Out>,
    ) -> (fed: Ghost<Seq<Fed>>)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
            forall|x: u32| hs.requires((x,)),
        ensures
            tracks(
                *final(self),
                old(self).tunnel,
                core_of(old(self).path),
                old(out)@,
                fed@,
                final(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            // An event breaking the tunnel's caller contract is dropped.
            !accepted(*old(self), ev) ==> fed@.len() == 0 && *final(self) == *old(self)
                && final(out)@ == old(out)@,
            accepted(*old(self), ev) ==> handed(*old(self), ev, *v, now, dead, *hs, fed@, *final(self)),
            calm_in(ev) && wf(*v, now.nanos()) ==> peer_calm(
                *old(self),
                *v,
                sight.view@.to_set(),
                *final(self),
                outs(fed@),
            ),
    {
        match ev {
            In::Tunnel(e) => {
                if self.tunnel.contract_ok(&e) {
                    self.on_tunnel(now, e, v, sight, dead, allowed, hs, env, out)
                } else {
                    proof {
                        lemma_tracks_start(
                            *self,
                            out@,
                            *v,
                            now,
                            sight.facts,
                            sight.view@.to_set(),
                            *allowed,
                        );
                        lemma_still_calm(*self, *v, sight.view@.to_set());
                    }
                    Ghost(Seq::empty())
                }
            },
            In::Path(e) => self.on_path(now, e, v, sight, allowed, env, out),
        }
    }

    fn on_path<A, C, E: Env, F: Fn(Addr) -> bool>(
        &mut self,
        now: Instant,
        e: Ev,
        v: &tunnel::Snapshot<A, C>,
        sight: &Sight,
        allowed: &F,
        env: &mut E,
        out: &mut Vec<Out>,
    ) -> (fed: Ghost<Seq<Fed>>)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            tracks(
                *final(self),
                old(self).tunnel,
                core_of(old(self).path),
                old(out)@,
                fed@,
                final(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            path_shaped(fed@, e),
            early(fed@, old(self).tunnel, *v, now.nanos()),
            e == Ev::NetworkChange && old(self).path is Some && primary(
                old(self).tunnel,
                *v,
                now.nanos(),
            ) is None ==> fed@.len() == 0 && final(self).held,
            e is Tick ==> peer_calm(*old(self), *v, sight.view@.to_set(), *final(self), outs(fed@)),
    {
        let ghost (t, c, o) = (self.tunnel, core_of(self.path), out@);
        let ghost view = sight.view@.to_set();
        let ghost e0 = e;
        let ghost fed = Seq::<Fed>::empty();
        proof {
            lemma_tracks_start(*self, o, *v, now, sight.facts, view, *allowed);
        }
        let change = matches!(e, Ev::NetworkChange);
        if change && self.path.is_some() && self.tunnel.primary(now, v).is_none() {
            let ghost p0 = *self;
            self.held = true;
            proof {
                lemma_tracks_held(p0, *self, t, c, o, fed, out@, *v, now, sight.facts, view, *allowed);
            }
            Ghost(fed)
        } else {
            let ghost p0 = *self;
            let Ghost(r) = self.path_step(
                now,
                e,
                sight,
                v,
                allowed,
                env,
                out,
                Ghost(t),
                Ghost(c),
                Ghost(o),
                Ghost(fed),
            );
            proof {
                lemma_tracks_light(*self, t, c, o, r, out@, *v, now, sight.facts, view, *allowed);
                if e0 is Tick {
                    if p0.path is Some {
                        assert(out@.subrange(o.len() as int, out@.len() as int) =~= outs(r));
                        lemma_path_calm(p0, *self, outs(r), *v, view);
                    } else {
                        lemma_still_calm(p0, *v, view);
                    }
                }
                assert forall|i: int| 1 <= i < r.len() implies #[trigger] tunnel_ev(r[i]) == Some(
                    tunnel::Event::NoPath,
                ) by {}
            }
            Ghost(r)
        }
    }

    fn on_tunnel<A, C, E: Env, F: Fn(Addr) -> bool, H: Fn(u32) -> (Option<Addr>, Vec<Addr>, u16)>(
        &mut self,
        now: Instant,
        e: tunnel::Event,
        v: &tunnel::Snapshot<A, C>,
        sight: &Sight,
        dead: bool,
        allowed: &F,
        hs: &H,
        env: &mut E,
        out: &mut Vec<Out>,
    ) -> (fed: Ghost<Seq<Fed>>)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
            forall|x: u32| hs.requires((x,)),
            contract(old(self).tunnel, e),
        ensures
            tracks(
                *final(self),
                old(self).tunnel,
                core_of(old(self).path),
                old(out)@,
                fed@,
                final(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            shaped(fed@, e),
            newsy(*old(self), e, dead, *hs, fed@),
            early(fed@, old(self).tunnel, *v, now.nanos()),
            primary(old(self).tunnel, *v, now.nanos()) is None && primary(
                final(self).tunnel,
                *v,
                now.nanos(),
            ) is Some && final(self).path is Some ==> exists|i: int|
                1 <= i < fed@.len() && #[trigger] path_ev(fed@[i]) == Some(Ev::TrafficCheck),
            primary(old(self).tunnel, *v, now.nanos()) is None && primary(
                final(self).tunnel,
                *v,
                now.nanos(),
            ) is Some ==> !final(self).held,
            old(self).held && primary(old(self).tunnel, *v, now.nanos()) is None && primary(
                final(self).tunnel,
                *v,
                now.nanos(),
            ) is Some && final(self).path is Some && !dropped(fed@) ==> replays(fed@),
            (e is Tick || e is Built) && wf(*v, now.nanos()) ==> peer_calm(
                *old(self),
                *v,
                sight.view@.to_set(),
                *final(self),
                outs(fed@),
            ),
    {
        let ghost (t, c, o) = (self.tunnel, core_of(self.path), out@);
        let ghost view = sight.view@.to_set();
        let ghost p00 = *self;
        let ghost mut fed = Seq::<Fed>::empty();
        proof {
            lemma_tracks_start(*self, o, *v, now, sight.facts, view, *allowed);
        }
        let none = self.tunnel.primary(now, v).is_none();
        let ghost p0 = *self;
        let Ghost(f) = self.tunnel_step(now, e, v, env, out);
        let ghost p1 = *self;
        proof {
            lemma_track(p0, *self, t, c, o, fed, o, out@, f, *v, now, sight.facts, view, *allowed);
            match f {
                Fed::Tunnel { acts, .. } => lemma_rehandshakes_t(acts),
                _ => {},
            }
            fed = fed.push(f);
        }
        let Ghost(r) = self.hand_news(
            now,
            e,
            v,
            sight,
            dead,
            allowed,
            hs,
            env,
            out,
            Ghost(p00),
            Ghost(o),
            Ghost(fed),
        );
        proof {
            fed = r;
        }
        let Ghost(r) = self.first_round(
            none,
            now,
            e,
            v,
            sight,
            allowed,
            env,
            out,
            Ghost(p00),
            Ghost(o),
            Ghost(fed),
        );
        proof {
            lemma_newsy_extend(p00, e, dead, *hs, fed, r);
            lemma_dropped_prefix(fed, r);
            if !dropped(fed) {
                lemma_dropped_at(fed, 0);
            }
            if (e is Tick || e is Built) && wf(*v, now.nanos()) {
                match f {
                    Fed::Tunnel { t1, acts, .. } => {
                        lemma_stepped_peer(p00.tunnel, e, *v, now, t1, acts);
                        assert(outs(r) =~= wrap_t(acts)) by {
                            assert(seq![f].drop_last() =~= Seq::<Fed>::empty());
                        }
                        lemma_tunnel_calm(p00, *self, acts, *v, view);
                    },
                    _ => {},
                }
            }
        }
        Ghost(r)
    }

    /// Starts the path on a handed-over session if there is none, and feeds
    /// the path its handshake.
    fn hand_news<A, C, E: Env, F: Fn(Addr) -> bool, H: Fn(u32) -> (Option<Addr>, Vec<Addr>, u16)>(
        &mut self,
        now: Instant,
        e: tunnel::Event,
        v: &tunnel::Snapshot<A, C>,
        sight: &Sight,
        dead: bool,
        allowed: &F,
        hs: &H,
        env: &mut E,
        out: &mut Vec<Out>,
        Ghost(p00): Ghost<Peer>,
        Ghost(o): Ghost<Seq<Out>>,
        Ghost(fed): Ghost<Seq<Fed>>,
    ) -> (r: Ghost<Seq<Fed>>)
        requires
            forall|x: Addr| allowed.requires((x,)),
            forall|x: u32| hs.requires((x,)),
            tracks(
                *old(self),
                p00.tunnel,
                core_of(p00.path),
                o,
                fed,
                old(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            fed.len() == 1,
            shaped(fed, e),
        ensures
            tracks(
                *final(self),
                p00.tunnel,
                core_of(p00.path),
                o,
                r@,
                final(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            shaped(r@, e),
            newsy(p00, e, dead, *hs, r@),
            early(r@, p00.tunnel, *v, now.nanos()),
            r@.take(1) == fed,
            final(self).held ==> old(self).held,
            !dropped(r@) ==> final(self).held == old(self).held,
            news_spec(e) is None ==> r@ == fed && *final(self) == *old(self) && final(out)@
                == old(out)@,
    {
        let ghost (t, c) = (p00.tunnel, core_of(p00.path));
        let ghost view = sight.view@.to_set();
        let ghost fed0 = fed;
        let ghost mut fed = fed;
        proof {
            lemma_tracks_light(*self, t, c, o, fed, out@, *v, now, sight.facts, view, *allowed);
        }
        if let Some((s, message2)) = news(e) {
            let (from, cands, epoch) = hs(s);
            if self.path.is_none() && self.tunnel.session(s).is_some() {
                let ghost p0 = *self;
                let mut k = Core::new(now);
                let mut effs: Vec<Effect> = Vec::new();
                k.start(now, from, epoch, &mut effs, allowed);
                let heur = env.fresh();
                self.path = Some(PeerPath { core: k, heur });
                let ghost g = Fed::Start { from, c: k, effs: effs@ };
                let ghost o1 = out@;
                proof {
                    assert(k.proofs() =~= Set::<Addr>::empty());
                    lemma_quiet_rehandshakes(effs@);
                }
                emit_path(effs, out);
                proof {
                    lemma_track(p0, *self, t, c, o, fed, o1, out@, g, *v, now, sight.facts, view, *allowed);
                    assert(fed.push(g).take(1) =~= fed0);
                    fed = fed.push(g);
                }
            }
            let ghost n1 = fed.len();
            let ghost had = self.path is Some;
            let ghost hev = Ev::Handshake { from, message2, cands, dead, epoch };
            let ghost tc = self.tunnel;
            let Ghost(r) = self.path_step(
                now,
                Ev::Handshake { from, message2, cands, dead, epoch },
                sight,
                v,
                allowed,
                env,
                out,
                Ghost(t),
                Ghost(c),
                Ghost(o),
                Ghost(fed),
            );
            proof {
                lemma_shaped_extend(fed, r, e);
                lemma_early_extend(fed, r, t, *v, now.nanos(), hev, tc);
                assert(r.take(1) =~= r.take(n1 as int).take(1));
                fed = r;
            }
        } else {
            proof {
                assert forall|i: int|
                    1 <= i < fed.len() && (#[trigger] path_ev(fed[i]) == Some(Ev::TrafficCheck)
                        || path_ev(fed[i]) == Some(Ev::NetworkChange)) implies false by {}
            }
        }
        Ghost(fed)
    }

    /// Starts the first probe round when the tunnel just got a sendable
    /// session (replaying a held network change first).
    #[allow(unused_variables)]  // `e` is ghost: the trace's input.
    fn first_round<A, C, E: Env, F: Fn(Addr) -> bool>(
        &mut self,
        none: bool,
        now: Instant,
        e: tunnel::Event,
        v: &tunnel::Snapshot<A, C>,
        sight: &Sight,
        allowed: &F,
        env: &mut E,
        out: &mut Vec<Out>,
        Ghost(p00): Ghost<Peer>,
        Ghost(o): Ghost<Seq<Out>>,
        Ghost(fed): Ghost<Seq<Fed>>,
    ) -> (r: Ghost<Seq<Fed>>)
        requires
            forall|x: Addr| allowed.requires((x,)),
            tracks(
                *old(self),
                p00.tunnel,
                core_of(p00.path),
                o,
                fed,
                old(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            none == (primary(p00.tunnel, *v, now.nanos()) is None),
            shaped(fed, e),
            early(fed, p00.tunnel, *v, now.nanos()),
        ensures
            tracks(
                *final(self),
                p00.tunnel,
                core_of(p00.path),
                o,
                r@,
                final(out)@,
                *v,
                now,
                sight.facts,
                sight.view@.to_set(),
                *allowed,
            ),
            shaped(r@, e),
            early(r@, p00.tunnel, *v, now.nanos()),
            r@.take(fed.len() as int) == fed,
            fed.len() <= r@.len(),
            none && primary(final(self).tunnel, *v, now.nanos()) is Some && final(self).path is Some
                ==> exists|i: int|
                1 <= i < r@.len() && #[trigger] path_ev(r@[i]) == Some(Ev::TrafficCheck),
            none && primary(final(self).tunnel, *v, now.nanos()) is Some ==> !final(self).held,
            old(self).held && none && primary(final(self).tunnel, *v, now.nanos()) is Some
                && final(self).path is Some ==> replays(r@),
            !(none && primary(old(self).tunnel, *v, now.nanos()) is Some) ==> r@ == fed
                && *final(self) == *old(self) && final(out)@ == old(out)@,
    {
        let ghost (t, c) = (p00.tunnel, core_of(p00.path));
        let ghost view = sight.view@.to_set();
        let ghost fed0 = fed;
        let ghost mut fed = fed;
        let ghost held0 = self.held;
        let ghost mut n0: int = 0;
        if none && self.tunnel.primary(now, v).is_some() {
            if self.held {
                let ghost p0 = *self;
                proof {
                    lemma_tracks_light(p0, t, c, o, fed, out@, *v, now, sight.facts, view, *allowed);
                }
                self.held = false;
                proof {
                    lemma_tracks_held(p0, *self, t, c, o, fed, out@, *v, now, sight.facts, view, *allowed);
                    lemma_tracks_light(*self, t, c, o, fed, out@, *v, now, sight.facts, view, *allowed);
                    n0 = fed.len() as int;
                }
                let ghost tc = self.tunnel;
                let Ghost(r) = self.path_step(
                    now,
                    Ev::NetworkChange,
                    sight,
                    v,
                    allowed,
                    env,
                    out,
                    Ghost(t),
                    Ghost(c),
                    Ghost(o),
                    Ghost(fed),
                );
                proof {
                    lemma_shaped_extend(fed, r, e);
                    lemma_early_extend(fed, r, t, *v, now.nanos(), Ev::NetworkChange, tc);
                    assert(r.take(fed0.len() as int) =~= r.take(fed.len() as int).take(
                        fed0.len() as int,
                    ));
                    fed = r;
                }
            }
            if self.tunnel.primary(now, v).is_some() {
                let ghost tc = self.tunnel;
                let ghost n1 = fed.len();
                proof {
                    lemma_tracks_light(*self, t, c, o, fed, out@, *v, now, sight.facts, view, *allowed);
                }
                let Ghost(r) = self.path_step(
                    now,
                    Ev::TrafficCheck,
                    sight,
                    v,
                    allowed,
                    env,
                    out,
                    Ghost(t),
                    Ghost(c),
                    Ghost(o),
                    Ghost(fed),
                );
                proof {
                    lemma_shaped_extend(fed, r, e);
                    lemma_early_extend(fed, r, t, *v, now.nanos(), Ev::TrafficCheck, tc);
                    assert(r.take(fed0.len() as int) =~= r.take(fed.len() as int).take(
                        fed0.len() as int,
                    ));
                    if held0 && self.path is Some {
                        assert forall|k: int| n0 < k < n1 implies #[trigger] tunnel_ev(r[k]) == Some(
                            tunnel::Event::NoPath,
                        ) by {
                            assert(r[k] == fed[k]);
                        }
                        lemma_replays(r, n0, n1 as int);
                    }
                    fed = r;
                }
            }
        }
        Ghost(fed)
    }
}

// ---- lemmas ------------------------------------------------------------

proof fn lemma_dig(h1: int, x1: int, h2: int, x2: int, r: int)
    requires
        0 <= x1 < r,
        0 <= x2 < r,
    ensures
        h1 < h2 ==> dig(h1, x1, r) < dig(h2, x2, r),
        h1 == h2 && x1 < x2 ==> dig(h1, x1, r) < dig(h2, x2, r),
        h1 == h2 && x1 == x2 ==> dig(h1, x1, r) == dig(h2, x2, r),
{
    if h1 < h2 {
        assert(h1 * r + r <= h2 * r) by (nonlinear_arith)
            requires
                h1 < h2,
                0 < r,
        ;
    }
}

/// The rank orders ranked budgets as `peer_lt` does.
pub(crate) proof fn lemma_rank_peer(a: (int, Budget, B5), b: (int, Budget, B5), m: int)
    requires
        ranked(a, m),
        ranked(b, m),
        peer_le(a, b),
    ensures
        peer_rank(a, m) <= peer_rank(b, m),
        peer_lt(a, b) ==> peer_rank(a, m) < peer_rank(b, m),
{
    let (p, q) = (a.1, b.1);
    if a.0 == b.0 && a.1 == b.1 {
        lemma_rank(a.2, b.2);
    }
    let (a1, b1) = (dig(a.0, p.0, 6), dig(b.0, q.0, 6));
    lemma_dig(a.0, p.0, b.0, q.0, 6);
    let (a2, b2) = (dig(a1, p.1, m + 1), dig(b1, q.1, m + 1));
    lemma_dig(a1, p.1, b1, q.1, m + 1);
    let (a3, b3) = (dig(a2, p.2, 5), dig(b2, q.2, 5));
    lemma_dig(a2, p.2, b2, q.2, 5);
    let (a4, b4) = (dig(a3, p.3, 4), dig(b3, q.3, 4));
    lemma_dig(a3, p.3, b3, q.3, 4);
    let (a5, b5) = (dig(a4, p.4, 97), dig(b4, q.4, 97));
    lemma_dig(a4, p.4, b4, q.4, 97);
    lemma_dig(a5, enc(a.2), b5, enc(b.2), 24672);
}

/// A peer's budget is ranked under any bound on its moves.
proof fn lemma_ranked<A, C>(p: Peer, v: tunnel::Snapshot<A, C>, view: Set<Addr>, m: int)
    requires
        p.inv(),
        p.path is Some ==> 3 * p.path.unwrap().core.proofs().len() + 2 <= m,
        m >= 0,
    ensures
        ranked(peer_budget(p, v, view), m),
{
    lemma_budget_bounded(p.tunnel, v);
    if p.path is Some {
        p.path.unwrap().core.lemma_budget_bounds(view);
    }
}

/// Over any calm run of peer steps, the sending steps are paid for by the
/// rank of the first budget.
pub(crate) proof fn lemma_calm_run<A, C>(
    ps: Seq<Peer>,
    vs: Seq<tunnel::Snapshot<A, C>>,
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
        sending_steps(outs) + peer_rank(peer_budget(ps.last(), vs.last(), view), moves_bound(ps[0]))
            <= peer_rank(peer_budget(ps[0], vs[0], view), moves_bound(ps[0])),
        ps.last().path is Some ==> ps[0].path is Some && ps.last().path.unwrap().core.proofs().subset_of(
            ps[0].path.unwrap().core.proofs(),
        ),
    decreases outs.len(),
{
    let m = moves_bound(ps[0]);
    if outs.len() == 0 {
        return;
    }
    let n = outs.len() - 1;
    let (ps0, vs0, outs0) = (ps.drop_last(), vs.drop_last(), outs.drop_last());
    lemma_run_prefix(ps, vs, outs, view);
    lemma_calm_run(ps0, vs0, outs0, view);
    lemma_calm_one(ps[n], ps[n + 1], vs[n], vs[n + 1], outs[n], view, ps[0]);
}

proof fn lemma_run_prefix<A, C>(
    ps: Seq<Peer>,
    vs: Seq<tunnel::Snapshot<A, C>>,
    outs: Seq<Seq<Out>>,
    view: Set<Addr>,
)
    requires
        outs.len() > 0,
        ps.len() == outs.len() + 1,
        vs.len() == outs.len() + 1,
        forall|i: int| 0 <= i < ps.len() ==> (#[trigger] ps[i]).inv(),
        forall|i: int|
            0 <= i < outs.len() ==> #[trigger] peer_calm(ps[i], vs[i], view, ps[i + 1], outs[i])
                && peer_env(vs[i], outs[i], vs[i + 1]),
    ensures
        ({
            let (ps0, vs0, outs0) = (ps.drop_last(), vs.drop_last(), outs.drop_last());
            &&& forall|i: int| 0 <= i < ps0.len() ==> (#[trigger] ps0[i]).inv()
            &&& forall|i: int|
                0 <= i < outs0.len() ==> #[trigger] peer_calm(
                    ps0[i],
                    vs0[i],
                    view,
                    ps0[i + 1],
                    outs0[i],
                ) && peer_env(vs0[i], outs0[i], vs0[i + 1])
        }),
        peer_env(vs[outs.len() - 1], outs.last(), vs.last()),
{
    let (ps0, vs0, outs0) = (ps.drop_last(), vs.drop_last(), outs.drop_last());
    assert forall|i: int| 0 <= i < ps0.len() implies (#[trigger] ps0[i]).inv() by {
        assert(ps0[i] == ps[i]);
    }
    assert forall|i: int| 0 <= i < outs0.len() implies #[trigger] peer_calm(
        ps0[i],
        vs0[i],
        view,
        ps0[i + 1],
        outs0[i],
    ) && peer_env(vs0[i], outs0[i], vs0[i + 1]) by {
        assert(ps0[i] == ps[i] && ps0[i + 1] == ps[i + 1] && outs0[i] == outs[i]);
        assert(vs0[i] == vs[i] && vs0[i + 1] == vs[i + 1]);
        assert(peer_calm(ps[i], vs[i], view, ps[i + 1], outs[i]));
    }
    let n = outs.len() - 1;
    assert(peer_calm(ps[n], vs[n], view, ps[n + 1], outs[n]));
}

/// One calm step lowers the rank (by one if it sends), under the moves
/// bound of the run's first peer `p`, whose proofs bound both peers'.
proof fn lemma_calm_one<A, C>(
    p0: Peer,
    p1: Peer,
    v0: tunnel::Snapshot<A, C>,
    v1: tunnel::Snapshot<A, C>,
    out: Seq<Out>,
    view: Set<Addr>,
    p: Peer,
)
    requires
        p0.inv(),
        p1.inv(),
        peer_calm(p0, v0, view, p1, out),
        peer_env(v0, out, v1),
        p0.path is Some ==> p.path is Some && p0.path.unwrap().core.proofs().subset_of(
            p.path.unwrap().core.proofs(),
        ),
    ensures
        peer_rank(peer_budget(p1, v1, view), moves_bound(p)) + if sending(out) {
            1int
        } else {
            0
        } <= peer_rank(peer_budget(p0, v0, view), moves_bound(p)),
        p1.path is Some ==> p.path is Some && p1.path.unwrap().core.proofs().subset_of(
            p.path.unwrap().core.proofs(),
        ),
{
    let m = moves_bound(p);
    if p0.path is Some {
        vstd::set_lib::lemma_len_subset(p0.path.unwrap().core.proofs(), p.path.unwrap().core.proofs());
    }
    if p1.path is Some {
        vstd::set_lib::lemma_len_subset(p1.path.unwrap().core.proofs(), p.path.unwrap().core.proofs());
    }
    lemma_ranked(p0, v0, view, m);
    lemma_ranked(p1, v1, view, m);
    lemma_rank_peer(peer_budget(p1, v1, view), peer_budget(p0, v0, view), m);
}

proof fn lemma_wired_prefix<A, C, F: Fn(Addr) -> bool>(
    t: Tunnel,
    c: Option<Core<Instant>>,
    fed: Seq<Fed>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        wired(t, c, fed, v, now, s, view, allowed),
        fed.len() > 0,
    ensures
        wired(t, c, fed.drop_last(), v, now, s, view, allowed),
        fits(
            fed.last(),
            tunnel_after(t, fed.drop_last()),
            path_after(c, fed.drop_last()),
            v,
            now,
            s,
            view,
            allowed,
        ),
{
    let g = fed.drop_last();
    assert forall|i: int| 0 <= i < g.len() implies fits(
        #[trigger] g[i],
        tunnel_after(t, g.take(i)),
        path_after(c, g.take(i)),
        v,
        now,
        s,
        view,
        allowed,
    ) by {
        assert(g.take(i) =~= fed.take(i));
    }
}

proof fn lemma_replied_heard<F: Fn(Addr) -> bool>(fed: Seq<Fed>, allowed: F)
    ensures
        replied_all(fed, allowed).subset_of(heard_all(fed)),
    decreases fed.len(),
{
    if fed.len() > 0 {
        lemma_replied_heard(fed.drop_last(), allowed);
    }
}

/// Every output path effect of a wired trace is aimed.
pub(crate) proof fn lemma_outs_aimed<A, C, F: Fn(Addr) -> bool>(
    t: Tunnel,
    c: Option<Core<Instant>>,
    fed: Seq<Fed>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        wired(t, c, fed, v, now, s, view, allowed),
    ensures
        forall|i: int|
            0 <= i < outs(fed).len() ==> match #[trigger] outs(fed)[i] {
                Out::Path(e) => aimed(e, allowed),
                _ => true,
            },
    decreases fed.len(),
{
    if fed.len() > 0 {
        let g = fed.drop_last();
        lemma_wired_prefix(t, c, fed, v, now, s, view, allowed);
        lemma_outs_aimed(t, c, g, v, now, s, view, allowed);
        let (a, b) = (outs(g), emitted(fed.last()));
        assert forall|i: int| 0 <= i < outs(fed).len() implies match #[trigger] outs(fed)[i] {
            Out::Path(e) => aimed(e, allowed),
            _ => true,
        } by {
            if i >= a.len() {
                match fed.last() {
                    Fed::Start { effs, .. } => assert(aimed(effs[i - a.len()], allowed)),
                    Fed::Path { effs, .. } => assert(aimed(effs[i - a.len()], allowed)),
                    Fed::Tunnel { .. } => {},
                }
            }
        }
    }
}

/// A wired trace's path `learned` only from proofs, replies, and sources.
pub(crate) proof fn lemma_learned<A, C, F: Fn(Addr) -> bool>(
    t: Tunnel,
    c: Option<Core<Instant>>,
    fed: Seq<Fed>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        wired(t, c, fed, v, now, s, view, allowed),
    ensures
        learned(c, fed, path_after(c, fed), allowed),
    decreases fed.len(),
{
    if fed.len() > 0 {
        let g = fed.drop_last();
        lemma_wired_prefix(t, c, fed, v, now, s, view, allowed);
        lemma_learned(t, c, g, v, now, s, view, allowed);
        lemma_replied_heard(g, allowed);
    }
}

/// A path tick from `p0` (kernel step to `p1`, effects `es`, `n`
/// rehandshakes, then `n` tunnel `NoPath`s to `p2`) is `path_tick`.
proof fn lemma_tick(
    p0: Peer,
    p1: Peer,
    p2: Peer,
    es: Seq<Effect>,
    n: nat,
    k: int,
    o0: Seq<Out>,
    o2: Seq<Out>,
    view: Set<Addr>,
)
    requires
        p0.path is Some && p1.path is Some,
        p1.tunnel == p0.tunnel && p1.held == p0.held,
        p1.path.unwrap().core.inv(),
        kstep_tick(p0.path.unwrap().core, p1.path.unwrap().core, es, view),
        n == rehandshakes(wrap_p(es)),
        k == o0.len() + es.len(),
        o0.len() <= k <= o2.len(),
        o2.subrange(o0.len() as int, k) == wrap_p(es),
        p2.path is Some ==> p2.path == p1.path,
        p2.held ==> p1.held,
        n == 0 ==> p2 == p1 && o2.len() == k,
    ensures
        path_tick(p0, p2, o2.subrange(o0.len() as int, o2.len() as int), view),
{
    let (c0, c1) = (p0.path.unwrap().core, p1.path.unwrap().core);
    let (b0, b1) = (c0.budget(view), c1.budget(view));
    let out = o2.subrange(o0.len() as int, o2.len() as int);
    c1.lemma_budget_bounds(view);
    if n > 0 {
        let i = lemma_rehandshake_at(es);
    } else {
        lemma_tacts_p(es);
        if sending(out) {
            let i = choose|i: int|
                0 <= i < out.len() && match #[trigger] out[i] {
                    Out::Path(e) => is_send(e),
                    _ => false,
                };
        }
    }
}

/// A peer that did nothing stays calm.
proof fn lemma_still_calm<A, C>(p: Peer, v: tunnel::Snapshot<A, C>, view: Set<Addr>)
    ensures
        peer_calm(p, v, view, p, outs(Seq::<Fed>::empty())),
{
    let out = outs(Seq::<Fed>::empty());
    assert forall|v2: tunnel::Snapshot<A, C>| #[trigger] peer_env(v, out, v2) implies {
        &&& peer_le(peer_budget(p, v2, view), peer_budget(p, v, view))
        &&& sending(out) ==> peer_lt(peer_budget(p, v2, view), peer_budget(p, v, view))
    } by {
        calm_env_quiet(p.tunnel, v, v2);
        crate::tunnel::spec::lemma_count_empty(tacts(out), Kind::Send);
    }
}

/// A path tick is a calm peer step.
proof fn lemma_path_calm<A, C>(
    p0: Peer,
    p1: Peer,
    out: Seq<Out>,
    v: tunnel::Snapshot<A, C>,
    view: Set<Addr>,
)
    requires
        path_tick(p0, p1, out, view),
    ensures
        peer_calm(p0, v, view, p1, out),
{
    assert forall|v2: tunnel::Snapshot<A, C>| #[trigger] peer_env(v, out, v2) implies {
        &&& peer_le(peer_budget(p1, v2, view), peer_budget(p0, v, view))
        &&& sending(out) ==> peer_lt(peer_budget(p1, v2, view), peer_budget(p0, v, view))
    } by {
        if !lt(path_budget(p1, view), path_budget(p0, view)) {
            calm_env_quiet(p0.tunnel, v, v2);
        }
    }
}

/// A tunnel tick or built round that started no path step is a calm peer
/// step.
proof fn lemma_tunnel_calm<A, C>(
    p0: Peer,
    p1: Peer,
    acts: Seq<tunnel::Action>,
    v: tunnel::Snapshot<A, C>,
    view: Set<Addr>,
)
    requires
        p0.inv(),
        calm_tick(p0.tunnel, v, p1.tunnel, acts),
        p1.path == p0.path || p1.path is None,
        p1.held ==> p0.held,
    ensures
        peer_calm(p0, v, view, p1, wrap_t(acts)),
{
    let out = wrap_t(acts);
    lemma_tacts_t(acts);
    if p0.path is Some {
        p0.path.unwrap().core.lemma_budget_bounds(view);
    }
    assert(!path_sends(out)) by {
        if path_sends(out) {
            let i = choose|i: int|
                0 <= i < out.len() && match #[trigger] out[i] {
                    Out::Path(e) => is_send(e),
                    _ => false,
                };
        }
    }
    assert forall|v2: tunnel::Snapshot<A, C>| #[trigger] peer_env(v, out, v2) implies {
        &&& peer_le(peer_budget(p1, v2, view), peer_budget(p0, v, view))
        &&& sending(out) ==> peer_lt(peer_budget(p1, v2, view), peer_budget(p0, v, view))
    } by {
        if sending(out) && count(acts, Kind::Send) == 0 {
            let i = choose|i: int|
                0 <= i < out.len() && match #[trigger] out[i] {
                    Out::Path(e) => is_send(e),
                    _ => false,
                };
        }
    }
}

/// The calm part of `kstep` on a tick.
pub(crate) open spec fn kstep_tick(c0: Core<Instant>, c1: Core<Instant>, es: Seq<Effect>, view: Set<Addr>) -> bool {
    &&& calm(c0.budget(view), c1.budget(view), Seq::empty(), es)
    &&& c1.proofs().subset_of(c0.proofs())
}

/// A trace with a `Rehandshake` has one.
proof fn lemma_rehandshake_at(es: Seq<Effect>) -> (i: int)
    requires
        rehandshakes(wrap_p(es)) > 0,
    ensures
        0 <= i < es.len() && es[i] == Effect::Rehandshake,
    decreases es.len(),
{
    assert(wrap_p(es).drop_last() =~= wrap_p(es.drop_last()));
    if wrap_p(es).last() == Out::Path(Effect::Rehandshake) {
        (es.len() - 1) as int
    } else {
        let i = lemma_rehandshake_at(es.drop_last());
        i
    }
}

proof fn lemma_tacts_p(es: Seq<Effect>)
    ensures
        tacts(wrap_p(es)) == Seq::<tunnel::Action>::empty(),
    decreases es.len(),
{
    if es.len() > 0 {
        assert(wrap_p(es).drop_last() =~= wrap_p(es.drop_last()));
        lemma_tacts_p(es.drop_last());
    }
}

pub(crate) proof fn lemma_tacts_t(acts: Seq<tunnel::Action>)
    ensures
        tacts(wrap_t(acts)) == acts,
    decreases acts.len(),
{
    if acts.len() > 0 {
        assert(wrap_t(acts).drop_last() =~= wrap_t(acts.drop_last()));
        lemma_tacts_t(acts.drop_last());
    }
}

proof fn lemma_quiet_rehandshakes(effs: Seq<Effect>)
    requires
        quiet(effs, 0),
    ensures
        rehandshakes(wrap_p(effs)) == 0,
    decreases effs.len(),
{
    if effs.len() > 0 {
        let e = effs.drop_last();
        lemma_quiet_rehandshakes(e);
        assert(wrap_p(effs).drop_last() =~= wrap_p(e));
    }
}

/// A path step keeps a trace `shaped`.
proof fn lemma_shaped_extend(fed: Seq<Fed>, r: Seq<Fed>, e: tunnel::Event)
    requires
        shaped(fed, e),
        r.take(fed.len() as int) == fed,
        fed.len() <= r.len(),
        r.len() > fed.len() ==> path_ev(r[fed.len() as int]) is Some,
        forall|i: int| fed.len() < i < r.len() ==> tunnel_ev(#[trigger] r[i]) == Some(
            tunnel::Event::NoPath,
        ),
        tunnels(r) + rehandshakes(outs(fed)) == tunnels(fed) + rehandshakes(outs(r)),
    ensures
        shaped(r, e),
{
    assert forall|i: int|
        1 <= i < r.len() && (#[trigger] tunnel_ev(r[i])) is Some implies tunnel_ev(r[i]) == Some(
        tunnel::Event::NoPath,
    ) by {
        if i < fed.len() {
            assert(r[i] == r.take(fed.len() as int)[i]);
        }
    }
}

/// A path step on `ev` while the tunnel is `tc` keeps a trace `early` if
/// `ev` is no first-round event or the tunnel just became sendable.
proof fn lemma_early_extend<A, C>(
    fed: Seq<Fed>,
    r: Seq<Fed>,
    t0: Tunnel,
    v: tunnel::Snapshot<A, C>,
    n: u64,
    ev: Ev,
    tc: Tunnel,
)
    requires
        early(fed, t0, v, n),
        r.take(fed.len() as int) == fed,
        fed.len() <= r.len(),
        r.len() > fed.len() ==> path_ev(r[fed.len() as int]) == Some(ev) && seen_tunnel(
            r[fed.len() as int],
        ) == tc,
        forall|i: int| fed.len() < i < r.len() ==> tunnel_ev(#[trigger] r[i]) == Some(
            tunnel::Event::NoPath,
        ),
        ev == Ev::TrafficCheck || ev == Ev::NetworkChange ==> primary(t0, v, n) is None && primary(
            tc,
            v,
            n,
        ) is Some,
    ensures
        early(r, t0, v, n),
{
    assert forall|i: int|
        1 <= i < r.len() && (#[trigger] path_ev(r[i]) == Some(Ev::TrafficCheck) || path_ev(r[i])
            == Some(Ev::NetworkChange)) implies primary(t0, v, n) is None && primary(
        seen_tunnel(r[i]),
        v,
        n,
    ) is Some by {
        if i < fed.len() {
            assert(r[i] == r.take(fed.len() as int)[i]);
        }
    }
}

/// Extending a trace keeps `newsy`.
proof fn lemma_newsy_extend<H: Fn(u32) -> (Option<Addr>, Vec<Addr>, u16)>(
    p0: Peer,
    e: tunnel::Event,
    dead: bool,
    hs: H,
    fed: Seq<Fed>,
    r: Seq<Fed>,
)
    requires
        newsy(p0, e, dead, hs, fed),
        r.take(fed.len() as int) == fed,
        1 <= fed.len() <= r.len(),
    ensures
        newsy(p0, e, dead, hs, r),
{
    assert(r.take(1) =~= fed.take(1));
}

/// A tracked peer step stays tracked after one more sub-step `f` from `p0`
/// to `p1`.
proof fn lemma_track<A, C, F: Fn(Addr) -> bool>(
    p0: Peer,
    p1: Peer,
    t: Tunnel,
    c: Option<Core<Instant>>,
    out0: Seq<Out>,
    fed: Seq<Fed>,
    o1: Seq<Out>,
    o2: Seq<Out>,
    f: Fed,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p0, t, c, out0, fed, o1, v, now, s, view, allowed),
        fits(f, p0.tunnel, core_of(p0.path), v, now, s, view, allowed),
        p1.held ==> p1.path is Some,
        o2 == o1 + emitted(f),
        p1.tunnel == match f {
            Fed::Tunnel { t1, .. } => t1,
            _ => p0.tunnel,
        },
        core_of(p1.path) == match f {
            Fed::Tunnel { acts, .. } => if downs(acts) {
                None
            } else {
                core_of(p0.path)
            },
            Fed::Start { c: k, .. } => Some(k),
            Fed::Path { c1, .. } => Some(c1),
        },
    ensures
        tracks(p1, t, c, out0, fed.push(f), o2, v, now, s, view, allowed),
        tunnels(fed.push(f)) == tunnels(fed) + if f is Tunnel {
            1nat
        } else {
            0
        },
        rehandshakes(outs(fed.push(f))) == rehandshakes(outs(fed)) + rehandshakes(emitted(f)),
        tunnel_after(t, fed.push(f)) == p1.tunnel,
        path_after(c, fed.push(f)) == core_of(p1.path),
{
    reveal(tracks);
    lemma_push(t, c, fed, f, v, now, s, view, allowed);
    lemma_rehandshakes_cat(outs(fed), emitted(f));
    assert(out0 + outs(fed.push(f)) =~= o1 + emitted(f));
    if let Fed::Tunnel { ev, t0, t1, acts } = f {
        lemma_stepped_peer(t0, ev, v, now, t1, acts);
    }
}

proof fn lemma_tracks_start<A, C, F: Fn(Addr) -> bool>(
    p: Peer,
    o: Seq<Out>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        p.inv(),
    ensures
        tracks(p, p.tunnel, core_of(p.path), o, Seq::empty(), o, v, now, s, view, allowed),
{
    reveal(tracks);
}

proof fn lemma_tracks_held<A, C, F: Fn(Addr) -> bool>(
    p0: Peer,
    p1: Peer,
    t: Tunnel,
    c: Option<Core<Instant>>,
    out0: Seq<Out>,
    fed: Seq<Fed>,
    o: Seq<Out>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p0, t, c, out0, fed, o, v, now, s, view, allowed),
        p1.tunnel == p0.tunnel,
        p1.path == p0.path,
        p1.held ==> p1.path is Some,
    ensures
        tracks(p1, t, c, out0, fed, o, v, now, s, view, allowed),
{
    reveal(tracks);
}

/// `lemma_tracks_inv` without the trace's wiring (lighter on the prover).
proof fn lemma_tracks_light<A, C, F: Fn(Addr) -> bool>(
    p: Peer,
    t: Tunnel,
    c: Option<Core<Instant>>,
    out0: Seq<Out>,
    fed: Seq<Fed>,
    o: Seq<Out>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p, t, c, out0, fed, o, v, now, s, view, allowed),
    ensures
        p.inv(),
        o == out0 + outs(fed),
        p.tunnel == tunnel_after(t, fed),
        core_of(p.path) == path_after(c, fed),
{
    reveal(tracks);
}

pub(crate) proof fn lemma_tracks_inv<A, C, F: Fn(Addr) -> bool>(
    p: Peer,
    t: Tunnel,
    c: Option<Core<Instant>>,
    out0: Seq<Out>,
    fed: Seq<Fed>,
    o: Seq<Out>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        tracks(p, t, c, out0, fed, o, v, now, s, view, allowed),
    ensures
        p.inv(),
        o == out0 + outs(fed),
        p.tunnel == tunnel_after(t, fed),
        core_of(p.path) == path_after(c, fed),
        wired(t, c, fed, v, now, s, view, allowed),
{
    reveal(tracks);
}

/// Sub-step `f` is a reply from `a` that `allowed` approved and that carried
/// the token of the path's latest probe or challenge of `a`.
#[verifier::prophetic]
pub(crate) open spec fn replied_at<F: Fn(Addr) -> bool>(f: Fed, a: Addr, allowed: F) -> bool {
    match f {
        Fed::Path { ev: Ev::Reply { from: Some(b), token, .. }, c0, .. } => b == a && allowed.ensures(
            (a,),
            true,
        ) && c0.carries(a, token),
        _ => false,
    }
}

/// Every source in `replied_all` comes from a reply sub-step (`replied_at`).
pub(crate) proof fn lemma_replied_witness<F: Fn(Addr) -> bool>(fed: Seq<Fed>, allowed: F, a: Addr)
    requires
        replied_all(fed, allowed).contains(a),
    ensures
        exists|i: int| 0 <= i < fed.len() && #[trigger] replied_at(fed[i], a, allowed),
    decreases fed.len(),
{
    let g = fed.drop_last();
    if replied_all(g, allowed).contains(a) {
        lemma_replied_witness(g, allowed, a);
        let i = choose|i: int| 0 <= i < g.len() && #[trigger] replied_at(g[i], a, allowed);
        assert(fed[i] == g[i]);
    } else {
        assert(replied_at(fed[fed.len() - 1], a, allowed));
    }
}

/// Each path sub-step of a wired trace kept its kernel's guarantees: the
/// path roaming rules (`roamed`), side-lane isolation and sound promotion,
/// spaced answers, and past a challenge's deadline a move off the challenged
/// remote to a known path (allowed if direct) or none.
pub(crate) proof fn lemma_path_steps<A, C, F: Fn(Addr) -> bool>(
    t: Tunnel,
    c: Option<Core<Instant>>,
    fed: Seq<Fed>,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        wired(t, c, fed, v, now, s, view, allowed),
    ensures
        forall|i: int| 0 <= i < fed.len() ==> #[trigger] path_kept(fed[i], s, allowed),
{
    assert forall|i: int| 0 <= i < fed.len() implies #[trigger] path_kept(fed[i], s, allowed) by {
        if let Fed::Path { ev: Ev::Tick, c0, .. } = fed[i] {
            assert(c0.known() + heard(Ev::Tick) =~= c0.known());
        }
        assert(fits(
            fed[i],
            tunnel_after(t, fed.take(i)),
            path_after(c, fed.take(i)),
            v,
            now,
            s,
            view,
            allowed,
        ));
    }
}

/// The guarantees of path sub-step `f` that `lemma_path_steps` collects.
#[verifier::prophetic]
pub(crate) open spec fn path_kept<F: Fn(Addr) -> bool>(f: Fed, s: Facts, allowed: F) -> bool {
    match f {
        Fed::Path { ev, c0, c1, effs, expired, .. } => {
            &&& ev matches Ev::Rx { from, tag, first_ack } ==> roamed(c0, c1, from, tag, first_ack, allowed)
            &&& ev is Probe || ev is Reply ==> if c1.way() != c0.way() {
                promoted(c0, c1, s)
            } else {
                c1.lane() == c0.lane()
            }
            &&& ev is Probe ==> spaced(c0, Seq::empty(), effs, prober(ev), probe_size(ev))
            &&& c1.epoch_of() == c0.epoch_of() || newer(c1.epoch_of(), c0.epoch_of()) || (
            ev is Handshake && c0.way() == Way::None)
            &&& expired matches Some(r) ==> {
                &&& ev is Tick
                &&& at_of(c0.way()) == Some(r)
                &&& at_of(c1.way()) != Some(r)
                &&& lands(c1.way(), c0.proofs(), allowed)
                &&& full(c1, s)
            }
        },
        _ => true,
    }
}

/// With no direct address allowed, no direct reply source counts.
pub(crate) proof fn lemma_nothing_replied<F: Fn(Addr) -> bool>(fed: Seq<Fed>, allowed: F)
    requires
        forall|a: Addr, b: bool| !a.relayed() && allowed.ensures((a,), b) ==> !b,
    ensures
        forall|a: Addr| #[trigger] replied_all(fed, allowed).contains(a) ==> a.relayed(),
    decreases fed.len(),
{
    if fed.len() > 0 {
        lemma_nothing_replied(fed.drop_last(), allowed);
        assert forall|a: Addr| #[trigger] replied_all(fed, allowed).contains(a) implies a.relayed() by {
            if !replied_all(fed.drop_last(), allowed).contains(a) {
                assert(allowed.ensures((a,), true));
            }
        }
    }
}

/// Ranks of peers along a calm run are natural numbers.
pub(crate) proof fn lemma_rank_nonneg<A, C>(
    p: Peer,
    v: tunnel::Snapshot<A, C>,
    view: Set<Addr>,
    m: int,
    p0: Peer,
)
    requires
        p.inv(),
        m == moves_bound(p0),
        p.path is Some ==> p0.path is Some && p.path.unwrap().core.proofs().subset_of(
            p0.path.unwrap().core.proofs(),
        ),
    ensures
        peer_rank(peer_budget(p, v, view), m) >= 0,
{
    if p.path is Some {
        vstd::set_lib::lemma_len_subset(p.path.unwrap().core.proofs(), p0.path.unwrap().core.proofs());
    }
    lemma_ranked(p, v, view, m);
    let b = peer_budget(p, v, view);
    let q = b.1;
    let h1 = dig(b.0, q.0, 6);
    let h2 = dig(h1, q.1, m + 1);
    let h3 = dig(h2, q.2, 5);
    let h4 = dig(h3, q.3, 4);
    let h5 = dig(h4, q.4, 97);
    assert(h1 >= 0) by (nonlinear_arith)
        requires
            h1 == b.0 * 6 + q.0,
            b.0 >= 0,
            q.0 >= 0,
    ;
    assert(h2 >= 0) by (nonlinear_arith)
        requires
            h2 == h1 * (m + 1) + q.1,
            h1 >= 0,
            m >= 0,
            q.1 >= 0,
    ;
    assert(h3 >= 0) by (nonlinear_arith)
        requires
            h3 == h2 * 5 + q.2,
            h2 >= 0,
            q.2 >= 0,
    ;
    assert(h4 >= 0) by (nonlinear_arith)
        requires
            h4 == h3 * 4 + q.3,
            h3 >= 0,
            q.3 >= 0,
    ;
    assert(h5 >= 0) by (nonlinear_arith)
        requires
            h5 == h4 * 97 + q.4,
            h4 >= 0,
            q.4 >= 0,
    ;
    assert(peer_rank(b, m) >= 0) by (nonlinear_arith)
        requires
            peer_rank(b, m) == h5 * 24672 + enc(b.2),
            h5 >= 0,
            enc(b.2) >= 0,
    ;
}

proof fn lemma_push<A, C, F: Fn(Addr) -> bool>(
    t: Tunnel,
    c: Option<Core<Instant>>,
    fed: Seq<Fed>,
    f: Fed,
    v: tunnel::Snapshot<A, C>,
    now: Instant,
    s: Facts,
    view: Set<Addr>,
    allowed: F,
)
    requires
        wired(t, c, fed, v, now, s, view, allowed),
        fits(f, tunnel_after(t, fed), path_after(c, fed), v, now, s, view, allowed),
    ensures
        wired(t, c, fed.push(f), v, now, s, view, allowed),
        outs(fed.push(f)) == outs(fed) + emitted(f),
        tunnel_after(t, fed.push(f)) == match f {
            Fed::Tunnel { t1, .. } => t1,
            _ => tunnel_after(t, fed),
        },
        path_after(c, fed.push(f)) == match f {
            Fed::Tunnel { acts, .. } => if downs(acts) {
                None
            } else {
                path_after(c, fed)
            },
            Fed::Start { c: k, .. } => Some(k),
            Fed::Path { c1, .. } => Some(c1),
        },
        tunnels(fed.push(f)) == tunnels(fed) + if f is Tunnel {
            1nat
        } else {
            0
        },
{
    let g = fed.push(f);
    assert(g.drop_last() =~= fed);
    assert forall|i: int| 0 <= i < g.len() implies fits(
        #[trigger] g[i],
        tunnel_after(t, g.take(i)),
        path_after(c, g.take(i)),
        v,
        now,
        s,
        view,
        allowed,
    ) by {
        if i < fed.len() {
            assert(g.take(i) =~= fed.take(i));
        }
    }
}

proof fn lemma_dropped_push(fed: Seq<Fed>, g: Fed)
    ensures
        dropped(fed.push(g)) == (dropped(fed) || drops(g)),
{
    reveal(dropped);
    let r = fed.push(g);
    if dropped(fed) {
        let i = choose|i: int| 0 <= i < fed.len() && #[trigger] drops(fed[i]);
        assert(r[i] == fed[i]);
    }
    if drops(g) {
        assert(r[fed.len() as int] == g);
    }
    if dropped(r) {
        let i = choose|i: int| 0 <= i < r.len() && #[trigger] drops(r[i]);
    }
}

proof fn lemma_dropped_prefix(fed: Seq<Fed>, r: Seq<Fed>)
    requires
        fed.len() <= r.len(),
        r.take(fed.len() as int) == fed,
    ensures
        dropped(fed) ==> dropped(r),
{
    reveal(dropped);
    if dropped(fed) {
        let i = choose|i: int| 0 <= i < fed.len() && #[trigger] drops(fed[i]);
    }
}

proof fn lemma_dropped_at(fed: Seq<Fed>, i: int)
    requires
        0 <= i < fed.len(),
        !dropped(fed),
    ensures
        !drops(fed[i]),
{
    reveal(dropped);
}

/// The path stepped on `NetworkChange` at `i` and on `TrafficCheck` at `j`,
/// with only `NoPath`s between.
proof fn lemma_replays(fed: Seq<Fed>, i: int, j: int)
    requires
        1 <= i < j < fed.len(),
        path_ev(fed[i]) == Some(Ev::NetworkChange),
        path_ev(fed[j]) == Some(Ev::TrafficCheck),
        forall|k: int| i < k < j ==> #[trigger] tunnel_ev(fed[k]) == Some(tunnel::Event::NoPath),
    ensures
        replays(fed),
{
    reveal(replays);
}

proof fn lemma_rehandshakes_cat(a: Seq<Out>, b: Seq<Out>)
    ensures
        rehandshakes(a + b) == rehandshakes(a) + rehandshakes(b),
    decreases b.len(),
{
    if b.len() > 0 {
        lemma_rehandshakes_cat(a, b.drop_last());
        assert((a + b).drop_last() =~= a + b.drop_last());
    }
}

proof fn lemma_rehandshakes_t(acts: Seq<tunnel::Action>)
    ensures
        rehandshakes(wrap_t(acts)) == 0,
    decreases acts.len(),
{
    if acts.len() > 0 {
        lemma_rehandshakes_t(acts.drop_last());
        assert(wrap_t(acts).drop_last() =~= wrap_t(acts.drop_last()));
    }
}

} // verus!

// Path events store candidates inline to avoid allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    Tunnel(tunnel::Event),
    /// Ignored while the peer has no active session.
    Path(path::Event),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Action {
    Tunnel(tunnel::Action),
    Path(path::Action),
}

/// Everything a peer step reads from outside its machines.
#[derive(Debug, Clone)]
pub struct Snapshot<'a> {
    pub tunnel: tunnel::Snapshot,
    /// For the path machine; `None` only while the peer has no session.
    pub path: Option<path::Snapshot<'a>>,
    /// Whether the peer was declared dead (dead-peer timeout or no path left)
    /// with no answer received since.
    pub declared_dead: bool,
}

impl Peer {
    /// The session machine (changed only by [`Peer::handle`]).
    pub fn tunnel(&self) -> &Tunnel {
        &self.tunnel
    }

    /// The path machine, while the peer has a session (changed only by
    /// [`Peer::handle`]).
    pub fn path(&self) -> Option<&PeerPath> {
        self.path.as_ref()
    }

    /// Returns whether the tunnel has a sendable primary session.
    pub fn sends(&self, now: Instant, v: &Snapshot) -> bool {
        self.tunnel.primary(now, &v.tunnel).is_some()
    }

    /// Processes one event and runs any resulting hand-offs between the tunnel
    /// and path machines. Actions are emitted in causal order (hand-off actions
    /// follow the step that triggered them):
    ///
    /// - A tunnel event handing over a session the tunnel then holds creates
    ///   the path machine on the handshake's source address (if allowed, else
    ///   the relay) when there is none; removing the last session destroys it.
    /// - Every session produced by a handshake notifies the path machine of its
    ///   source address, peer candidates, and whether the peer was dead.
    /// - Transitioning from no sendable session to having one triggers a
    ///   `TrafficCheck` (starting the first probe round). For a responder
    ///   session this waits until the initiator's first packet confirms it,
    ///   since nothing may be sent on an unconfirmed session
    ///   ([`crate::node::session`]).
    /// - A `NetworkChange` arriving while no sendable session exists is held
    ///   and replayed right before that initial `TrafficCheck`.
    /// - Each `path::Action::Rehandshake` feeds `tunnel::Event::NoPath` back
    ///   into the tunnel machine, after the path step's actions.
    ///
    /// Delegates to the verified [`Peer::step`] after converting inputs and
    /// outputs. Drops events violating [`Tunnel::contract_ok`] or arriving with
    /// an active path but no path snapshot (panicking in debug builds).
    pub fn handle(
        &mut self,
        now: Instant,
        ev: Event,
        v: &Snapshot,
        rng: &mut impl Random,
        out: &mut Vec<Action>,
    ) {
        if self.path.is_some() && v.path.is_none() {
            debug_assert!(false, "a path without a path snapshot: {ev:?}");
            return;
        }
        if let Event::Tunnel(e) = &ev
            && !self.tunnel.contract_ok(e)
        {
            debug_assert!(false, "{e:?} breaks the tunnel's caller contract");
            return;
        }
        let blank = path::Snapshot::blank();
        let pv = v.path.as_ref().unwrap_or(&blank);
        let sight = Sight {
            facts: path::facts_of(pv, self.path.as_ref().map(|p| &p.core), now),
            view: path::view_of(pv),
        };
        let has = v.path.is_some();
        let allowed = |a: Addr| has && path::allows(pv, a);
        let hs = |s: u32| {
            let f = v.tunnel.facts(s);
            (
                Addr::of_remote(f.from),
                f.cands.iter().map(Addr::of).collect(),
                f.epoch,
            )
        };
        let ev = match ev {
            Event::Tunnel(e) => In::Tunnel(e),
            Event::Path(e) => In::Path(path::ev_of(e)),
        };
        let mut env = path::Adv {
            now,
            v: pv,
            rng,
            heur: Heur::default(),
        };
        let mut acts = Vec::new();
        self.step(
            now,
            ev,
            &v.tunnel,
            &sight,
            v.declared_dead,
            &allowed,
            &hs,
            &mut env,
            &mut acts,
        );
        out.extend(acts.into_iter().map(|a| match a {
            Out::Tunnel(a) => Action::Tunnel(a),
            Out::Path(e) => Action::Path(path::action_of(e)),
        }));
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use core::time::Duration;

    use super::*;
    use crate::path::{Addrs, Allow, Candidates, PROBE_TOKEN_LEN, PunchReason, Token};

    const FROM: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 4242);
    const OTHER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 4242);
    const RELAYS: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))];
    const RELAY: path::Remote = path::Remote::Relay(RELAYS[0]);

    /// Responder sessions 1 (from [`FROM`]) and 2 (through [`RELAY`]),
    /// created at `t0`.
    struct V {
        t0: Instant,
        rx: Cell<Option<Instant>>,
        /// Our data unanswered since.
        dead: Cell<Option<Instant>>,
    }

    impl V {
        fn snap(&self) -> Snapshot<'static> {
            let facts = |id| tunnel::Facts {
                id,
                initiator: false,
                created: self.t0,
                from: if id == 1 {
                    path::Remote::Direct(FROM)
                } else {
                    RELAY
                },
                epoch: 0,
                cands: Candidates::default(),
                last_rx: self.rx.get(),
                expires: None,
                spent: false,
                invalid: None,
            };
            Snapshot {
                tunnel: tunnel::Snapshot {
                    sessions: alloc::vec![facts(1), facts(2)],
                    dead_since: None,
                    keepalive_since: None,
                    last_tx: Some(self.t0),
                    last_peer_rx: self.rx.get(),
                },
                path: Some(path::Snapshot {
                    hub: false,
                    leads: false,
                    relays: &RELAYS,
                    candidates: Addrs::of([OTHER]),
                    dead_since: self.dead.get(),
                    last_peer_data: None,
                    big: 0,
                    last_tx: Some(self.t0),
                    last_rx: self.rx.get(),
                    local: &[],
                    allow: Allow::Any,
                }),
                declared_dead: false,
            }
        }
    }

    struct R;

    impl Random for R {
        fn token(&mut self) -> Token {
            [1; PROBE_TOKEN_LEN]
        }
        fn between(&mut self, lo: Duration, _: Duration) -> Duration {
            lo
        }
        fn jitter(&mut self, d: Duration, _: u16) -> Duration {
            d
        }
    }

    fn sends(out: &[Action]) -> (usize, bool) {
        let probes = out
            .iter()
            .filter(|a| matches!(a, Action::Path(path::Action::Probe { .. })))
            .count();
        let punch = out.contains(&Action::Path(path::Action::Punch(
            PunchReason::NetworkChange,
        )));
        (probes, punch)
    }

    #[test]
    fn a_responders_network_change_waits_for_the_first_packet() {
        let t0 = Instant::from_nanos(1 << 40);
        let v = V {
            t0,
            rx: Cell::new(None),
            dead: Cell::new(None),
        };
        let mut p = Peer::new(tunnel::Timing::new(Duration::from_millis(100), 10));
        let mut out = Vec::new();
        p.handle(
            t0,
            Event::Tunnel(tunnel::Event::Answered(1)),
            &v.snap(),
            &mut R,
            &mut out,
        );
        assert!(p.path.is_some() && p.tunnel.primary(t0, &v.snap().tunnel).is_none());
        out.clear();
        let t = t0 + Duration::from_millis(10);
        p.handle(
            t,
            Event::Path(path::Event::NetworkChange),
            &v.snap(),
            &mut R,
            &mut out,
        );
        assert_eq!(sends(&out), (0, false), "held: {out:?}");
        let t = t + Duration::from_millis(10);
        v.rx.set(Some(t));
        p.handle(
            t,
            Event::Tunnel(tunnel::Event::FirstRx(1)),
            &v.snap(),
            &mut R,
            &mut out,
        );
        // The round probes the candidate, the handshake's source, and the
        // relay (relays are paths too).
        assert_eq!(sends(&out), (3, true), "its round: {out:?}");
    }

    /// When a responder answers a direct handshake (session 1) and later a
    /// relayed handshake (session 2) before receiving data on either, the
    /// challenge's initial probe cannot be sent yet because neither session is
    /// confirmed (`node::session` returns `None`). Once the initiator confirms
    /// session 2, the challenge's next retry goes out.
    #[test]
    fn a_responders_challenge_before_the_first_packet() {
        let t0 = Instant::from_nanos(1 << 40);
        let v = V {
            t0,
            rx: Cell::new(None),
            dead: Cell::new(None),
        };
        let mut p = Peer::new(tunnel::Timing::new(Duration::from_millis(100), 10));
        let mut out = Vec::new();
        p.handle(
            t0,
            Event::Tunnel(tunnel::Event::Answered(1)),
            &v.snap(),
            &mut R,
            &mut out,
        );
        out.clear();
        // Past `UNCONFIRMED_TIMEOUT`, so session 2 displaces session 1 into
        // `previous` rather than replacing it as a retry.
        let t = t0 + tunnel::UNCONFIRMED_TIMEOUT + Duration::from_millis(10);
        p.handle(
            t,
            Event::Tunnel(tunnel::Event::Answered(2)),
            &v.snap(),
            &mut R,
            &mut out,
        );
        assert_eq!(sends(&out).0, 1, "the challenge's first try: {out:?}");
        let snap = v.snap();
        let primary = p.tunnel.primary(t, &snap.tunnel);
        let two = snap.tunnel.facts(2);
        let peer_has = two.initiator || two.last_rx.is_some();
        assert_eq!(crate::node::session(primary, 2, peer_has), None, "not sent");
        let t = t + Duration::from_millis(10);
        v.rx.set(Some(t));
        p.handle(
            t,
            Event::Tunnel(tunnel::Event::FirstRx(2)),
            &v.snap(),
            &mut R,
            &mut out,
        );
        assert_eq!(p.tunnel.primary(t, &v.snap().tunnel), Some(2), "confirmed");
        out.clear();
        let t = t + path::DEATH.1 / 3;
        p.handle(
            t,
            Event::Path(path::Event::Tick),
            &v.snap(),
            &mut R,
            &mut out,
        );
        assert!(
            out.iter()
                .any(|a| matches!(a, Action::Path(path::Action::Probe { to, .. }) if *to == path::Remote::Direct(FROM))),
            "its next try: {out:?}"
        );
    }

    /// A relayed path whose relay stops answering (with no other path proven)
    /// asks for a new handshake, and the tunnel hears it (`NoPath`): the peer
    /// is marked dead and a rekey starts.
    #[test]
    fn a_rehandshake_feeds_the_tunnel() {
        let t0 = Instant::from_nanos(1 << 40);
        let v = V {
            t0,
            rx: Cell::new(None),
            dead: Cell::new(None),
        };
        let mut p = Peer::new(tunnel::Timing::new(Duration::from_millis(100), 10));
        let mut out = Vec::new();
        p.handle(
            t0,
            Event::Tunnel(tunnel::Event::Answered(2)),
            &v.snap(),
            &mut R,
            &mut out,
        );
        assert_eq!(p.path.as_ref().map(PeerPath::remote), Some(RELAY));
        let t = t0 + Duration::from_millis(10);
        v.rx.set(Some(t));
        p.handle(
            t,
            Event::Tunnel(tunnel::Event::FirstRx(2)),
            &v.snap(),
            &mut R,
            &mut out,
        );
        assert_eq!(p.tunnel.primary(t, &v.snap().tunnel), Some(2));
        out.clear();
        v.dead.set(Some(t));
        let mut t = t;
        for _ in 0..1000 {
            if out.contains(&Action::Path(path::Action::Rehandshake)) {
                break;
            }
            t += Duration::from_millis(100);
            p.handle(
                t,
                Event::Path(path::Event::Tick),
                &v.snap(),
                &mut R,
                &mut out,
            );
        }
        assert!(
            out.iter()
                .any(|a| matches!(a, Action::Path(path::Action::Probe { to, .. }) if *to == RELAY)),
            "the relay was challenged: {out:?}"
        );
        let at = |a: &Action| out.iter().position(|b| b == a);
        let rehandshake = at(&Action::Path(path::Action::Rehandshake));
        let dead = at(&Action::Tunnel(tunnel::Action::Dead { disarm: false }));
        assert!(rehandshake.is_some() && dead > rehandshake, "{out:?}");
        assert!(
            out.contains(&Action::Tunnel(tunnel::Action::Rekeying {
                why: tunnel::Why::NoPath
            })),
            "{out:?}"
        );
    }
}
