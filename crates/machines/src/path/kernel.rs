//! Verified kernel ([`Core`]) of the path machine: every piece of path state
//! that safety or calmness depends on, and every transition that mutates it.
//!
//! Heuristics (`discovery`, `liveness`, `route`) remain plain Rust behind the
//! untrusted [`Advice`] trait. Verus treats their answers as arbitrary, so each
//! [`Core::step`] guarantees:
//!
//! - **Allowed sends (`ProbeDenied`, `Isolation`):** probes and replies target
//!   paths approved by `allowed`, and punch requests (which disclose local
//!   candidates) go out only if `allowed` approves a direct
//!   `Facts::may_punch`. When no direct address is allowed (below
//!   `Level::Direct`), no probe, reply, or punch reaches a direct address,
//!   no direct remote is adopted, and no direct address is proven: the
//!   tunnel stays on its relay paths.
//! - **Known remotes:** any new remote was proven, or sent us an
//!   authenticated packet (the event's, or one remembered as a source); a
//!   direct one is also allowed.
//! - **Proof soundness (`ReplyProvesSource`):** a path is proven only by a
//!   reply from that exact path carrying the token of our latest probe or
//!   challenge for it.
//! - **Promotion (`PromotionSound`):** a side-lane packet moves the remote
//!   only onto a path proven at the full size (`Facts::need`), and only
//!   when we lead (or have no path).
//! - **Decision-epoch roaming (`NoYank`, `Roam0RTT`, `LooseNatStops`):** an
//!   older epoch never moves us; a new source at our epoch (or a newer epoch) the
//!   policy allows is followed on its first packet, but not the second hop
//!   of a mutual follow; the epoch only advances, and only a deliberate move
//!   mints one.
//! - **Side-lane isolation:** probes and replies never touch the roaming
//!   state (sources, epoch, marks) but by a deliberate promotion.
//! - **Answer spacing:** a probe is answered only if the last answer
//!   to its path in its size class ([`small`] or not) is [`REPLY_GAP`] old
//!   on the advice clock.
//! - **Calm ticks:** `Core::budget` (ordered lexicographically) never grows on
//!   a tick, and shrinks whenever a tick emits any send.
//! - **Dead-remote expiry:** a tick starting past the running challenge's
//!   deadline (`Facts::late`) returns the challenged remote (`expired`) and
//!   moves off it to a path proven at full size, or none.
//!
//! All state referenced by these contracts is private to this module, so plain
//! Rust mutates it only through [`Core::step`] and [`Core::start`].

// Verus verifies index loops over `Vec`s, not iterators over slices, and no
// `if let` chains.
#![allow(clippy::needless_range_loop, clippy::ptr_arg, clippy::collapsible_if)]

use alloc::vec::Vec;

use vstd::prelude::*;

use super::addr::{Addr, same};
#[cfg(verus_keep_ghost)]
use super::gates::EPOCHS;
use super::gates::{RouteTag, Verdict, Way, epoch12, mint, roam_verdict, serial_gt};
#[cfg(verus_keep_ghost)]
pub(crate) use super::gates::{ahead, at_of, newer, way_of};
use super::keys::Class;
use super::paths::{PathTable, REPLY_GAP};
#[cfg(verus_keep_ghost)]
use super::paths::{info, minus, proven};
#[cfg(verus_keep_ghost)]
use super::probes::{MAX_PROBES, left, lemma_left_bounds};
use super::probes::{PROBE_TRIES, ProbeTable};
use super::table::Table;
use super::{PunchReason, Why};

verus! {

/// Maximum path table entries retained after a prune.
pub const MAX_PATHS: usize = 32;

/// The size of a challenge of a remote that has not answered since we moved
/// to it: an unconfirmed address may be a victim's, so its liveness
/// is checked with small probes only.
pub const UNCONFIRMED_PROBE: u16 = 64;

/// The size of a discovery probe (the first step of make-before-break; a
/// path proven only this big is probed again at full size before a move).
pub const PROBE_SMALL: u16 = UNCONFIRMED_PROBE;

/// Whether a probe of `size` is in the small answer-spacing class: answers
/// to one path are spaced per class, so a climb's full-size step two is
/// answered right after its small step one.
pub open spec fn small(size: u16) -> bool {
    size <= PROBE_SMALL
}

/// The largest session packet (its UDP payload) a relay path must carry: with
/// the relay hop's overhead, an IPv6 header and a UDP header it fits the IPv6
/// minimum MTU of 1,280 B (`clawbula-core` checks this against its relay
/// overhead), so a tunnel whose direct path carries more can still fail over
/// to a relay hop limited to that MTU.
pub const RELAY_FULL: u16 = 1183;

/// The size path `a` must be proven at to carry the tunnel's full size
/// `need`: `need` itself, capped at [`RELAY_FULL`] for a relay path.
pub open spec fn need_spec(need: u16, a: Addr) -> u16 {
    if a.relayed() && need > RELAY_FULL {
        RELAY_FULL
    } else {
        need
    }
}

/// Exact [`need_spec`].
pub fn need_for(need: u16, a: Addr) -> (r: u16)
    ensures
        r == need_spec(need, a),
{
    if a.is_relay() && need > RELAY_FULL {
        RELAY_FULL
    } else {
        need
    }
}

/// Bounded advances compose below the half range: the epoch stayed or got
/// newer.
pub proof fn lemma_ahead(e0: u16, e1: u16, e2: u16, j: int, k: int)
    requires
        e0 < EPOCHS,
        e1 < EPOCHS,
        e2 < EPOCHS,
        0 <= j,
        0 <= k,
        j + k < 2048,
        ahead(e1, e0, j),
        ahead(e2, e1, k),
    ensures
        ahead(e2, e0, j + k),
        e2 == e0 || newer(e2, e0),
{
}

/// State of a deferred network change waiting for tunnel traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Structural)]
pub enum Change {
    No,
    /// Deferred while the tunnel is idle.
    Kept,
    /// Tunnel saw traffic; apply on the next tick.
    Due,
}

/// The snapshot facts the kernel decides on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Structural)]
pub struct Facts {
    pub hub: bool,
    pub leads: bool,
    /// Outbound data is unanswered.
    pub dead: bool,
    /// The running challenge's deadline has passed (read on a tick, as it
    /// begins: the challenged remote then expires).
    pub late: bool,
    /// An address the policy allows, if any (none below `Level::Direct`): a
    /// punch request discloses our candidates, so it goes out only if
    /// `allowed` approves this one (a direct address), even with no address
    /// of the peer known.
    pub may_punch: Option<Addr>,
    /// The full size: a path is promoted or failed over to only once a reply
    /// of at least this many bytes proved it, and challenges are this big
    /// (both capped at [`RELAY_FULL`] for a relay path, [`need_spec`]).
    pub need: u16,
}

/// Active liveness challenge for the current remote.
/// Only the latest attempt's token is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Challenge<T> {
    pub started: T,
    pub deadline: T,
    /// Token of the most recent challenge probe attempt.
    pub token: u128,
    pub tries: u8,
    pub sent_at: T,
    /// Next retry time, or `deadline` after the final attempt.
    pub next_at: T,
    /// True if the most recent attempt was sent after a local network change.
    pub after_move: bool,
    /// The size of every attempt (the full size as the challenge began).
    pub size: u16,
}

/// What a suspicion poll found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspicion<T> {
    /// Nothing to watch.
    Idle,
    /// Unanswered data outlasted the window: challenge the remote.
    Due,
    /// Poll again at this time.
    At(T),
}

/// Metadata for an in-flight probe matched by a reply token (only the latest
/// attempt's token matches).
#[derive(Debug, Clone, Copy)]
pub struct Sent<T> {
    pub to: Addr,
    /// True if a reply to this probe resolves the active remote challenge
    /// (either the challenge's own probe or a post-challenge probe to the same
    /// remote sent by a network change).
    pub challenge: bool,
    pub at: T,
    pub after_move: bool,
    pub size: u16,
}

/// Everything a step does outside the kernel, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(inconsistent_fields)]
pub enum Effect {
    Probe { to: Addr, token: u128, size: u16 },
    /// An answer to a probe, sent at `at` on the advice clock.
    Reply { to: Addr, token: u128, size: u16, at: u64 },
    Punch(PunchReason),
    Rehandshake,
    Keepalive,
    Wake,
    Probing(Vec<Addr>),
    Moved { from: Way, to: Way, why: Why },
    Challenging(Addr),
    Ignored,
    WrongAddr { from: Addr, probed: Addr },
}

/// A path event (see `Event`), with verified addresses (`None`: no path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ev {
    Rx { from: Option<Addr>, tag: RouteTag, first_ack: bool },
    Probe { from: Option<Addr>, token: u128, size: u16 },
    Reply { from: Option<Addr>, token: u128, size: u16 },
    Handshake { from: Option<Addr>, message2: bool, cands: Vec<Addr>, dead: bool, epoch: u16 },
    PunchRequest { cands: Vec<Addr> },
    NetworkChange,
    OwnCandidates,
    IdleResume,
    TrafficCheck,
    Tick,
}

/// The heuristics the kernel asks. Nothing here is trusted: the proofs hold
/// for any answers, so these decide only how good the path is.
pub trait Advice<T> {
    fn now(&self) -> T;

    /// The clock in nanoseconds (rate limits and answer spacing).
    fn nanos(&self) -> u64;

    /// A fresh probe token.
    fn token(&mut self) -> u128;

    /// Whether `a` is on hold for flapping (not gone back to, nor kept as
    /// the fallback; follows never ask).
    fn held(&self, c: &Core<T>, a: Addr) -> bool;

    /// Whether `a` is public (behind the peer's NAT, it may need a punch).
    fn public(&self, a: Addr) -> bool;

    /// Whether `a` is in one of our local networks.
    fn on_link(&self, a: Addr) -> bool;

    /// Whether `to` ranks below `from`.
    fn below(&self, to: Way, from: Way) -> bool;

    /// The class of the remote to cache.
    fn class(&self, c: &Core<T>) -> Option<Class>;

    /// The best freshly proven failover path other than `except`.
    fn best(&self, c: &Core<T>, except: Way) -> Option<Addr>;

    /// The proven path to climb to, if any (rate limits included).
    fn climb(&mut self, c: &Core<T>) -> Option<Addr>;

    /// Whether to probe back a probe's source `s` (it outranks the remote).
    fn probe_back(&self, c: &Core<T>, s: Addr) -> bool;

    /// Whether a message 2 from `a` hints at a path worth probing.
    fn hint(&self, c: &Core<T>, a: Addr) -> bool;

    /// The candidates a promotion round probes.
    fn round_targets(&self, c: &Core<T>) -> Vec<Addr>;

    /// The paths a recovery or network change probes.
    fn recover_targets(&self, c: &Core<T>) -> Vec<Addr>;

    /// Whether a candidate the peer only named (in a punch request, not a
    /// source it sent from) may be probed: not loopback, link-local, or any
    /// other address a probe on the peer's word must never reach.
    fn usable(&self, a: Addr) -> bool;

    /// The size of a probe of `a` now (small to discover, full to promote).
    fn size(&self, c: &Core<T>, a: Addr) -> u16;

    /// Reflexive addresses to forget before a prune.
    fn trim(&self, c: &Core<T>) -> Vec<Addr>;

    /// Path entries a prune drops.
    fn prune(&self, c: &Core<T>) -> Vec<Addr>;

    /// When a probe sent now is retried.
    fn spacing_next(&self) -> T;

    /// When an address that failed `failures` times may be retried.
    fn backoff_at(&mut self, failures: u32) -> T;

    /// `(deadline, first retry)` of a challenge starting now.
    fn challenge_start(&self) -> (T, T);

    /// The retry after this one of challenge `ch`.
    fn challenge_next(&self, ch: &Challenge<T>) -> T;

    /// Whether, the remote silent about challenge `ch`, the peer was heard
    /// elsewhere at `live` late enough to go back there.
    fn revert_due(&self, ch: &Challenge<T>, live: T) -> bool;

    /// When to climb back after a failover.
    fn climb_back(&self) -> T;

    /// The next suspicion poll.
    fn poll_next(&mut self) -> T;

    /// The next traffic-triggered promotion check.
    fn check_next(&mut self) -> T;

    /// Whether unanswered data makes the remote suspect.
    fn suspicion(&mut self, c: &Core<T>) -> Suspicion<T>;

    fn round_due(&self, c: &Core<T>) -> bool;

    fn probe_due(&self, c: &Core<T>, a: Addr) -> bool;

    /// Whether a tick has work beyond the suspicion poll.
    fn work_due(&self, c: &Core<T>) -> bool;

    fn deadline(&self, ch: &Challenge<T>) -> bool;

    fn try_due(&self, ch: &Challenge<T>) -> bool;

    fn check_due(&self, c: &Core<T>) -> bool;

    /// Whether traffic passed recently.
    fn in_use(&self) -> bool;

    /// An upward move happened.
    fn took_move(&mut self);

    /// We left `a` on a liveness verdict (flap memory).
    fn strike(&mut self, a: Addr);

    /// Takes a punch request from the rate limit if there is room.
    fn punch_room(&mut self) -> bool;

    /// A genuine reply from `a` to a probe sent at `at` arrived.
    fn measured(&mut self, a: Addr, at: T);
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Route {
    remote: Way,
    /// Cached `Snapshot::leads` from the last event.
    leads: bool,
    /// Cached path class of `remote` (frozen while a deferred network change
    /// is pending, unless `remote` changes) to detect when an on-link remote
    /// loses its local subnet.
    class: Option<Class>,
    /// Our decision epoch `E` (see `gates`): carried in every packet, minted
    /// on our deliberate moves, adopted from the peer's newer ones.
    epoch: u16,
    /// The last retarget was our own decision (not a follow).
    mine: bool,
    /// The last retarget waits for its first acknowledgement.
    marked: bool,
    /// Retarget generation (wrapping): the data path's per-session move
    /// marks belong to one generation.
    moves: u32,
    /// The source of the newest roaming packet acted on (never set by a
    /// held one).
    heard: Option<Addr>,
    /// The remote we left, while the new one is unconfirmed.
    fallback: Option<Addr>,
    /// A reflection waits for the remote to answer our polls.
    polled: bool,
    /// The remote proved it reaches the peer since we moved to it.
    confirmed: bool,
    /// The advice clock (`Advice::nanos`) of the last keepalive a follow or
    /// a reflection sent (0: never): such keepalives are spaced by
    /// [`REPLY_GAP`], so a stream of alternating sources cannot multiply
    /// them (`Core::paced`).
    kept: u64,
    /// Most recent confirmed direct remote per address family, retained as
    /// candidates (`Core::confirm`: an unconfirmed follow is never kept).
    v4: Option<Addr>,
    v6: Option<Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Life<T> {
    /// Active challenge (present only when there is a remote).
    challenge: Option<Challenge<T>>,
    /// Start time of the last answered challenge of the remote.
    answered: Option<T>,
    /// Deferred remote challenge requested by an idle resume.
    resumed: bool,
    /// Next time to poll for unanswered data.
    suspicion_at: T,
    /// The source and time of the newest roaming packet seen (acted on or
    /// not): where the peer is audibly alive.
    live: Option<(Addr, T)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Disc<T> {
    paths: PathTable<T>,
    probes: ProbeTable<T>,
    round_at: Option<T>,
    /// Requests a probe round to be scheduled on the next tick.
    want_round: bool,
    /// Candidate set observed on the last round.
    seen: Table<()>,
    /// Candidates advertised in the peer's latest handshake or punch request.
    peer: Table<()>,
    /// True once a promotion round has sent a punch request for the current remote.
    punched: bool,
    next_check: T,
    /// Set on a local network change until the remote answers a post-change probe.
    moved: bool,
    /// Deferred local network change recorded while the tunnel was idle.
    change: Change,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
/// The path machine's state (see the module docs).
pub struct Core<T> {
    route: Route,
    life: Life<T>,
    disc: Disc<T>,
}

// ---- effects -----------------------------------------------------------
/// Effects that put packets on the wire.
pub open spec fn is_send(e: Effect) -> bool {
    e is Probe || e is Reply || e is Punch || e is Rehandshake || e is Keepalive
}

/// `allowed` approved some direct address in this step.
#[verifier::prophetic]
pub open spec fn opens<F: Fn(Addr) -> bool>(allowed: F) -> bool {
    exists|a: Addr| !a.relayed() && #[trigger] allowed.ensures((a,), true)
}

/// `allowed` approved the target of a probe or reply, and some direct
/// address before a punch request (which discloses our candidates).
#[verifier::prophetic]
pub open spec fn aimed<F: Fn(Addr) -> bool>(e: Effect, allowed: F) -> bool {
    match e {
        Effect::Probe { to, .. } => allowed.ensures((to,), true),
        Effect::Reply { to, .. } => allowed.ensures((to,), true),
        Effect::Punch(_) => opens(allowed),
        _ => true,
    }
}

/// `n` appends to `o`, and every appended probe or reply is aimed.
#[verifier::prophetic]
pub open spec fn out_ok<F: Fn(Addr) -> bool>(o: Seq<Effect>, n: Seq<Effect>, allowed: F) -> bool {
    &&& o.len() <= n.len()
    &&& forall|i: int| 0 <= i < o.len() ==> #[trigger] n[i] == o[i]
    &&& forall|i: int| o.len() <= i < n.len() ==> aimed(#[trigger] n[i], allowed)
}

/// Nothing from `from` on is a send.
pub open spec fn quiet(n: Seq<Effect>, from: int) -> bool {
    forall|i: int| from <= i < n.len() ==> !is_send(#[trigger] n[i])
}

/// Nothing from `from` on is a reply.
pub open spec fn no_reply(n: Seq<Effect>, from: int) -> bool {
    forall|i: int| from <= i < n.len() ==> !(#[trigger] n[i] is Reply)
}

pub proof fn lemma_out_trans<F: Fn(Addr) -> bool>(
    a: Seq<Effect>,
    b: Seq<Effect>,
    c: Seq<Effect>,
    allowed: F,
)
    requires
        out_ok(a, b, allowed),
        out_ok(b, c, allowed),
    ensures
        out_ok(a, c, allowed),
        quiet(b, a.len() as int) && quiet(c, b.len() as int) ==> quiet(c, a.len() as int),
        quiet(c, a.len() as int) ==> quiet(b, a.len() as int) && quiet(c, b.len() as int),
        no_reply(b, a.len() as int) && no_reply(c, b.len() as int) ==> no_reply(
            c,
            a.len() as int,
        ),
{
    if quiet(c, a.len() as int) {
        assert forall|i: int| a.len() <= i < b.len() implies !is_send(#[trigger] b[i]) by {
            assert(c[i] == b[i]);
        }
    }
    if no_reply(b, a.len() as int) && no_reply(c, b.len() as int) {
        assert forall|i: int| a.len() <= i < c.len() implies !(#[trigger] c[i] is Reply) by {
            if i < b.len() {
                assert(c[i] == b[i]);
            }
        }
    }
}

#[allow(unused_variables)]  // `allowed` is ghost: the postcondition's oracle.
fn emit<F: Fn(Addr) -> bool>(out: &mut Vec<Effect>, e: Effect, allowed: &F)
    requires
        aimed(e, *allowed),
    ensures
        final(out)@ == old(out)@.push(e),
        out_ok(old(out)@, final(out)@, *allowed),
        !is_send(e) ==> quiet(final(out)@, old(out)@.len() as int),
        !(e is Reply) ==> no_reply(final(out)@, old(out)@.len() as int),
{
    out.push(e);
}

// ---- the budget --------------------------------------------------------
/// A budget: `(deferred, moves, challenge, rounds, probes)`.
#[cfg(verus_keep_ghost)]
pub type Budget = (int, int, int, int, int);

/// `a` is below `b` lexicographically.
pub open spec fn lt(a: Budget, b: Budget) -> bool {
    a.0 < b.0 || (a.0 == b.0 && (a.1 < b.1 || (a.1 == b.1 && (a.2 < b.2 || (a.2 == b.2 && (a.3 < b.3
        || (a.3 == b.3 && a.4 < b.4)))))))
}

pub open spec fn le(a: Budget, b: Budget) -> bool {
    lt(a, b) || a == b
}

/// A calm change from `b0` to `b1` while `o0` became `o1`: the budget never
/// grows, and shrinks if anything was sent.
pub open spec fn calm(b0: Budget, b1: Budget, o0: Seq<Effect>, o1: Seq<Effect>) -> bool {
    le(b1, b0) && (quiet(o1, o0.len() as int) || lt(b1, b0))
}

pub proof fn lemma_calm_trans<F: Fn(Addr) -> bool>(
    b0: Budget,
    b1: Budget,
    b2: Budget,
    o0: Seq<Effect>,
    o1: Seq<Effect>,
    o2: Seq<Effect>,
    allowed: F,
)
    requires
        calm(b0, b1, o0, o1),
        calm(b1, b2, o1, o2),
        out_ok(o0, o1, allowed),
        out_ok(o1, o2, allowed),
    ensures
        calm(b0, b2, o0, o2),
{
    lemma_out_trans(o0, o1, o2, allowed);
}

proof fn lemma_len_pos(s: Set<Addr>, a: Addr)
    requires
        s.contains(a),
    ensures
        s.len() >= 1,
{
    vstd::set::lemma_set_remove_len(s, a);
}

pub open spec fn opt(a: Option<Addr>) -> Set<Addr> {
    match a {
        Some(a) => set![a],
        None => Set::empty(),
    }
}

/// The kind of a path matches its address: relay paths are relay tier.
pub open spec fn way_ok(w: Way) -> bool {
    match w {
        Way::Relay(a) => a.relayed(),
        Way::Direct(a) => !a.relayed(),
        Way::None => true,
    }
}

/// What a remote counts in the moves budget: a direct one 2, a relay 1.
pub open spec fn weight(w: Way) -> int {
    match w {
        Way::Direct(_) => 2,
        Way::Relay(_) => 1,
        Way::None => 0,
    }
}

pub open spec fn first<T>(p: Option<(Addr, T)>) -> Option<Addr> {
    match p {
        Some((a, _)) => Some(a),
        None => None,
    }
}

impl<T: Copy> Core<T> {
    /// Structural invariants that hold after every step.
    pub closed spec fn inv(&self) -> bool {
        &&& self.disc.paths.wf()
        &&& self.disc.probes.wf()
        &&& self.disc.seen.wf()
        &&& self.disc.peer.wf()
        &&& way_ok(self.route.remote)
        &&& self.route.epoch < EPOCHS
        &&& match self.life.challenge {
            Some(ch) => self.route.remote != Way::None && 1 <= ch.tries <= PROBE_TRIES,
            None => true,
        }
    }

    pub closed spec fn way(&self) -> Way {
        self.route.remote
    }

    /// The remote and its liveness challenge, if one is running.
    pub closed spec fn expiry(&self) -> Option<(Addr, Challenge<T>)> {
        match at_of(self.route.remote) {
            Some(r) => match self.life.challenge {
                Some(ch) => Some((r, ch)),
                None => None,
            },
            None => None,
        }
    }

    pub closed spec fn proofs(&self) -> Set<Addr> {
        proven(self.disc.paths.m())
    }

    /// The size path `a` was proven at.
    pub closed spec fn size_of(&self, a: Addr) -> u16 {
        info(self.disc.paths.m(), a).size
    }

    /// When we last answered a `small` (else big) probe from `a` (0: never).
    pub closed spec fn replied_of(&self, a: Addr, small: bool) -> u64 {
        let p = info(self.disc.paths.m(), a);
        if small {
            p.replied_small
        } else {
            p.replied_big
        }
    }

    pub closed spec fn epoch_of(&self) -> u16 {
        self.route.epoch
    }

    pub closed spec fn mine_of(&self) -> bool {
        self.route.mine
    }

    pub closed spec fn marked_of(&self) -> bool {
        self.route.marked
    }

    pub closed spec fn heard_of(&self) -> Option<Addr> {
        self.route.heard
    }

    pub closed spec fn live_of(&self) -> Option<Addr> {
        first(self.life.live)
    }

    /// The paths remembered as sources: the remote, the last source acted
    /// on, the fallback, and the live source.
    pub closed spec fn sources(&self) -> Set<Addr> {
        opt(at_of(self.route.remote)) + opt(self.route.heard) + opt(self.route.fallback) + opt(
            first(self.life.live),
        )
    }

    /// What the path knows: proofs and sources.
    pub open spec fn known(&self) -> Set<Addr> {
        self.proofs() + self.sources()
    }

    /// The latest attempt of a probe or the challenge of `a` carried `token`.
    pub closed spec fn carries(&self, a: Addr, token: u128) -> bool {
        self.disc.probes.carries(a, token) || match self.life.challenge {
            Some(c) => c.token == token && at_of(self.route.remote) == Some(a),
            None => false,
        }
    }

    /// Deferred work: a pending network change counts 2; a resume and a
    /// live source 1 each.
    pub closed spec fn deferred(&self) -> int {
        (if self.disc.change != Change::No {
            2int
        } else {
            0
        }) + (if self.life.resumed {
            1int
        } else {
            0
        }) + if self.life.live is Some {
            1int
        } else {
            0
        }
    }

    /// Proofs other than the remote's.
    pub closed spec fn rest(&self) -> Set<Addr> {
        match at_of(self.route.remote) {
            Some(r) => self.proofs().remove(r),
            None => self.proofs(),
        }
    }

    /// Moves left: only replies add proofs and moving discards the others, so
    /// each other proof counts 3, a direct remote 2, and a relay one 1.
    pub closed spec fn moves(&self) -> int {
        3 * self.rest().len() + weight(self.route.remote)
    }

    /// Challenge attempts left (all of them, plus one, while a remote is
    /// unchallenged).
    pub closed spec fn chal(&self) -> int {
        match self.route.remote {
            Way::None => 0,
            _ => match self.life.challenge {
                Some(ch) => PROBE_TRIES + 1 - ch.tries,
                None => PROBE_TRIES + 1,
            },
        }
    }

    /// Known candidates: `view`'s, the peer's, and remembered remotes.
    pub closed spec fn cands(&self, view: Set<Addr>) -> Set<Addr> {
        view + self.disc.peer.keyset() + opt(self.route.v4) + opt(self.route.v6)
    }

    /// Pending rounds: wanted, scheduled, and candidates unseen.
    pub closed spec fn rounds(&self, view: Set<Addr>) -> int {
        (if self.disc.want_round {
            1int
        } else {
            0
        }) + (if self.disc.round_at is Some {
            1int
        } else {
            0
        }) + if self.disc.seen.keyset() != self.cands(view) {
            1int
        } else {
            0
        }
    }

    /// The calm budget, most significant first.
    pub closed spec fn budget(&self, view: Set<Addr>) -> Budget {
        (self.deferred(), self.moves(), self.chal(), self.rounds(view), left(self.disc.probes.s()))
    }

    /// The roaming state side-lane packets must not touch.
    pub closed spec fn lane(&self) -> (Option<Addr>, Option<Addr>, bool, u16) {
        (self.route.heard, first(self.life.live), self.route.marked, self.route.epoch)
    }

    /// Nothing the budget or the theorems read changed, but the probes and
    /// the path entries' failures, backoffs, reflexive times, and answers.
    pub closed spec fn frame(&self, o: &Self) -> bool {
        &&& self.route.remote == o.route.remote
        &&& self.route.v4 == o.route.v4
        &&& self.route.v6 == o.route.v6
        &&& self.route.epoch == o.route.epoch
        &&& self.route.mine == o.route.mine
        &&& self.route.marked == o.route.marked
        &&& self.route.heard == o.route.heard
        &&& self.route.fallback == o.route.fallback
        &&& self.life.live == o.life.live
        &&& self.life.challenge == o.life.challenge
        &&& self.life.resumed == o.life.resumed
        &&& self.proofs() == o.proofs()
        &&& self.disc.round_at == o.disc.round_at
        &&& self.disc.want_round == o.disc.want_round
        &&& self.disc.seen == o.disc.seen
        &&& self.disc.peer == o.disc.peer
        &&& self.disc.change == o.disc.change
    }

    proof fn lemma_frame(&self, o: &Self, view: Set<Addr>)
        requires
            self.frame(o),
        ensures
            up(self.budget(view)) == up(o.budget(view)),
            self.sources() == o.sources(),
            self.known() == o.known(),
            self.lane() == o.lane(),
    {
    }
}

impl<T: Copy> Core<T> {
    /// The calm budget is bounded by constants but for the moves, which the
    /// proofs bound.
    /// A path's remote is of its kind (a direct remote is no relay).
    pub proof fn lemma_way_ok(&self)
        requires
            self.inv(),
        ensures
            way_ok(self.way()),
    {
    }

    pub proof fn lemma_budget_bounds(&self, view: Set<Addr>)
        requires
            self.inv(),
        ensures
            0 <= self.budget(view).0 <= 5,
            0 <= self.budget(view).1 <= 3 * self.proofs().len() + 2,
            0 <= self.budget(view).2 <= PROBE_TRIES + 1,
            0 <= self.budget(view).3 <= 3,
            0 <= self.budget(view).4 <= MAX_PROBES * PROBE_TRIES,
    {
        vstd::set_lib::lemma_len_subset(self.rest(), self.proofs());
        lemma_left_bounds(self.disc.probes.s());
    }
}

pub open spec fn up(b: Budget) -> (int, int, int, int) {
    (b.0, b.1, b.2, b.3)
}

pub open spec fn ult(a: Budget, b: Budget) -> bool {
    a.0 < b.0 || (a.0 == b.0 && (a.1 < b.1 || (a.1 == b.1 && (a.2 < b.2 || (a.2 == b.2 && a.3
        < b.3)))))
}

/// A step that either shrinks the budget above the probes or changes
/// nothing in it and sends nothing.
pub open spec fn step_calm(b0: Budget, b1: Budget, o0: Seq<Effect>, o1: Seq<Effect>) -> bool {
    ult(b1, b0) || (b1 == b0 && quiet(o1, o0.len() as int))
}

/// Where the remote may land: a known path, allowed if direct.
#[verifier::prophetic]
pub open spec fn lands<F: Fn(Addr) -> bool>(w: Way, known: Set<Addr>, allowed: F) -> bool {
    match w {
        Way::Direct(a) => allowed.ensures((a,), true) && known.contains(a),
        Way::Relay(a) => known.contains(a),
        Way::None => true,
    }
}

/// `c1` knows no more than `c0`, and a remote it moved to was known to `c0`
/// (and is allowed if direct).
#[verifier::prophetic]
pub open spec fn shrinks<T: Copy, F: Fn(Addr) -> bool>(c0: Core<T>, c1: Core<T>, allowed: F) -> bool {
    &&& c1.proofs().subset_of(c0.proofs())
    &&& c1.known().subset_of(c0.known())
    &&& c1.way() != c0.way() ==> lands(c1.way(), c0.known(), allowed)
}

/// A sub-step that keeps or forgets proofs, remembers only known paths, and
/// moves only to a path in `s` (known) shrinks.
pub proof fn lemma_shrinks<T: Copy, F: Fn(Addr) -> bool>(
    c0: Core<T>,
    c1: Core<T>,
    s: Set<Addr>,
    allowed: F,
)
    requires
        c1.proofs().subset_of(c0.proofs()),
        c1.sources().subset_of(c0.sources() + c0.proofs()),
        s.subset_of(c0.known()),
        c1.way() != c0.way() ==> lands(c1.way(), s, allowed),
    ensures
        shrinks(c0, c1, allowed),
{
}

pub proof fn lemma_shrinks_trans<T: Copy, F: Fn(Addr) -> bool>(
    c0: Core<T>,
    c1: Core<T>,
    c2: Core<T>,
    allowed: F,
)
    requires
        shrinks(c0, c1, allowed),
        shrinks(c1, c2, allowed),
    ensures
        shrinks(c0, c2, allowed),
{
}

/// Leaving a remote forgets its proof (a move discards every proof but the
/// new remote's), so no later move of the same step returns to it by proof.
pub open spec fn forgets<T: Copy>(c0: Core<T>, c1: Core<T>) -> bool {
    at_of(c0.way()) is Some && c1.way() != c0.way() ==> !c1.proofs().contains(
        at_of(c0.way()).unwrap(),
    )
}

/// The challenged remote of `c` if the facts say its challenge's deadline
/// passed.
pub open spec fn expires<T: Copy>(c: Core<T>, v: Facts) -> Option<Addr> {
    match c.expiry() {
        Some((r, _)) => if v.late {
            Some(r)
        } else {
            None
        },
        None => None,
    }
}

/// The remote of `c`, if any, was proven at the full size `v.need` (capped
/// for a relay path, [`need_spec`]).
pub open spec fn full<T: Copy>(c: Core<T>, v: Facts) -> bool {
    at_of(c.way()) is Some ==> c.size_of(at_of(c.way()).unwrap()) >= need_spec(
        v.need,
        at_of(c.way()).unwrap(),
    )
}

/// The policy may refuse path `a` (`allowed(a)` may return false); if not,
/// asking it admits `a`.
#[verifier::prophetic]
pub open spec fn refuses<F: Fn(Addr) -> bool>(allowed: F, a: Addr) -> bool {
    allowed.ensures((a,), false)
}

/// The policy denies path `a` (`allowed(a)` cannot return true).
#[verifier::prophetic]
pub open spec fn denies<F: Fn(Addr) -> bool>(allowed: F, a: Addr) -> bool {
    !allowed.ensures((a,), true)
}

/// A side-lane move is a sound promotion: onto a path proven at the full
/// size, while we lead (or had no path).
pub open spec fn promoted<T: Copy>(c0: Core<T>, c1: Core<T>, v: Facts) -> bool {
    &&& at_of(c1.way()) is Some
    &&& c1.proofs().contains(at_of(c1.way()).unwrap())
    &&& full(c1, v)
    &&& v.leads || c0.way() == Way::None
    &&& newer(c1.epoch_of(), c0.epoch_of())
    &&& c1.mine_of()
}

// ---- steps -------------------------------------------------------------
impl<T: Copy> Core<T> {
    pub fn new(now: T) -> (r: Self)
        ensures
            r.inv(),
            r.way() == Way::None,
            r.proofs() == Set::<Addr>::empty(),
            r.epoch_of() == 0,
            r.sources() == Set::<Addr>::empty(),
    {
        let c = Core {
            route: Route {
                remote: Way::None,
                leads: false,
                class: None,
                epoch: 0,
                mine: false,
                marked: false,
                moves: 0,
                heard: None,
                fallback: None,
                polled: false,
                confirmed: true,
                kept: 0,
                v4: None,
                v6: None,
            },
            life: Life { challenge: None, answered: None, resumed: false, suspicion_at: now, live: None },
            disc: Disc {
                paths: PathTable::new(),
                probes: ProbeTable::new(),
                round_at: None,
                want_round: false,
                seen: Table::new(),
                peer: Table::new(),
                punched: false,
                next_check: now,
                moved: false,
                change: Change::No,
            },
        };
        proof {
            assert(c.sources() =~= Set::<Addr>::empty());
        }
        c
    }

    /// Whether a candidate probe or the remote challenge is in flight for `a`.
    fn probing(&self, a: Addr) -> (r: bool)
        requires
            self.inv(),
        ensures
            self.disc.probes.m().contains_key(a) ==> r,
    {
        self.disc.probes.probing(&a) || (self.life.challenge.is_some() && self.route.remote.at()
            == Some(a))
    }

    /// Resets the path entries for a move to `keep`: every proof but
    /// `keep`'s is forgotten, and failures recorded while we had no path
    /// (`pathless`) are cleared.
    fn reset_paths(&mut self, pathless: bool, keep: Option<Addr>)
        requires
            old(self).disc.paths.wf(),
        ensures
            final(self).disc.paths.wf(),
            final(self).route == old(self).route,
            final(self).life == old(self).life,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.want_round == old(self).disc.want_round,
            final(self).disc.round_at == old(self).disc.round_at,
            final(self).disc.seen == old(self).disc.seen,
            final(self).disc.peer == old(self).disc.peer,
            final(self).disc.change == old(self).disc.change,
            final(self).disc.moved == old(self).disc.moved,
            !final(self).disc.punched,
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) <==> old(self).proofs().contains(a) && keep
                    == Some(a),
            keep is Some ==> info(final(self).disc.paths.m(), keep.unwrap()).size == info(
                old(self).disc.paths.m(),
                keep.unwrap(),
            ).size,
    {
        if pathless {
            self.disc.paths.clear_failures(None);
        }
        self.disc.paths.forget_proofs(keep);
        self.disc.punched = false;
    }

    /// Switches the remote to `to`, keeping the roaming state but a
    /// reflection's poll and (to no path) the fallback (see
    /// [`Self::retarget`]).
    fn set_remote<F: Fn(Addr) -> bool>(
        &mut self,
        now: T,
        to: Way,
        why: Why,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            to != old(self).route.remote,
            way_ok(to),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            quiet(final(out)@, old(out)@.len() as int),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).route.remote == to,
            final(self).route.epoch == old(self).route.epoch,
            final(self).route.mine == old(self).route.mine,
            final(self).route.marked == old(self).route.marked,
            final(self).route.heard == old(self).route.heard,
            to != Way::None ==> final(self).route.fallback == old(self).route.fallback,
            to == Way::None ==> final(self).route.fallback is None,
            final(self).route.kept == old(self).route.kept,
            final(self).life.live == old(self).life.live,
            final(self).life.challenge is None,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.want_round == old(self).disc.want_round,
            final(self).disc.round_at == old(self).disc.round_at,
            final(self).disc.seen == old(self).disc.seen,
            final(self).disc.peer == old(self).disc.peer,
            final(self).disc.change == old(self).disc.change,
            final(self).disc.moved == old(self).disc.moved,
            final(self).route.v4 == old(self).route.v4,
            final(self).route.v6 == old(self).route.v6,
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) <==> old(self).proofs().contains(a) && at_of(to)
                    == Some(a),
            at_of(to) is Some ==> info(final(self).disc.paths.m(), at_of(to).unwrap()).size == info(
                old(self).disc.paths.m(),
                at_of(to).unwrap(),
            ).size,
            final(self).moves() == weight(to),
            final(self).deferred() <= old(self).deferred(),
    {
        let from = self.route.remote;
        // Failures recorded while we had no path do not reflect current reachability.
        self.reset_paths(from == Way::None, to.at());
        let ghost mid = *self;
        self.route.remote = to;
        self.life.suspicion_at = now;
        self.life.challenge = None;
        self.life.answered = None;
        self.route.polled = false;
        if to == Way::None {
            // Nothing to fall back from.
            self.route.fallback = None;
        }
        let ghost o0 = (*out)@;
        emit(out, Effect::Moved { from, to, why }, allowed);
        let ghost o1 = (*out)@;
        emit(out, Effect::Wake, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
            assert(self.disc.paths == mid.disc.paths);
            assert(self.proofs() == mid.proofs());
            assert(self.rest() =~= Set::empty());
        }
    }

    /// The remote reaches the peer (it answered, acknowledged a packet sent
    /// since the move, was adopted from a handshake, or was moved to as a
    /// proven path): there is nothing to fall back to, and a direct remote
    /// is remembered for its address family. Only a confirmed remote is
    /// remembered, so a raced copy followed for one packet never is.
    fn confirm(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).route == (Route {
                confirmed: true,
                fallback: None,
                v4: final(self).route.v4,
                v6: final(self).route.v6,
                ..old(self).route
            }),
            final(self).life == old(self).life,
            final(self).disc == old(self).disc,
    {
        self.route.confirmed = true;
        self.route.fallback = None;
        self.remember();
    }

    /// Remembers a direct remote for its address family (a confirmed one:
    /// [`Self::confirm`]).
    fn remember(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).route == (Route {
                v4: final(self).route.v4,
                v6: final(self).route.v6,
                ..old(self).route
            }),
            final(self).life == old(self).life,
            final(self).disc == old(self).disc,
    {
        if let Way::Direct(r) = self.route.remote {
            if is_v6(r) {
                self.route.v6 = Some(r);
            } else {
                self.route.v4 = Some(r);
            }
        }
    }

    /// Retargets to `to` (a path): keeps the left remote as the fallback
    /// while `to` is unconfirmed, and marks the move (`mine` if our own
    /// decision) for the data path's first acknowledgement.
    fn retarget<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        to: Way,
        why: Why,
        mine: bool,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            to != old(self).route.remote,
            to != Way::None,
            way_ok(to),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            quiet(final(out)@, old(out)@.len() as int),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).route.remote == to,
            final(self).route.epoch == old(self).route.epoch,
            final(self).route.mine == mine,
            final(self).route.marked,
            final(self).route.heard == old(self).route.heard,
            final(self).route.fallback is Some ==> final(self).route.fallback == old(self).route.fallback || final(self).route.fallback == at_of(old(self).route.remote),
            final(self).life.live == old(self).life.live,
            final(self).life.challenge is None,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.want_round == old(self).disc.want_round,
            final(self).disc.round_at == old(self).disc.round_at,
            final(self).disc.change == old(self).disc.change,
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) <==> old(self).proofs().contains(a) && at_of(to)
                    == Some(a),
            at_of(to) is Some ==> info(final(self).disc.paths.m(), at_of(to).unwrap()).size == info(
                old(self).disc.paths.m(),
                at_of(to).unwrap(),
            ).size,
            final(self).moves() == weight(to),
            final(self).deferred() <= old(self).deferred(),
            final(self).sources().subset_of(old(self).sources() + opt(at_of(to))),
    {
        let now = adv.now();
        let from = self.route.remote.at();
        let keep = match (self.route.fallback, from) {
            (None, Some(f)) => if allowed(f) && !adv.held(&*self, f) {
                Some(f)
            } else {
                None
            },
            (kept, _) => kept,
        };
        self.set_remote(now, to, why, out, allowed);
        let confirmed = match to {
            Way::Direct(a) => self.disc.paths.is_proven(&a),
            _ => true,
        };
        let back = to.at();
        self.route.fallback = if confirmed || keep == back {
            None
        } else {
            keep
        };
        self.route.mine = mine;
        self.route.marked = true;
        self.route.moves = self.route.moves.wrapping_add(1);
        self.route.confirmed = confirmed;
        if confirmed {
            // A move to a proven path is confirmed (`Self::confirm`).
            self.remember();
        }
    }

    /// Moves to `to` on a local decision: mints a fresh epoch and sends a
    /// keepalive on the new path so the peer follows it (to no path: asks
    /// for a rehandshake instead).
    fn move_to<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        to: Way,
        why: Why,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            to != old(self).route.remote,
            way_ok(to),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).route.remote == to,
            to != Way::None ==> newer(final(self).route.epoch, old(self).route.epoch)
                && final(self).route.mine,
            ahead(final(self).route.epoch, old(self).route.epoch, 2),
            to == Way::None ==> final(self).route.epoch == old(self).route.epoch,
            final(self).route.heard == old(self).route.heard,
            final(self).life.live == old(self).life.live,
            final(self).life.challenge is None,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.want_round == old(self).disc.want_round,
            final(self).disc.round_at == old(self).disc.round_at,
            final(self).disc.change == old(self).disc.change,
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) <==> old(self).proofs().contains(a) && at_of(to)
                    == Some(a),
            at_of(to) is Some ==> info(final(self).disc.paths.m(), at_of(to).unwrap()).size == info(
                old(self).disc.paths.m(),
                at_of(to).unwrap(),
            ).size,
            final(self).moves() == weight(to),
            final(self).deferred() <= old(self).deferred(),
            final(self).sources().subset_of(old(self).sources() + opt(at_of(to))),
    {
        let ghost o0 = (*out)@;
        if to == Way::None {
            let now = adv.now();
            self.set_remote(now, Way::None, why, out, allowed);
            let ghost o1 = (*out)@;
            emit(out, Effect::Rehandshake, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
                assert(self.sources().subset_of(old(self).sources()));
            }
            return;
        }
        self.route.epoch = mint(self.route.epoch, self.route.leads);
        self.retarget(to, why, true, adv, out, allowed);
        let ghost o1 = (*out)@;
        emit(out, Effect::Keepalive, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }
}

// ---- shared steps ------------------------------------------------------
impl<T: Copy> Core<T> {
    /// Emits a punch request if the policy allows some direct address
    /// ([`Facts::may_punch`]); promotion punches at most once per remote.
    fn punch<F: Fn(Addr) -> bool>(
        &mut self,
        reason: PunchReason,
        v: Facts,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).frame(old(self)),
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.moved == old(self).disc.moved,
            final(self).route == old(self).route,
    {
        if reason == PunchReason::Promotion && self.disc.punched {
            return;
        }
        let may = match v.may_punch {
            Some(a) => !a.is_relay() && allowed(a),
            None => false,
        };
        if !may {
            return;
        }
        if reason == PunchReason::Promotion {
            self.disc.punched = true;
        }
        emit(out, Effect::Punch(reason), allowed);
    }

    /// Probes `a` with a `size`-byte probe if it is allowed and usable.
    fn probe_sized<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        a: Addr,
        size: u16,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).frame(old(self)),
            final(self).disc.moved == old(self).disc.moved,
            final(self).route == old(self).route,
    {
        if !allowed(a) {
            return;
        }
        let token = adv.token();
        let next = adv.spacing_next();
        let now = adv.now();
        let moved = self.disc.moved;
        if self.disc.probes.start(a, token, now, next, moved, size) {
            let ghost o0 = (*out)@;
            emit(out, Effect::Probe { to: a, token, size }, allowed);
            let ghost o1 = (*out)@;
            emit(out, Effect::Wake, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
    }

    /// Probes `a` at the size the advice picks (see [`Self::probe_sized`]).
    fn probe<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        a: Addr,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).frame(old(self)),
            final(self).disc.moved == old(self).disc.moved,
            final(self).route == old(self).route,
    {
        let size = adv.size(&*self, a);
        self.probe_sized(a, size, adv, out, allowed);
    }

    /// Probes each of `targets`, skipping the remote if `skip_remote`, paths
    /// already probed if `skip_probing`, and, if `named` (the peer only named
    /// them), those [`Advice::usable`] rejects (see [`Self::probe`]).
    #[allow(clippy::too_many_arguments)]
    fn probe_all<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        targets: &Vec<Addr>,
        skip_remote: bool,
        skip_probing: bool,
        named: bool,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).frame(old(self)),
            final(self).disc.moved == old(self).disc.moved,
            final(self).route == old(self).route,
    {
        let n = targets.len();
        for i in 0..n
            invariant
                n == targets.len(),
                self.inv(),
                forall|x: Addr| allowed.requires((x,)),
                out_ok(old(out)@, (*out)@, *allowed),
                self.frame(old(self)),
                self.disc.moved == old(self).disc.moved,
                self.route == old(self).route,
        {
            let a = targets[i];
            let skip = (skip_remote && self.route.remote.at() == Some(a)) || (skip_probing
                && self.probing(a)) || (named && !adv.usable(a));
            if !skip {
                let ghost o0 = (*out)@;
                self.probe(a, adv, out, allowed);
                proof {
                    lemma_out_trans(old(out)@, o0, (*out)@, *allowed);
                }
            }
        }
    }

    /// Declares the remote dead and fails over to the best path proven at
    /// full size, else no path (with a rehandshake).
    fn death<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            old(self).route.remote != Way::None,
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).way() != old(self).way(),
            full(*final(self), v),
            final(self).route.heard == old(self).route.heard,
            final(self).life.live == old(self).life.live,
            final(self).life.resumed == old(self).life.resumed,
            final(self).deferred() <= old(self).deferred(),
            final(self).moves() < old(self).moves(),
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
    {
        let current = self.route.remote;
        let best = adv.best(&*self, current);
        // Clear prior backoffs because an unobserved network change may have
        // made previously failed candidates reachable; mark only the dead
        // remote as failed so its recovery later triggers a fresh round.
        self.disc.paths.clear_failures(None);
        if let Some(r) = current.at() {
            self.disc.paths.fail_once(r);
            adv.strike(r);
        }
        // A fallback kept from an earlier move is stale: the failover (or a
        // rehandshake) decides afresh.
        self.route.fallback = None;
        let to = match best {
            Some(a) => {
                if current.at() != Some(a) && self.disc.paths.is_proven(&a) && self.disc.paths.size(
                    &a,
                ) >= need_for(v.need, a) && allowed(a) {
                    Way::of_addr(a)
                } else {
                    Way::None
                }
            },
            None => Way::None,
        };
        let ghost before = *self;
        proof {
            if let Some(a) = at_of(to) {
                lemma_len_pos(before.rest(), a);
            }
        }
        self.move_to(to, Why::Death, adv, out, allowed);
        self.disc.want_round = true;
        self.disc.round_at = Some(adv.climb_back());
    }

    /// Promotes to a proven path the heuristics pick, if it is allowed and
    /// was proven at full size; one proven only small is probed again at
    /// full size first (the second step of make-before-break). Only the
    /// leader climbs from an existing path; a follower also promotes out of
    /// no path because any path beats none.
    fn climb<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).way() != old(self).way() ==> promoted(*old(self), *final(self), v),
            final(self).way() == old(self).way() ==> final(self).frame(old(self)) && final(self).route == old(self).route,
            final(self).route.heard == old(self).route.heard,
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
            final(self).life.live == old(self).life.live,
            final(self).deferred() <= old(self).deferred(),
            final(self).disc.change == old(self).disc.change,
            final(self).life.resumed == old(self).life.resumed,
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                final(self).way() != old(self).way() ==> ult(
                    final(self).budget(view),
                    old(self).budget(view),
                ),
    {
        if !v.leads && self.route.remote != Way::None {
            return;
        }
        match adv.climb(&*self) {
            Some(a) if self.route.remote.at() != Some(a) && self.disc.paths.is_proven(&a)
                && allowed(a) => {
                let need = need_for(v.need, a);
                if self.disc.paths.size(&a) < need {
                    if !self.probing(a) {
                        self.probe_sized(a, need, adv, out, allowed);
                    }
                    return;
                }
                let why = if self.route.remote == Way::None {
                    Why::Death
                } else {
                    Why::Up
                };
                proof {
                    lemma_len_pos(self.rest(), a);
                }
                self.move_to(Way::of_addr(a), why, adv, out, allowed);
                if why == Why::Up {
                    adv.took_move();
                }
            },
            _ => {},
        }
    }

    /// Challenges the remote unless it already is.
    fn challenge_remote<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).route == old(self).route,
            final(self).life.live == old(self).life.live,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.change == old(self).disc.change,
            final(self).deferred() == old(self).deferred(),
            final(self).sources() == old(self).sources(),
            old(self).route.remote != Way::None ==> final(self).life.challenge is Some,
            old(self).life.challenge is None && !old(self).route.confirmed ==> (
            final(self).life.challenge matches Some(ch) ==> ch.size <= UNCONFIRMED_PROBE),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        let r = match self.route.remote.at() {
            Some(r) => r,
            None => return,
        };
        if self.life.challenge.is_some() {
            return;
        }
        let (deadline, next_at) = adv.challenge_start();
        let token = adv.token();
        let now = adv.now();
        let need = need_for(v.need, r);
        let size = if self.route.confirmed || need <= UNCONFIRMED_PROBE {
            need
        } else {
            UNCONFIRMED_PROBE
        };
        self.life.challenge = Some(
            Challenge {
                started: now,
                deadline,
                token,
                tries: 1,
                sent_at: now,
                next_at,
                after_move: self.disc.moved,
                size,
            },
        );
        let ghost o0 = (*out)@;
        emit(out, Effect::Challenging(r), allowed);
        // Failover on death must only use paths proven after the challenge started.
        let ghost p0 = self.rest();
        self.disc.paths.forget_proofs(None);
        self.disc.probes.drop(&r);
        if allowed(r) {
            let ghost o1 = (*out)@;
            emit(out, Effect::Probe { to: r, token, size }, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
        let ghost o1 = (*out)@;
        emit(out, Effect::Wake, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
            assert(self.rest() =~= Set::empty());
        }
    }

    /// The probe or challenge whose latest attempt carried `token`.
    pub(crate) fn sent(&self, token: u128) -> (r: Option<Sent<T>>)
        requires
            self.inv(),
        ensures
            match r {
                Some(s) => self.carries(s.to, token),
                None => true,
            },
    {
        match (self.life.challenge, self.route.remote.at()) {
            (Some(c), Some(r)) if c.token == token => {
                return Some(
                    Sent {
                        to: r,
                        challenge: true,
                        at: c.sent_at,
                        after_move: c.after_move,
                        size: c.size,
                    },
                );
            },
            _ => {},
        }
        let to = self.disc.probes.find(token)?;
        let p = self.disc.probes.at(&to)?;
        let challenge = self.life.challenge.is_some() && self.route.remote.at() == Some(to);
        Some(Sent { to, challenge, at: p.sent_at, after_move: p.after_move, size: p.size })
    }
}

// ---- roaming -----------------------------------------------------------
impl<T: Copy> Core<T> {
    /// Follows the peer to `src` at its epoch `pe` on this very packet,
    /// unless the policy refuses `src` (then nothing changes). Flap holds
    /// never stall a follow: they steer only our own choices (promotion,
    /// failover, and going back).
    #[allow(clippy::too_many_arguments)]
    fn follow<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        src: Addr,
        pe: u16,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            pe < EPOCHS,
            at_of(old(self).route.remote) != Some(src),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + set![src]),
            final(self).way() != old(self).way() ==> lands(final(self).way(), set![src], *allowed),
            // Followed now, or refused by the policy (and untouched).
            final(self).way() == way_of(src) || (refuses(*allowed, src) && *final(self)
                == *old(self) && final(out)@ == old(out)@),
            denies(*allowed, src) ==> *final(self) == *old(self) && final(out)@ == old(out)@,
            final(self).route.epoch == old(self).route.epoch || (final(self).route.epoch == pe
                && newer(pe, old(self).route.epoch)),
            final(self).way() == way_of(src) && newer(pe, old(self).route.epoch) ==> final(self).route.epoch == pe,
            final(self).life.live == old(self).life.live,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.change == old(self).disc.change,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.want_round == old(self).disc.want_round || final(self).way() != old(self).way(),
            final(self).disc.round_at == old(self).disc.round_at,
    {
        if !allowed(src) {
            return;
        }
        self.follow_now(src, pe, v, adv, out, allowed);
    }

    /// Whether a keepalive of a follow or a reflection may go out at `n` on
    /// the advice clock, taking it if so: at most one per [`REPLY_GAP`] (and
    /// none at `n == 0`, which would read as never sent), so sources
    /// alternating packet by packet cannot multiply them.
    fn paced(&mut self, n: u64) -> (r: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).route == (Route { kept: final(self).route.kept, ..old(self).route }),
            final(self).life == old(self).life,
            final(self).disc == old(self).disc,
    {
        let last = self.route.kept;
        let room = n > 0 && (last == 0 || (last <= u64::MAX - REPLY_GAP && n >= last + REPLY_GAP));
        if room {
            self.route.kept = n;
        }
        room
    }

    /// Follows `src` now (an allowed path).
    fn follow_now<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        src: Addr,
        pe: u16,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            pe < EPOCHS,
            at_of(old(self).route.remote) != Some(src),
            allowed.ensures((src,), true),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + set![src]),
            final(self).way() == way_of(src),
            final(self).route.epoch == old(self).route.epoch || (final(self).route.epoch == pe
                && newer(pe, old(self).route.epoch)),
            newer(pe, old(self).route.epoch) ==> final(self).route.epoch == pe,
            final(self).life.live == old(self).life.live,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.change == old(self).disc.change,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.round_at == old(self).disc.round_at,
    {
        let ghost o0 = (*out)@;
        self.route.heard = Some(src);
        if serial_gt(pe, self.route.epoch) {
            self.route.epoch = pe;
        }
        let before = self.route.remote;
        let to = Way::of_addr(src);
        self.retarget(to, Why::Roam, false, adv, out, allowed);
        // Send a keepalive on the new path if data is unanswered so the peer's
        // reply clears dead-peer detection (paced: `Self::paced`).
        if v.dead {
            let n = adv.nanos();
            if self.paced(n) {
                let ghost o1 = (*out)@;
                emit(out, Effect::Keepalive, allowed);
                proof {
                    lemma_out_trans(o0, o1, (*out)@, *allowed);
                }
            }
        }
        // When pulled down to a lower-ranked path, re-probe candidates (old
        // proofs were cleared) and send our addresses in case ours changed.
        if adv.below(to, before) {
            if !v.hub {
                self.disc.want_round = true;
                let ghost o1 = (*out)@;
                emit(out, Effect::Wake, allowed);
                proof {
                    lemma_out_trans(o0, o1, (*out)@, *allowed);
                }
            }
            let ghost o1 = (*out)@;
            self.punch(PunchReason::Recovery, v, out, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
    }

    /// The newest roaming packet on the top session: the roaming gate (see
    /// `gates`) on its source, epoch, `F` bit, and first acknowledgement.
    #[allow(clippy::too_many_arguments)]
    fn roam<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        tag: RouteTag,
        first_ack: bool,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + opt(from)),
            final(self).way() != old(self).way() ==> lands(final(self).way(), opt(from), *allowed),
            final(self).route.epoch == old(self).route.epoch || newer(
                final(self).route.epoch,
                old(self).route.epoch,
            ),
            tag.wf() ==> final(self).route.epoch == old(self).route.epoch || final(self).route.epoch == tag.epoch,
            roamed(*old(self), *final(self), from, tag, first_ack, *allowed),
    {
        let ghost o0 = (*out)@;
        let src = match from {
            Some(a) => a,
            None => {
                emit(out, Effect::Ignored, allowed);
                return;
            },
        };
        let pe = epoch12(tag.epoch);
        let now = adv.now();
        self.life.live = Some((src, now));
        if self.route.remote == Way::None {
            // Any path beats none: adopt the first source we may use.
            if allowed(src) {
                self.route.heard = Some(src);
                if serial_gt(pe, self.route.epoch) {
                    self.route.epoch = pe;
                }
                self.retarget(Way::of_addr(src), Why::Roam, false, adv, out, allowed);
            }
            return;
        }
        let fa = first_ack && self.route.marked;
        if fa {
            // The peer received a packet we sent to the remote after our
            // last retarget: the remote reaches it.
            self.route.marked = false;
            self.confirm();
        }
        if first_ack && self.route.polled {
            // The peer received a packet we sent since a reflection (it
            // started a generation): the remote answers our polls.
            self.route.polled = false;
        }
        let ghost c1 = *self;
        self.gate(src, pe, fa, tag.followed, v, adv, out, allowed);
        proof {
            assert(c1.sources().subset_of(old(self).sources() + set![src]));
        }
    }

    /// The roaming gate on a roaming packet from `src` at epoch `pe` (`fa`:
    /// the first acknowledgement of our retarget; `followed`: its `F` bit).
    #[allow(clippy::too_many_arguments)]
    fn gate<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        src: Addr,
        pe: u16,
        fa: bool,
        followed: bool,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            pe < EPOCHS,
            old(self).route.remote != Way::None,
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + set![src]),
            final(self).way() != old(self).way() ==> lands(final(self).way(), set![src], *allowed),
            final(self).route.epoch == old(self).route.epoch || newer(
                final(self).route.epoch,
                old(self).route.epoch,
            ),
            final(self).route.epoch == old(self).route.epoch || final(self).route.epoch == pe,
            ({
                let e = old(self).route.epoch;
                let fresh = old(self).route.heard != Some(src) && at_of(old(self).way()) != Some(
                    src,
                );
                let hop2 = fa && !old(self).route.mine && followed;
                &&& !newer(pe, e) && pe != e ==> final(self).way() == old(self).way()
                    && final(self).route.epoch == e && final(self).route.heard
                    == old(self).route.heard
                &&& pe == e && fresh && !hop2 ==> final(self).way() == way_of(src) || refuses(
                    *allowed,
                    src,
                )
                &&& pe == e && fresh && hop2 ==> final(self).way() == old(self).way()
                &&& newer(pe, e) ==> final(self).route.epoch == pe && (at_of(old(self).way())
                    != Some(src) ==> final(self).way() == way_of(src)) || refuses(*allowed, src)
                &&& denies(*allowed, src) && (pe == e && fresh && !hop2 || newer(pe, e) && at_of(
                    old(self).way(),
                ) != Some(src)) ==> final(self).way() == old(self).way()
            }),
    {
        let edge = self.route.heard != Some(src);
        let at_remote = self.route.remote.at() == Some(src);
        let verdict = roam_verdict(self.route.epoch, pe, edge, at_remote, fa, self.route.mine, followed);
        // A follow (a newer epoch or a new source, away from the remote),
        // else the gate stays put.
        let chase = match verdict {
            Verdict::FollowEpoch | Verdict::Follow => !at_remote,
            _ => false,
        };
        if chase {
            self.follow(src, pe, v, adv, out, allowed);
        } else {
            let n = adv.nanos();
            self.gate_stay(verdict, src, pe, at_remote, n, out, allowed);
        }
    }

    /// The gate verdicts that keep the remote: `Hold`, `Reflect`, `Stay`,
    /// and `FollowEpoch` from the remote itself (`n`: the advice clock).
    #[allow(clippy::too_many_arguments)]
    fn gate_stay<F: Fn(Addr) -> bool>(
        &mut self,
        verdict: Verdict,
        src: Addr,
        pe: u16,
        at_remote: bool,
        n: u64,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            pe < EPOCHS,
            at_remote == (at_of(old(self).route.remote) == Some(src)),
            verdict != Verdict::Follow,
            verdict == Verdict::FollowEpoch ==> at_remote,
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs() == old(self).proofs(),
            final(self).sources().subset_of(old(self).sources() + set![src]),
            final(self).way() == old(self).way(),
            verdict == Verdict::FollowEpoch ==> final(self).route.epoch == pe,
            verdict != Verdict::FollowEpoch ==> final(self).route.epoch == old(self).route.epoch,
            verdict == Verdict::Hold ==> final(self).route.heard == old(self).route.heard,
    {
        match verdict {
            Verdict::FollowEpoch => {
                self.route.epoch = pe;
                self.route.heard = Some(src);
                self.route.polled = false;
            },
            Verdict::Reflect => {
                // Mutual follow behind loose NATs: stay and poll the remote
                // (paced via `Self::paced`). Bumping `moves` re-arms move
                // marks so the first ack of a post-reflection packet clears it.
                self.route.heard = Some(src);
                self.route.polled = true;
                self.route.moves = self.route.moves.wrapping_add(1);
                if self.paced(n) {
                    emit(out, Effect::Keepalive, allowed);
                }
            },
            Verdict::Stay => {
                self.route.heard = Some(src);
                if at_remote {
                    self.route.polled = false;
                }
            },
            _ => {},
        }
    }
}

/// Roaming contract for a packet from `from` with `tag` (`c0` -> `c1`),
/// covering `NoYank`, `Roam0RTT`, `LooseNatStops`, `FollowEpoch` (see
/// [`gates::roam_verdict`]), and initial adoption when pathless.
#[verifier::prophetic]
pub open spec fn roamed<T: Copy, F: Fn(Addr) -> bool>(
    c0: Core<T>,
    c1: Core<T>,
    from: Option<Addr>,
    tag: RouteTag,
    first_ack: bool,
    allowed: F,
) -> bool {
    let e = c0.epoch_of();
    let pe = tag.epoch;
    let fa = first_ack && c0.marked_of();
    match from {
        Some(src) => (c0.way() == Way::None && (forall|b: bool| allowed.ensures((src,), b) ==> b)
            ==> {
            &&& c1.way() == way_of(src)
            &&& c1.heard_of() == Some(src)
            &&& c1.marked_of()
            &&& !c1.mine_of()
            &&& tag.wf() && newer(pe, e) ==> c1.epoch_of() == pe
        }) && (c0.way() != Way::None && tag.wf() ==> {
            &&& !newer(pe, e) && pe != e ==> c1.way() == c0.way() && c1.epoch_of() == e
                && c1.heard_of() == c0.heard_of()
            &&& pe == e && c0.heard_of() != Some(src) && at_of(c0.way()) != Some(src) && !(fa
                && !c0.mine_of() && tag.followed) ==> c1.way() == way_of(src) || refuses(
                allowed,
                src,
            )
            &&& pe == e && c0.heard_of() != Some(src) && at_of(c0.way()) != Some(src) && fa
                && !c0.mine_of() && tag.followed ==> c1.way() == c0.way()
            &&& newer(pe, e) ==> c1.epoch_of() == pe && (at_of(c0.way()) != Some(src) ==> c1.way()
                == way_of(src)) || refuses(allowed, src)
            // A source the policy denies is never followed.
            &&& denies(allowed, src) && (pe == e && c0.heard_of() != Some(src) && at_of(c0.way())
                != Some(src) && !(fa && !c0.mine_of() && tag.followed) || newer(pe, e) && at_of(
                c0.way(),
            ) != Some(src)) ==> c1.way() == c0.way()
        }),
        None => c1.way() == c0.way(),
    }
}

// ---- events ------------------------------------------------------------
impl<T: Copy> Core<T> {
    /// A probe reply: proves its source if that is what was probed, at the
    /// smaller of the probe's and the reply's size.
    #[allow(clippy::too_many_arguments)]
    fn on_reply<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        token: u128,
        size: u16,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) && !old(self).proofs().contains(a) ==> from
                    == Some(a) && allowed.ensures((a,), true) && old(self).carries(a, token),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs() + opt(from)),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs() + opt(from),
                *allowed,
            ),
            final(self).way() != old(self).way() ==> promoted(*old(self), *final(self), v),
            final(self).way() == old(self).way() ==> final(self).lane() == old(self).lane(),
    {
        let ghost o0 = (*out)@;
        let from = match from {
            Some(f) => f,
            None => {
                emit(out, Effect::Ignored, allowed);
                return;
            },
        };
        let sent = match self.sent(token) {
            Some(s) => s,
            None => return,
        };
        // A matching token proves the remote reached the peer even if the
        // reply returned from a different address.
        if sent.challenge {
            if let Some(c) = self.life.challenge {
                self.life.answered = Some(c.started);
            }
            self.life.challenge = None;
        }
        if !same(&from, &sent.to) {
            emit(out, Effect::WrongAddr { from, probed: sent.to }, allowed);
            return;
        }
        if !allowed(from) {
            emit(out, Effect::Ignored, allowed);
            return;
        }
        let ghost o1 = (*out)@;
        self.take_reply(from, sent, size, adv, out, allowed);
        let ghost o2 = (*out)@;
        // The race, step two: a path that answered a small probe while the
        // remote is challenged (a cold flow is opened small) is probed at
        // full size at once, so the death can fail over to it.
        let need = need_for(v.need, from);
        if self.life.challenge.is_some() && self.route.remote.at() != Some(from) && sent.size
            < need && !self.probing(from) {
            self.probe_sized(from, need, adv, out, allowed);
        }
        let ghost mid = *self;
        let ghost o3 = (*out)@;
        self.climb(v, adv, out, allowed);
        proof {
            lemma_out_trans(o0, o1, o2, *allowed);
            lemma_out_trans(o0, o2, o3, *allowed);
            lemma_out_trans(o0, o3, (*out)@, *allowed);
        }
    }

    /// Records a genuine reply from `from` to the probe `sent`: proves it at
    /// the smaller of the probe's and the reply's size, and confirms the
    /// remote (dropping the fallback) if it is `from`.
    fn take_reply<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Addr,
        sent: Sent<T>,
        size: u16,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) ==> old(self).proofs().contains(a) || a == from,
            final(self).route.remote == old(self).route.remote,
            final(self).route.epoch == old(self).route.epoch,
            final(self).route.mine == old(self).route.mine,
            final(self).route.marked == old(self).route.marked,
            final(self).route.heard == old(self).route.heard,
            final(self).route.fallback is Some
                ==> final(self).route.fallback == old(self).route.fallback,
            final(self).life.live == old(self).life.live,
    {
        let ghost o0 = (*out)@;
        adv.measured(from, sent.at);
        // Send a keepalive over the now-verified bidirectional path after a
        // local network change.
        if self.route.remote.at() == Some(from) && self.disc.moved && sent.after_move {
            self.disc.moved = false;
            emit(out, Effect::Keepalive, allowed);
        }
        let was_failing = self.disc.paths.info(&from).failures > 0;
        let now = adv.now();
        let proved = if size < sent.size {
            size
        } else {
            sent.size
        };
        self.disc.paths.prove(from, now, proved);
        self.disc.paths.clear_failures(Some(from));
        self.disc.probes.drop(&from);
        if self.route.remote.at() == Some(from) {
            // The remote answered: it reaches the peer, so there is nothing
            // to fall back to.
            self.confirm();
        }
        // A previously failing path succeeding signals an unobserved network
        // change; clear all backoffs and trigger a fresh round now.
        if was_failing {
            self.disc.paths.clear_failures(None);
            self.disc.want_round = true;
            let ghost o1 = (*out)@;
            emit(out, Effect::Wake, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
    }

    /// A probe from the peer: answer it (at most once per [`REPLY_GAP`] per
    /// path and size class), remember a direct source as reflexive, and probe
    /// back if it outranks the remote.
    #[allow(clippy::too_many_arguments)]
    fn on_probe<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        token: u128,
        size: u16,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).way() != old(self).way() ==> promoted(*old(self), *final(self), v),
            final(self).way() == old(self).way() ==> final(self).lane() == old(self).lane(),
            spaced(*old(self), old(out)@, final(out)@, from, size),
    {
        let ghost o0 = (*out)@;
        let s = match from {
            None => {
                emit(out, Effect::Ignored, allowed);
                return;
            },
            Some(s) => s,
        };
        if !allowed(s) {
            emit(out, Effect::Ignored, allowed);
            return;
        }
        self.reply_to(s, token, size, adv, out, allowed);
        let ghost o1 = (*out)@;
        self.probe_back_to(s, adv, out, allowed);
        let ghost o2 = (*out)@;
        self.climb(v, adv, out, allowed);
        proof {
            lemma_out_trans(o0, o1, o2, *allowed);
            lemma_out_trans(o0, o2, (*out)@, *allowed);
        }
    }

    /// Answers a probe from `s` (an allowed path) at most once per
    /// [`REPLY_GAP`] per path and size class, sends the remote a keepalive if
    /// it probed us after our network change, and remembers a direct `s` as
    /// reflexive.
    fn reply_to<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        s: Addr,
        token: u128,
        size: u16,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            allowed.ensures((s,), true),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            spaced(*old(self), old(out)@, final(out)@, Some(s), size),
            final(self).frame(old(self)),
            final(self).route == old(self).route,
            final(self).life == old(self).life,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.moved == old(self).disc.moved,
    {
        let ghost o0 = (*out)@;
        let n = adv.nanos();
        let small = size <= PROBE_SMALL;
        let p = self.disc.paths.info(&s);
        let last = if small {
            p.replied_small
        } else {
            p.replied_big
        };
        let room = last == 0 || (last <= u64::MAX - REPLY_GAP && n >= last + REPLY_GAP);
        if room && n > 0 {
            self.disc.paths.answer(s, n, small);
            emit(out, Effect::Reply { to: s, token, size, at: n }, allowed);
        }
        let ghost o1 = (*out)@;
        // Do not clear `moved`: the probe may have targeted our old source address.
        if self.route.remote.at() == Some(s) && self.disc.moved {
            emit(out, Effect::Keepalive, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
        let now = adv.now();
        if !s.is_relay() {
            self.disc.paths.reflect(s, now);
        }
    }

    /// Probes `s` back if it outranks our current path; an in-flight probe
    /// gets its retry budget reset at most once.
    fn probe_back_to<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        s: Addr,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            no_reply(final(out)@, old(out)@.len() as int),
            final(self).frame(old(self)),
            final(self).route == old(self).route,
    {
        if !adv.probe_back(&*self, s) {
            return;
        }
        if self.disc.probes.probing(&s) {
            let renewed = match self.disc.probes.at(&s) {
                Some(p) => p.renewed,
                None => true,
            };
            if !renewed {
                self.disc.probes.renew(&s);
            }
        } else if !self.probing(s) {
            self.probe(s, adv, out, allowed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_handshake<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        message2: bool,
        dead: bool,
        pe: u16,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + opt(from)),
            final(self).way() != old(self).way() ==> lands(final(self).way(), opt(from), *allowed),
            final(self).route.epoch == old(self).route.epoch || newer(
                final(self).route.epoch,
                old(self).route.epoch,
            ) || old(self).route.remote == Way::None,
            // A handshake from elsewhere than the remote challenges it.
            from is Some && !message2 && at_of(old(self).way()) is Some && from != at_of(
                old(self).way(),
            ) ==> final(self).way() == old(self).way() && final(self).life.challenge is Some,
    {
        let ghost o0 = (*out)@;
        // Epoch sync: adopt the peer's epoch if newer, or if we have no path
        // (a fresh start must not hold the peer's packets as older forever).
        let pe = epoch12(pe);
        if serial_gt(pe, self.route.epoch) || self.route.remote == Way::None {
            self.route.epoch = pe;
        }
        // When a dead peer returns, reset candidate backoffs so direct paths
        // are retried immediately.
        if dead && self.disc.paths.any_failing() {
            self.disc.paths.clear_failures(None);
            self.disc.want_round = true;
        }
        let now = adv.now();
        if let Some(a) = from {
            // Adopt the handshake source only when we have no path;
            // otherwise wait for roaming packets on the new top session.
            if self.route.remote == Way::None && allowed(a) {
                self.adopt(a, now, out, allowed);
            } else if message2 && !a.is_relay() && self.route.remote.at() != Some(a) && allowed(a)
                && !self.probing(a) && adv.hint(&*self, a) {
                // A message 2 from a higher-ranked address hints that it
                // may work; probe it without moving.
                self.probe(a, adv, out, allowed);
            }
        }
        let ghost mid = *self;
        let ghost o1 = (*out)@;
        // A handshake from elsewhere than our remote suggests the peer may
        // no longer receive packets there; challenge it now.
        match self.route.remote.at() {
            Some(r) if from != Some(r) => self.challenge_remote(v, adv, out, allowed),
            _ => {},
        }
        let ghost o2 = (*out)@;
        emit(out, Effect::Wake, allowed);
        proof {
            lemma_out_trans(o0, o1, o2, *allowed);
            lemma_out_trans(o0, o2, (*out)@, *allowed);
        }
    }

    /// Adopts the handshake source `a` as the remote (we had no path).
    fn adopt<F: Fn(Addr) -> bool>(&mut self, a: Addr, now: T, out: &mut Vec<Effect>, allowed: &F)
        requires
            old(self).inv(),
            old(self).route.remote == Way::None,
            allowed.ensures((a,), true),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).way() == way_of(a),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + set![a]),
            final(self).route.epoch == old(self).route.epoch,
    {
        self.set_remote(now, Way::of_addr(a), Why::Handshake, out, allowed);
        self.route.heard = Some(a);
        self.route.marked = false;
        self.route.mine = false;
        self.confirm();
        self.disc.want_round = true;
    }

    /// A punch request: probe each allowed candidate (even if proven, to open
    /// our NAT) that is usable on the peer's word alone, rate limited.
    fn on_punch_request<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        cands: &Vec<Addr>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs() == old(self).proofs(),
            final(self).way() == old(self).way(),
            final(self).sources() == old(self).sources(),
            final(self).route == old(self).route,
    {
        if !adv.punch_room() {
            emit(out, Effect::Ignored, allowed);
            return;
        }
        self.disc.peer = set_of(cands);
        let named = self.disc.peer.keys();
        self.probe_all(&named, false, true, true, adv, out, allowed);
    }

    fn on_network_change<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).epoch_of() == old(self).epoch_of() || newer(
                final(self).epoch_of(),
                old(self).epoch_of(),
            ),
    {
        // Previous proofs were measured from our old network location.
        self.disc.paths.forget_proofs(None);
        self.disc.paths.clear_failures(None);
        // Idle tunnels stay silent, but defer the change until next traffic.
        if !adv.in_use() {
            if self.disc.change == Change::No {
                self.disc.change = Change::Kept;
            }
            return;
        }
        let ghost mid = *self;
        self.network_changed(false, v, adv, out, allowed);
        proof {
            lemma_ahead(mid.epoch_of(), self.epoch_of(), self.epoch_of(), 2, 0);
        }
    }

    /// Applies a local network change to an active tunnel. When `challenged`,
    /// a remote challenge follows and probes the remote itself.
    fn network_changed<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        challenged: bool,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).disc.change == Change::No,
            final(self).life.resumed == old(self).life.resumed,
            final(self).life.live == old(self).life.live,
            final(self).route.heard == old(self).route.heard,
            final(self).deferred() + (if old(self).disc.change != Change::No {
                2int
            } else {
                0
            }) <= old(self).deferred(),
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
    {
        let ghost o0 = (*out)@;
        self.disc.change = Change::No;
        // An on-link remote whose local subnet disappeared is immediately dead.
        match self.route.remote {
            Way::Direct(r) if self.route.class == Some(Class::OnLink) && !adv.on_link(r) => {
                self.death(v, adv, out, allowed);
            },
            _ => {},
        }
        let ghost o1 = (*out)@;
        self.reprobe(challenged, v, adv, out, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }

    /// After a network change: probe the reachable candidates (non-hubs),
    /// punch, and run a round now.
    fn reprobe<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        challenged: bool,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs() == old(self).proofs(),
            final(self).way() == old(self).way(),
            final(self).route == old(self).route,
            final(self).disc.change == old(self).disc.change,
            final(self).life.resumed == old(self).life.resumed,
            final(self).life.live == old(self).life.live,
            final(self).sources() == old(self).sources(),
            final(self).deferred() == old(self).deferred(),
    {
        let ghost o0 = (*out)@;
        // Only our source address changed; keep `moved` set so a keepalive
        // updates the peer once NAT opens. Hubs skip this.
        if !v.hub {
            self.disc.moved = true;
            self.disc.probes.clear_after_move();
            if let Some(ch) = self.life.challenge {
                self.life.challenge = Some(Challenge { after_move: false, ..ch });
            }
            let targets = adv.recover_targets(&*self);
            self.probe_all(&targets, challenged, false, false, adv, out, allowed);
        }
        let ghost o1 = (*out)@;
        self.punch(PunchReason::NetworkChange, v, out, allowed);
        self.disc.round_at = Some(adv.now());
        let ghost o2 = (*out)@;
        emit(out, Effect::Wake, allowed);
        proof {
            lemma_out_trans(o0, o1, o2, *allowed);
            lemma_out_trans(o0, o2, (*out)@, *allowed);
        }
    }

    /// Notifies the peer when local candidates change on an active non-hub tunnel.
    fn on_own_candidates<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).frame(old(self)),
            final(self).route == old(self).route,
    {
        if !v.hub && adv.in_use() {
            self.punch(PunchReason::NetworkChange, v, out, allowed);
        }
    }

    /// Marks a deferred network change as due on tunnel traffic and
    /// schedules a tick to apply it.
    fn used<F: Fn(Addr) -> bool>(&mut self, out: &mut Vec<Effect>, allowed: &F)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs() == old(self).proofs(),
            final(self).route == old(self).route,
            final(self).life == old(self).life,
            final(self).sources() == old(self).sources(),
    {
        if self.disc.change == Change::Kept {
            self.disc.change = Change::Due;
            emit(out, Effect::Wake, allowed);
        }
    }

    /// The first outbound packet after an idle period: request a punch
    /// (unless a deferred network change sends its own) and challenge the
    /// remote on the next tick.
    fn on_idle_resume<F: Fn(Addr) -> bool>(&mut self, v: Facts, out: &mut Vec<Effect>, allowed: &F)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs() == old(self).proofs(),
            final(self).way() == old(self).way(),
            final(self).route == old(self).route,
            final(self).sources() == old(self).sources(),
    {
        let ghost o0 = (*out)@;
        if self.disc.change == Change::No {
            self.punch(PunchReason::IdleResume, v, out, allowed);
        }
        let ghost o1 = (*out)@;
        self.used(out, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
        if self.route.remote != Way::None {
            self.life.resumed = true;
            let ghost o2 = (*out)@;
            emit(out, Effect::Wake, allowed);
            proof {
                lemma_out_trans(o0, o2, (*out)@, *allowed);
            }
        }
    }

    fn on_traffic_check<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs() == old(self).proofs(),
            final(self).way() == old(self).way(),
            final(self).route == old(self).route,
            final(self).sources() == old(self).sources(),
    {
        let ghost o0 = (*out)@;
        self.used(out, allowed);
        if !adv.check_due(&*self) {
            return;
        }
        self.disc.next_check = adv.check_next();
        if !v.hub {
            self.disc.want_round = true;
            let ghost o1 = (*out)@;
            emit(out, Effect::Wake, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
    }
}

/// Every reply in `n` past `o` answers a probe of `size` from `from` at that
/// size, spaced at least [`REPLY_GAP`] after the last answer to that path in
/// `c` within the probe's size class (answer spacing).
pub open spec fn spaced<T: Copy>(
    c: Core<T>,
    o: Seq<Effect>,
    n: Seq<Effect>,
    from: Option<Addr>,
    size: u16,
) -> bool {
    forall|i: int|
        o.len() <= i < n.len() && #[trigger] n[i] is Reply ==> {
            let to = n[i]->Reply_to;
            let at = n[i]->Reply_at;
            let last = c.replied_of(to, small(size));
            &&& from == Some(to)
            &&& n[i]->Reply_size == size
            &&& at > 0
            &&& last == 0 || at >= last + REPLY_GAP
        }
}

fn set_of(v: &Vec<Addr>) -> (r: Table<()>)
    ensures
        r.wf(),
        r.keyset() == v@.to_set(),
{
    let mut r = Table::new();
    let n = v.len();
    for i in 0..n
        invariant
            n == v.len(),
            r.wf(),
            r.keyset() == v@.take(i as int).to_set(),
    {
        r.insert(v[i]);
        proof {
            assert(v@.take(i + 1) =~= v@.take(i as int).push(v@[i as int]));
            v@.take(i as int).lemma_push_to_set_commute(v@[i as int]);
        }
    }
    proof {
        assert(v@.take(n as int) =~= v@);
    }
    r
}

// ---- ticks -------------------------------------------------------------
impl<T: Copy> Core<T> {
    /// Applies deferred work: a held network change and/or an idle-resume
    /// remote challenge.
    fn use_due<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).life.live == old(self).life.live,
            final(self).route.heard == old(self).route.heard,
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        let resumed = self.life.resumed;
        self.life.resumed = false;
        let due = match self.disc.change {
            Change::No => false,
            Change::Kept => adv.in_use(),
            Change::Due => true,
        };
        let ghost o0 = (*out)@;
        if due {
            self.network_changed(resumed, v, adv, out, allowed);
        }
        let ghost mid = *self;
        let ghost o1 = (*out)@;
        if resumed {
            self.challenge_remote(v, adv, out, allowed);
        }
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }

    /// The known candidates: `view`'s, the peer's, and remembered remotes.
    fn candidates(&self, view: &Vec<Addr>) -> (r: Table<()>)
        requires
            self.inv(),
        ensures
            r.wf(),
            r.keyset() == self.cands(view@.to_set()),
    {
        let mut c = set_of(view);
        c.union(&self.disc.peer);
        if let Some(a) = self.route.v4 {
            c.insert(a);
        }
        let ghost c1 = c.keyset();
        if let Some(a) = self.route.v6 {
            c.insert(a);
        }
        c
    }

    /// Notes new candidates, schedules a wanted round, and runs a due one.
    fn round<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        view: &Vec<Addr>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).life.live == old(self).life.live,
            final(self).route.heard == old(self).route.heard,
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
            step_calm(
                old(self).budget(view@.to_set()),
                final(self).budget(view@.to_set()),
                old(out)@,
                final(out)@,
            ),
    {
        self.note_round(v, view, adv);
        if self.disc.round_at.is_some() && adv.round_due(&*self) {
            self.run_round(v, Ghost(view@.to_set()), adv, out, allowed);
        }
    }

    /// Notes new candidates (wanting a round) and schedules a wanted round.
    fn note_round<A: Advice<T>>(&mut self, v: Facts, view: &Vec<Addr>, adv: &mut A)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).route == old(self).route,
            final(self).life == old(self).life,
            final(self).disc.paths == old(self).disc.paths,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.change == old(self).disc.change,
            final(self).disc.peer == old(self).disc.peer,
            final(self).disc.seen.keyset() == final(self).cands(view@.to_set()),
            !final(self).disc.want_round,
            final(self).sources() == old(self).sources(),
            final(self).budget(view@.to_set()) == old(self).budget(view@.to_set()) || ult(
                final(self).budget(view@.to_set()),
                old(self).budget(view@.to_set()),
            ),
    {
        let c = self.candidates(view);
        if !c.same_set(&self.disc.seen) {
            self.disc.seen = c;
            if !v.hub {
                self.disc.want_round = true;
            }
        }
        // Hubs only run rounds explicitly scheduled by network change or death.
        if self.disc.want_round && self.disc.round_at.is_none() && !v.hub {
            self.disc.round_at = Some(adv.now());
        }
        self.disc.want_round = false;
    }

    /// Runs the scheduled round: climbs, then probes the round's targets.
    fn run_round<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        Ghost(w): Ghost<Set<Addr>>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
            old(self).disc.round_at is Some,
            !old(self).disc.want_round,
            old(self).disc.seen.keyset() == old(self).cands(w),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).life.live == old(self).life.live,
            final(self).route.heard == old(self).route.heard,
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
            ult(final(self).budget(w), old(self).budget(w)),
    {
        self.disc.round_at = None;
        let ghost m = *self;
        let ghost o0 = (*out)@;
        // Re-check climb in case an already-proven path outranks a recent downgrade.
        self.climb(v, adv, out, allowed);
        let ghost c1 = *self;
        let ghost o1 = (*out)@;
        self.probe_round(v, adv, out, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
            self.lemma_frame(&c1, w);
            if c1.way() == m.way() {
                c1.lemma_frame(&m, w);
            }
        }
    }

    /// Probes the round's targets, punching if any is public.
    fn probe_round<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).frame(old(self)),
            final(self).route == old(self).route,
    {
        let targets = adv.round_targets(&*self);
        let ghost o0 = (*out)@;
        let n = targets.len();
        if n > 0 {
            emit(out, Effect::Probing(copy(&targets)), allowed);
        }
        // Public candidates may sit behind the peer's NAT and need a punch to open.
        let mut public = false;
        for i in 0..n
            invariant
                n == targets.len(),
                self.inv(),
                forall|x: Addr| allowed.requires((x,)),
                out_ok(o0, (*out)@, *allowed),
                self.frame(old(self)),
                self.route == old(self).route,
        {
            let a = targets[i];
            if adv.public(a) && self.route.remote.at() != Some(a) {
                public = true;
            }
            let ghost o1 = (*out)@;
            self.probe(a, adv, out, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
        if public {
            let ghost o1 = (*out)@;
            self.punch(PunchReason::Promotion, v, out, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
    }

    /// Retries due probes, failing those out of attempts.
    fn probe_timers<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).frame(old(self)),
            final(self).route == old(self).route,
            left(final(self).disc.probes.s()) <= left(old(self).disc.probes.s()),
            quiet(final(out)@, old(out)@.len() as int) || left(final(self).disc.probes.s()) < left(
                old(self).disc.probes.s(),
            ),
    {
        let next = adv.spacing_next();
        let now = adv.now();
        let moved = self.disc.moved;
        let probing = self.disc.probes.targets();
        let n = probing.len();
        for i in 0..n
            invariant
                n == probing.len(),
                self.inv(),
                forall|x: Addr| allowed.requires((x,)),
                out_ok(old(out)@, (*out)@, *allowed),
                self.frame(old(self)),
                self.route == old(self).route,
                left(self.disc.probes.s()) <= left(old(self).disc.probes.s()),
                quiet((*out)@, old(out)@.len() as int) || left(self.disc.probes.s()) < left(
                    old(self).disc.probes.s(),
                ),
        {
            let a = probing[i];
            let p = match self.disc.probes.at(&a) {
                Some(p) => p,
                None => continue,
            };
            if !adv.probe_due(&*self, a) {
                continue;
            }
            if p.tries >= PROBE_TRIES {
                // Drop reflexive status on failure so spoofed source probes do
                // not keep an arbitrary victim address in future rounds.
                self.disc.paths.unreflect(a);
                let f = self.disc.paths.fail(a);
                let at = adv.backoff_at(f);
                self.disc.paths.back_off(a, at);
                self.disc.probes.drop(&a);
                continue;
            }
            if !allowed(a) {
                self.disc.probes.drop(&a);
                continue;
            }
            let token = adv.token();
            if self.disc.probes.again(&a, token, now, next, moved) {
                let ghost o0 = (*out)@;
                emit(out, Effect::Probe { to: a, token, size: p.size }, allowed);
                proof {
                    lemma_out_trans(old(out)@, o0, (*out)@, *allowed);
                }
            }
        }
    }

    /// Retries the challenge, goes back to where the peer is audibly alive
    /// (`revert`: only while the tick is still on the remote it began on),
    /// or, past its deadline (`adv.deadline`: a challenge past it as the tick
    /// began expires in `tick` instead), declares the remote dead.
    fn challenge_timers<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        may_revert: bool,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs() + old(self).sources(),
                *allowed,
            ),
            !may_revert ==> (final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            )),
            final(self).way() != old(self).way() ==> old(self).life.challenge is Some,
            final(self).route.heard == old(self).route.heard,
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        let r = match self.route.remote.at() {
            Some(r) => r,
            None => return,
        };
        let ch = match self.life.challenge {
            Some(ch) => ch,
            None => return,
        };
        if adv.deadline(&ch) {
            self.death(v, adv, out, allowed);
            return;
        }
        if may_revert && self.revert(r, ch, adv, out, allowed) {
            return;
        }
        self.retry(v, r, ch, adv, out, allowed);
    }

    /// Goes back to the fallback or the live source of a challenged remote
    /// `r` once the revert is due: the peer is audibly alive, but not
    /// answering on the remote. Returns whether it moved.
    fn revert<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        r: Addr,
        ch: Challenge<T>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    ) -> (moved: bool)
        requires
            old(self).inv(),
            at_of(old(self).route.remote) == Some(r),
            old(self).life.challenge == Some(ch),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            !moved ==> *final(self) == *old(self) && final(out)@ == old(out)@,
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs() + old(self).sources(),
                *allowed,
            ),
            final(self).route.heard == old(self).route.heard,
            ahead(final(self).epoch_of(), old(self).epoch_of(), 2),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        let (src, at) = match self.life.live {
            Some(l) => l,
            None => return false,
        };
        let back = match self.route.fallback {
            Some(f) if f != r && allowed(f) && !adv.held(&*self, f) => Some(f),
            _ => if src != r && allowed(src) && !adv.held(&*self, src) {
                Some(src)
            } else {
                None
            },
        };
        let b = match back {
            Some(b) => b,
            None => return false,
        };
        if !adv.revert_due(&ch, at) {
            return false;
        }
        self.life.live = None;
        adv.strike(r);
        self.move_to(Way::of_addr(b), Why::Revert, adv, out, allowed);
        true
    }

    /// Retries the challenge of remote `r` once due (but after its last
    /// try), probing alternative paths once the first attempt goes
    /// unanswered.
    fn retry<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        r: Addr,
        ch: Challenge<T>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            at_of(old(self).route.remote) == Some(r),
            old(self).life.challenge == Some(ch),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).route == old(self).route,
            final(self).life.live == old(self).life.live,
            final(self).proofs() == old(self).proofs(),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        // After the last try the next one is the deadline.
        if !adv.try_due(&ch) || ch.tries >= PROBE_TRIES {
            return;
        }
        let first = ch.tries == 1;
        let tries = ch.tries + 1;
        let token = adv.token();
        let next_at = if tries >= PROBE_TRIES {
            ch.deadline
        } else {
            adv.challenge_next(&ch)
        };
        let now = adv.now();
        self.life.challenge = Some(
            Challenge { token, tries, sent_at: now, next_at, after_move: self.disc.moved, ..ch },
        );
        let ghost o0 = (*out)@;
        if allowed(r) {
            emit(out, Effect::Probe { to: r, token, size: ch.size }, allowed);
        }
        let ghost m = *self;
        let ghost o1 = (*out)@;
        if first {
            self.recover(v, adv, out, allowed);
        }
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
            assert forall|view: Set<Addr>| #[trigger]
                self.budget(view) == self.budget(view) implies ult(
                self.budget(view),
                old(self).budget(view),
            ) by {
                self.lemma_frame(&m, view);
            }
        }
    }

    /// Probes all reachable paths regardless of rank and requests a punch.
    fn recover<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).frame(old(self)),
            final(self).route == old(self).route,
    {
        let targets = adv.recover_targets(&*self);
        let ghost o0 = (*out)@;
        self.probe_all(&targets, true, true, false, adv, out, allowed);
        let ghost o1 = (*out)@;
        self.punch(PunchReason::Recovery, v, out, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }

    /// Polls for unanswered data and challenges a suspect remote.
    fn check<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() == old(self).way(),
            final(self).route == old(self).route,
            final(self).life.live == old(self).life.live,
            final(self).sources() == old(self).sources(),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        // Outbound sends bypass the path machine, so poll on the regular
        // check cadence instead of a separate timer.
        self.life.suspicion_at = adv.poll_next();
        if self.route.remote == Way::None || self.life.challenge.is_some() {
            return;
        }
        match adv.suspicion(&*self) {
            Suspicion::Due => self.challenge_remote(v, adv, out, allowed),
            Suspicion::At(t) => self.life.suspicion_at = t,
            Suspicion::Idle => {},
        }
    }

    /// A tick. A challenge already past its deadline as the tick begins
    /// (`Facts::late`) expires: the remote is declared dead, and the tick
    /// does nothing else, so its failover is where the tick lands (deferred
    /// work and timers run on the tick its `Wake` asks for). Otherwise:
    /// deferred work, then (if any is due) the round, probe and challenge
    /// timers, then the suspicion poll. Returns (ghost) the expired remote.
    fn tick<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        view: &Vec<Addr>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    ) -> (expired: Ghost<Option<Addr>>)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            expired@ == expires(*old(self), v),
            expired@ matches Some(r) ==> {
                &&& at_of(old(self).way()) == Some(r)
                &&& at_of(final(self).way()) != Some(r)
                &&& lands(final(self).way(), old(self).proofs(), *allowed)
                &&& full(*final(self), v)
            },
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).known().subset_of(old(self).known()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).known(),
                *allowed,
            ),
            final(self).epoch_of() == old(self).epoch_of() || newer(
                final(self).epoch_of(),
                old(self).epoch_of(),
            ),
            calm(
                old(self).budget(view@.to_set()),
                final(self).budget(view@.to_set()),
                old(out)@,
                final(out)@,
            ),
    {
        let ghost w = view@.to_set();
        let ghost o0 = (*out)@;
        let start = self.route.remote;
        // The running challenge, if past its deadline as the tick begins.
        let late = match self.route.remote.at() {
            Some(r) => if self.life.challenge.is_some() && v.late {
                Some(r)
            } else {
                None
            },
            None => None,
        };
        if late.is_some() {
            self.death(v, adv, out, allowed);
            proof {
                lemma_ahead(old(self).epoch_of(), self.epoch_of(), self.epoch_of(), 2, 0);
                assert(lt(self.budget(w), old(self).budget(w)));
            }
            return Ghost(late);
        }
        let ghost c0 = *self;
        self.use_due(v, adv, out, allowed);
        let ghost c1 = *self;
        let ghost o1 = (*out)@;
        proof {
            lemma_shrinks(c0, c1, c0.proofs(), *allowed);
        }
        // If only the periodic suspicion poll is due, skip round and timer work.
        if self.disc.want_round || adv.work_due(&*self) {
            self.timers(v, view, start, adv, out, allowed);
        }
        let ghost c2 = *self;
        let ghost o2 = (*out)@;
        self.tail(v, Ghost(w), adv, out, allowed);
        proof {
            lemma_shrinks_trans(c0, c1, c2, *allowed);
            lemma_shrinks_trans(c0, c2, *self, *allowed);
            lemma_calm_trans(c0.budget(w), c1.budget(w), c2.budget(w), o0, o1, o2, *allowed);
            lemma_calm_trans(c0.budget(w), c2.budget(w), self.budget(w), o0, o2, (*out)@, *allowed);
            // The moves before the tail advance the epoch by at most 2 + 4
            // steps, and the tail moves nothing.
            lemma_ahead(c0.epoch_of(), c1.epoch_of(), c2.epoch_of(), 2, 4);
        }
        Ghost(None)
    }

    /// The tick's timer work: the round, the probe timers, and the
    /// challenge timers (a revert only while still on `start`, the remote
    /// the tick began on).
    #[allow(clippy::too_many_arguments)]
    fn timers<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        view: &Vec<Addr>,
        start: Way,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            shrinks(*old(self), *final(self), *allowed),
            ahead(final(self).epoch_of(), old(self).epoch_of(), 4),
            calm(
                old(self).budget(view@.to_set()),
                final(self).budget(view@.to_set()),
                old(out)@,
                final(out)@,
            ),
    {
        let ghost w = view@.to_set();
        let ghost c1 = *self;
        let ghost o1 = (*out)@;
        self.round(v, view, adv, out, allowed);
        let ghost c2 = *self;
        let ghost o2 = (*out)@;
        self.probe_timers(adv, out, allowed);
        let ghost c3 = *self;
        let ghost o3 = (*out)@;
        proof {
            self.lemma_frame(&c2, w);
        }
        let may_revert = self.route.remote == start;
        self.challenge_timers(v, may_revert, adv, out, allowed);
        proof {
            lemma_shrinks(c1, c2, c1.proofs(), *allowed);
            lemma_shrinks(c2, c3, Set::empty(), *allowed);
            lemma_shrinks(c3, *self, c3.known(), *allowed);
            lemma_shrinks_trans(c1, c2, c3, *allowed);
            lemma_shrinks_trans(c1, c3, *self, *allowed);
            lemma_calm_trans(c1.budget(w), c2.budget(w), c3.budget(w), o1, o2, o3, *allowed);
            lemma_calm_trans(c1.budget(w), c3.budget(w), self.budget(w), o1, o3, (*out)@, *allowed);
            lemma_ahead(c1.epoch_of(), c3.epoch_of(), self.epoch_of(), 2, 2);
        }
    }

    /// The tick's end: the suspicion poll.
    fn tail<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        Ghost(w): Ghost<Set<Addr>>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            shrinks(*old(self), *final(self), *allowed),
            final(self).way() == old(self).way(),
            final(self).epoch_of() == old(self).epoch_of(),
            calm(old(self).budget(w), final(self).budget(w), old(out)@, final(out)@),
    {
        let ghost c1 = *self;
        self.check(v, adv, out, allowed);
        proof {
            lemma_shrinks(c1, *self, Set::empty(), *allowed);
        }
    }

    /// After every event: refresh the cached class and bound the path table.
    fn settle<A: Advice<T>>(&mut self, remote: Way, adv: &A)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() == old(self).way(),
            final(self).life == old(self).life,
            final(self).route.remote == old(self).route.remote,
            final(self).route.epoch == old(self).route.epoch,
            final(self).route.mine == old(self).route.mine,
            final(self).route.marked == old(self).route.marked,
            final(self).route.heard == old(self).route.heard,
            final(self).route.fallback == old(self).route.fallback,
            final(self).sources() == old(self).sources(),
            final(self).lane() == old(self).lane(),
            at_of(final(self).way()) is Some ==> (final(self).proofs().contains(
                at_of(final(self).way()).unwrap(),
            ) <==> old(self).proofs().contains(at_of(final(self).way()).unwrap())) && final(self).size_of(at_of(final(self).way()).unwrap()) == old(self).size_of(
                at_of(final(self).way()).unwrap(),
            ),
            final(self).disc.paths.m().len() <= MAX_PATHS || final(self).disc.paths.m() == old(self).disc.paths.m(),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                le(final(self).budget(view), old(self).budget(view)),
    {
        if self.disc.change == Change::No || self.route.remote != remote {
            self.route.class = adv.class(&*self);
        }
        if self.disc.paths.crowded() {
            let trim = adv.trim(&*self);
            let n = trim.len();
            for i in 0..n
                invariant
                    n == trim.len(),
                    self.inv(),
                    self.proofs() == old(self).proofs(),
                    self.way() == old(self).way(),
                    self.frame(old(self)),
                    self.disc.probes == old(self).disc.probes,
                    self.life == old(self).life,
                    at_of(self.route.remote) is Some ==> info(
                        self.disc.paths.m(),
                        at_of(self.route.remote).unwrap(),
                    ).size == info(old(self).disc.paths.m(), at_of(self.route.remote).unwrap()).size,
            {
                let ghost m = self.disc.paths.m();
                self.disc.paths.unreflect(trim[i]);
                proof {
                    if let Some(r) = at_of(self.route.remote) {
                        assert(info(self.disc.paths.m(), r).size == info(m, r).size);
                    }
                }
            }
            // The remote's entry stays, whatever the advice drops.
            let protect = self.route.remote.at();
            let drop = without(&adv.prune(&*self), protect);
            let ghost r0 = self.rest();
            let ghost m0 = self.disc.paths.m();
            self.disc.paths.prune(&drop, protect, MAX_PATHS);
            proof {
                vstd::set_lib::lemma_len_subset(self.rest(), r0);
                if let Some(r) = protect {
                    if m0.contains_key(r) {
                        assert(minus(m0, drop@).contains_key(r));
                    }
                }
            }
        }
    }
}

// ---- the step ----------------------------------------------------------
/// The addresses an event comes from.
pub open spec fn heard(ev: Ev) -> Set<Addr> {
    match ev {
        Ev::Rx { from, .. } => opt(from),
        Ev::Reply { from, .. } => opt(from),
        Ev::Handshake { from, .. } => opt(from),
        _ => Set::empty(),
    }
}

pub open spec fn replied(ev: Ev, a: Addr) -> bool {
    match ev {
        Ev::Reply { from, .. } => from == Some(a),
        _ => false,
    }
}

pub open spec fn token_of(ev: Ev) -> u128 {
    match ev {
        Ev::Reply { token, .. } => token,
        _ => 0,
    }
}

/// The source of a probe event.
pub open spec fn prober(ev: Ev) -> Option<Addr> {
    match ev {
        Ev::Probe { from, .. } => from,
        _ => None,
    }
}

/// The size of a probe event.
pub open spec fn probe_size(ev: Ev) -> u16 {
    match ev {
        Ev::Probe { size, .. } => size,
        _ => 0,
    }
}

/// What a step on `ev` guarantees but the tick's expiry and calmness (see
/// [`Core::step`], which states each clause).
#[verifier::prophetic]
pub open spec fn core_step<T: Copy, F: Fn(Addr) -> bool>(
    c0: Core<T>,
    c1: Core<T>,
    ev: Ev,
    v: Facts,
    o0: Seq<Effect>,
    o1: Seq<Effect>,
    allowed: F,
) -> bool {
    &&& ({
        &&& ev is Handshake
        &&& !ev->Handshake_message2
        &&& ev->Handshake_from is Some
        &&& at_of(c0.way()) is Some
        &&& ev->Handshake_from != at_of(c0.way())
    }) ==> c1.expiry() is Some && c1.expiry().unwrap().0 == at_of(c0.way()).unwrap()
    &&& c1.way() != c0.way() ==> lands(c1.way(), c0.known() + heard(ev), allowed)
    &&& c1.known().subset_of(c0.known() + heard(ev))
    &&& forall|a: Addr|
        #![trigger c1.proofs().contains(a)]
        c1.proofs().contains(a) && !c0.proofs().contains(a) ==> replied(ev, a) && allowed.ensures(
            (a,),
            true,
        ) && c0.carries(a, token_of(ev))
    &&& ev matches Ev::Rx { from, tag, first_ack } ==> roamed(c0, c1, from, tag, first_ack, allowed)
    &&& c1.epoch_of() == c0.epoch_of() || newer(c1.epoch_of(), c0.epoch_of()) || (ev is Handshake
        && c0.way() == Way::None)
    &&& ev matches Ev::Rx { tag, .. } ==> (tag.wf() ==> c1.epoch_of() == c0.epoch_of()
        || c1.epoch_of() == tag.epoch)
    &&& ev is Probe || ev is Reply ==> if c1.way() != c0.way() {
        promoted(c0, c1, v)
    } else {
        c1.lane() == c0.lane()
    }
    &&& ev is Probe ==> spaced(c0, o0, o1, prober(ev), probe_size(ev))
}

impl<T: Copy> Core<T> {
    /// `c1` is `c0` with another cached `leads`: every view agrees.
    proof fn lemma_leads(c0: Self, c1: Self, view: Set<Addr>)
        requires
            c1 == (Core { route: Route { leads: c1.route.leads, ..c0.route }, ..c0 }),
        ensures
            c1.inv() == c0.inv(),
            c1.way() == c0.way(),
            c1.proofs() == c0.proofs(),
            c1.sources() == c0.sources(),
            c1.known() == c0.known(),
            c1.expiry() == c0.expiry(),
            c1.epoch_of() == c0.epoch_of(),
            c1.mine_of() == c0.mine_of(),
            c1.marked_of() == c0.marked_of(),
            c1.heard_of() == c0.heard_of(),
            c1.lane() == c0.lane(),
            c1.budget(view) == c0.budget(view),
            forall|a: Addr| #[trigger] c1.size_of(a) == c0.size_of(a),
            forall|a: Addr, small: bool| #[trigger] c1.replied_of(a, small) == c0.replied_of(a, small),
            forall|a: Addr, t: u128| #[trigger] c1.carries(a, t) == c0.carries(a, t),
    {
        assert(c1.rest() == c0.rest());
        assert(c1.cands(view) == c0.cands(view));
    }

    /// A step's guarantees survive the leads update before it.
    proof fn lemma_core_step_leads<F: Fn(Addr) -> bool>(
        c0: Self,
        c0l: Self,
        c1: Self,
        ev: Ev,
        v: Facts,
        o0: Seq<Effect>,
        o1: Seq<Effect>,
        allowed: F,
    )
        requires
            c0l == (Core { route: Route { leads: c0l.route.leads, ..c0.route }, ..c0 }),
            core_step(c0l, c1, ev, v, o0, o1, allowed),
        ensures
            core_step(c0, c1, ev, v, o0, o1, allowed),
    {
        Self::lemma_leads(c0, c0l, Set::empty());
        if ev is Rx {
            assert(roamed(c0l, c1, ev->Rx_from, ev->Rx_tag, ev->Rx_first_ack, allowed));
        }
        if ev is Probe {
            assert(spaced(c0l, o0, o1, prober(ev), probe_size(ev)));
        }
    }

    /// A tick's expiry landing and calm survive the leads update before it
    /// and `settle` after it.
    proof fn lemma_tick_settled<F: Fn(Addr) -> bool>(
        c00: Self,
        c0: Self,
        c1: Self,
        c2: Self,
        v: Facts,
        w: Set<Addr>,
        o0: Seq<Effect>,
        o1: Seq<Effect>,
        allowed: F,
        expired: Option<Addr>,
    )
        requires
            c0 == (Core { route: Route { leads: c0.route.leads, ..c00.route }, ..c00 }),
            expired == expires(c0, v),
            expired matches Some(r) ==> {
                &&& at_of(c0.way()) == Some(r)
                &&& at_of(c1.way()) != Some(r)
                &&& lands(c1.way(), c0.proofs(), allowed)
                &&& full(c1, v)
            },
            calm(c0.budget(w), c1.budget(w), o0, o1),
            c2.way() == c1.way(),
            at_of(c2.way()) is Some ==> c2.size_of(at_of(c2.way()).unwrap()) == c1.size_of(
                at_of(c2.way()).unwrap(),
            ),
            le(c2.budget(w), c1.budget(w)),
        ensures
            expired == expires(c00, v),
            expired matches Some(r) ==> {
                &&& at_of(c00.way()) == Some(r)
                &&& at_of(c2.way()) != Some(r)
                &&& lands(c2.way(), c00.proofs(), allowed)
                &&& full(c2, v)
            },
            calm(c00.budget(w), c2.budget(w), o0, o1),
    {
        Self::lemma_leads(c00, c0, w);
    }

    /// A step's guarantees survive `settle`.
    proof fn lemma_core_step_settled<F: Fn(Addr) -> bool>(
        c0: Self,
        c1: Self,
        c2: Self,
        ev: Ev,
        v: Facts,
        o0: Seq<Effect>,
        o1: Seq<Effect>,
        allowed: F,
    )
        requires
            core_step(c0, c1, ev, v, o0, o1, allowed),
            c2.proofs().subset_of(c1.proofs()),
            c2.way() == c1.way(),
            c2.life == c1.life,
            c2.route.remote == c1.route.remote,
            c2.route.epoch == c1.route.epoch,
            c2.route.mine == c1.route.mine,
            c2.route.marked == c1.route.marked,
            c2.route.heard == c1.route.heard,
            c2.route.fallback == c1.route.fallback,
            c2.sources() == c1.sources(),
            c2.lane() == c1.lane(),
            at_of(c2.way()) is Some ==> (c2.proofs().contains(at_of(c2.way()).unwrap())
                <==> c1.proofs().contains(at_of(c2.way()).unwrap())) && c2.size_of(
                at_of(c2.way()).unwrap(),
            ) == c1.size_of(at_of(c2.way()).unwrap()),
        ensures
            core_step(c0, c2, ev, v, o0, o1, allowed),
    {
        if ev is Rx {
            assert(roamed(c0, c1, ev->Rx_from, ev->Rx_tag, ev->Rx_first_ack, allowed));
        }
    }

    /// Handles a roaming packet, a probe, or a reply.
    fn dispatch_lane<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        ev: Ev,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
            ev is Rx || ev is Probe || ev is Reply,
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            core_step(*old(self), *final(self), ev, v, old(out)@, final(out)@, *allowed),
    {
        match ev {
            Ev::Rx { from, tag, first_ack } => self.roam(from, tag, first_ack, v, adv, out, allowed),
            Ev::Probe { from, token, size } => self.on_probe(from, token, size, v, adv, out, allowed),
            Ev::Reply { from, token, size } => self.on_reply(from, token, size, v, adv, out, allowed),
            _ => {},
        }
    }

    /// Handles an event that is neither on the lanes nor a tick.
    fn dispatch_rest<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        ev: Ev,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
            !(ev is Rx || ev is Probe || ev is Reply || ev is Tick),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            core_step(*old(self), *final(self), ev, v, old(out)@, final(out)@, *allowed),
    {
        match ev {
            Ev::Handshake { from, message2, cands, dead, epoch } => {
                self.disc.peer = set_of(&cands);
                self.on_handshake(from, message2, dead, epoch, v, adv, out, allowed);
            },
            Ev::PunchRequest { cands } => self.on_punch_request(&cands, adv, out, allowed),
            Ev::NetworkChange => self.on_network_change(v, adv, out, allowed),
            Ev::OwnCandidates => self.on_own_candidates(v, adv, out, allowed),
            Ev::IdleResume => self.on_idle_resume(v, out, allowed),
            Ev::TrafficCheck => self.on_traffic_check(v, adv, out, allowed),
            _ => {},
        }
    }

    /// A tick, with a step's guarantees.
    fn step_tick<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        view: &Vec<Addr>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    ) -> (expired: Ghost<Option<Addr>>)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            core_step(*old(self), *final(self), Ev::Tick, v, old(out)@, final(out)@, *allowed),
            expired@ == expires(*old(self), v),
            expired@ matches Some(r) ==> {
                &&& at_of(old(self).way()) == Some(r)
                &&& at_of(final(self).way()) != Some(r)
                &&& lands(final(self).way(), old(self).proofs(), *allowed)
                &&& full(*final(self), v)
            },
            calm(
                old(self).budget(view@.to_set()),
                final(self).budget(view@.to_set()),
                old(out)@,
                final(out)@,
            ),
    {
        let expired = self.tick(v, view, adv, out, allowed);
        proof {
            assert(old(self).known() + heard(Ev::Tick) =~= old(self).known());
        }
        expired
    }
}

impl<T: Copy> Core<T> {
    /// Handles one event (see module docs for verified guarantees). On a
    /// tick, returns (ghost) the challenged remote if `Facts::late` was set
    /// at tick start.
    pub fn step<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        ev: Ev,
        v: Facts,
        view: &Vec<Addr>,
        adv: &mut A,
        allowed: &F,
        out: &mut Vec<Effect>,
    ) -> (expired: Ghost<Option<Addr>>)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            // Outage recovery, the path's half: past a challenge's deadline
            // the step leaves the challenged remote for a path it had proven
            // at full size, or none.
            expired@ == if ev is Tick {
                expires(*old(self), v)
            } else {
                None
            },
            expired@ matches Some(r) ==> {
                &&& ev is Tick
                &&& at_of(old(self).way()) == Some(r)
                &&& at_of(final(self).way()) != Some(r)
                &&& lands(final(self).way(), old(self).proofs(), *allowed)
                &&& full(*final(self), v)
            },
            // A handshake from elsewhere than the remote challenges it.
            ({
                &&& ev is Handshake
                &&& !ev->Handshake_message2
                &&& ev->Handshake_from is Some
                &&& at_of(old(self).way()) is Some
                &&& ev->Handshake_from != at_of(old(self).way())
            }) ==> final(self).expiry() is Some && final(self).expiry().unwrap().0 == at_of(
                old(self).way(),
            ).unwrap(),
            final(self).inv(),
            // ProbeDenied: every probe and reply goes to an allowed path.
            out_ok(old(out)@, final(out)@, *allowed),
            // Known remotes: a new remote was proven, or sent us a packet
            // (now or remembered), and a direct one is allowed.
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).known() + heard(ev),
                *allowed,
            ),
            final(self).known().subset_of(old(self).known() + heard(ev)),
            // ReplyProvesSource: only a reply proves an address, the reply's
            // own source, which a probe or the challenge of it carrying the
            // reply's token targeted.
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) && !old(self).proofs().contains(a) ==> replied(
                    ev,
                    a,
                ) && allowed.ensures((a,), true) && old(self).carries(a, token_of(ev)),
            // Roaming: NoYank, Roam0RTT, LooseNatStops, FollowEpoch.
            ev matches Ev::Rx { from, tag, first_ack } ==> roamed(
                *old(self),
                *final(self),
                from,
                tag,
                first_ack,
                *allowed,
            ),
            // Every event (a tick too, though it may move more than once)
            // only advances the epoch (but a handshake while we have no
            // path), and a packet sets it only to its own.
            final(self).epoch_of() == old(self).epoch_of() || newer(
                final(self).epoch_of(),
                old(self).epoch_of(),
            ) || (ev is Handshake && old(self).way() == Way::None),
            ev matches Ev::Rx { tag, .. } ==> (tag.wf() ==> final(self).epoch_of() == old(self).epoch_of() || final(self).epoch_of() == tag.epoch),
            // Side-lane isolation and PromotionSound: a probe or reply moves
            // the remote only by a sound promotion, and leaves the roaming
            // state as it was otherwise.
            ev is Probe || ev is Reply ==> if final(self).way() != old(self).way() {
                promoted(*old(self), *final(self), v)
            } else {
                final(self).lane() == old(self).lane()
            },
            // Answer spacing: answers to a path are spaced by `REPLY_GAP`
            // per size class.
            ev is Probe ==> spaced(*old(self), old(out)@, final(out)@, prober(ev), probe_size(ev)),
            // Calm: on a tick the budget never grows, and shrinks if anything is sent.
            ev is Tick ==> calm(
                old(self).budget(view@.to_set()),
                final(self).budget(view@.to_set()),
                old(out)@,
                final(out)@,
            ),
    {
        let ghost c00 = *self;
        let ghost o0 = (*out)@;
        let ghost w = view@.to_set();
        self.route.leads = v.leads;
        let remote = self.route.remote;
        let ghost c0 = *self;
        let mut expired: Ghost<Option<Addr>> = Ghost(None);
        match ev {
            Ev::Tick => {
                expired = self.step_tick(v, view, adv, out, allowed);
            },
            Ev::Rx { .. } | Ev::Probe { .. } | Ev::Reply { .. } => {
                self.dispatch_lane(ev, v, adv, out, allowed);
            },
            _ => {
                self.dispatch_rest(ev, v, adv, out, allowed);
            },
        }
        let ghost c1 = *self;
        self.settle(remote, adv);
        proof {
            Self::lemma_leads(c00, c0, w);
            if ev is Tick {
                Self::lemma_tick_settled(c00, c0, c1, *self, v, w, o0, (*out)@, *allowed, expired@);
            }
            Self::lemma_core_step_leads(c00, c0, c1, ev, v, o0, (*out)@, *allowed);
            Self::lemma_core_step_settled(c00, c1, *self, ev, v, o0, (*out)@, *allowed);
        }
        expired
    }

    /// Sets the initial remote from the first handshake: its source if
    /// `allowed` approves it (else no path), at the peer's epoch.
    pub fn start<F: Fn(Addr) -> bool>(
        &mut self,
        now: T,
        from: Option<Addr>,
        epoch: u16,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            old(self).way() == Way::None,
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            quiet(final(out)@, old(out)@.len() as int),
            final(self).way() == Way::None || (from is Some && final(self).way() == way_of(
                from.unwrap(),
            )),
            from is Some && (forall|b: bool| allowed.ensures((from.unwrap(),), b) ==> b)
                ==> final(self).way() == way_of(from.unwrap()),
            lands(final(self).way(), opt(from), *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).sources().subset_of(old(self).sources() + opt(from)),
            epoch < EPOCHS ==> final(self).epoch_of() == epoch,
            final(self).way() != Way::None ==> final(self).heard_of() == from,
    {
        self.route.epoch = epoch12(epoch);
        if let Some(a) = from {
            if allowed(a) {
                self.set_remote(now, Way::of_addr(a), Why::Handshake, out, allowed);
                self.route.heard = Some(a);
                // Adopted from the handshake, so confirmed (as by `adopt`).
                self.confirm();
            }
        }
    }
}

/// Isolation: when no direct address is allowed (below `Level::Direct`), a
/// step sends no probe or reply to a direct address and no punch request,
/// adopts no direct remote, and proves no direct address.
pub proof fn isolation<T: Copy, F: Fn(Addr) -> bool>(
    c0: Core<T>,
    c1: Core<T>,
    ev: Ev,
    allowed: F,
    o0: Seq<Effect>,
    o1: Seq<Effect>,
)
    requires
        forall|a: Addr, b: bool| !a.relayed() && allowed.ensures((a,), b) ==> !b,
        c1.inv(),
        out_ok(o0, o1, allowed),
        c1.way() != c0.way() ==> lands(c1.way(), c0.known() + heard(ev), allowed),
        forall|a: Addr|
            #![trigger c1.proofs().contains(a)]
            c1.proofs().contains(a) && !c0.proofs().contains(a) ==> replied(ev, a)
                && allowed.ensures((a,), true) && c0.carries(a, token_of(ev)),
    ensures
        forall|i: int|
            o0.len() <= i < o1.len() ==> !(#[trigger] o1[i] is Punch) && !(o1[i] is Probe
                && !o1[i]->Probe_to.relayed()) && !(o1[i] is Reply && !o1[i]->Reply_to.relayed()),
        c1.way() != c0.way() ==> !(c1.way() is Direct),
        forall|a: Addr|
            #![trigger c1.proofs().contains(a)]
            c1.proofs().contains(a) && !a.relayed() ==> c0.proofs().contains(a),
{
    assert forall|i: int| o0.len() <= i < o1.len() implies !(#[trigger] o1[i] is Punch) && !(
    o1[i] is Probe && !o1[i]->Probe_to.relayed()) && !(o1[i] is Reply
        && !o1[i]->Reply_to.relayed()) by {
        if o1[i] is Punch {
            let a = choose|a: Addr| !a.relayed() && #[trigger] allowed.ensures((a,), true);
        }
    }
}

/// `v` without `x`.
fn without(v: &Vec<Addr>, x: Option<Addr>) -> (r: Vec<Addr>)
    ensures
        forall|a: Addr| #[trigger] r@.contains(a) ==> v@.contains(a) && x != Some(a),
{
    let mut r: Vec<Addr> = Vec::new();
    let n = v.len();
    for i in 0..n
        invariant
            n == v.len(),
            forall|j: int| 0 <= j < r.len() ==> #[trigger] v@.contains(r@[j]) && x != Some(r@[j]),
    {
        let keep = match x {
            Some(y) => !same(&v[i], &y),
            None => true,
        };
        if keep {
            proof {
                assert(v@.contains(v@[i as int]));
            }
            r.push(v[i]);
        }
    }
    proof {
        assert forall|a: Addr| #[trigger] r@.contains(a) implies v@.contains(a) && x != Some(a) by {
            let j = choose|j: int| 0 <= j < r.len() && r@[j] == a;
            assert(v@.contains(r@[j]));
        }
    }
    r
}

fn copy(v: &Vec<Addr>) -> (r: Vec<Addr>)
    ensures
        r@ == v@,
{
    let mut r = Vec::new();
    let n = v.len();
    for i in 0..n
        invariant
            n == v.len(),
            r@ == v@.take(i as int),
    {
        r.push(v[i]);
    }
    r
}

/// Whether `a` is IPv6 but not IPv4-mapped (`SocketAddr::ip().to_canonical()`).
pub fn is_v6(a: Addr) -> bool {
    a.tier == 0 && (a.ip >> 32u32) != 0xffff
}

} // verus!

impl<T: Copy> Core<T> {
    pub fn remote(&self) -> Way {
        self.route.remote
    }

    pub fn leads(&self) -> bool {
        self.route.leads
    }

    pub fn class(&self) -> Option<Class> {
        self.route.class
    }

    /// Our decision epoch.
    pub fn epoch(&self) -> u16 {
        self.route.epoch
    }

    /// The route word our packets carry.
    pub fn tag(&self) -> RouteTag {
        RouteTag {
            epoch: self.route.epoch,
            followed: self.route.marked && !self.route.mine,
            poll: self.route.marked || self.route.polled || self.life.challenge.is_some(),
        }
    }

    pub fn mine(&self) -> bool {
        self.route.mine
    }

    pub fn marked(&self) -> bool {
        self.route.marked
    }

    /// Retarget generation.
    pub fn generation(&self) -> u32 {
        self.route.moves
    }

    pub fn heard(&self) -> Option<Addr> {
        self.route.heard
    }

    pub fn fallback(&self) -> Option<Addr> {
        self.route.fallback
    }

    pub fn polled(&self) -> bool {
        self.route.polled
    }

    pub fn confirmed(&self) -> bool {
        self.route.confirmed
    }

    pub fn live(&self) -> Option<(Addr, T)> {
        self.life.live
    }

    /// Most recent direct remote per address family (`[IPv4, IPv6]`).
    pub fn remembered(&self) -> [Option<Addr>; 2] {
        [self.route.v4, self.route.v6]
    }

    pub fn challenge(&self) -> Option<&Challenge<T>> {
        self.life.challenge.as_ref()
    }

    pub fn resumed(&self) -> bool {
        self.life.resumed
    }

    /// Start time of the last answered challenge of the remote.
    pub fn answered(&self) -> Option<T> {
        self.life.answered
    }

    pub fn suspicion_at(&self) -> T {
        self.life.suspicion_at
    }

    pub fn paths(&self) -> &PathTable<T> {
        &self.disc.paths
    }

    pub fn probes(&self) -> &ProbeTable<T> {
        &self.disc.probes
    }

    pub fn round_at(&self) -> Option<T> {
        self.disc.round_at
    }

    pub fn want_round(&self) -> bool {
        self.disc.want_round
    }

    pub fn seen(&self) -> impl Iterator<Item = Addr> + '_ {
        self.disc.seen.v.iter().map(|(a, _)| *a)
    }

    pub fn peer(&self) -> impl Iterator<Item = Addr> + '_ {
        self.disc.peer.v.iter().map(|(a, _)| *a)
    }

    pub fn punched(&self) -> bool {
        self.disc.punched
    }

    pub fn next_check(&self) -> T {
        self.disc.next_check
    }

    pub fn moved(&self) -> bool {
        self.disc.moved
    }

    pub fn change(&self) -> Change {
        self.disc.change
    }

    /// Whether a candidate probe or the remote challenge is in flight for `a`.
    pub fn in_flight(&self, a: Addr) -> bool {
        self.disc.probes.t.v.iter().any(|(b, _)| *b == a)
            || (self.life.challenge.is_some() && self.route.remote.at() == Some(a))
    }
}

/// Test-only access to private state and steps (tests stage states with it).
#[cfg(test)]
impl<T: Copy> Core<T> {
    pub(super) fn paths_mut(&mut self) -> &mut PathTable<T> {
        &mut self.disc.paths
    }

    pub(super) fn probes_mut(&mut self) -> &mut ProbeTable<T> {
        &mut self.disc.probes
    }

    pub(super) fn challenge_mut(&mut self) -> &mut Option<Challenge<T>> {
        &mut self.life.challenge
    }

    pub(super) fn set_class(&mut self, c: Option<Class>) {
        self.route.class = c;
    }

    pub(super) fn set_rounds(&mut self, want: bool, at: Option<T>) {
        self.disc.want_round = want;
        self.disc.round_at = at;
    }

    pub(super) fn set_epoch(&mut self, e: u16) {
        self.route.epoch = e % super::gates::EPOCHS;
    }

    pub(super) fn set_fallback(&mut self, f: Option<Addr>) {
        self.route.fallback = f;
    }

    /// A decision of ours to move to `to` (minting an epoch), as a death or
    /// a promotion would take it.
    pub(super) fn test_move_to<A: Advice<T>>(
        &mut self,
        to: Way,
        why: Why,
        adv: &mut A,
        out: &mut Vec<Effect>,
    ) {
        if to != self.route.remote {
            self.move_to(to, why, adv, out, &|_| true);
        }
    }

    pub(super) fn test_set_remote(&mut self, now: T, to: Way, why: Why, out: &mut Vec<Effect>) {
        if to != self.route.remote {
            self.set_remote(now, to, why, out, &|_| true);
        }
    }

    pub(super) fn test_probe<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        a: Addr,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    ) {
        self.probe(a, adv, out, allowed);
    }

    pub(super) fn test_climb<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    ) {
        self.climb(v, adv, out, allowed);
    }
}
