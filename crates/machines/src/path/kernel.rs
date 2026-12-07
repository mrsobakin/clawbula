//! Verified kernel ([`Core`]) of the path machine: every piece of path state
//! that safety or calmness depends on, and every transition that mutates it.
//!
//! Heuristics (`discovery`, `liveness`, `route`) remain plain Rust behind the
//! untrusted [`Advice`] trait. Verus treats their answers as arbitrary, so each
//! [`Core::step`] guarantees:
//!
//! - **Allowed sends (`ProbeDenied`, `isolation`):** probes and replies target
//!   addresses approved by `allowed`, and punch requests (which disclose local
//!   candidates) go out only if `allowed` approves `Facts::may_punch`. Below
//!   `Level::Direct` (nothing allowed), no probes, replies, or punches leave,
//!   no direct remote is adopted, and nothing is proven.
//! - **Known remotes:** any new direct remote is allowed and was either already
//!   proven or the source of the packet that moved us.
//! - **Proof soundness (`ReplyProvesSource`):** an address is proven only by a
//!   reply from that exact address carrying the token of our latest probe or
//!   challenge for it.
//! - **Leader anti-echo (`NoEcho`):** as leader, never follows a packet that
//!   has not echoed our latest move ([`follow`]).
//! - **Calm ticks:** `Core::budget` (ordered lexicographically) never grows on
//!   a tick, and shrinks whenever a tick emits any send.
//! - **Dead-remote expiry:** a tick starting past the running challenge's
//!   deadline (`Facts::late`) returns the challenged direct remote (`expired`)
//!   and moves off it to a proven allowed path, the relay, or none.
//!
//! All state referenced by these contracts is private to this module, so plain
//! Rust mutates it only through [`Core::step`] and [`Core::start`].

// Verus verifies index loops over `Vec`s, not iterators over slices.
#![allow(clippy::needless_range_loop, clippy::ptr_arg)]

use alloc::vec::Vec;

use vstd::prelude::*;

use super::addr::{Addr, same};
#[cfg(verus_keep_ghost)]
use super::gates::taken;
use super::gates::{Clock, Verdict, Way, follow};
use super::keys::Class;
use super::paths::PathTable;
#[cfg(verus_keep_ghost)]
use super::paths::proven;
#[cfg(verus_keep_ghost)]
use super::probes::{MAX_PROBES, left, lemma_left_bounds};
use super::probes::{PROBE_TRIES, ProbeTable};
use super::table::Table;
use super::{PunchReason, Why};

verus! {

/// Maximum path table entries retained after a prune.
pub const MAX_PATHS: usize = 32;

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
    pub relay: bool,
    /// Outbound data is unanswered.
    pub dead: bool,
    /// The running challenge's deadline has passed (read on a tick, as it
    /// begins: the challenged remote then expires).
    pub late: bool,
    /// An address the policy allows, if any (none below `Level::Direct`): a
    /// punch request discloses our candidates, so it goes out only if
    /// `allowed` approves this one, even with no address of the peer known.
    pub may_punch: Option<Addr>,
}

/// Active liveness challenge for the current direct remote.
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
}

/// Everything a step does outside the kernel, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(inconsistent_fields)]
pub enum Effect {
    Probe { to: Addr, token: u128 },
    Reply { to: Addr, token: u128 },
    Punch(PunchReason),
    Rehandshake,
    Keepalive,
    WantRelay,
    Wake,
    Probing(Vec<Addr>),
    Moved { from: Way, to: Way, why: Why },
    Challenging(Addr),
    Ignored,
    WrongAddr { from: Addr, probed: Addr },
}

/// A path event (see `Event`), with verified addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ev {
    Rx { from: Option<Addr>, clock: Clock },
    Probe { from: Option<Addr>, token: u128 },
    Reply { from: Option<Addr>, token: u128 },
    Handshake { from: Option<Addr>, message2: bool, cands: Vec<Addr>, dead: bool },
    PunchRequest { cands: Vec<Addr> },
    NetworkChange,
    OwnCandidates,
    IdleResume,
    TrafficCheck,
    RelayDown,
    Tick,
}

/// The heuristics the kernel asks. Nothing here is trusted: the proofs hold
/// for any answers, so these decide only how good the path is.
pub trait Advice<T> {
    fn now(&self) -> T;

    /// A fresh probe token.
    fn token(&mut self) -> u128;

    /// Whether `a` is usable as a candidate at all.
    fn usable(&self, a: Addr) -> bool;

    /// Whether `a` is public (behind the peer's NAT, it may need a punch).
    fn public(&self, a: Addr) -> bool;

    /// Whether `a` is in one of our local networks.
    fn on_link(&self, a: Addr) -> bool;

    /// Whether `to` ranks below `from`.
    fn below(&self, to: Way, from: Way) -> bool;

    /// The class of the remote to cache.
    fn class(&self, c: &Core<T>) -> Option<Class>;

    /// The best freshly proven failover address other than `except`.
    fn best(&self, c: &Core<T>, except: Way) -> Option<Addr>;

    /// The proven address to climb to, if any (rate limits included).
    fn climb(&mut self, c: &Core<T>) -> Option<Addr>;

    /// Whether to probe back a probe's source `s` (it outranks the remote).
    fn probe_back(&self, c: &Core<T>, s: Addr) -> bool;

    /// Whether a message 2 from `a` hints at a path worth probing.
    fn hint(&self, c: &Core<T>, a: Addr) -> bool;

    /// The candidates a promotion round probes.
    fn round_targets(&self, c: &Core<T>) -> Vec<Addr>;

    /// The candidates a recovery or network change probes.
    fn recover_targets(&self, c: &Core<T>) -> Vec<Addr>;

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

    /// Takes a punch request from the rate limit if there is room.
    fn punch_room(&mut self) -> bool;

    /// A genuine reply to a probe sent at `at` arrived.
    fn measured(&mut self, at: T);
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
    /// Outgoing path clock carried in our packet headers.
    clock: Clock,
    /// Last accepted peer clock and the source remote it arrived from.
    followed: Option<(Clock, Way)>,
    /// Most recent direct remote per address family, retained as candidates.
    v4: Option<Addr>,
    v6: Option<Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Life<T> {
    /// Active challenge (present only when `remote` is direct).
    challenge: Option<Challenge<T>>,
    /// Start time of the last answered challenge.
    answered: Option<T>,
    /// Deferred remote challenge requested by an idle resume.
    resumed: bool,
    /// Next time to poll for unanswered data.
    suspicion_at: T,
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

/// `allowed` approved some address in this step.
#[verifier::prophetic]
pub open spec fn opens<F: Fn(Addr) -> bool>(allowed: F) -> bool {
    exists|a: Addr| #[trigger] allowed.ensures((a,), true)
}

/// `allowed` approved the target of a probe or reply, and some address
/// before a punch request (which discloses our candidates).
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
{
    if quiet(c, a.len() as int) {
        assert forall|i: int| a.len() <= i < b.len() implies !is_send(#[trigger] b[i]) by {
            assert(c[i] == b[i]);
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

impl<T: Copy> Core<T> {
    /// Structural invariants that hold after every step.
    pub closed spec fn inv(&self) -> bool {
        &&& self.disc.paths.wf()
        &&& self.disc.probes.wf()
        &&& self.disc.seen.wf()
        &&& self.disc.peer.wf()
        &&& match self.life.challenge {
            Some(ch) => self.route.remote is Direct && 1 <= ch.tries <= PROBE_TRIES,
            None => true,
        }
    }

    pub closed spec fn way(&self) -> Way {
        self.route.remote
    }

    /// The direct remote and its liveness challenge, if one is running.
    pub closed spec fn expiry(&self) -> Option<(Addr, Challenge<T>)> {
        match self.route.remote {
            Way::Direct(r) => match self.life.challenge {
                Some(ch) => Some((r, ch)),
                None => None,
            },
            _ => None,
        }
    }

    pub closed spec fn proofs(&self) -> Set<Addr> {
        proven(self.disc.paths.m())
    }

    pub closed spec fn clock_of(&self) -> Clock {
        self.route.clock
    }

    pub closed spec fn followed_of(&self) -> Option<(Clock, Way)> {
        self.route.followed
    }

    /// The latest attempt of a probe or the challenge of `a` carried `token`.
    pub closed spec fn carries(&self, a: Addr, token: u128) -> bool {
        self.disc.probes.carries(a, token) || match self.life.challenge {
            Some(c) => c.token == token && self.route.remote == Way::Direct(a),
            None => false,
        }
    }

    /// Deferred work: a pending network change counts 2, a resume 1.
    pub closed spec fn deferred(&self) -> int {
        (if self.disc.change != Change::No {
            2int
        } else {
            0
        }) + if self.life.resumed {
            1int
        } else {
            0
        }
    }

    /// Proofs other than the remote's.
    pub closed spec fn rest(&self) -> Set<Addr> {
        match self.route.remote {
            Way::Direct(r) => self.proofs().remove(r),
            _ => self.proofs(),
        }
    }

    /// Moves left: only replies add proofs and moving discards the others, so
    /// each other proof counts 2 and a direct remote 1.
    pub closed spec fn moves(&self) -> int {
        2 * self.rest().len() + if self.route.remote is Direct {
            1int
        } else {
            0
        }
    }

    /// Challenge attempts left (all of them, plus one, while a direct remote
    /// is unchallenged).
    pub closed spec fn chal(&self) -> int {
        match self.route.remote {
            Way::Direct(_) => match self.life.challenge {
                Some(ch) => PROBE_TRIES + 1 - ch.tries,
                None => PROBE_TRIES + 1,
            },
            _ => 0,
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

    /// Nothing the budget or the theorems read changed, but the probes and
    /// the path entries' failures, backoffs, and reflexive times.
    pub closed spec fn frame(&self, o: &Self) -> bool {
        &&& self.route.remote == o.route.remote
        &&& self.route.v4 == o.route.v4
        &&& self.route.v6 == o.route.v6
        &&& self.route.clock == o.route.clock
        &&& self.route.followed == o.route.followed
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
    {
    }
}

impl<T: Copy> Core<T> {
    /// The calm budget is bounded by constants but for the moves, which the
    /// proofs bound.
    pub proof fn lemma_budget_bounds(&self, view: Set<Addr>)
        requires
            self.inv(),
        ensures
            0 <= self.budget(view).0 <= 3,
            0 <= self.budget(view).1 <= 2 * self.proofs().len() + 1,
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

/// Where the remote may land: `Direct(a)` only if `a` is allowed and known.
#[verifier::prophetic]
pub open spec fn lands<F: Fn(Addr) -> bool>(w: Way, known: Set<Addr>, allowed: F) -> bool {
    match w {
        Way::Direct(a) => allowed.ensures((a,), true) && known.contains(a),
        _ => true,
    }
}

/// Leaving a direct remote forgets its proof (a move discards every proof
/// but the new remote's), so no later move of the same step returns to it.
pub open spec fn forgets<T: Copy>(c0: Core<T>, c1: Core<T>) -> bool {
    c0.way() is Direct && c1.way() != c0.way() ==> !c1.proofs().contains(c0.way()->Direct_0)
}

/// The challenged direct remote of `c` if the facts say its challenge's
/// deadline passed.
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

// ---- steps -------------------------------------------------------------
impl<T: Copy> Core<T> {
    pub fn new(now: T) -> (r: Self)
        ensures
            r.inv(),
            r.way() == Way::None,
            r.proofs() == Set::<Addr>::empty(),
    {
        Core {
            route: Route {
                remote: Way::None,
                leads: false,
                class: None,
                clock: Clock { moves: 0, echo: 0, follows: false },
                // The peer starts at the default clock with no observed source yet.
                followed: Some((Clock { moves: 0, echo: 0, follows: false }, Way::None)),
                v4: None,
                v6: None,
            },
            life: Life { challenge: None, answered: None, resumed: false, suspicion_at: now },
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
        }
    }

    /// Whether a candidate probe or the remote challenge is in flight for `a`.
    fn probing(&self, a: Addr) -> (r: bool)
        requires
            self.inv(),
        ensures
            self.disc.probes.m().contains_key(a) ==> r,
    {
        self.disc.probes.probing(&a) || (self.life.challenge.is_some() && self.route.remote
            == Way::Direct(a))
    }

    /// Switches the remote to `to` (no clock change: see [`Self::move_to`]).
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
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            quiet(final(out)@, old(out)@.len() as int),
            final(self).route.remote == to,
            final(self).route.clock == old(self).route.clock,
            final(self).route.followed == old(self).route.followed,
            final(self).life.challenge is None,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.want_round == old(self).disc.want_round,
            final(self).disc.round_at == old(self).disc.round_at,
            final(self).disc.seen == old(self).disc.seen,
            final(self).disc.peer == old(self).disc.peer,
            final(self).disc.change == old(self).disc.change,
            final(self).disc.moved == old(self).disc.moved,
            !(to is Direct) ==> final(self).route.v4 == old(self).route.v4 && final(self).route.v6
                == old(self).route.v6,
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) <==> old(self).proofs().contains(a) && to
                    == Way::Direct(a),
            final(self).moves() == if to is Direct {
                1int
            } else {
                0
            },
    {
        let from = self.route.remote;
        self.route.remote = to;
        self.life.suspicion_at = now;
        // Failures recorded while we had no path do not reflect current reachability.
        if from == Way::None {
            self.disc.paths.clear_failures(None);
        }
        let keep = match to {
            Way::Direct(a) => Some(a),
            _ => None,
        };
        self.disc.paths.forget_proofs(keep);
        self.life.challenge = None;
        self.life.answered = None;
        self.disc.punched = false;
        let ghost o0 = (*out)@;
        emit(out, Effect::Moved { from, to, why }, allowed);
        if let Way::Direct(r) = to {
            if is_v6(r) {
                self.route.v6 = Some(r);
            } else {
                self.route.v4 = Some(r);
            }
        }
        let ghost o1 = (*out)@;
        emit(out, Effect::Wake, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
            assert(self.rest() =~= Set::empty());
        }
    }

    /// Switches to `to` on a local decision, advances the path clock, and
    /// sends a keepalive on the new path so the peer follows and echoes.
    fn move_to<F: Fn(Addr) -> bool>(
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
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).route.remote == to,
            final(self).life.challenge is None,
            final(self).life.resumed == old(self).life.resumed,
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.want_round == old(self).disc.want_round,
            final(self).disc.round_at == old(self).disc.round_at,
            final(self).disc.change == old(self).disc.change,
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) <==> old(self).proofs().contains(a) && to
                    == Way::Direct(a),
            final(self).moves() == if to is Direct {
                1int
            } else {
                0
            },
    {
        let ghost o0 = (*out)@;
        if to == Way::None {
            self.set_remote(now, Way::None, why, out, allowed);
            let ghost o1 = (*out)@;
            emit(out, Effect::Rehandshake, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
            return;
        }
        self.set_remote(now, to, why, out, allowed);
        self.route.clock = self.route.clock.moved(false);
        self.route.followed = None;
        let ghost o1 = (*out)@;
        emit(out, Effect::Keepalive, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }
}

// ---- shared steps ------------------------------------------------------
impl<T: Copy> Core<T> {
    /// Emits a punch request if the policy allows some address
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
            final(self).frame(old(self)),
            final(self).disc.probes == old(self).disc.probes,
            final(self).disc.moved == old(self).disc.moved,
    {
        if reason == PunchReason::Promotion && self.disc.punched {
            return;
        }
        let may = match v.may_punch {
            Some(a) => allowed(a),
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

    /// Probes `a` if it is allowed and usable.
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
            final(self).frame(old(self)),
            final(self).disc.moved == old(self).disc.moved,
    {
        if !allowed(a) || !adv.usable(a) {
            return;
        }
        let token = adv.token();
        let next = adv.spacing_next();
        let now = adv.now();
        let moved = self.disc.moved;
        if self.disc.probes.start(a, token, now, next, moved) {
            let ghost o0 = (*out)@;
            emit(out, Effect::Probe { to: a, token }, allowed);
            let ghost o1 = (*out)@;
            emit(out, Effect::Wake, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
    }

    /// Probes each of `targets`, skipping the direct remote if `skip_remote`
    /// and addresses already probed if `skip_probing` (see [`Self::probe`]).
    fn probe_all<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        targets: &Vec<Addr>,
        skip_remote: bool,
        skip_probing: bool,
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
        {
            let a = targets[i];
            let skip = (skip_remote && self.route.remote == Way::Direct(a)) || (skip_probing
                && self.probing(a));
            if !skip {
                let ghost o0 = (*out)@;
                self.probe(a, adv, out, allowed);
                proof {
                    lemma_out_trans(old(out)@, o0, (*out)@, *allowed);
                }
            }
        }
    }

    /// Declares the direct remote dead and fails over to the best freshly
    /// proven path, else a relay, else no path (with a rehandshake).
    fn death<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            old(self).route.remote is Direct,
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).way() != old(self).way(),
            final(self).deferred() == old(self).deferred(),
            final(self).moves() < old(self).moves(),
    {
        let current = self.route.remote;
        let best = adv.best(&*self, current);
        // Clear prior backoffs because an unobserved network change may have
        // made previously failed candidates reachable; mark only the dead
        // remote as failed so its recovery later triggers a fresh round.
        self.disc.paths.clear_failures(None);
        if let Way::Direct(r) = current {
            self.disc.paths.fail_once(r);
        }
        let fallback = if v.relay {
            Way::Relay
        } else {
            Way::None
        };
        let to = match best {
            Some(a) => {
                if Way::Direct(a) != current && self.disc.paths.is_proven(&a) && allowed(a) {
                    Way::Direct(a)
                } else {
                    fallback
                }
            },
            None => fallback,
        };
        let now = adv.now();
        let ghost before = *self;
        proof {
            if let Way::Direct(a) = to {
                lemma_len_pos(before.rest(), a);
            }
        }
        if to == Way::None {
            let ghost o0 = (*out)@;
            self.set_remote(now, Way::None, Why::Death, out, allowed);
            let ghost o1 = (*out)@;
            emit(out, Effect::Rehandshake, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        } else {
            self.move_to(now, to, Why::Death, out, allowed);
        }
        self.disc.want_round = true;
        self.disc.round_at = Some(adv.climb_back());
    }

    /// Promotes to a proven path the heuristics pick, if it is allowed. Only
    /// the leader climbs from an existing path; a follower also promotes out
    /// of no path because any path beats none.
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
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).deferred() == old(self).deferred(),
            final(self).disc.probes == old(self).disc.probes,
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
            *final(self) == *old(self) || final(self).route.remote != old(self).route.remote,
    {
        if !v.leads && self.route.remote != Way::None {
            return;
        }
        match adv.climb(&*self) {
            Some(a) if self.route.remote != Way::Direct(a) && self.disc.paths.is_proven(&a)
                && allowed(a) => {
                let why = if self.route.remote == Way::None {
                    Why::Death
                } else {
                    Why::Up
                };
                let now = adv.now();
                proof {
                    lemma_len_pos(self.rest(), a);
                }
                self.move_to(now, Way::Direct(a), why, out, allowed);
                if why == Why::Up {
                    adv.took_move();
                }
            },
            _ => {},
        }
    }

    /// Challenges the direct remote unless it already is.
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
            final(self).deferred() == old(self).deferred(),
            old(self).route.remote is Direct ==> final(self).life.challenge is Some,
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        let r = match self.route.remote {
            Way::Direct(r) => r,
            _ => return,
        };
        if self.life.challenge.is_some() {
            return;
        }
        let (deadline, next_at) = adv.challenge_start();
        let token = adv.token();
        let now = adv.now();
        self.life.challenge = Some(
            Challenge {
                started: now,
                deadline,
                token,
                tries: 1,
                sent_at: now,
                next_at,
                after_move: self.disc.moved,
            },
        );
        let ghost o0 = (*out)@;
        emit(out, Effect::Challenging(r), allowed);
        if !v.hub {
            let ghost o1 = (*out)@;
            emit(out, Effect::WantRelay, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
        // Failover on death must only use paths proven after the challenge started.
        let ghost p0 = self.rest();
        self.disc.paths.forget_proofs(None);
        self.disc.probes.drop(&r);
        if allowed(r) {
            let ghost o1 = (*out)@;
            emit(out, Effect::Probe { to: r, token }, allowed);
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
        match (self.life.challenge, self.route.remote) {
            (Some(c), Way::Direct(r)) if c.token == token => {
                return Some(
                    Sent { to: r, challenge: true, at: c.sent_at, after_move: c.after_move },
                );
            },
            _ => {},
        }
        let to = self.disc.probes.find(token)?;
        let p = self.disc.probes.at(&to)?;
        let challenge = self.life.challenge.is_some() && self.route.remote == Way::Direct(to);
        Some(Sent { to, challenge, at: p.sent_at, after_move: p.after_move })
    }
}

// ---- events ------------------------------------------------------------
impl<T: Copy> Core<T> {
    /// A probe reply: proves its source if that is what was probed.
    fn on_reply<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        token: u128,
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
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs() + opt(from),
                *allowed,
            ),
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
        adv.measured(sent.at);
        // Send a keepalive over the now-verified bidirectional path after a
        // local network change.
        if self.route.remote == Way::Direct(from) && self.disc.moved && sent.after_move {
            self.disc.moved = false;
            emit(out, Effect::Keepalive, allowed);
        }
        let was_failing = self.disc.paths.info(&from).failures > 0;
        let now = adv.now();
        self.disc.paths.prove(from, now);
        self.disc.paths.clear_failures(Some(from));
        self.disc.probes.drop(&from);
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
        let ghost mid = *self;
        let ghost o1 = (*out)@;
        self.climb(v, adv, out, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }

    /// A probe from the peer: reply, remember the source as reflexive, and
    /// probe back if it outranks the remote.
    fn on_probe<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        token: u128,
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
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
    {
        let ghost o0 = (*out)@;
        let s = match from {
            // Relayed probes cannot verify direct reachability.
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
        emit(out, Effect::Reply { to: s, token }, allowed);
        // Do not clear `moved`: the probe may have targeted our old source address.
        if self.route.remote == Way::Direct(s) && self.disc.moved {
            let ghost o1 = (*out)@;
            emit(out, Effect::Keepalive, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
        let now = adv.now();
        self.disc.paths.reflect(s, now);
        // Probe back if the source outranks our current path; an in-flight
        // probe gets its retry budget reset at most once.
        if adv.probe_back(&*self, s) {
            if self.disc.probes.probing(&s) {
                let renewed = match self.disc.probes.at(&s) {
                    Some(p) => p.renewed,
                    None => true,
                };
                if !renewed {
                    self.disc.probes.renew(&s);
                }
            } else if !self.probing(s) {
                let ghost o1 = (*out)@;
                self.probe(s, adv, out, allowed);
                proof {
                    lemma_out_trans(o0, o1, (*out)@, *allowed);
                }
            }
        }
        let ghost o1 = (*out)@;
        self.climb(v, adv, out, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }

    /// The newest roaming packet on the top session (see the `route` module docs).
    fn roam<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        peer: Clock,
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
            final(self).way() != old(self).way() ==> lands(final(self).way(), opt(from), *allowed),
            // NoEcho.
            old(self).way() != Way::None && v.leads && taken(old(self).followed_of()) != Some(peer)
                && peer.echo != old(self).clock_of().moves ==> final(self).way() == old(self).way(),
    {
        let ghost o0 = (*out)@;
        let to = match from {
            Some(a) => Way::Direct(a),
            None => Way::Relay,
        };
        let taken_moves = self.route.followed.map(|(c, _): (Clock, Way)| c.moves);
        match follow(self.route.remote, self.route.clock, self.route.followed, v.leads, peer, to) {
            Verdict::Ignore => {
                self.route.clock.echo = peer.moves;
                return;
            },
            Verdict::Record => {
                self.route.clock.echo = peer.moves;
                self.route.followed = Some((peer, to));
                return;
            },
            Verdict::Follow => {},
        }
        self.route.clock.echo = peer.moves;
        // Distinguish following a peer path move from a pure source-address change.
        let new_moves = match taken_moves {
            Some(m) => m != peer.moves,
            None => true,
        };
        self.route.followed = Some((peer, to));
        let followable = match to {
            Way::Direct(a) => allowed(a) && adv.usable(a),
            Way::Relay => true,
            Way::None => false,
        };
        if to == self.route.remote || !followable {
            return;
        }
        let before = self.route.remote;
        let now = adv.now();
        self.set_remote(now, to, Why::Roam, out, allowed);
        self.route.clock = self.route.clock.moved(new_moves);
        // Send a keepalive on the new path if data is unanswered so the peer's
        // reply clears dead-peer detection.
        if v.dead {
            let ghost o1 = (*out)@;
            emit(out, Effect::Keepalive, allowed);
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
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

    #[allow(clippy::too_many_arguments)]
    fn on_handshake<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        from: Option<Addr>,
        message2: bool,
        dead: bool,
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
            final(self).way() != old(self).way() ==> lands(final(self).way(), opt(from), *allowed),
            // A handshake from elsewhere than the direct remote challenges it.
            from is Some && !message2 && old(self).way() is Direct && from != Some(
                old(self).way()->Direct_0,
            ) ==> final(self).way() == old(self).way() && final(self).life.challenge is Some,
    {
        let ghost o0 = (*out)@;
        // When a dead peer returns, reset candidate backoffs so direct paths
        // are retried immediately.
        if dead && self.disc.paths.any_failing() {
            self.disc.paths.clear_failures(None);
            self.disc.want_round = true;
        }
        let now = adv.now();
        match from {
            Some(a) => {
                // Adopt the handshake source only when we have no path;
                // otherwise wait for roaming packets on the new top session.
                if self.route.remote == Way::None && allowed(a) {
                    self.set_remote(now, Way::Direct(a), Why::Handshake, out, allowed);
                    self.disc.want_round = true;
                } else if message2 && self.route.remote != Way::Direct(a) && allowed(a)
                    && !self.probing(a) && adv.hint(&*self, a) {
                    // A message 2 from a higher-ranked address hints that it
                    // may work; probe it without moving.
                    self.probe(a, adv, out, allowed);
                }
            },
            None => {
                if self.route.remote == Way::None && v.relay {
                    self.set_remote(now, Way::Relay, Why::Handshake, out, allowed);
                    self.disc.want_round = true;
                }
            },
        }
        let ghost mid = *self;
        let ghost o1 = (*out)@;
        // A handshake from elsewhere than our direct remote suggests the peer
        // may no longer receive packets there; challenge it now.
        match self.route.remote {
            Way::Direct(r) if from != Some(r) => self.challenge_remote(v, adv, out, allowed),
            _ => {},
        }
        let ghost o2 = (*out)@;
        emit(out, Effect::Wake, allowed);
        proof {
            lemma_out_trans(o0, o1, o2, *allowed);
            lemma_out_trans(o0, o2, (*out)@, *allowed);
        }
    }

    fn on_relay_down<A: Advice<T>, F: Fn(Addr) -> bool>(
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
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() != old(self).way() ==> final(self).way() == Way::None,
    {
        if self.route.remote == Way::Relay && !v.relay {
            let now = adv.now();
            let ghost o0 = (*out)@;
            self.set_remote(now, Way::None, Why::Death, out, allowed);
            let ghost o1 = (*out)@;
            emit(out, Effect::Rehandshake, allowed);
            self.disc.want_round = true;
            self.disc.round_at = Some(adv.climb_back());
            proof {
                lemma_out_trans(o0, o1, (*out)@, *allowed);
            }
        }
    }

    /// A punch request: probe each allowed candidate (even if proven, to open
    /// our NAT), rate limited.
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
    {
        if !adv.punch_room() {
            emit(out, Effect::Ignored, allowed);
            return;
        }
        self.disc.peer = set_of(cands);
        let named = self.disc.peer.keys();
        self.probe_all(&named, false, true, adv, out, allowed);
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
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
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
    }

    /// Applies a local network change to an active tunnel. When `challenged`,
    /// a remote challenge follows and probes the direct remote itself.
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
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).disc.change == Change::No,
            final(self).life.resumed == old(self).life.resumed,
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
            final(self).disc.change == old(self).disc.change,
            final(self).life.resumed == old(self).life.resumed,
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
            self.probe_all(&targets, challenged, false, adv, out, allowed);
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
    {
        if self.disc.change == Change::Kept {
            self.disc.change = Change::Due;
            emit(out, Effect::Wake, allowed);
        }
    }

    /// The first outbound packet after an idle period: request a punch
    /// (unless a deferred network change sends its own) and challenge the
    /// direct remote on the next tick.
    fn on_idle_resume<F: Fn(Addr) -> bool>(&mut self, v: Facts, out: &mut Vec<Effect>, allowed: &F)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs() == old(self).proofs(),
            final(self).way() == old(self).way(),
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
        if let Way::Direct(_) = self.route.remote {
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
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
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
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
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
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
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
        {
            let a = targets[i];
            if adv.public(a) && self.route.remote != Way::Direct(a) {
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
                emit(out, Effect::Probe { to: a, token }, allowed);
                proof {
                    lemma_out_trans(old(out)@, o0, (*out)@, *allowed);
                }
            }
        }
    }

    /// Retries the challenge or, past its deadline, declares the remote
    /// dead: returns that remote (ghost). `late` is the remote whose
    /// challenge was past its deadline as the tick began (`Facts::late`),
    /// so it expires while the tick is still on it; a challenge started
    /// since asks `adv.deadline`.
    fn challenge_timers<A: Advice<T>, F: Fn(Addr) -> bool>(
        &mut self,
        v: Facts,
        late: Option<Addr>,
        adv: &mut A,
        out: &mut Vec<Effect>,
        allowed: &F,
    ) -> (expired: Ghost<Option<Addr>>)
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            forgets(*old(self), *final(self)),
            // Expiry is complete: the late remote, if still the remote, is
            // declared dead.
            late is Some && old(self).way() == Way::Direct(late.unwrap()) ==> expired@ == late,
            expired@ matches Some(r) ==> {
                &&& old(self).way() == Way::Direct(r)
                &&& final(self).way() != Way::Direct(r)
                &&& lands(final(self).way(), old(self).proofs(), *allowed)
            },
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        let r = match self.route.remote {
            Way::Direct(r) => r,
            _ => return Ghost(None),
        };
        if late == Some(r) {
            self.death(v, adv, out, allowed);
            return Ghost(Some(r));
        }
        let ch = match self.life.challenge {
            Some(ch) => ch,
            None => return Ghost(None),
        };
        if adv.deadline(&ch) {
            self.death(v, adv, out, allowed);
            return Ghost(Some(r));
        }
        // After the last try the next one is the deadline.
        if !adv.try_due(&ch) || ch.tries >= PROBE_TRIES {
            return Ghost(None);
        }
        // Probe alternative candidates once the first attempt goes unanswered.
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
            emit(out, Effect::Probe { to: r, token }, allowed);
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
        Ghost(None)
    }

    /// Probes all reachable candidates regardless of rank and requests a punch.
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
    {
        let targets = adv.recover_targets(&*self);
        let ghost o0 = (*out)@;
        self.probe_all(&targets, true, true, adv, out, allowed);
        let ghost o1 = (*out)@;
        self.punch(PunchReason::Recovery, v, out, allowed);
        proof {
            lemma_out_trans(o0, o1, (*out)@, *allowed);
        }
    }

    /// Polls for unanswered data and challenges a suspect direct remote.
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
            forall|view: Set<Addr>|
                #![trigger final(self).budget(view)]
                step_calm(old(self).budget(view), final(self).budget(view), old(out)@, final(out)@),
    {
        // Outbound sends bypass the path machine, so poll on the regular
        // check cadence instead of a separate timer.
        self.life.suspicion_at = adv.poll_next();
        let direct = matches!(self.route.remote, Way::Direct(_));
        if !direct || self.life.challenge.is_some() {
            return;
        }
        match adv.suspicion(&*self) {
            Suspicion::Due => self.challenge_remote(v, adv, out, allowed),
            Suspicion::At(t) => self.life.suspicion_at = t,
            Suspicion::Idle => {},
        }
    }

    /// A tick: deferred work, then (if any is due) the round, probe and
    /// challenge timers, and the suspicion poll. Returns (ghost) the
    /// challenged direct remote whose deadline had passed when the tick
    /// began: the tick leaves it.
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
            expired@ matches Some(r) ==> old(self).way() == Way::Direct(r) && final(self).way()
                != Way::Direct(r) && lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
            ),
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs(),
                *allowed,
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
        // The running challenge, if past its deadline as the tick begins.
        let late = match self.route.remote {
            Way::Direct(r) => if self.life.challenge.is_some() && v.late {
                Some(r)
            } else {
                None
            },
            _ => None,
        };
        let ghost c0 = *self;
        self.use_due(v, adv, out, allowed);
        let ghost c1 = *self;
        let ghost o1 = (*out)@;
        // If only the periodic suspicion poll is due, skip round and timer work.
        if late.is_none() && !self.disc.want_round && !adv.work_due(&*self) {
            self.check(v, adv, out, allowed);
            proof {
                lemma_calm_trans(
                    old(self).budget(w),
                    c1.budget(w),
                    self.budget(w),
                    o0,
                    o1,
                    (*out)@,
                    *allowed,
                );
            }
            return Ghost(late);
        }
        self.round(v, view, adv, out, allowed);
        let ghost c2 = *self;
        let ghost o2 = (*out)@;
        self.probe_timers(adv, out, allowed);
        let ghost c3 = *self;
        let ghost o3 = (*out)@;
        proof {
            self.lemma_frame(&c2, w);
        }
        let _expired = self.challenge_timers(v, late, adv, out, allowed);
        let ghost c4 = *self;
        let ghost o4 = (*out)@;
        self.check(v, adv, out, allowed);
        proof {
            // The late remote is left: by the challenge timers if the tick
            // is still on it, else it was left before and forgotten (so no
            // later move returns to it).
            lemma_calm_trans(old(self).budget(w), c1.budget(w), c2.budget(w), o0, o1, o2, *allowed);
            lemma_calm_trans(old(self).budget(w), c2.budget(w), c3.budget(w), o0, o2, o3, *allowed);
            lemma_calm_trans(old(self).budget(w), c3.budget(w), c4.budget(w), o0, o3, o4, *allowed);
            lemma_calm_trans(
                old(self).budget(w),
                c4.budget(w),
                self.budget(w),
                o0,
                o4,
                (*out)@,
                *allowed,
            );
        }
        Ghost(late)
    }

    /// After every event: refresh the cached class and bound the path table.
    fn settle<A: Advice<T>>(&mut self, remote: Way, adv: &A)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).proofs().subset_of(old(self).proofs()),
            final(self).way() == old(self).way(),
            final(self).life.challenge == old(self).life.challenge,
            final(self).disc.paths.m().len() <= MAX_PATHS || final(self).disc.paths.m() == old(
                self,
            ).disc.paths.m(),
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
            {
                self.disc.paths.unreflect(trim[i]);
            }
            let drop = adv.prune(&*self);
            let protect = match self.route.remote {
                Way::Direct(r) => Some(r),
                _ => None,
            };
            let ghost r0 = self.rest();
            self.disc.paths.prune(&drop, protect, MAX_PATHS);
            proof {
                vstd::set_lib::lemma_len_subset(self.rest(), r0);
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

impl<T: Copy> Core<T> {
    /// `ev` is a packet from the peer that, if we lead, has not echoed our
    /// latest move (and is not a repeat of the one we follow).
    pub closed spec fn unechoed(&self, ev: Ev, v: Facts) -> bool {
        match ev {
            Ev::Rx { clock, .. } => self.way() != Way::None && v.leads && taken(self.followed_of())
                != Some(clock) && clock.echo != self.clock_of().moves,
            _ => false,
        }
    }

    /// Handles one event (see module docs for verified guarantees). On a
    /// tick, returns (ghost) the challenged direct remote if `Facts::late` was
    /// set at tick start.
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
            // the step leaves the challenged direct remote (for a proven
            // path, the relay, or none).
            expired@ == if ev is Tick {
                expires(*old(self), v)
            } else {
                None
            },
            expired@ matches Some(r) ==> {
                &&& ev is Tick
                &&& old(self).way() == Way::Direct(r)
                &&& final(self).way() != Way::Direct(r)
                &&& lands(final(self).way(), old(self).proofs(), *allowed)
            },
            // A handshake from elsewhere than the direct remote challenges it.
            ({
                &&& ev is Handshake
                &&& !ev->Handshake_message2
                &&& ev->Handshake_from is Some
                &&& old(self).way() is Direct
                &&& ev->Handshake_from != Some(old(self).way()->Direct_0)
            }) ==> final(self).expiry() is Some && final(self).expiry().unwrap().0 == old(
                self).way()->Direct_0,
            final(self).inv(),
            // ProbeDenied: every probe and reply goes to an allowed address.
            out_ok(old(out)@, final(out)@, *allowed),
            // Known remotes: a new direct remote is allowed, and was proven
            // before or sent the packet that moved us.
            final(self).way() != old(self).way() ==> lands(
                final(self).way(),
                old(self).proofs() + heard(ev),
                *allowed,
            ),
            // ReplyProvesSource: only a reply proves an address, the reply's
            // own source, which a probe or the challenge of it carrying the
            // reply's token targeted.
            forall|a: Addr|
                #![trigger final(self).proofs().contains(a)]
                final(self).proofs().contains(a) && !old(self).proofs().contains(a) ==> replied(
                    ev,
                    a,
                ) && allowed.ensures((a,), true) && old(self).carries(a, token_of(ev)),
            // NoEcho.
            old(self).unechoed(ev, v) ==> final(self).way() == old(self).way(),
            // Calm: on a tick the budget never grows, and shrinks if anything is sent.
            ev is Tick ==> calm(
                old(self).budget(view@.to_set()),
                final(self).budget(view@.to_set()),
                old(out)@,
                final(out)@,
            ),
    {
        self.route.leads = v.leads;
        let remote = self.route.remote;
        let ghost c0 = *self;
        let ghost e = ev;
        let mut expired: Ghost<Option<Addr>> = Ghost(None);
        match ev {
            Ev::Rx { from, clock } => self.roam(from, clock, v, adv, out, allowed),
            Ev::Probe { from, token } => self.on_probe(from, token, v, adv, out, allowed),
            Ev::Reply { from, token } => self.on_reply(from, token, v, adv, out, allowed),
            Ev::Handshake { from, message2, cands, dead } => {
                self.disc.peer = set_of(&cands);
                self.on_handshake(from, message2, dead, v, adv, out, allowed);
            },
            Ev::PunchRequest { cands } => self.on_punch_request(&cands, adv, out, allowed),
            Ev::NetworkChange => self.on_network_change(v, adv, out, allowed),
            Ev::OwnCandidates => self.on_own_candidates(v, adv, out, allowed),
            Ev::IdleResume => self.on_idle_resume(v, out, allowed),
            Ev::TrafficCheck => self.on_traffic_check(v, adv, out, allowed),
            Ev::RelayDown => self.on_relay_down(v, adv, out, allowed),
            Ev::Tick => {
                expired = self.tick(v, view, adv, out, allowed);
            },
        }
        let ghost c1 = *self;
        self.settle(remote, adv);
        proof {
            let w = view@.to_set();
        }
        expired
    }

    /// Sets the initial remote from the first handshake: its source if
    /// `allowed` approves it, else the relay (as for a relayed handshake).
    pub fn start<F: Fn(Addr) -> bool>(
        &mut self,
        now: T,
        from: Option<Addr>,
        out: &mut Vec<Effect>,
        allowed: &F,
    )
        requires
            old(self).inv(),
            forall|x: Addr| allowed.requires((x,)),
        ensures
            final(self).inv(),
            out_ok(old(out)@, final(out)@, *allowed),
            quiet(final(out)@, old(out)@.len() as int),
            final(self).way() == Way::Relay || (from is Some && final(self).way() == Way::Direct(
                from.unwrap(),
            )),
            from is Some && (forall|b: bool| allowed.ensures((from.unwrap(),), b) ==> b)
                ==> final(self).way() == Way::Direct(from.unwrap()),
            lands(final(self).way(), opt(from), *allowed),
            final(self).proofs().subset_of(old(self).proofs()),
    {
        let to = match from {
            Some(a) => if allowed(a) {
                Way::Direct(a)
            } else {
                Way::Relay
            },
            None => Way::Relay,
        };
        if to != self.route.remote {
            self.set_remote(now, to, Why::Handshake, out, allowed);
        }
    }
}

/// Isolation: when nothing is allowed (below `Level::Direct`), a step sends
/// no probe, reply, or punch request, adopts no direct remote, and proves
/// nothing.
pub proof fn isolation<T: Copy, F: Fn(Addr) -> bool>(
    c0: Core<T>,
    c1: Core<T>,
    ev: Ev,
    allowed: F,
    o0: Seq<Effect>,
    o1: Seq<Effect>,
)
    requires
        forall|a: Addr, b: bool| allowed.ensures((a,), b) ==> !b,
        out_ok(o0, o1, allowed),
        c1.way() != c0.way() ==> lands(c1.way(), c0.proofs() + heard(ev), allowed),
        forall|a: Addr|
            #![trigger c1.proofs().contains(a)]
            c1.proofs().contains(a) && !c0.proofs().contains(a) ==> replied(ev, a)
                && allowed.ensures((a,), true) && c0.carries(a, token_of(ev)),
    ensures
        forall|i: int|
            o0.len() <= i < o1.len() ==> !(#[trigger] o1[i] is Probe) && !(o1[i] is Reply) && !(
            o1[i] is Punch),
        c1.way() != c0.way() ==> !(c1.way() is Direct),
        c1.proofs().subset_of(c0.proofs()),
{
    assert forall|i: int| o0.len() <= i < o1.len() implies !(#[trigger] o1[i] is Probe) && !(
    o1[i] is Reply) && !(o1[i] is Punch) by {
        if o1[i] is Punch {
            let a = choose|a: Addr| #[trigger] allowed.ensures((a,), true);
        }
    }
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

    pub fn clock(&self) -> Clock {
        self.route.clock
    }

    pub fn followed(&self) -> Option<(Clock, Way)> {
        self.route.followed
    }

    /// Most recent direct remote per address family (`[IPv4, IPv6]`).
    pub fn remembered(&self) -> [Option<Addr>; 2] {
        [self.route.v4, self.route.v6]
    }

    pub fn challenge(&self) -> Option<&Challenge<T>> {
        self.life.challenge.as_ref()
    }

    pub fn answered(&self) -> Option<T> {
        self.life.answered
    }

    pub fn resumed(&self) -> bool {
        self.life.resumed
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
            || (self.life.challenge.is_some() && self.route.remote == Way::Direct(a))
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
