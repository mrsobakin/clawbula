//! Per-peer session and handshake state machine ([`Tunnel`]).
//!
//! Manages sending session selection, session expiry/eviction, rehandshakes,
//! and handshake retry attempts. Both peers execute the same rules so crossing
//! handshakes and session transitions converge symmetrically.
//!
//! Like WireGuard, a tunnel holds at most three sessions:
//! - `current`: active sending session (initiated locally, or answered once
//!   confirmed by the peer's first packet).
//! - `previous`: receive-only session kept while in-flight packets arrive
//!   after a switch, or a displaced responder session (see [`Tunnel::displace`]).
//! - `next`: single pending handshake slot (either our attempt's open round or
//!   an unconfirmed responder session waiting for the initiator's first packet).
//!
//! Switching `current` evicts any existing `previous` session.
//!
//! Sessions and handshake rounds are `u32` IDs (local indexes); the caller
//! keeps their crypto state, packet queues, and round payloads. Everything a
//! step reads about them and the peer's timers comes from a per-step
//! [`Snapshot`]. Building a new round is split into [`Action::Build`] and
//! [`Event::Built`] so state transitions never block on crypto or table locks.
//!
//! Verus verifies [`Tunnel::handle`] directly on the production code below;
//! `tunnel_theorems.rs` states the guarantees (slot safety, crossing
//! handshakes, displacement/orphan rules, retries, outage progress, and
//! unbounded calmness) using the spec vocabulary in `tunnel_spec.rs`. All
//! times inside `verus!` are in nanoseconds (`*_NS`).

// Verus verifies neither `Option` combinators taking closures nor `if let` chains.
#![allow(clippy::collapsible_if, clippy::manual_map, clippy::manual_filter)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::SocketAddr;
use core::time::Duration;

use vstd::prelude::*;

use crate::Instant;
use crate::path::{Candidates, Random};
use crate::time::jitter_range;

// Ghost code only: erased from ordinary builds.
#[cfg(verus_keep_ghost)]
#[path = "tunnel_spec.rs"]
pub(crate) mod spec;
#[cfg(verus_keep_ghost)]
#[path = "tunnel_theorems.rs"]
pub(crate) mod theorems;

#[cfg(verus_keep_ghost)]
use spec::*;
#[cfg(verus_keep_ghost)]
use theorems::*;

/// Passive keepalive delay after receiving authenticated data without sending
/// anything back, scaled by `1 ± KEEPALIVE_JITTER` per mille.
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_nanos(KEEPALIVE_NS);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Dead-peer timeout: if outbound data goes unacknowledged for this long,
/// trigger a new handshake.
pub const DEAD_PEER_TIMEOUT: Duration = Duration::from_nanos(DEAD_PEER_NS);
/// Lifetime after which an unconfirmed responder session may be dropped as an
/// orphan (message 2 lost or peer moved on).
pub const UNCONFIRMED_TIMEOUT: Duration = Duration::from_nanos(UNCONFIRMED_NS);

const _: () = assert!(
    DEAD_PEER_TIMEOUT.as_nanos() == KEEPALIVE_TIMEOUT.as_nanos() + REKEY_TIMEOUT.as_nanos()
);

// Maximum jittered passive keepalive must arrive before the peer's dead-peer timeout.
const _: () = assert!(
    jitter_range(KEEPALIVE_TIMEOUT, KEEPALIVE_JITTER)
        .1
        .as_millis()
        + 1000
        < DEAD_PEER_TIMEOUT.as_millis()
);

/// Minimum possible jittered passive keepalive delay.
pub const KEEPALIVE_EARLIEST: Duration = jitter_range(KEEPALIVE_TIMEOUT, KEEPALIVE_JITTER).0;

// The verified jitter bounds are the jitter ranges.
const _: () = {
    let k = jitter_range(KEEPALIVE_TIMEOUT, KEEPALIVE_JITTER);
    let c = jitter_range(CHECK_INTERVAL, CHECK_JITTER);
    assert!(k.0.as_nanos() == KEEPALIVE_LO_NS as u128 && k.1.as_nanos() == KEEPALIVE_HI_NS as u128);
    assert!(c.0.as_nanos() == CHECK_LO_NS as u128 && c.1.as_nanos() == CHECK_HI_NS as u128);
};

// Confirmation test retries must complete before the earliest passive keepalive.
const _: () =
    assert!(CONFIRM_GAP.as_millis() * (CONFIRM_TRIES as u128 - 1) < KEEPALIVE_EARLIEST.as_millis());

/// Mean interval between periodic session/timer checks (scaled by `1 ±
/// CHECK_JITTER` per mille).
pub const CHECK_INTERVAL: Duration = Duration::from_nanos(CHECK_INTERVAL_NS);
pub const FIRST_CHECK: Duration = Duration::from_nanos(FIRST_CHECK_NS);
/// Silence period after which `previous` is removed once the peer has sent on `current`.
pub const ALTERNATE_SILENCE: Duration = Duration::from_nanos(ALTERNATE_SILENCE_NS);
/// Interval between confirmation `TestRequest` retries on a newly initiated session.
pub const CONFIRM_GAP: Duration = Duration::from_nanos(CONFIRM_GAP_NS);

/// Minimum wait before retrying a handshake round.
/// Because each retry cancels the prior round, the first wait must exceed
/// typical high-latency RTTs (intercontinental or relayed).
pub const MIN_ROUND: Duration = Duration::from_nanos(MIN_ROUND_NS);

verus! {

broadcast use prefixes;

// ---- timing constants (nanoseconds) ---------------------------------------

pub const KEEPALIVE_NS: u64 = 10_000_000_000;
pub const DEAD_PEER_NS: u64 = 15_000_000_000;
pub const UNCONFIRMED_NS: u64 = DEAD_PEER_NS;
pub const CHECK_INTERVAL_NS: u64 = 5_000_000_000;
pub const FIRST_CHECK_NS: u64 = 1_000_000_000;
pub const ALTERNATE_SILENCE_NS: u64 = 10_000_000_000;
pub const CONFIRM_GAP_NS: u64 = 1_000_000_000;
pub const MIN_ROUND_NS: u64 = 250_000_000;
/// Jitter of [`KEEPALIVE_TIMEOUT`] and [`CHECK_INTERVAL`], per mille.
pub const KEEPALIVE_JITTER: u16 = 200;
pub const CHECK_JITTER: u16 = 200;
/// Number of initial rekey attempts sent only to the active direct remote.
pub const REKEY_DIRECT_TRIES: u8 = 3;
pub const CONFIRM_TRIES: u8 = 5;
const CHECK_GAP_NS: u64 = 1_000_000;
const KEEPALIVE_LO_NS: u64 = 8_000_000_000;
const KEEPALIVE_HI_NS: u64 = 12_000_000_000;
const CHECK_LO_NS: u64 = 4_000_000_000;
const CHECK_HI_NS: u64 = 6_000_000_000;

/// Proven upper bound on the actions one [`Tunnel::handle`] step emits.
pub const MAX_ACTIONS: usize = 22;

fn later(at: Instant, d: u64) -> (r: Instant)
    ensures
        r.nanos() == plus(at.nanos(), d),
{
    let n = at.as_nanos();
    Instant::from_nanos(
        if n > u64::MAX - d {
            u64::MAX
        } else {
            n + d
        },
    )
}

fn passed(now: u64, at: u64, w: u64) -> (r: bool)
    ensures
        r == (now >= at + w),
{
    now >= at && now - at >= w
}

fn earliest(a: Instant, b: Instant) -> (r: Instant)
    ensures
        r == if a.nanos() <= b.nanos() {
            a
        } else {
            b
        },
{
    if a.as_nanos() <= b.as_nanos() {
        a
    } else {
        b
    }
}

/// Randomness for timer jitter ([`Random::jitter`], in nanoseconds).
pub trait Jitter {
    /// Scales `d` by a random factor in `1 ± per_mille / 1000`.
    fn jitter_nanos(&mut self, d: u64, per_mille: u16) -> u64;
}

/// A jittered delay, clamped to its range `lo..=hi` (whatever the source draws).
fn jittered<R: Jitter>(rng: &mut R, d: u64, per_mille: u16, lo: u64, hi: u64) -> (r: u64)
    requires
        lo <= hi,
    ensures
        lo <= r <= hi,
{
    let j = rng.jitter_nanos(d, per_mille);
    if j < lo {
        lo
    } else if j > hi {
        hi
    } else {
        j
    }
}

// ---- crossing order -------------------------------------------------------

/// Total order for resolving crossing handshakes: message 1 timestamp, then
/// initiator static public key. Both peers observe both message 1s and choose
/// the higher `Order` as winner ([`Tunnel::answers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Order {
    pub time: u64,
    pub initiator: [u8; 32],
}

/// Lexicographic `a < b` on 32-byte keys.
fn key_less(a: &[u8; 32], b: &[u8; 32]) -> (r: bool)
    ensures
        r == key_lt(a@, b@),
{
    let mut i: usize = 0;
    while i < 32
        invariant
            0 <= i <= 32,
            a@.len() == 32,
            b@.len() == 32,
            a@.subrange(0, i as int) == b@.subrange(0, i as int),
        decreases 32 - i,
    {
        if a[i] != b[i] {
            proof {
                assert forall|j: int|
                    0 <= j < 32 && a@.subrange(0, j) == b@.subrange(0, j) && #[trigger] a@[j]
                        < b@[j] implies j == i by {
                    if j < i {
                        assert(b@.subrange(0, i as int)[j] == b@[j]);
                    }
                    if j > i {
                        assert(b@.subrange(0, j)[i as int] == b@[i as int]);
                    }
                }
            }
            return a[i] < b[i];
        }
        i += 1;
    }
    proof {
        assert forall|j: int|
            0 <= j < 32 && a@.subrange(0, j) == b@.subrange(0, j) implies !(#[trigger] a@[j]
            < b@[j]) by {
            assert(b@.subrange(0, 32)[j] == b@[j]);
        }
    }
    false
}

/// `a < b` in [`Order`]'s derived order (checked against it by the tests).
fn order_less(a: &Order, b: &Order) -> (r: bool)
    ensures
        r == order_lt(*a, *b),
{
    a.time < b.time || (a.time == b.time && key_less(&a.initiator, &b.initiator))
}

/// Disposition for an incoming handshake message 1 that passed replay,
/// certificate, and isolation checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Message1 {
    /// Duplicate of the message 1 whose responder session is still waiting:
    /// resend the cached message 2.
    Again,
    /// Duplicate timestamp, but its session is no longer waiting: treat as replay.
    Replayed,
    /// Record timestamp (blocking duplicates) without answering: our open
    /// round has a higher [`Order`] and wins the crossing ([`Tunnel::answers`]).
    Crossed,
    /// Record timestamp and answer with a new responder session ([`Event::Answered`]).
    Answer,
}

/// Classifies an incoming message 1 given whether it is a `copy` of the newest
/// accepted timestamp, whether that session is still `waiting`, and whether
/// our open round beats it (`ours_wins`).
pub fn message1(copy: bool, waiting: bool, ours_wins: bool) -> (m: Message1)
    ensures
        message1_verdict(copy, waiting, ours_wins, m),
{
    match (copy, waiting, ours_wins) {
        (true, true, _) => Message1::Again,
        (true, false, _) => Message1::Replayed,
        (false, _, true) => Message1::Crossed,
        (false, _, false) => Message1::Answer,
    }
}

/// Reason for a rehandshake ([`Action::Rekeying`]) or session removal ([`Action::Removed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Why {
    Age,
    NoPath,
    /// Dead-peer timer expired.
    NoAnswer,
    /// Message counter reached the rekey threshold.
    CounterRekey,
    Expired,
    /// Responder session was never confirmed by the initiator.
    NeverConfirmed,
    CounterSpent,
    /// `previous` session remained silent after the peer moved to `current`.
    Silent,
    /// Unconfirmed `next` session replaced by a newer peer handshake ([`Tunnel::displace`]).
    Replaced,
    /// `previous` session evicted by a session switch.
    Evicted,
    /// Session certificate is no longer valid ([`Facts::invalid`]).
    Invalid(&'static str),
    /// Tunnel closed locally ([`Event::Close`]).
    Closed,
}

/// Linear-backoff handshake retry schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timing {
    /// Attempt `n` waits `max(n * try_interval, MIN_ROUND)` (nanoseconds).
    pub(crate) try_interval: u64,
    pub(crate) retries: u8,
}

impl Timing {
    /// The wait after attempt `n`, in nanoseconds ([`Timing::wait`]).
    pub const fn wait_nanos(&self, n: u8) -> u64 {
        let most = if self.retries > 1 {
            self.retries
        } else {
            1
        };
        let k = if n < most {
            n
        } else {
            most
        };
        let w = match self.try_interval.checked_mul(k as u64) {
            Some(w) => w,
            None => u64::MAX,
        };
        if w > MIN_ROUND_NS {
            w
        } else {
            MIN_ROUND_NS
        }
    }
}

/// What a step knows about one session: fixed at its handshake (`id`,
/// `initiator`, `created`, `from`, `cands`) or read from the data path when
/// the step starts.
///
/// `from` and `cands` are generic only so the verifier treats them as opaque:
/// the tunnel never reads them (they are for [`crate::peer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Facts<A = Option<SocketAddr>, C = Candidates> {
    pub id: u32,
    /// True if we initiated the session (the peer already holds it via message 2).
    pub initiator: bool,
    pub created: Instant,
    /// Source address of the handshake (`None` if relayed), for [`crate::peer`].
    pub from: A,
    /// Address candidates the peer advertised in the handshake, for [`crate::peer`].
    pub cands: C,
    pub last_rx: Option<Instant>,
    pub expires: Option<Instant>,
    /// True if the session's send counter is exhausted.
    pub spent: bool,
    /// A rejection reason if the session's certificate is no longer valid.
    /// Read only by the periodic check, so callers may leave it `None` unless
    /// [`Tunnel::check_due`].
    pub invalid: Option<&'static str>,
    /// True if the message counter passed the soft rehandshake threshold.
    pub counter_rekey: bool,
}

/// Everything a [`Tunnel`] step reads from outside the machine: the facts of
/// every session it holds or is handed, and the peer's data-path timers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot<A = Option<SocketAddr>, C = Candidates> {
    pub sessions: Vec<Facts<A, C>>,
    pub dead_since: Option<Instant>,
    pub keepalive_since: Option<Instant>,
    pub last_tx: Option<Instant>,
    pub last_peer_rx: Option<Instant>,
}

/// What the tunnel reads about one session (times in nanoseconds).
#[derive(Debug, Clone, Copy)]
pub struct Seen {
    pub initiator: bool,
    pub created: u64,
    pub last_rx: Option<u64>,
    pub expires: Option<u64>,
    pub spent: bool,
    pub invalid: Option<&'static str>,
    pub counter_rekey: bool,
}

fn opt_nanos(t: Option<Instant>) -> (r: Option<u64>)
    ensures
        r == ns(t),
{
    match t {
        Some(t) => Some(t.as_nanos()),
        None => None,
    }
}

impl<A, C> Snapshot<A, C> {
    /// What the snapshot says about session `id` ([`Facts::GONE`] if nothing).
    pub fn seen(&self, id: u32) -> (r: Seen)
        ensures
            r == seen(*self, id),
    {
        let mut i: usize = 0;
        proof {
            assert(self.sessions@.skip(0) =~= self.sessions@);
        }
        while i < self.sessions.len()
            invariant
                i <= self.sessions@.len(),
                lookup(self.sessions@, id) == lookup(self.sessions@.skip(i as int), id),
            decreases self.sessions@.len() - i,
        {
            let f = &self.sessions[i];
            if f.id == id {
                return Seen {
                    initiator: f.initiator,
                    created: f.created.as_nanos(),
                    last_rx: opt_nanos(f.last_rx),
                    expires: opt_nanos(f.expires),
                    spent: f.spent,
                    invalid: f.invalid,
                    counter_rekey: f.counter_rekey,
                };
            }
            proof {
                assert(self.sessions@.skip(i as int).skip(1) =~= self.sessions@.skip(i + 1));
            }
            i += 1;
        }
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
}

impl Seen {
    fn live(&self, now: u64) -> (r: bool)
        ensures
            r == live(*self, now),
    {
        match self.expires {
            Some(e) => now < e,
            None => true,
        }
    }

    fn proven(&self) -> (r: bool)
        ensures
            r == proven(*self),
    {
        self.last_rx.is_some()
    }

    /// True for a responder session that has not yet received any packet from the initiator.
    fn unconfirmed(&self) -> (r: bool)
        ensures
            r == unconfirmed(*self),
    {
        !self.initiator && !self.proven()
    }

    fn young(&self, now: u64) -> (r: bool)
        ensures
            r == young(*self, now),
    {
        !passed(now, self.created, UNCONFIRMED_NS)
    }

    /// `o` received traffic at least [`UNCONFIRMED_TIMEOUT`] after `self` was created.
    fn heard_late(&self, o: &Seen) -> (r: bool)
        ensures
            r == heard_late(*self, *o),
    {
        match o.last_rx {
            Some(r) => passed(r, self.created, UNCONFIRMED_NS),
            None => false,
        }
    }

    fn quiet_since(&self) -> u64 {
        match self.last_rx {
            Some(r) => r,
            None => self.created,
        }
    }

    fn silent(&self, now: u64) -> bool {
        passed(now, self.quiet_since(), ALTERNATE_SILENCE_NS)
    }
}

/// Per-step action list.
pub type Actions = Vec<Action>;

/// Newly constructed handshake round returned via [`Event::Built`].
/// `order` is `None` for certificate requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Built {
    pub index: u32,
    pub order: Option<Order>,
}

/// Result of receiving a valid message 2 for an open round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Answer {
    /// Session belongs to this peer; install it here.
    Peer(u32),
    /// Peer's certificate resolved to a different overlay address; the caller
    /// installs the session on that tunnel instead.
    Elsewhere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(inconsistent_fields)]
pub enum Event {
    /// Outbound traffic needs a session; start an attempt if none can send.
    Want,
    /// We answered the peer's message 1 ([`Tunnel::answers`]).
    Answered(u32),
    /// Install a session created by a round under another address ([`Answer::Elsewhere`]).
    Install(u32),
    Completed { round: u32, answer: Answer },
    FirstRx(u32),
    /// Request a rekey of `index` (ignored if `index` is not the active primary).
    Rekey { index: u32, why: Why },
    NoPath,
    /// Peer static key learned or changed during the open round; retry immediately.
    Retry,
    /// Response to [`Action::Build`]; `None` if building a round failed.
    Built { tries: u8, round: Option<Built> },
    /// Tear down all local sessions silently (no close message on the wire,
    /// matching WireGuard; IK handshakes re-establish immediately).
    Close { why: Why },
    Tick,
}

/// Target scope for a handshake attempt's message 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Send only to the active direct remote (initial rekey attempts).
    Remote,
    /// Send to all known peer addresses and relays.
    All,
}

/// Outcome of a finished handshake attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum End {
    Completed,
    /// Ended because a different proven primary session took over.
    Superseded,
    /// Completed under a different peer address.
    Elsewhere,
    /// Out of tries: the attempt `started` then and was a `rekey` or not.
    GaveUp { tries: u8, started: Instant, rekey: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Construct a new handshake round for attempt `tries` and return it via [`Event::Built`].
    Build { tries: u8 },
    Send { round: u32, tries: u8, scope: Scope },
    /// Register `round` index to accept message 2 replies.
    Opened(u32),
    /// Unregister `round` index.
    Shut(u32),
    Rekeying { why: Why },
    /// Attempt finished: the caller hands its queued packets to session `on`
    /// (`None` means drop them).
    Done { on: Option<u32>, end: End },
    Installed(u32),
    Removed { s: u32, why: Why },
    /// Active sending session changed (`None` if no sendable session remains).
    Primary(Option<u32>),
    Test(u32),
    Keepalive(u32),
    /// Newest live peer-proven session changed. Only packets on `Top`, a newer
    /// session, or `Primary` may roam the remote address.
    Top(Option<u32>),
    /// Mark peer dead until a response arrives (`disarm` clears the dead-peer timer).
    Dead { disarm: bool },
    /// Last session removed; caller should disarm dead-peer detection.
    Down { why: Why },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Round {
    pub index: u32,
    pub order: Option<Order>,
}

/// A handshake attempt. Its queued packets stay with the caller until
/// [`Action::Done`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Attempt {
    /// True for a rekey of an established tunnel (first tries use `Scope::Remote`).
    pub rekey: bool,
    /// Primary session index when the attempt started; switching to a
    /// different proven primary supersedes the attempt.
    pub from: Option<u32>,
    pub started: Instant,
    pub tries: u8,
    /// An [`Action::Build`] for `tries` is outstanding: only its
    /// [`Event::Built`] may open a round (a duplicate is shut, not sent).
    pub awaiting: bool,
    pub next_at: Instant,
    /// Active round; starting a new round cancels the previous one.
    pub round: Option<Round>,
}

/// Repeated `TestRequest` confirmation state for a newly initiated session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Confirm {
    pub index: u32,
    pub left: u8,
    pub next_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tunnel {
    pub(crate) timing: Timing,
    pub(crate) current: Option<u32>,
    pub(crate) previous: Option<u32>,
    /// Unconfirmed responder session; mutually exclusive with `attempt.round`.
    pub(crate) next: Option<u32>,
    pub(crate) attempt: Option<Attempt>,
    pub(crate) confirm: Option<Confirm>,
    pub(crate) check_at: Option<Instant>,
    /// Timestamp of the last periodic check, used to detect traffic for `counter_rekey`.
    pub(crate) looked_at: Option<Instant>,
    pub(crate) published: Option<u32>,
    pub(crate) published_top: Option<u32>,
}

/// Session slot identifier (ordered matching [`Tunnel::sessions`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Current,
    Previous,
    Next,
}

fn emit(out: &mut Vec<Action>, a: Action)
    ensures
        pushed(old(out)@, final(out)@, a),
{
    out.push(a);
    proof {
        lemma_pushed(old(out)@, a);
    }
}

fn scope(a: &Attempt) -> (s: Scope)
    ensures
        s == scope_of(*a),
{
    if a.rekey && a.tries <= REKEY_DIRECT_TRIES {
        Scope::Remote
    } else {
        Scope::All
    }
}

impl Tunnel {
    pub fn new(timing: Timing) -> (t: Tunnel)
        ensures
            inv(t),
            !holds(t),
            tries(t) is None,
            timing_of(t) == timing,
    {
        Tunnel {
            timing,
            current: None,
            previous: None,
            next: None,
            attempt: None,
            confirm: None,
            check_at: None,
            looked_at: None,
            published: None,
            published_top: None,
        }
    }

    fn holds(&self) -> (r: bool)
        ensures
            r == holds(*self),
    {
        self.current.is_some() || self.previous.is_some() || self.next.is_some()
    }

    /// `index` if a slot holds that session.
    pub fn session(&self, index: u32) -> (r: Option<u32>)
        ensures
            r is Some <==> held(*self, index),
            r is Some ==> r == Some(index),
    {
        if self.current == Some(index) || self.previous == Some(index) || self.next == Some(index) {
            Some(index)
        } else {
            None
        }
    }

    pub fn open_round(&self) -> (r: Option<u32>)
        ensures
            r == open_round(*self),
    {
        match self.attempt {
            Some(a) => match a.round {
                Some(r) => Some(r.index),
                None => None,
            },
            None => None,
        }
    }

    /// Whether `ev` keeps the caller's `contract` (newly allocated indices
    /// are unused; a local close is never judged): [`Tunnel::handle`] drops
    /// events that break it.
    pub fn contract_ok(&self, ev: &Event) -> (r: bool)
        ensures
            r == contract(*self, *ev),
    {
        match *ev {
            Event::Install(s) => self.open_round() != Some(s),
            Event::Built { round: Some(r), .. } => self.session(r.index).is_none(),
            Event::Close { why } => !matches!(why, Why::NeverConfirmed | Why::Replaced),
            _ => true,
        }
    }

    /// True if the periodic check runs on the next step at `now`, the only
    /// one that reads [`Facts::invalid`].
    pub fn check_due(&self, now: Instant) -> (r: bool)
        ensures
            r == check_due(*self, now.nanos()),
    {
        match self.check_at {
            Some(t) => now.as_nanos() >= t.as_nanos(),
            None => false,
        }
    }

    /// Returns the active sending session (`current` if live).
    pub fn primary<A, C>(&self, now: Instant, v: &Snapshot<A, C>) -> (r: Option<u32>)
        ensures
            r == primary(*self, *v, now.nanos()),
    {
        match self.current {
            Some(s) => if v.seen(s).live(now.as_nanos()) {
                Some(s)
            } else {
                None
            },
            None => None,
        }
    }

    /// Returns the newest live peer-proven session (`current` if proven, else
    /// `previous` if proven). A newly initiated rekey does not become `top`
    /// until the peer sends on it, so packets on `previous` can still roam.
    pub fn top<A, C>(&self, now: Instant, v: &Snapshot<A, C>) -> (r: Option<u32>)
        ensures
            r == top(*self, *v, now.nanos()),
    {
        let now = now.as_nanos();
        if let Some(s) = self.current {
            let f = v.seen(s);
            if f.live(now) && f.proven() {
                return self.current;
            }
        }
        if let Some(s) = self.previous {
            let f = v.seen(s);
            if f.live(now) && f.proven() {
                return self.previous;
            }
        }
        None
    }

    /// Returns whether to answer a peer's message 1 with order `theirs`.
    ///
    /// Crossing handshakes are resolved by [`Order`]: the higher order wins on
    /// both peers. The winner ignores the lower-ordered message 1, while the
    /// loser answers it and cancels its own open round ([`Event::Answered`]).
    /// Because a peer never opens a new round while an answered session is
    /// pending, both sides cannot mutually yield. Certificate requests have no
    /// `Order` and always yield.
    pub fn answers(&self, theirs: Order) -> (r: bool)
        ensures
            r == answers(*self, theirs),
    {
        match self.attempt {
            Some(a) => match a.round {
                Some(r) => match r.order {
                    Some(o) => order_less(&o, &theirs),
                    None => true,
                },
                None => true,
            },
            None => true,
        }
    }

    // ---- removal ------------------------------------------------------

    /// Finalizes removal of session `s` after it has been taken from its slot.
    fn removed(&mut self, s: u32, why: Why, out: &mut Vec<Action>)
        requires
            taken(*old(self), s),
            clean_taken(*old(self), old(out)@),
            !removes(old(out)@, s),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            gains(*old(self), old(out)@, *final(self), final(out)@, s),
            shrinks(*old(self), old(out)@, *final(self), final(out)@),
            adds(old(out)@, final(out)@, Action::Removed { s, why }),
            // `Down` exactly when nothing is left held.
            final(out)@ == if holds(*final(self)) {
                old(out)@.push(Action::Removed { s, why })
            } else {
                old(out)@.push(Action::Removed { s, why }).push(Action::Down { why })
            },
            final(self).current == old(self).current,
            final(self).previous == old(self).previous,
            final(self).next == old(self).next,
            final(out)@.len() <= old(out)@.len() + 2,
    {
        if let Some(k) = self.confirm {
            if k.index == s {
                self.confirm = None;
            }
        }
        emit(out, Action::Removed { s, why });
        if !self.holds() {
            self.check_at = None;
            self.looked_at = None;
            emit(out, Action::Down { why });
        }
    }

    fn remove(&mut self, index: u32, why: Why, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            shrinks(*old(self), old(out)@, *final(self), final(out)@),
            !held(*final(self), index),
            final(self).current == if old(self).current == Some(index) {
                None
            } else {
                old(self).current
            },
            final(self).previous == if old(self).previous == Some(index) {
                None
            } else {
                old(self).previous
            },
            final(self).next == if old(self).next == Some(index) {
                None
            } else {
                old(self).next
            },
            held(*old(self), index) ==> adds(old(out)@, final(out)@, Action::Removed { s: index, why })
                && (final(out)@ == old(out)@.push(Action::Removed { s: index, why }) || final(out)@
                == old(out)@.push(Action::Removed { s: index, why }).push(Action::Down { why })),
            !held(*old(self), index) ==> *final(self) == *old(self) && final(out)@ == old(out)@,
            final(out)@.len() <= old(out)@.len() + 2,
    {
        if self.current == Some(index) {
            self.current = None;
            self.removed(index, why, out);
            return;
        }
        if self.previous == Some(index) {
            self.previous = None;
            self.removed(index, why, out);
            return;
        }
        if self.next == Some(index) {
            self.next = None;
            self.removed(index, why, out);
        }
    }

    fn remove_all(&mut self, why: Why, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            !judged(why),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            shrinks(*old(self), old(out)@, *final(self), final(out)@),
            quiet(old(out)@, final(out)@),
            !holds(*final(self)),
            final(out)@.len() <= old(out)@.len() + 6,
    {
        let ghost (t0, s0) = (*self, out@);
        if let Some(s) = self.current {
            self.current = None;
            self.removed(s, why, out);
        }
        let ghost (t1, s1) = (*self, out@);
        if let Some(s) = self.previous {
            self.previous = None;
            self.removed(s, why, out);
        }
        assert(same_ledger(t1, s1, *self, out@));
        let ghost (t2, s2) = (*self, out@);
        if let Some(s) = self.next {
            self.next = None;
            self.removed(s, why, out);
        }
        assert(same_ledger(t2, s2, *self, out@));
    }

    /// Displaces an unconfirmed responder session (just taken from `next`)
    /// when a newer handshake arrives.
    ///
    /// Because an initiator will not start a fresh handshake until its
    /// unproven session is [`UNCONFIRMED_TIMEOUT`] old ([`Tunnel::waits`]), a
    /// young displaced session must be a retry from the same attempt and is
    /// dropped (`Why::Replaced`). An older displaced session may still be in
    /// use by the peer, so it moves to `previous` as receive-only.
    fn displace<A, C>(&mut self, now: Instant, d: u32, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            taken(*old(self), d),
            open_round(*old(self)) != Some(d),
            clean_taken(*old(self), old(out)@),
            !removes(old(out)@, d),
            fair(old(out)@, *v, now.nanos()),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            gains(*old(self), old(out)@, *final(self), final(out)@, d),
            fair(final(out)@, *v, now.nanos()),
            final(self).attempt == old(self).attempt,
            final(self).confirm == old(self).confirm || final(self).confirm is None,
            final(self).looked_at == old(self).looked_at || !holds(*final(self)),
            judged_only(old(out)@, final(out)@),
            final(self).next == old(self).next,
            final(self).current == old(self).current,
            final(self).timing == old(self).timing,
            final(self).published == old(self).published,
            final(self).published_top == old(self).published_top,
            final(out)@.len() <= old(out)@.len() + 2,
            young(seen(*v, d), now.nanos()) ==> final(out)@.contains(
                Action::Removed { s: d, why: Why::Replaced },
            ),
            !young(seen(*v, d), now.nanos()) ==> final(self).previous == Some(d),
    {
        if v.seen(d).young(now.as_nanos()) {
            self.removed(d, Why::Replaced, out);
            proof {
                lemma_fair_removed(old(out)@, out@, d, Why::Replaced, *v, now.nanos());
                assert(out@[old(out)@.len() as int] == Action::Removed { s: d, why: Why::Replaced });
            }
        } else {
            let p = self.previous;
            self.previous = Some(d);
            if let Some(p) = p {
                self.removed(p, Why::Evicted, out);
            }
            proof {
                lemma_fair(old(out)@, out@, *v, now.nanos());
            }
        }
    }

    // ---- installation -------------------------------------------------

    fn installed(&mut self, now: Instant, s: u32, out: &mut Vec<Action>)
        ensures
            *final(self) == (Tunnel { check_at: final(self).check_at, ..*old(self) }),
            final(self).check_at is Some,
            pushed(old(out)@, final(out)@, Action::Installed(s)),
    {
        emit(out, Action::Installed(s));
        let first = later(now, FIRST_CHECK_NS);
        self.check_at = Some(
            match self.check_at {
                Some(c) => earliest(c, first),
                None => first,
            },
        );
    }

    /// Promotes `s` (held nowhere) to `current`, moving the old `current` to
    /// `previous` and evicting any prior `previous`. Stops any pending
    /// confirmation test for another session so silence on a superseded
    /// session does not trip dead-peer detection.
    fn switch(&mut self, s: u32, out: &mut Vec<Action>)
        requires
            inv_core(*old(self)),
            !held(*old(self), s),
            open_round(*old(self)) != Some(s),
            confirm_ok_or(*old(self), s),
            old(self).check_at is Some,
            clean_taken(*old(self), old(out)@),
            !removes(old(out)@, s),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            gains(*old(self), old(out)@, *final(self), final(out)@, s),
            quiet(old(out)@, final(out)@),
            final(self).current == Some(s),
            final(self).next == old(self).next,
            final(self).attempt == old(self).attempt,
            final(self).timing == old(self).timing,
            final(self).confirm == if old(self).confirm is Some && old(self).confirm.unwrap().index
                != s {
                None
            } else {
                old(self).confirm
            },
            final(out)@.len() <= old(out)@.len() + 2,
    {
        if let Some(k) = self.confirm {
            if k.index != s {
                self.confirm = None;
            }
        }
        let c = self.current;
        self.current = Some(s);
        if let Some(o) = c {
            let p = self.previous;
            self.previous = Some(o);
            if let Some(p) = p {
                self.removed(p, Why::Evicted, out);
            }
        }
    }

    /// Installs a new session as `current`.
    fn install<A, C>(&mut self, now: Instant, s: u32, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            !downs(old(out)@),
            !removes(old(out)@, s),
            open_round(*old(self)) != Some(s),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            gains(*old(self), old(out)@, *final(self), final(out)@, s),
            quiet(old(out)@, final(out)@),
            final(self).attempt == old(self).attempt,
            final(self).timing == old(self).timing,
            !held(*old(self), s) ==> final(self).current == Some(s),
            !held(*old(self), s) && seen(*v, s).initiator ==> final(self).confirm == Some(
                Confirm { index: s, left: CONFIRM_TRIES, next_at: now },
            ),
            !held(*old(self), s) ==> final(out)@.contains(Action::Installed(s)),
            final(out)@.len() <= old(out)@.len() + 3,
    {
        if self.session(s).is_some() {
            return;
        }
        if v.seen(s).initiator {
            self.confirm = Some(Confirm { index: s, left: CONFIRM_TRIES, next_at: now });
        }
        self.installed(now, s, out);
        let ghost s1 = out@;
        self.switch(s, out);
        proof {
            lemma_contains_prefix(s1, out@, Action::Installed(s));
        }
    }

    /// Installs an answered responder session in `next` and cancels any losing
    /// open round ([`Tunnel::answers`]).
    fn answered_new<A, C>(&mut self, now: Instant, s: u32, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            !downs(old(out)@),
            !removes(old(out)@, s),
            fair(old(out)@, *v, now.nanos()),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            gains(*old(self), old(out)@, *final(self), final(out)@, s),
            fair(final(out)@, *v, now.nanos()),
            final(self).timing == old(self).timing,
            !held(*old(self), s) ==> open_round(*final(self)) is None && final(self).next == Some(s),
            !held(*old(self), s) && open_round(*old(self)) is Some ==> final(out)@.contains(
                Action::Shut(open_round(*old(self)).unwrap()),
            ),
            !held(*old(self), s) && old(self).next is Some ==> displaced(
                old(self).next.unwrap(),
                *v,
                now.nanos(),
                *final(self),
                final(out)@,
            ),
            !held(*old(self), s) ==> final(out)@.contains(Action::Installed(s)),
            final(out)@.len() <= old(out)@.len() + 4,
    {
        if self.session(s).is_some() {
            return;
        }
        if let Some(a) = self.attempt {
            if let Some(r) = a.round {
                self.attempt = Some(Attempt { round: None, ..a });
                emit(out, Action::Shut(r.index));
                assert(out@[out@.len() - 1] == Action::Shut(r.index));
            }
        }
        let ghost (shut, t1) = (out@, *self);
        proof {
            lemma_fair(old(out)@, shut, *v, now.nanos());
        }
        // `s` takes `next` before any displaced session leaves, so the slots
        // never empty in between (which would report a spurious `Down`).
        let d = self.next;
        self.next = Some(s);
        if let Some(d) = d {
            self.displace(now, d, v, out);
        }
        let ghost (t2, s2) = (*self, out@);
        self.installed(now, s, out);
        proof {
            assert(same_ledger(t2, s2, *self, out@));
            lemma_fair(s2, out@, *v, now.nanos());
            if open_round(*old(self)) is Some {
                assert(out@[shut.len() - 1] == shut[shut.len() - 1]);
            }
            if old(self).next is Some {
                let d = old(self).next.unwrap();
                if young(seen(*v, d), now.nanos()) {
                    lemma_contains_prefix(s2, out@, Action::Removed { s: d, why: Why::Replaced });
                }
            }
        }
    }

    fn completed<A, C>(
        &mut self,
        now: Instant,
        round: u32,
        answer: Answer,
        v: &Snapshot<A, C>,
        out: &mut Vec<Action>,
    )
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            !downs(old(out)@),
            answer is Peer ==> !removes(old(out)@, answer->Peer_0),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            answer is Peer ==> grows(*old(self), old(out)@, *final(self), final(out)@, answer->Peer_0),
            answer is Elsewhere ==> same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            count(final(out)@, Kind::Judged) == count(old(out)@, Kind::Judged),
            final(self).timing == old(self).timing,
            final(out)@.len() <= old(out)@.len() + 5,
            open_round(*old(self)) == Some(round) && answer is Peer && !held(
                *old(self),
                answer->Peer_0,
            ) ==> completes(answer->Peer_0, *v, now, *final(self), final(out)@),
            answer is Peer && ledger(*final(self), final(out)@, answer->Peer_0) && !held(
                *old(self),
                answer->Peer_0,
            ) ==> final(out)@.contains(Action::Installed(answer->Peer_0)),
    {
        let a = match self.attempt {
            Some(a) => a,
            None => return ,
        };
        match a.round {
            Some(r) => if r.index != round {
                return ;
            },
            None => return ,
        }
        match answer {
            Answer::Peer(s) => {
                // Detach the attempt first: its round (often `s` itself) is shut
                // once `s` is installed, as `end` would.
                self.attempt = None;
                self.install(now, s, v, out);
                let ghost (t1, s1) = (*self, out@);
                self.close(a, Some(s), End::Completed, out);
                assert(same_ledger(t1, s1, *self, out@));
                proof {
                    if !held(*old(self), s) {
                        lemma_contains_prefix(s1, out@, Action::Installed(s));
                    }
                }
            },
            Answer::Elsewhere => {
                self.attempt = None;
                self.close(a, None, End::Elsewhere, out);
            },
        }
    }

    /// Emits `Shut` for detached attempt `a`'s open round and `Done`.
    fn close(&self, a: Attempt, on: Option<u32>, end: End, out: &mut Vec<Action>)
        ensures
            prefix(old(out)@, final(out)@),
            final(out)@.len() <= old(out)@.len() + 2,
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            once(old(out)@) ==> once(final(out)@),
            adds(old(out)@, final(out)@, Action::Done { on, end }),
            final(out)@.len() > old(out)@.len(),
            final(out)@.last() == (Action::Done { on, end }),
    {
        if let Some(r) = a.round {
            emit(out, Action::Shut(r.index));
        }
        let ghost s1 = out@;
        emit(out, Action::Done { on, end });
    }

    fn end(&mut self, on: Option<u32>, end: End, out: &mut Vec<Action>)
        ensures
            same_pub(*old(self), *final(self)),
            *final(self) == (Tunnel { attempt: None, ..*old(self) }),
            prefix(old(out)@, final(out)@),
            final(out)@.len() <= old(out)@.len() + 2,
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            once(old(out)@) ==> once(final(out)@),
            old(self).attempt is None ==> final(out)@ == old(out)@,
            old(self).attempt is Some ==> adds(old(out)@, final(out)@, Action::Done { on, end })
                && final(out)@.len() > old(out)@.len() && final(out)@.last() == (Action::Done {
                on,
                end,
            }),
    {
        if let Some(a) = self.attempt {
            self.attempt = None;
            self.close(a, on, end, out);
        }
    }

    /// Handles the first authenticated packet on `index`.
    ///
    /// Promotes a confirmed responder session from `next` to `current`. A
    /// displaced responder session in `previous` is promoted only when no
    /// `current` session exists, avoiding switching backward to an older
    /// session while the peer moves forward.
    fn first_rx<A, C>(&mut self, index: u32, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            quiet(old(out)@, final(out)@),
            final(self).timing == old(self).timing,
            final(self).attempt == old(self).attempt,
            final(out)@.len() <= old(out)@.len() + 2,
            old(self).next == Some(index) ==> final(self).current == Some(index),
            old(self).current == Some(index) ==> final(self).current == Some(index),
            final(self).confirm is Some ==> final(self).confirm.unwrap().index != index,
    {
        if let Some(k) = self.confirm {
            if k.index == index {
                self.confirm = None;
            }
        }
        if self.next == Some(index) {
            self.next = None;
            self.switch(index, out);
        } else if self.previous == Some(index) && self.current.is_none() && !v.seen(
            index,
        ).initiator {
            self.current = self.previous;
            self.previous = None;
        }
    }

    // ---- attempts -----------------------------------------------------

    fn start(&mut self, now: Instant, rekey: bool, from: Option<u32>)
        requires
            old(self).attempt is None,
        ensures
            same_pub(*old(self), *final(self)),
            *final(self) == (Tunnel {
                attempt: Some(
                    Attempt {
                        rekey,
                        from,
                        started: now,
                        tries: 0,
                        awaiting: false,
                        next_at: now,
                        round: None,
                    },
                ),
                ..*old(self)
            }),
    {
        self.attempt = Some(
            Attempt { rekey, from, started: now, tries: 0, awaiting: false, next_at: now, round: None },
        );
    }

    fn rekey(&mut self, now: Instant, why: Why, from: Option<u32>, out: &mut Vec<Action>)
        ensures
            same_pub(*old(self), *final(self)),
            old(self).attempt is Some ==> *final(self) == *old(self) && final(out)@ == old(out)@,
            old(self).attempt is None ==> *final(self) == (Tunnel {
                attempt: Some(
                    Attempt {
                        rekey: true,
                        from,
                        started: now,
                        tries: 0,
                        awaiting: false,
                        next_at: now,
                        round: None,
                    },
                ),
                ..*old(self)
            }) && pushed(old(out)@, final(out)@, Action::Rekeying { why }),
    {
        if self.attempt.is_some() {
            return ;
        }
        emit(out, Action::Rekeying { why });
        self.start(now, true, from);
    }

    /// Installs a newly built round for attempt `tries`, closing any previous
    /// open round (or immediately shutting this one if the attempt moved on).
    fn built<A, C>(
        &mut self,
        now: Instant,
        tries: u8,
        round: Option<Built>,
        v: &Snapshot<A, C>,
        out: &mut Vec<Action>,
    )
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            round is Some ==> !held(*old(self), round.unwrap().index),
            fair(old(out)@, *v, now.nanos()),
        ensures
            same_pub(*old(self), *final(self)),
            count(final(out)@, Kind::Keepalive) == count(old(out)@, Kind::Keepalive),
            count(final(out)@, Kind::Disarm) == count(old(out)@, Kind::Disarm),
            calm(*old(self), old(out)@, *final(self), final(out)@, *v),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            fair(final(out)@, *v, now.nanos()),
            final(self).timing == old(self).timing,
            final(self).current == old(self).current,
            final(self).attempt is Some == old(self).attempt is Some,
            final(self).attempt is Some ==> final(self).attempt.unwrap().from
                == old(self).attempt.unwrap().from,
            final(out)@.len() <= old(out)@.len() + 5,
            builds(*old(self), tries, round, *final(self), final(out)@),
    {
        proof {
            reveal(calm);
        }
        let r = match round {
            Some(r) => r,
            None => return ,
        };
        let a = match self.attempt {
            Some(a) => a,
            None => {
                emit(out, Action::Shut(r.index));
                proof {
                    lemma_fair(old(out)@, out@, *v, now.nanos());
                }
                return ;
            },
        };
        if a.tries != tries || !a.awaiting {
            emit(out, Action::Shut(r.index));
            proof {
                lemma_fair(old(out)@, out@, *v, now.nanos());
            }
            return ;
        }
        // Only one round stays open at a time; a new ephemeral key cancels the previous round.
        let last = a.round;
        let a = Attempt { round: Some(Round { index: r.index, order: r.order }), awaiting: false, ..a };
        self.attempt = Some(a);
        if let Some(l) = last {
            emit(out, Action::Shut(l.index));
        }
        emit(out, Action::Opened(r.index));
        let ghost so = out@;
        emit(out, Action::Send { round: r.index, tries, scope: scope(&a) });
        let ghost (t1, s1) = (*self, out@);
        proof {
            lemma_fair(old(out)@, s1, *v, now.nanos());
        }
        // Opening our own round displaces any timed-out responder session in `next`.
        if let Some(d) = self.next {
            self.next = None;
            self.displace(now, d, v, out);
        }
        proof {
            lemma_prefix_at(s1, out@, s1.len() - 2);
            lemma_prefix_at(s1, out@, s1.len() - 1);
            assert(out@[s1.len() - 2] == Action::Opened(r.index));
        }
    }

    // ---- periodic work ------------------------------------------------

    /// Returns true if a new outbound round must wait because an unproven
    /// session is still younger than [`UNCONFIRMED_TIMEOUT`].
    ///
    /// Waiting avoids crossing an answered handshake that may still complete,
    /// and ensures the peer's [`Tunnel::displace`] can distinguish retries
    /// from new attempts.
    fn waits<A, C>(&self, now: Instant, v: &Snapshot<A, C>) -> (r: bool)
        ensures
            r == waits(*self, *v, now.nanos()),
    {
        let now = now.as_nanos();
        let w = |o: Option<u32>| -> (r: bool)
            ensures
                r == (o is Some && !proven(seen(*v, o.unwrap())) && young(seen(*v, o.unwrap()), now)),
            {
                match o {
                    Some(s) => {
                        let f = v.seen(s);
                        !f.proven() && f.young(now)
                    },
                    None => false,
                }
            };
        let (c, p, n) = (w(self.current), w(self.previous), w(self.next));
        proof {
            if c {
                assert(held(*self, self.current.unwrap()));
            }
            if p {
                assert(held(*self, self.previous.unwrap()));
            }
            if n {
                assert(held(*self, self.next.unwrap()));
            }
        }
        c || p || n
    }

    /// When the youngest unproven session stops making rounds wait.
    fn waits_until<A, C>(&self, v: &Snapshot<A, C>) -> Option<Instant> {
        let mut until: Option<Instant> = None;
        let slots = [self.current, self.previous, self.next];
        let mut k: usize = 0;
        while k < 3
            invariant
                k <= 3,
            decreases 3 - k,
        {
            if let Some(s) = slots[k] {
                let f = v.seen(s);
                if !f.proven() {
                    let t = Instant::from_nanos(plus_nanos(f.created, UNCONFIRMED_NS));
                    until = match until {
                        Some(u) => Some(
                            if u.as_nanos() >= t.as_nanos() {
                                u
                            } else {
                                t
                            },
                        ),
                        None => Some(t),
                    };
                }
            }
            k += 1;
        }
        until
    }

    fn try_once<A, C>(&mut self, now: Instant, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            no_new_round(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            *final(self) == (Tunnel { attempt: final(self).attempt, ..*old(self) }),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            quiet(old(out)@, final(out)@) || adds(
                old(out)@,
                final(out)@,
                Action::Build { tries: (old(self).attempt.unwrap().tries + 1) as u8 },
            ),
            calm(*old(self), old(out)@, *final(self), final(out)@, *v),
            final(out)@.len() <= old(out)@.len() + 2,
            tried(*old(self), *v, now.nanos(), *final(self), old(out)@, final(out)@),
            attempt_due(*old(self), now.nanos()) ==> try_part(*old(self), *v, now.nanos(), *final(self), old(out)@, final(out)@),
    {
        proof {
            reveal(try_part);
        }
        proof {
            reveal(calm);
        }
        let waits = self.waits(now, v);
        let a = match self.attempt {
            Some(a) => a,
            None => return ,
        };
        if waits {
            let next_at = match self.waits_until(v) {
                Some(t) => t,
                None => now,
            };
            self.attempt = Some(Attempt { next_at, ..a });
            return ;
        }
        if a.tries >= self.timing.retries {
            self.end(None, End::GaveUp { tries: a.tries, started: a.started, rekey: a.rekey }, out);
            return ;
        }
        let tries = a.tries + 1;
        self.attempt = Some(
            Attempt { tries, awaiting: true, next_at: later(now, self.timing.wait_nanos(tries)), ..a },
        );
        emit(out, Action::Build { tries });
    }

    /// Repeats `Test` on a newly initiated session until proven or out of tries.
    fn confirm_step<A, C>(&mut self, now: Instant, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            *final(self) == (Tunnel { confirm: final(self).confirm, ..*old(self) }),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            quiet(old(out)@, final(out)@) || adds(
                old(out)@,
                final(out)@,
                Action::Test(old(self).confirm.unwrap().index),
            ),
            calm(*old(self), old(out)@, *final(self), final(out)@, *v),
            final(out)@.len() <= old(out)@.len() + 1,
            confirmed(*old(self), *v, now.nanos(), *final(self), final(out)@),
            confirm_part(*old(self), *v, now.nanos(), *final(self), old(out)@, final(out)@),
    {
        proof {
            reveal(confirm_part);
        }
        proof {
            reveal(calm);
        }
        // Stop repeating once the session is gone or proven (even if FirstRx was missed).
        if let Some(k) = self.confirm {
            match self.session(k.index) {
                Some(s) => if v.seen(s).proven() {
                    self.confirm = None;
                },
                None => self.confirm = None,
            }
        }
        if let Some(k) = self.confirm {
            if now.as_nanos() >= k.next_at.as_nanos() {
                let left = k.left - 1;
                self.confirm = if left == 0 {
                    None
                } else {
                    Some(Confirm { index: k.index, left, next_at: later(now, CONFIRM_GAP_NS) })
                };
                if let Some(s) = self.session(k.index) {
                    emit(out, Action::Test(s));
                }
            }
        }
    }

    /// The peer communicated on another held session at least
    /// [`UNCONFIRMED_TIMEOUT`] after `s` was created (it moved past `s`).
    fn heard_elsewhere<A, C>(&self, s: u32, v: &Snapshot<A, C>) -> (r: bool)
        ensures
            r ==> exists|o: u32| o != s && #[trigger] heard_late(seen(*v, s), seen(*v, o)),
    {
        let f = v.seen(s);
        let o = |o: Option<u32>| -> (r: bool)
            ensures
                r ==> o is Some && o.unwrap() != s && heard_late(seen(*v, s), seen(*v, o.unwrap())),
            {
                match o {
                    Some(o) => o != s && f.heard_late(&v.seen(o)),
                    None => false,
                }
            };
        let (c, p, n) = (o(self.current), o(self.previous), o(self.next));
        c || p || n
    }

    /// Inspects one session slot during periodic cleanup and updates `next`.
    /// Returns `false` if all sessions were removed (invalid primary cert).
    fn check_slot<A, C>(
        &mut self,
        now: Instant,
        slot: Slot,
        v: &Snapshot<A, C>,
        next: &mut Instant,
        out: &mut Vec<Action>,
    ) -> (go: bool)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            fair(old(out)@, *v, now.nanos()),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            shrinks(*old(self), old(out)@, *final(self), final(out)@),
            fair(final(out)@, *v, now.nanos()),
            go ==> final(out)@.len() <= old(out)@.len() + 2,
            !go ==> final(out)@.len() <= old(out)@.len() + 6 && slot == Slot::Current
                && old(self).current is Some && seen(*v, old(self).current.unwrap()).invalid is Some
                && !holds(*final(self)),
            lasting(*v) ==> kept(*old(self), *v, now.nanos(), *final(self)),
    {
        let s = match slot {
            Slot::Current => self.current,
            Slot::Previous => self.previous,
            Slot::Next => self.next,
        };
        let s = match s {
            Some(s) => s,
            None => return true,
        };
        let f = v.seen(s);
        let n = now.as_nanos();
        if !f.live(n) {
            self.remove(s, Why::Expired, out);
            proof {
                lemma_fair(old(out)@, out@, *v, now.nanos());
            }
            return true;
        }
        if f.unconfirmed() {
            // Drop as orphan only after `UNCONFIRMED_TIMEOUT` if the peer has
            // since communicated on another session (proving it moved past this one).
            if !f.young(n) && self.heard_elsewhere(s, v) {
                self.remove(s, Why::NeverConfirmed, out);
                proof {
                    lemma_fair_removed(old(out)@, out@, s, Why::NeverConfirmed, *v, now.nanos());
                }
                return true;
            }
        }
        if let Some(why) = f.invalid {
            if let Slot::Current = slot {
                self.remove_all(Why::Invalid(why), out);
                proof {
                    lemma_fair(old(out)@, out@, *v, now.nanos());
                }
                return false;
            }
            self.remove(s, Why::Invalid(why), out);
            proof {
                lemma_fair(old(out)@, out@, *v, now.nanos());
            }
            return true;
        }
        if f.spent {
            self.remove(s, Why::CounterSpent, out);
            proof {
                lemma_fair(old(out)@, out@, *v, now.nanos());
            }
            return true;
        }
        if let Slot::Previous = slot {
            let current_proven = match self.current {
                Some(k) => v.seen(k).proven(),
                None => false,
            };
            if !f.unconfirmed() && current_proven {
                if f.silent(n) {
                    self.remove(s, Why::Silent, out);
                    proof {
                        lemma_fair(old(out)@, out@, *v, now.nanos());
                    }
                    return true;
                }
                *next = earliest(*next, Instant::from_nanos(plus_nanos(f.quiet_since(), ALTERNATE_SILENCE_NS)));
            }
        }
        if let Some(e) = f.expires {
            *next = earliest(*next, Instant::from_nanos(e));
        }
        true
    }

    /// Traffic passed in either direction since `looked_at`.
    fn traffic<A, C>(&self, v: &Snapshot<A, C>) -> (r: bool)
        ensures
            r == newer(*v, self.looked_at),
    {
        let f = |a: Option<Instant>| -> (r: bool)
            ensures
                r == fresher(a, self.looked_at),
            {
                match a {
                    Some(a) => match self.looked_at {
                        Some(l) => a.as_nanos() > l.as_nanos(),
                        None => true,
                    },
                    None => false,
                }
            };
        f(v.last_tx) || f(v.last_peer_rx)
    }

    /// Declares the peer dead once outbound data went unanswered for
    /// [`DEAD_PEER_TIMEOUT`], starting a rekey; otherwise lowers `next`.
    fn dead_check<A, C>(
        &mut self,
        now: Instant,
        p: u32,
        v: &Snapshot<A, C>,
        next: Instant,
        out: &mut Vec<Action>,
    ) -> (r: Instant)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            holds(*old(self)),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            *final(self) == (Tunnel { attempt: final(self).attempt, ..*old(self) }),
            no_new_round(*old(self), *final(self)),
            quiet(old(out)@, final(out)@) || adds(old(out)@, final(out)@, Action::Dead { disarm: true }),
            count(final(out)@, Kind::Disarm) == count(old(out)@, Kind::Disarm) || (count(final(out)@, Kind::Disarm)
                == count(old(out)@, Kind::Disarm) + 1 && v.dead_since is Some),
            final(self).attempt != old(self).attempt ==> old(self).attempt is None && count(
                final(out)@,
                Kind::Disarm,
            ) == count(old(out)@, Kind::Disarm) + 1 && final(self).attempt == Some(
                Attempt {
                    rekey: true,
                    from: Some(p),
                    started: now,
                    tries: 0,
                    awaiting: false,
                    next_at: now,
                    round: None,
                },
            ),
            dead_due(*v, now.nanos()) ==> final(out)@.contains(Action::Dead { disarm: true })
                && final(self).attempt is Some,
            final(out)@.len() > old(out)@.len() ==> final(self).attempt is Some,
            final(out)@.len() <= old(out)@.len() + 2,
    {
        let mut next = next;
        if let Some(since) = v.dead_since {
            if passed(now.as_nanos(), since.as_nanos(), DEAD_PEER_NS) {
                emit(out, Action::Dead { disarm: true });
                let ghost s1 = out@;
                self.rekey(now, Why::NoAnswer, Some(p), out);
                assert(out@[s1.len() - 1] == Action::Dead { disarm: true });
            } else {
                next = earliest(next, later(since, DEAD_PEER_NS));
            }
        }
        next
    }

    /// Sends a keepalive on `p` once one is owed for the jittered keepalive
    /// timeout; otherwise lowers `next`.
    fn keepalive_check<A, C, R: Jitter>(
        now: Instant,
        p: u32,
        v: &Snapshot<A, C>,
        rng: &mut R,
        next: Instant,
        out: &mut Vec<Action>,
    ) -> Instant
        ensures
            prefix(old(out)@, final(out)@),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            once(old(out)@) ==> once(final(out)@),
            quiet(old(out)@, final(out)@) || (adds(old(out)@, final(out)@, Action::Keepalive(p))
                && v.keepalive_since is Some),
            final(out)@.len() <= old(out)@.len() + 1,
    {
        let mut next = next;
        if let Some(since) = v.keepalive_since {
            let w = jittered(rng, KEEPALIVE_NS, KEEPALIVE_JITTER, KEEPALIVE_LO_NS, KEEPALIVE_HI_NS);
            if passed(now.as_nanos(), since.as_nanos(), w) {
                emit(out, Action::Keepalive(p));
            } else {
                next = earliest(next, later(since, w));
            }
        }
        next
    }

    /// The primary's timers: keepalive, dead peer, and counter rekey.
    fn check_live<A, C, R: Jitter>(
        &mut self,
        now: Instant,
        p: u32,
        v: &Snapshot<A, C>,
        rng: &mut R,
        next: Instant,
        out: &mut Vec<Action>,
    ) -> Instant
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            primary(*old(self), *v, now.nanos()) == Some(p),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            lived(*old(self), old(out)@, *final(self), final(out)@, *v, p),
            dead_due(*v, now.nanos()) ==> final(out)@.contains(Action::Dead { disarm: true })
                && final(self).attempt is Some,
            final(out)@.len() <= old(out)@.len() + 3,
    {
        let next = Self::keepalive_check(now, p, v, rng, next, out);
        let ghost s1 = out@;
        let next = self.dead_check(now, p, v, next, out);
        let ghost (t2, s2) = (*self, out@);
        if self.traffic(v) && v.seen(p).counter_rekey {
            self.rekey(now, Why::CounterRekey, Some(p), out);
        }
        proof {
            if dead_due(*v, now.nanos()) {
                lemma_contains_prefix(s2, out@, Action::Dead { disarm: true });
            }
        }
        next
    }

    fn check_primary<A, C, R: Jitter>(
        &mut self,
        now: Instant,
        v: &Snapshot<A, C>,
        rng: &mut R,
        next: Instant,
        out: &mut Vec<Action>,
    )
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            no_new_round(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            final(self).current == old(self).current,
            final(self).previous == old(self).previous,
            final(self).next == old(self).next,
            final(self).confirm == old(self).confirm,
            final(self).timing == old(self).timing,
            final(self).published == old(self).published,
            final(self).published_top == old(self).published_top,
            count(final(out)@, Kind::Data) == count(old(out)@, Kind::Data),
            count(final(out)@, Kind::Judged) == count(old(out)@, Kind::Judged),
            count(final(out)@, Kind::Build) == count(old(out)@, Kind::Build),
            fresh(old(out)@) && wf(*v, now.nanos()) ==> calm(
                *old(self),
                old(out)@,
                *final(self),
                final(out)@,
                *v,
            ),
            primaried(*old(self), *v, now.nanos(), *final(self), final(out)@),
            final(out)@.len() <= old(out)@.len() + 3,
    {
        if !self.holds() {
            proof {
                lemma_calm_refl(*self, out@, *v);
            }
            return ;
        }
        let ghost (t0, s0) = (*self, out@);
        let next = match self.primary(now, v) {
            Some(p) => self.check_live(now, p, v, rng, next, out),
            None => next,
        };
        let ghost (t1, s1) = (*self, out@);
        self.looked_at = Some(now);
        let least = later(now, CHECK_GAP_NS);
        self.check_at = Some(
            if next.as_nanos() > least.as_nanos() {
                next
            } else {
                least
            },
        );
        proof {
            if fresh(s0) && wf(*v, now.nanos()) {
                lemma_check_calm(t0, s0, t1, s1, *self, *v, now.nanos());
            }
        }
    }

    /// The periodic cleanup of every slot ([`Tunnel::check_slot`]); `false`
    /// if all sessions were removed.
    fn check_slots<A, C>(
        &mut self,
        now: Instant,
        v: &Snapshot<A, C>,
        next: &mut Instant,
        out: &mut Vec<Action>,
    ) -> (go: bool)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            fair(old(out)@, *v, now.nanos()),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            shrinks(*old(self), old(out)@, *final(self), final(out)@),
            fair(final(out)@, *v, now.nanos()),
            final(out)@.len() <= old(out)@.len() + 6,
            lasting(*v) ==> go && kept(*old(self), *v, now.nanos(), *final(self)),
            !go ==> !holds(*final(self)),
    {
        let ghost (t0, s0) = (*self, out@);
        if !self.check_slot(now, Slot::Current, v, next, out) {
            proof {
                let c = t0.current.unwrap();
            }
            return false;
        }
        let ghost (ta, sa) = (*self, out@);
        if !self.check_slot(now, Slot::Previous, v, next, out) {
            return false;
        }
        let ghost (tb, sb) = (*self, out@);
        if !self.check_slot(now, Slot::Next, v, next, out) {
            return false;
        }
        true
    }

    fn check<A, C, R: Jitter>(
        &mut self,
        now: Instant,
        v: &Snapshot<A, C>,
        rng: &mut R,
        out: &mut Vec<Action>,
    )
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            fair(old(out)@, *v, now.nanos()),
        ensures
            no_new_round(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            fair(final(out)@, *v, now.nanos()),
            final(self).timing == old(self).timing,
            final(self).published == old(self).published,
            final(self).published_top == old(self).published_top,
            confirm_kept(*old(self), *final(self)),
            emptied(*old(self), *final(self)),
            count(final(out)@, Kind::Data) == count(old(out)@, Kind::Data),
            count(final(out)@, Kind::Build) == count(old(out)@, Kind::Build),
            fresh(old(out)@) && wf(*v, now.nanos()) ==> calm(
                *old(self),
                old(out)@,
                *final(self),
                final(out)@,
                *v,
            ),
            checked(*old(self), *v, now.nanos(), *final(self), final(out)@),
            final(out)@.len() <= old(out)@.len() + 9,
            check_due(*old(self), now.nanos()) ==> check_part(*old(self), *v, now.nanos(), *final(self), old(out)@, final(out)@),
    {
        proof {
            reveal(check_part);
        }
        let mut next = later(
            now,
            jittered(rng, CHECK_INTERVAL_NS, CHECK_JITTER, CHECK_LO_NS, CHECK_HI_NS),
        );
        let ghost (t0, s0) = (*self, out@);
        if !self.check_slots(now, v, &mut next, out) {
            proof {
                lemma_shrinks_calm(t0, s0, *self, out@, *v);
            }
            return ;
        }
        let ghost (t1, s1) = (*self, out@);
        self.check_primary(now, v, rng, next, out);
        proof {
            assert(same_ledger(t1, s1, *self, out@));
            lemma_fair(s1, out@, *v, now.nanos());
            lemma_shrinks_calm(t0, s0, t1, s1, *v);
            if fresh(s0) && wf(*v, now.nanos()) {
                lemma_calm_trans(t0, s0, t1, s1, *self, out@, *v);
            }
        }
    }

    /// Ends the attempt if a proven primary session other than `attempt.from` is active.
    fn supersede_attempt<A, C>(&mut self, now: Instant, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            no_new_round(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            *final(self) == (Tunnel { attempt: final(self).attempt, ..*old(self) }),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            quiet(old(out)@, final(out)@) || adds(
                old(out)@,
                final(out)@,
                Action::Done { on: primary(*old(self), *v, now.nanos()), end: End::Superseded },
            ),
            settled(*final(self), *v, now.nanos()),
            settled(*old(self), *v, now.nanos()) ==> *final(self) == *old(self) && final(out)@
                == old(out)@,
            calm(*old(self), old(out)@, *final(self), final(out)@, *v),
            final(out)@.len() <= old(out)@.len() + 2,
            supersede_part(*old(self), *v, now.nanos(), *final(self), old(out)@, final(out)@),
    {
        proof {
            reveal(supersede_part);
        }
        proof {
            reveal(calm);
        }
        let a = match self.attempt {
            Some(a) => a,
            None => return ,
        };
        let p = match self.primary(now, v) {
            Some(p) => p,
            None => return ,
        };
        if v.seen(p).proven() && a.from != Some(p) {
            self.end(Some(p), End::Superseded, out);
        }
    }

    fn publish<A, C>(&mut self, now: Instant, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            clean(*old(self), old(out)@),
        ensures
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            *final(self) == (Tunnel {
                published: final(self).published,
                published_top: final(self).published_top,
                ..*old(self)
            }),
            final(self).published == primary(*final(self), *v, now.nanos()),
            final(self).published_top == top(*final(self), *v, now.nanos()),
            announced(*old(self), *final(self), final(out)@),
            forall|x: u32| #[trigger] removes(final(out)@, x) == removes(old(out)@, x),
            downs(final(out)@) == downs(old(out)@),
            removes_any(final(out)@) == removes_any(old(out)@),
            quiet(old(out)@, final(out)@),
            calm(*old(self), old(out)@, *final(self), final(out)@, *v),
            final(out)@.len() <= old(out)@.len() + 2,
            publish_part(*old(self), *final(self), old(out)@, final(out)@),
    {
        proof {
            reveal(publish_part);
        }
        proof {
            reveal(calm);
        }
        let p = self.primary(now, v);
        if p != self.published {
            self.published = p;
            emit(out, Action::Primary(p));
        }
        let ghost s1 = out@;
        let t = self.top(now, v);
        if t != self.published_top {
            self.published_top = t;
            emit(out, Action::Top(t));
            proof {
                if p != old(self).published {
                    lemma_contains_prefix(s1, out@, Action::Primary(p));
                }
            }
        }
    }

    /// The timers: a due try, the confirmation, and a due check.
    fn timers<A, C, R: Jitter>(
        &mut self,
        now: Instant,
        v: &Snapshot<A, C>,
        rng: &mut R,
        out: &mut Vec<Action>,
    )
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            fair(old(out)@, *v, now.nanos()),
        ensures
            no_new_round(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            fair(final(out)@, *v, now.nanos()),
            final(self).timing == old(self).timing,
            final(self).published == old(self).published,
            final(self).published_top == old(self).published_top,
            settled(*old(self), *v, now.nanos()) ==> settled(*final(self), *v, now.nanos()),
            fresh(old(out)@) && wf(*v, now.nanos()) ==> calm(
                *old(self),
                old(out)@,
                *final(self),
                final(out)@,
                *v,
            ),
            ran(*old(self), *v, now.nanos(), *final(self), old(out)@, final(out)@),
            final(out)@.len() <= old(out)@.len() + 12,
    {
        let ghost (t0, s0) = (*self, out@);
        let due = match self.attempt {
            Some(a) => now.as_nanos() >= a.next_at.as_nanos(),
            None => false,
        };
        if due {
            self.try_once(now, v, out);
        } else {
            proof {
                lemma_calm_refl(t0, s0, *v);
                reveal(try_part);
            }
        }
        let ghost (t1, s1) = (*self, out@);
        self.confirm_step(now, v, out);
        let ghost (t2, s2) = (*self, out@);
        proof {
            lemma_fair(s0, s2, *v, now.nanos());
        }
        if self.check_due(now) {
            self.check(now, v, rng, out);
        } else {
            proof {
                lemma_calm_refl(t2, s2, *v);
                reveal(check_part);
            }
        }
        proof {
            lemma_ledger_trans(t0, s0, t1, s1, t2, s2);
            lemma_ledger_trans(t0, s0, t2, s2, *self, out@);
            if fresh(s0) && wf(*v, now.nanos()) {
                lemma_calm_trans(t0, s0, t1, s1, t2, s2, *v);
                lemma_calm_trans(t0, s0, t2, s2, *self, out@, *v);
            }
            let r = Run { t0, t1, t2, t3: *self, s0, s1, s2, s3: out@ };
            lemma_ran_slots(r, *v, now.nanos());
            lemma_ran_attempt(r, *v, now.nanos());
            lemma_ran_confirm(r, *v, now.nanos());
            lemma_ran_dead(r, *v, now.nanos());
            lemma_parts_settled_opt(r, *v, now.nanos());
        }
    }

    fn run<A, C, R: Jitter>(&mut self, now: Instant, v: &Snapshot<A, C>, rng: &mut R, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
            fair(old(out)@, *v, now.nanos()),
        ensures
            no_new_round(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            fair(final(out)@, *v, now.nanos()),
            final(self).timing == old(self).timing,
            settled(*final(self), *v, now.nanos()),
            final(self).published == primary(*final(self), *v, now.nanos()),
            final(self).published_top == top(*final(self), *v, now.nanos()),
            announced(*old(self), *final(self), final(out)@),
            fresh(old(out)@) && wf(*v, now.nanos()) ==> calm(
                *old(self),
                old(out)@,
                *final(self),
                final(out)@,
                *v,
            ),
            ran(*old(self), *v, now.nanos(), *final(self), old(out)@, final(out)@),
            final(out)@.len() <= old(out)@.len() + 16,
    {
        let ghost (t0, s0) = (*self, out@);
        self.timers(now, v, rng, out);
        let ghost (t3, s3) = (*self, out@);
        self.supersede_attempt(now, v, out);
        let ghost (t4, s4) = (*self, out@);
        self.publish(now, v, out);
        proof {
            lemma_ledger_trans(t0, s0, t3, s3, t4, s4);
            lemma_ledger_trans(t0, s0, t4, s4, *self, out@);
            if fresh(s0) && wf(*v, now.nanos()) {
                lemma_calm_trans(t0, s0, t3, s3, t4, s4, *v);
                lemma_calm_trans(t0, s0, t4, s4, *self, out@, *v);
            }
            lemma_fair(s3, out@, *v, now.nanos());
            lemma_ran_tail(t0, *v, now.nanos(), t3, t4, *self, s0, s3, s4, out@);
        }
    }

    // ---- events -------------------------------------------------------

    fn want<A, C>(&mut self, now: Instant, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            quiet(old(out)@, final(out)@),
            final(self).timing == old(self).timing,
            old(self).attempt is None && primary(*old(self), *v, now.nanos()) is None
                ==> final(self).attempt == Some(
                Attempt {
                    rekey: false,
                    from: None,
                    started: now,
                    tries: 0,
                    awaiting: false,
                    next_at: now,
                    round: None,
                },
            ) && primary(*final(self), *v, now.nanos()) is None,
            final(out)@.len() <= old(out)@.len() + 6,
    {
        let (c, p, x) = (self.current, self.previous, self.next);
        self.expire(now, c, v, out);
        let ghost (t1, s1) = (*self, out@);
        self.expire(now, p, v, out);
        let ghost (t2, s2) = (*self, out@);
        self.expire(now, x, v, out);
        proof {
            lemma_ledger_trans(*old(self), old(out)@, t1, s1, t2, s2);
            lemma_ledger_trans(*old(self), old(out)@, t2, s2, *self, out@);
            lemma_prefix_trans(old(out)@, s1, s2);
            lemma_prefix_trans(old(out)@, s2, out@);
        }
        if self.attempt.is_some() || self.primary(now, v).is_some() {
            return ;
        }
        let ghost t3 = *self;
        self.start(now, false, None);
        assert(same_ledger(t3, out@, *self, out@));
    }

    /// Removes session `s` if it expired.
    fn expire<A, C>(&mut self, now: Instant, s: Option<u32>, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            clean(*old(self), old(out)@),
        ensures
            same_pub(*old(self), *final(self)),
            inv(*final(self)),
            clean(*final(self), final(out)@),
            prefix(old(out)@, final(out)@),
            same_ledger(*old(self), old(out)@, *final(self), final(out)@),
            quiet(old(out)@, final(out)@),
            emptied(*old(self), *final(self)),
            final(self).timing == old(self).timing,
            final(self).attempt == old(self).attempt,
            final(self).current is Some ==> live(seen(*v, final(self).current.unwrap()), now.nanos())
                || final(self).current != s,
            final(out)@.len() <= old(out)@.len() + 2,
    {
        if let Some(s) = s {
            if !v.seen(s).live(now.as_nanos()) {
                self.remove(s, Why::Expired, out);
            }
        }
    }

    fn event<A, C>(&mut self, now: Instant, ev: Event, v: &Snapshot<A, C>, out: &mut Vec<Action>)
        requires
            inv(*old(self)),
            old(out)@.len() == 0,
            contract(*old(self), ev),
        ensures
            inv(*final(self)),
            clean(*final(self), final(out)@),
            fair(final(out)@, *v, now.nanos()),
            final(self).timing == old(self).timing,
            forall|x: u32| #[trigger]
                ledger(*final(self), final(out)@, x) ==> held(*old(self), x) || ev_session(ev) == Some(x),
            forall|x: u32| #[trigger] held(*old(self), x) ==> ledger(*final(self), final(out)@, x),
            crossing_shut(*old(self), ev, *final(self), final(out)@),
            ev is Tick ==> *final(self) == *old(self) && final(out)@.len() == 0,
            ev is Built ==> fresh(final(out)@) && calm(
                *old(self),
                Seq::empty(),
                *final(self),
                final(out)@,
                *v,
            ),
            ev is Built ==> final(self).current == old(self).current,
            evented(*old(self), ev, *v, now, *final(self), final(out)@),
            final(out)@.len() <= 6,
            final(self).published == old(self).published,
            final(self).published_top == old(self).published_top,
            forall|x: u32| #[trigger]
                ledger(*final(self), final(out)@, x) && !held(*old(self), x) ==> final(out)@.contains(
                    Action::Installed(x),
                ),
    {
        proof {
            lemma_fair_empty(out@, *v, now.nanos());
            lemma_once_empty(out@);
            assert(out@ =~= Seq::<Action>::empty());
        }
        match ev {
            Event::Want => self.want(now, v, out),
            Event::Answered(s) => self.answered_new(now, s, v, out),
            Event::Install(s) => self.install(now, s, v, out),
            Event::Completed { round, answer } => self.completed(now, round, answer, v, out),
            Event::FirstRx(index) => self.first_rx(index, v, out),
            Event::Rekey { index, why } => {
                // Only rekey the active sending session; older sessions are retiring.
                if let Some(p) = self.primary(now, v) {
                    if p == index {
                        self.rekey(now, why, Some(index), out);
                    }
                }
            },
            Event::NoPath => {
                if let Some(from) = self.primary(now, v) {
                    emit(out, Action::Dead { disarm: false });
                    self.rekey(now, Why::NoPath, Some(from), out);
                }
            },
            // Retry immediately; if already on the final try, step back by one
            // so a key learned on the last try still gets one message 1 sent.
            Event::Retry => {
                if let Some(a) = self.attempt {
                    let last = if self.timing.retries > 0 {
                        self.timing.retries - 1
                    } else {
                        0
                    };
                    let tries = if a.tries < last {
                        a.tries
                    } else {
                        last
                    };
                    self.attempt = Some(Attempt { tries, next_at: now, ..a });
                }
            },
            Event::Built { tries, round } => self.built(now, tries, round, v, out),
            Event::Close { why } => self.remove_all(why, out),
            Event::Tick => {},
        }
        proof {
            if !(ev is Answered || ev is Built) {
                lemma_fair(old(out)@, out@, *v, now.nanos());
            }
        }
    }

    fn step<A, C, R: Jitter>(
        &mut self,
        now: Instant,
        ev: Event,
        v: &Snapshot<A, C>,
        rng: &mut R,
        out: &mut Vec<Action>,
    )
        requires
            inv(*old(self)),
            old(out)@.len() == 0,
            contract(*old(self), ev),
        ensures
            stepped(*old(self), ev, *v, now, *final(self), final(out)@),
    {
        let ghost t0 = *self;
        self.event(now, ev, v, out);
        let ghost (t1, s1) = (*self, out@);
        self.run(now, v, rng, out);
        proof {
            lemma_stepped(t0, ev, *v, now, t1, s1, *self, out@);
        }
    }

    /// Handles one event and runs due timers, appending emitted actions to
    /// `out`. Drops any event violating [`Tunnel::contract_ok`] without
    /// changing state. See `tunnel_theorems.rs` for verified guarantees.
    pub fn handle<A, C, R: Jitter>(
        &mut self,
        now: Instant,
        ev: Event,
        v: &Snapshot<A, C>,
        rng: &mut R,
        out: &mut Vec<Action>,
    )
        requires
            inv(*old(self)),
        ensures
            final(out)@.subrange(0, old(out)@.len() as int) == old(out)@,
            !contract(*old(self), ev) ==> *final(self) == *old(self) && final(out)@ == old(out)@,
            contract(*old(self), ev) ==> stepped(
                *old(self),
                ev,
                *v,
                now,
                *final(self),
                final(out)@.subrange(old(out)@.len() as int, final(out)@.len() as int),
            ),
    {
        if !self.contract_ok(&ev) {
            return;
        }
        let mut acts: Vec<Action> = Vec::new();
        self.step(now, ev, v, rng, &mut acts);
        let ghost s = acts@;
        out.append(&mut acts);
        proof {
            assert(final(out)@.subrange(old(out)@.len() as int, final(out)@.len() as int) =~= s);
        }
    }
}

fn plus_nanos(a: u64, d: u64) -> (r: u64)
    ensures
        r == plus(a, d),
{
    if a > u64::MAX - d {
        u64::MAX
    } else {
        a + d
    }
}

} // verus!

impl core::fmt::Display for Why {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if let Why::Invalid(why) = self {
            return f.write_str(why);
        }
        f.write_str(match self {
            Why::Age => "session age",
            Why::NoPath => "no path left",
            Why::NoAnswer => "no answer from the peer",
            Why::CounterRekey => "message counter rehandshake threshold reached",
            Why::Expired => "expired",
            Why::NeverConfirmed => "never confirmed",
            Why::CounterSpent => "message counter exhausted",
            Why::Silent => "old session silent",
            Why::Replaced => "replaced by a newer handshake",
            Why::Evicted => "evicted by a newer session",
            Why::Invalid(_) => unreachable!(),
            Why::Closed => "closed locally",
        })
    }
}

impl<R: Random> Jitter for R {
    fn jitter_nanos(&mut self, d: u64, per_mille: u16) -> u64 {
        let j = self.jitter(Duration::from_nanos(d), per_mille);
        u64::try_from(j.as_nanos()).unwrap_or(u64::MAX)
    }
}

impl Timing {
    pub const fn new(try_interval: Duration, retries: u8) -> Timing {
        let n = try_interval.as_nanos();
        Timing {
            try_interval: if n > u64::MAX as u128 {
                u64::MAX
            } else {
                n as u64
            },
            retries,
        }
    }

    pub const fn retries(&self) -> u8 {
        self.retries
    }

    /// Attempt `n` waits `max(min(n, retries) * try_interval, MIN_ROUND)`.
    pub const fn wait(&self, n: u8) -> Duration {
        Duration::from_nanos(self.wait_nanos(n))
    }

    /// Total duration from the first attempt until giving up.
    pub const fn timeout(&self) -> Duration {
        let mut total = Duration::ZERO;
        let mut n = 0;
        while n < self.retries {
            n += 1;
            total = total.saturating_add(self.wait(n));
        }
        total
    }
}

impl Facts {
    /// Facts of a session the snapshot lacks (a caller bug): already expired
    /// and spent, so the tunnel drops it rather than send on it.
    pub const GONE: Facts = Facts {
        id: 0,
        initiator: false,
        created: Instant::from_nanos(0),
        from: None,
        cands: Candidates::EMPTY,
        last_rx: None,
        expires: Some(Instant::from_nanos(0)),
        spent: true,
        invalid: None,
        counter_rekey: false,
    };
}

impl Snapshot {
    /// The facts of session `id` (every held or handed session has some).
    pub fn facts(&self, id: u32) -> &Facts {
        let f = self.sessions.iter().find(|f| f.id == id);
        debug_assert!(f.is_some(), "no facts for session {id}");
        f.unwrap_or(&Facts::GONE)
    }
}

impl Tunnel {
    // ---- state accessors ----------------------------------------------

    pub fn timing(&self) -> &Timing {
        &self.timing
    }

    pub fn current(&self) -> Option<u32> {
        self.current
    }

    pub fn previous(&self) -> Option<u32> {
        self.previous
    }

    pub fn next(&self) -> Option<u32> {
        self.next
    }

    pub fn slot(&self, slot: Slot) -> Option<u32> {
        match slot {
            Slot::Current => self.current,
            Slot::Previous => self.previous,
            Slot::Next => self.next,
        }
    }

    pub fn attempt(&self) -> Option<&Attempt> {
        self.attempt.as_ref()
    }

    pub fn confirm(&self) -> Option<&Confirm> {
        self.confirm.as_ref()
    }

    pub fn check_at(&self) -> Option<Instant> {
        self.check_at
    }

    pub fn looked_at(&self) -> Option<Instant> {
        self.looked_at
    }

    pub fn published(&self) -> Option<u32> {
        self.published
    }

    pub fn published_top(&self) -> Option<u32> {
        self.published_top
    }

    /// Returns true when no sessions and no handshake attempt remain (safe to garbage-collect).
    pub fn is_empty(&self) -> bool {
        self.sessions().next().is_none() && self.attempt.is_none()
    }

    /// Iterates over held sessions in slot order (`current`, `previous`, `next`).
    pub fn sessions(&self) -> impl Iterator<Item = u32> + Clone {
        [self.current, self.previous, self.next]
            .into_iter()
            .flatten()
    }

    /// Returns the unconfirmed responder session in `next`, if any.
    pub fn answered(&self) -> Option<u32> {
        self.next
    }

    pub fn attempting(&self) -> bool {
        self.attempt.is_some()
    }

    pub fn confirming(&self) -> bool {
        self.confirm.is_some()
    }

    pub fn attempt_progress(&self) -> Option<(u8, Instant, bool)> {
        self.attempt.as_ref().map(|a| (a.tries, a.started, a.rekey))
    }

    pub fn next_wake(&self) -> Option<Instant> {
        [
            self.attempt.as_ref().map(|a| a.next_at),
            self.confirm.as_ref().map(|c| c.next_at),
            self.check_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Checks structural state invariants (checked in debug builds and tests;
    /// [`Tunnel::handle`] is proved to keep them).
    pub fn check_invariants(&self, now: Instant, v: &Snapshot) -> Result<(), String> {
        let mut seen: Vec<u32> = Vec::new();
        for i in self.sessions().chain(self.open_round()) {
            if seen.contains(&i) {
                return Err(format!("index {i:?} twice"));
            }
            seen.push(i);
        }
        if let Some(a) = &self.attempt {
            if a.round.is_some() && self.next.is_some() {
                return Err("our round open and the peer's session pending".into());
            }
            if a.tries > self.timing.retries() {
                return Err(format!("{} tries", a.tries));
            }
        }
        if let Some(k) = &self.confirm {
            if self.session(k.index).is_none() {
                return Err(format!("confirming session {:?} we do not have", k.index));
            }
            if k.left == 0 || k.left > CONFIRM_TRIES {
                return Err(format!("{} confirmation tries left", k.left));
            }
        }
        if self.check_at.is_some() != self.sessions().next().is_some() {
            return Err("a check without sessions, or sessions without a check".into());
        }
        let p = self.primary(now, v);
        if p != self.published {
            return Err(format!("published primary {:?}, not {p:?}", self.published));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use std::cell::RefCell;

    #[test]
    fn a_message_1_is_answered_once() {
        assert_eq!(message1(false, false, false), Message1::Answer);
        assert_eq!(message1(true, true, false), Message1::Again);
        assert_eq!(message1(true, false, false), Message1::Replayed);
        assert_eq!(message1(false, false, true), Message1::Crossed);
    }

    #[derive(Debug, Clone, Default)]
    struct Fact {
        initiator: bool,
        created: Option<Instant>,
        rx: Option<Instant>,
        expires: Option<Instant>,
        spent: bool,
        invalid: Option<&'static str>,
        counter_rekey: bool,
    }

    #[derive(Default)]
    struct V {
        s: RefCell<BTreeMap<u32, Fact>>,
        dead_since: Option<Instant>,
        dead: RefCell<Option<Instant>>,
        keepalive: RefCell<Option<Instant>>,
        tx: RefCell<Option<Instant>>,
    }

    impl V {
        fn snap(&self) -> Snapshot {
            let facts = |(&id, f): (&u32, &Fact)| Facts {
                id,
                initiator: f.initiator,
                created: f.created.unwrap(),
                from: None,
                cands: Candidates::EMPTY,
                last_rx: f.rx,
                expires: f.expires,
                spent: f.spent,
                invalid: f.invalid,
                counter_rekey: f.counter_rekey,
            };
            Snapshot {
                sessions: self.s.borrow().iter().map(facts).collect(),
                dead_since: self.dead_since.or(*self.dead.borrow()),
                keepalive_since: *self.keepalive.borrow(),
                last_tx: *self.tx.borrow(),
                ..Snapshot::default()
            }
        }
    }

    struct E {
        next: u32,
    }

    /// No jitter: `between` draws the midpoint.
    impl Random for E {
        fn token(&mut self) -> crate::path::Token {
            [0; crate::path::PROBE_TOKEN_LEN]
        }
        fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
            (lo + hi) / 2
        }
    }

    impl E {
        fn round(&mut self) -> Built {
            self.next += 1;
            Built {
                index: self.next,
                order: Some(order(self.next as u64, 1)),
            }
        }
    }

    fn order(time: u64, host: u8) -> Order {
        Order {
            time,
            initiator: [host; 32],
        }
    }

    type T = Tunnel;

    fn timing() -> Timing {
        Timing::new(Duration::from_millis(100), 10)
    }

    /// Feeds `ev` and immediately fulfills any emitted `Action::Build`.
    fn run(t: &mut T, now: Instant, ev: Event, v: &V, e: &mut E) -> Vec<Action> {
        let mut out = Vec::new();
        t.handle(now, ev, &v.snap(), e, &mut out);
        t.check_invariants(now, &v.snap()).unwrap();
        let mut all = Vec::new();
        for a in out {
            if let Action::Build { tries } = a {
                let round = Some(e.round());
                all.extend(run(t, now, Event::Built { tries, round }, v, e));
            } else {
                all.push(a);
            }
        }
        all
    }

    fn add(v: &V, i: u32, initiator: bool, now: Instant) {
        v.s.borrow_mut().insert(
            i,
            Fact {
                initiator,
                created: Some(now),
                ..Fact::default()
            },
        );
    }

    fn rx(v: &V, i: u32, now: Instant) {
        v.s.borrow_mut().get_mut(&i).unwrap().rx = Some(now);
    }

    fn sessions(t: &T) -> Vec<u32> {
        t.sessions().collect()
    }

    fn sends(out: &[Action]) -> bool {
        out.iter().any(|a| matches!(a, Action::Send { .. }))
    }

    fn up(t0: Instant, v: &V, e: &mut E) -> T {
        let mut t = T::new(timing());
        add(v, 1, true, t0);
        rx(v, 1, t0);
        run(&mut t, t0, Event::Install(1), v, e);
        t
    }

    #[test]
    fn retries_then_gives_up() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        let out = run(&mut t, t0, Event::Want, &v, &mut e);
        let mut sends = out
            .iter()
            .filter(|a| matches!(a, Action::Send { .. }))
            .count();
        assert_eq!(sends, 1, "the first try at once");
        let mut now = t0;
        while let Some(w) = t.next_wake() {
            now = w;
            for a in run(&mut t, now, Event::Tick, &v, &mut e) {
                match a {
                    Action::Send { .. } => sends += 1,
                    Action::Done { end, .. } => {
                        assert!(matches!(end, End::GaveUp { tries: 10, .. }))
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(sends, 10);
        // 1st try immediately, then 250, 250, 300, ..., 1000 ms.
        assert_eq!(now - t0, Duration::from_millis(5700));
        assert!(t.is_empty());
    }

    #[test]
    fn a_key_learned_on_the_last_try_gets_its_try() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let first = t.open_round().unwrap();
        let out = run(&mut t, t0, Event::Retry, &v, &mut e);
        assert!(out.contains(&Action::Shut(first)) && sends(&out), "{out:?}");
        assert_eq!(t.attempt().unwrap().tries, 2);
        let mut now = t0;
        while t.attempt().unwrap().tries < 10 {
            now = t.next_wake().unwrap();
            run(&mut t, now, Event::Tick, &v, &mut e);
        }
        let last = t.open_round().unwrap();
        let out = run(&mut t, now, Event::Retry, &v, &mut e);
        assert!(out.contains(&Action::Shut(last)) && sends(&out), "{out:?}");
        assert_eq!(t.attempt().unwrap().tries, 10);
        assert_eq!(t.next_wake(), Some(now + timing().wait(10)));
        let w = t.next_wake().unwrap();
        let out = run(&mut t, w, Event::Tick, &v, &mut e);
        assert!(
            out.iter().any(|a| matches!(
                a,
                Action::Done {
                    end: End::GaveUp { tries: 10, .. },
                    ..
                }
            )),
            "{out:?}"
        );
    }

    #[test]
    fn a_new_round_cancels_the_last() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let first = t.open_round().unwrap();
        let w = t.next_wake().unwrap();
        let out = run(&mut t, w, Event::Tick, &v, &mut e);
        assert!(out.contains(&Action::Shut(first)), "{out:?}");
        let second = t.open_round().unwrap();
        assert_ne!(first, second);
        add(&v, 7, true, t0);
        let before = t.clone();
        let late = Event::Completed {
            round: first,
            answer: Answer::Peer(7),
        };
        let out = run(&mut t, w, late, &v, &mut e);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(t, before, "refused, and nothing changed");
    }

    #[test]
    fn completion_installs_and_confirms() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let round = t.open_round().unwrap();
        add(&v, 7, true, t0);
        let out = run(
            &mut t,
            t0,
            Event::Completed {
                round,
                answer: Answer::Peer(7),
            },
            &v,
            &mut e,
        );
        assert!(out.contains(&Action::Installed(7)));
        assert!(out.contains(&Action::Test(7)), "{out:?}");
        assert!(out.contains(&Action::Primary(Some(7))));
        assert!(!t.attempting());
        let out = run(&mut t, t0 + CONFIRM_GAP, Event::Tick, &v, &mut e);
        assert!(out.contains(&Action::Test(7)));
        rx(&v, 7, t0 + CONFIRM_GAP);
        run(&mut t, t0 + CONFIRM_GAP, Event::FirstRx(7), &v, &mut e);
        let out = run(&mut t, t0 + CONFIRM_GAP * 2, Event::Tick, &v, &mut e);
        assert!(!out.contains(&Action::Test(7)));
    }

    #[test]
    fn previous_goes_once_silent_or_evicted() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        add(&v, 2, true, t0);
        let out = run(&mut t, t0, Event::Install(2), &v, &mut e);
        assert!(out.contains(&Action::Primary(Some(2))));
        // Session 1 stays while session 2 has not yet received traffic.
        let late = t0 + Duration::from_secs(60);
        while t.next_wake().is_some_and(|w| w <= late) {
            let w = t.next_wake().unwrap();
            run(&mut t, w, Event::Tick, &v, &mut e);
        }
        assert_eq!(sessions(&t), [2, 1]);
        rx(&v, 2, late);
        run(&mut t, late, Event::FirstRx(2), &v, &mut e);
        let mut now = late;
        while sessions(&t).len() == 2 {
            now = t.next_wake().unwrap();
            run(&mut t, now, Event::Tick, &v, &mut e);
        }
        assert_eq!(sessions(&t), [2]);
        assert!(now <= late + CHECK_INTERVAL, "1 was silent long before");

        let mut t = up(t0, &v, &mut e);
        run(&mut t, t0, Event::Install(2), &v, &mut e);
        add(&v, 3, true, t0);
        let out = run(&mut t, t0, Event::Install(3), &v, &mut e);
        assert!(
            out.contains(&Action::Removed {
                s: 1,
                why: Why::Evicted
            }),
            "{out:?}"
        );
        assert_eq!(sessions(&t), [3, 2]);
    }

    #[test]
    fn crossing_handshakes_cancel_the_lower() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        // Our open round has order (time = 101, key = 1).
        assert!(!t.answers(order(100, 2)));
        assert!(!t.answers(order(101, 0)));
        assert!(t.answers(order(101, 2)));
        assert!(t.answers(order(102, 0)));
        add(&v, 3, false, t0);
        let out = run(&mut t, t0, Event::Answered(3), &v, &mut e);
        assert!(out.contains(&Action::Shut(101)), "{out:?}");
        assert!(t.attempting() && t.open_round().is_none());
        assert_eq!(t.primary(t0, &v.snap()), None, "not usable yet");
        // Do not open a new round while the winner's handshake may still complete.
        let w = t.next_wake().unwrap();
        let out = run(&mut t, w, Event::Tick, &v, &mut e);
        assert!(!sends(&out), "{out:?}");
        rx(&v, 3, w);
        let out = run(&mut t, w, Event::FirstRx(3), &v, &mut e);
        assert!(out.contains(&Action::Done {
            on: Some(3),
            end: End::Superseded,
        }));
        assert_eq!(t.primary(w, &v.snap()), Some(3));
    }

    #[test]
    fn our_round_waits_for_the_peers_handshake() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        add(&v, 2, true, t0);
        run(&mut t, t0, Event::Install(2), &v, &mut e);
        add(&v, 3, false, t0);
        run(&mut t, t0, Event::Answered(3), &v, &mut e);
        assert_eq!(sessions(&t), [2, 1, 3]);
        let rekey = Event::Rekey {
            index: 2,
            why: Why::Age,
        };
        let out = run(&mut t, t0, rekey, &v, &mut e);
        assert!(out.contains(&Action::Rekeying { why: Why::Age }));
        assert!(!sends(&out), "{out:?}");
        let mut now = t0;
        let mut out = Vec::new();
        while !sends(&out) {
            now = t.next_wake().unwrap();
            out = run(&mut t, now, Event::Tick, &v, &mut e);
        }
        assert_eq!(now, t0 + UNCONFIRMED_TIMEOUT);
        assert!(
            out.contains(&Action::Removed {
                s: 1,
                why: Why::Evicted
            }),
            "{out:?}"
        );
        assert_eq!(sessions(&t), [2, 3]);
        assert_eq!(t.answered(), None);
    }

    #[test]
    fn a_newer_handshake_displaces_the_pending_one() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        add(&v, 2, false, t0);
        run(&mut t, t0, Event::Answered(2), &v, &mut e);
        let t1 = t0 + Duration::from_millis(200);
        add(&v, 3, false, t1);
        let out = run(&mut t, t1, Event::Answered(3), &v, &mut e);
        assert!(out.contains(&Action::Removed {
            s: 2,
            why: Why::Replaced
        }));
        assert_eq!(sessions(&t), [1, 3]);
        let t2 = t1 + UNCONFIRMED_TIMEOUT;
        add(&v, 4, false, t2);
        run(&mut t, t2, Event::Answered(4), &v, &mut e);
        assert_eq!(sessions(&t), [1, 3, 4]);
        // Displaced session 3 in `previous` does not preempt active primary 1.
        rx(&v, 3, t2);
        run(&mut t, t2, Event::FirstRx(3), &v, &mut e);
        assert_eq!(sessions(&t), [1, 3, 4]);
        assert_eq!(t.primary(t2, &v.snap()), Some(1));
        rx(&v, 4, t2);
        run(&mut t, t2, Event::FirstRx(4), &v, &mut e);
        assert_eq!(sessions(&t), [4, 1]);
        assert_eq!(t.primary(t2, &v.snap()), Some(4));
    }

    #[test]
    fn a_young_pending_session_is_replaced_without_going_down() {
        // Only a young unconfirmed responder session is held (in `next`):
        // answering a newer handshake replaces it, but `next` never empties
        // in between, so the tunnel does not report `Down`.
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        add(&v, 2, false, t0);
        run(&mut t, t0, Event::Answered(2), &v, &mut e);
        assert_eq!((t.current(), t.previous(), t.next()), (None, None, Some(2)));
        let t1 = t0 + Duration::from_millis(200);
        add(&v, 3, false, t1);
        let out = run(&mut t, t1, Event::Answered(3), &v, &mut e);
        let removed = Action::Removed {
            s: 2,
            why: Why::Replaced,
        };
        assert!(out.contains(&removed), "{out:?}");
        assert!(out.contains(&Action::Installed(3)), "{out:?}");
        assert!(
            !out.iter().any(|a| matches!(a, Action::Down { .. })),
            "{out:?}"
        );
        assert_eq!(sessions(&t), [3]);
        assert_eq!(t.next(), Some(3));
    }

    #[test]
    fn a_displaced_session_becomes_the_only_one() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        add(&v, 2, false, t0);
        run(&mut t, t0, Event::Answered(2), &v, &mut e);
        let t1 = t0 + UNCONFIRMED_TIMEOUT;
        add(&v, 3, false, t1);
        run(&mut t, t1, Event::Answered(3), &v, &mut e);
        assert_eq!(sessions(&t), [2, 3]);
        rx(&v, 2, t1);
        run(&mut t, t1, Event::FirstRx(2), &v, &mut e);
        assert_eq!(t.primary(t1, &v.snap()), Some(2));
        assert_eq!(sessions(&t), [2, 3]);
    }

    #[test]
    fn the_peers_session_ends_our_test() {
        let t0 = Instant::now();
        let v = V::default();
        let mut e = E { next: 100 };
        let mut t = T::new(timing());
        run(&mut t, t0, Event::Want, &v, &mut e);
        let round = t.open_round().unwrap();
        add(&v, 7, true, t0);
        let done = Event::Completed {
            round,
            answer: Answer::Peer(7),
        };
        run(&mut t, t0, done, &v, &mut e);
        assert!(t.confirming());
        add(&v, 8, false, t0);
        run(&mut t, t0, Event::Answered(8), &v, &mut e);
        rx(&v, 8, t0);
        run(&mut t, t0, Event::FirstRx(8), &v, &mut e);
        assert_eq!(t.primary(t0, &v.snap()), Some(8));
        assert!(!t.confirming());
        let out = run(&mut t, t0 + CONFIRM_GAP, Event::Tick, &v, &mut e);
        assert!(!out.contains(&Action::Test(7)), "{out:?}");
    }

    #[test]
    fn dead_peer_rehandshakes() {
        let t0 = Instant::now();
        let v = V {
            dead_since: Some(t0),
            ..V::default()
        };
        let mut e = E { next: 100 };
        let mut t = up(t0, &v, &mut e);
        let mut now = t0;
        let mut out = Vec::new();
        while !out.contains(&Action::Dead { disarm: true }) {
            now = t.next_wake().unwrap();
            out = run(&mut t, now, Event::Tick, &v, &mut e);
        }
        assert_eq!(now, t0 + DEAD_PEER_TIMEOUT);
        assert!(out.contains(&Action::Rekeying { why: Why::NoAnswer }));
    }

    /// The verified order is [`Order`]'s derived one.
    #[test]
    fn the_verified_order_is_the_derived_one() {
        let mut keys = alloc::vec![[0u8; 32], [255; 32]];
        for i in [0, 1, 15, 31] {
            for b in [1, 128] {
                let mut k = [7u8; 32];
                k[i] = b;
                keys.push(k);
            }
        }
        for t1 in 0..3 {
            for t2 in 0..3 {
                for k1 in &keys {
                    for k2 in &keys {
                        let (a, b) = (
                            Order {
                                time: t1,
                                initiator: *k1,
                            },
                            Order {
                                time: t2,
                                initiator: *k2,
                            },
                        );
                        assert_eq!(order_less(&a, &b), a < b, "{a:?} {b:?}");
                    }
                }
            }
        }
    }

    /// What the verified code reads is what the snapshot's facts say.
    #[test]
    fn seen_is_the_facts() {
        let t0 = Instant::from_nanos(5);
        let v = V::default();
        add(&v, 3, true, t0);
        add(&v, 4, false, t0);
        rx(&v, 4, t0 + Duration::from_nanos(7));
        let snap = v.snap();
        for id in [3, 4, 5] {
            let f = match id {
                5 => &Facts::GONE,
                _ => snap.facts(id),
            };
            let s = snap.seen(id);
            assert_eq!(s.initiator, f.initiator);
            assert_eq!(s.created, f.created.as_nanos());
            assert_eq!(s.last_rx, f.last_rx.map(Instant::as_nanos));
            assert_eq!(s.expires, f.expires.map(Instant::as_nanos));
            assert_eq!(
                (s.spent, s.invalid, s.counter_rekey),
                (f.spent, f.invalid, f.counter_rekey)
            );
        }
    }

    #[test]
    fn waits_grow_linearly_and_saturate() {
        let t = Timing::new(Duration::from_millis(100), 10);
        assert_eq!(t.wait(1), MIN_ROUND);
        assert_eq!(t.wait(3), Duration::from_millis(300));
        assert_eq!(t.wait(200), Duration::from_secs(1));
        assert_eq!(
            Timing::new(Duration::MAX, 2).wait(2),
            Duration::from_nanos(u64::MAX)
        );
        assert_eq!(
            Timing::new(Duration::from_secs(1), 0).wait(9),
            Duration::from_secs(1)
        );
    }

    /// A random source drawing from the whole jitter range.
    struct Draws(u64);

    impl Draws {
        fn next(&mut self) -> u64 {
            // xorshift64
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    impl Random for Draws {
        fn token(&mut self) -> crate::path::Token {
            [0; crate::path::PROBE_TOKEN_LEN]
        }
        fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
            let span = (hi - lo).as_nanos() as u64;
            lo + Duration::from_nanos(self.below(span.saturating_add(1)))
        }
    }

    /// Seeded runs of random events, facts, and timers: every step keeps the
    /// invariants and the removal ledger that `tunnel_theorems.rs` proves,
    /// and the runs reach the rules those theorems are about.
    #[test]
    fn random_steps_keep_the_proved_rules() {
        let mut seen = BTreeMap::<&str, u32>::new();
        for seed in 1..=40u64 {
            let mut r = Draws(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let v = V::default();
            let mut t = T::new(Timing::new(
                Duration::from_millis(100),
                1 + (seed % 4) as u8,
            ));
            let mut now = Instant::from_nanos(1 << 40);
            let mut ids = 100u32;
            let mut pending: Vec<u8> = Vec::new();
            for _ in 0..600 {
                now += Duration::from_millis(r.below(4000));
                // The data path moves on.
                let held: Vec<u32> = t.sessions().collect();
                for &s in &held {
                    let mut m = v.s.borrow_mut();
                    let f = m.get_mut(&s).unwrap();
                    match r.below(40) {
                        0..=5 => f.rx = Some(now),
                        6 => f.expires = Some(now),
                        7 => f.spent = true,
                        8 => f.invalid = Some("revoked"),
                        9 => f.counter_rekey = true,
                        _ => {}
                    }
                }
                *v.dead.borrow_mut() = match r.below(4) {
                    0 => Some(now - Duration::from_secs(r.below(30))),
                    _ => None,
                };
                *v.keepalive.borrow_mut() = match r.below(4) {
                    0 => Some(now - Duration::from_secs(r.below(15))),
                    _ => None,
                };
                *v.tx.borrow_mut() = Some(now - Duration::from_secs(r.below(10)));
                let mut fresh = |initiator: bool| {
                    ids += 1;
                    add(&v, ids, initiator, now);
                    ids
                };
                let ev = match r.below(12) {
                    0 => Event::Want,
                    1 => Event::Answered(fresh(false)),
                    2 => Event::Install(fresh(true)),
                    3 => match t.open_round() {
                        Some(round) if r.below(4) > 0 => {
                            add(&v, round, true, now);
                            let answer = if r.below(5) > 0 {
                                Answer::Peer(round)
                            } else {
                                Answer::Elsewhere
                            };
                            Event::Completed { round, answer }
                        }
                        _ => Event::Tick,
                    },
                    4 if !held.is_empty() => {
                        let s = held[r.below(held.len() as u64) as usize];
                        v.s.borrow_mut().get_mut(&s).unwrap().rx = Some(now);
                        Event::FirstRx(s)
                    }
                    5 => Event::Rekey {
                        index: t.current().unwrap_or(0),
                        why: Why::Age,
                    },
                    6 => Event::NoPath,
                    7 => Event::Retry,
                    8 | 9 => match pending.pop() {
                        Some(tries) => {
                            ids += 1;
                            let built = Built {
                                index: ids,
                                order: Some(order(ids as u64, 1)),
                            };
                            Event::Built {
                                tries,
                                round: Some(built),
                            }
                        }
                        None => Event::Tick,
                    },
                    10 if r.below(10) == 0 => Event::Close { why: Why::Closed },
                    _ => Event::Tick,
                };
                let before = t.clone();
                let mut out = Vec::new();
                t.handle(now, ev, &v.snap(), &mut r, &mut out);
                t.check_invariants(now, &v.snap()).unwrap();
                assert!(out.len() <= MAX_ACTIONS, "{out:?}");
                let given = match ev {
                    Event::Answered(s) | Event::Install(s) => Some(s),
                    Event::Completed {
                        answer: Answer::Peer(s),
                        ..
                    } => Some(s),
                    _ => None,
                };
                let mut removed = Vec::new();
                for a in &out {
                    let what = match a {
                        Action::Build { tries } => {
                            pending.push(*tries);
                            "build"
                        }
                        Action::Send { .. } => "send",
                        Action::Test(_) => "test",
                        Action::Keepalive(_) => "keepalive",
                        Action::Dead { disarm: true } => "dead",
                        Action::Done {
                            end: End::GaveUp { .. },
                            ..
                        } => "gave up",
                        Action::Done {
                            end: End::Superseded,
                            ..
                        } => "superseded",
                        Action::Removed { s, why } => {
                            assert!(before.session(*s).is_some() || given == Some(*s));
                            assert!(t.session(*s).is_none() && !removed.contains(s));
                            removed.push(*s);
                            match why {
                                Why::Replaced => "replaced",
                                Why::NeverConfirmed => "orphan",
                                Why::Evicted => "evicted",
                                Why::Silent => "silent",
                                _ => "removed",
                            }
                        }
                        _ => "other",
                    };
                    *seen.entry(what).or_default() += 1;
                }
                for s in before.sessions() {
                    assert!(
                        t.session(s).is_some() || removed.contains(&s),
                        "{s} vanished"
                    );
                }
                // A duplicate `Built` for a try already opened is shut, not sent.
                if let Some(&tries) = pending.last()
                    && r.below(8) == 0
                {
                    pending.push(tries);
                }
            }
        }
        for what in [
            "build",
            "send",
            "test",
            "keepalive",
            "dead",
            "gave up",
            "superseded",
            "replaced",
            "orphan",
            "evicted",
            "silent",
        ] {
            assert!(
                seen.get(what).is_some_and(|&n| n > 0),
                "never {what}: {seen:?}"
            );
        }
    }
}
