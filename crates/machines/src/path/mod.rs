//! Per-peer underlay path state machine ([`PeerPath`]) and lock-free fast-path
//! filter ([`Gates`]).
//!
//! All safety- and calmness-relevant state lives in the verified
//! `kernel::Core`. The heuristics (`discovery`, `liveness`, `route`) advise it
//! through the untrusted `kernel::Advice` trait: regardless of their answers,
//! every step probes only allowed paths, moves only to allowed known
//! remotes, proves only the source of a matching reply, follows the
//! decision-epoch roaming gate (`gates`), and never grows its calm budget on
//! ticks.
//!
//! Every relay is a path of its own ([`Remote::Relay`]): probed, failed over
//! to, and promoted from like a direct address.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::SocketAddr;
use core::time::Duration;

use crate::Instant;

mod addr;
mod addrs;
mod api;
mod body;
mod discovery;
mod gates;
pub(crate) mod kernel;
mod keys;
mod liveness;
mod paths;
mod probes;
mod recent;
mod route;
mod table;

pub use addr::{Addr, RELAY_TIER};
pub use addrs::{Addrs, class_of, is_v6, possible_source, usable_candidate};
pub use api::*;
pub use body::*;
pub use discovery::{
    BACKOFF, BACKOFF_MAX, CHECK_INTERVAL, CLIMB_BACK, IDLE_PUNCH_AFTER, MAX_CANDIDATES,
    MAX_PUNCHES, PROOF_TTL, PUNCH_WINDOW, Sent, sort_addrs,
};
pub use gates::{
    EPOCHS, Gates, RouteTag, UNCONFIRMED_MAX, Verdict, Way, epoch12, mint, roam_verdict, serial_gt,
};
pub use kernel::{Change, MAX_PATHS, RELAY_FULL};
pub use keys::{Class, Key, RELAY_KEY};
pub use liveness::{DEATH, QUIET_SUSPECT, SUSPECT};
pub use paths::{PathInfo, Paths, REPLY_GAP};
pub use probes::{MAX_PROBES, PROBE_TRIES, Probe, ProbeList};
pub use recent::{Limit, Limits};
pub use route::{MAX_MOVES, MOVE_WINDOW};

/// Active liveness challenge for the current remote.
pub type Challenge = kernel::Challenge<Instant>;

/// Default RTT assumed before any probe reply is measured.
pub const RTT: Duration = Duration::from_millis(330);

/// The least full size a path must carry to be promoted to, whatever the
/// tunnel sent recently: the largest session packet that fits the IPv6
/// minimum MTU of 1,280 B even over a relay hop ([`RELAY_FULL`]). Control
/// traffic (tests, book frames) stays within it.
pub const FULL_MIN: u16 = RELAY_FULL;

/// The size of a discovery probe (the first step of make-before-break; a
/// path proven only this big is probed again at full size before a move).
pub const PROBE_SMALL: u16 = UNCONFIRMED_MAX as u16;

/// How long after a reply a direct path's NAT flow is taken to be still open
/// (typical NAT UDP timeouts are ~30 s). Only such a path is probed at full
/// size: a probe that may open a flow stays [`PROBE_SMALL`], since some
/// carriers drop flows whose first datagram is large.
pub const FLOW_WARM: Duration = Duration::from_secs(25);
// A climb's step two (a full-size probe of a path proven small) only follows
// a proof within `PROOF_TTL`, so it is always on a warm flow.
const _: () = assert!(discovery::PROOF_TTL.as_millis() < FLOW_WARM.as_millis());

/// How long a strike puts a path on hold, doubled per strike up to
/// [`HOLD_MAX`] (flap memory); strikes are forgotten [`FORGET`] after a
/// hold ends.
pub const HOLD_BASE: Duration = Duration::from_secs(15);
pub const HOLD_MAX: Duration = Duration::from_secs(60);
pub const FORGET: Duration = Duration::from_secs(30);

use discovery::*;
use kernel::{Advice, Core, Effect, Ev, Facts, Suspicion};
use route::*;

vstd::prelude::verus! {

/// Per-peer underlay path state machine (shared across all sessions of a peer).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerPath {
    /// The verified kernel: all state safety and calmness depend on.
    pub(crate) core: Core<Instant>,
    /// The heuristics' own state, read and updated only through `Advice`.
    pub(crate) heur: Heur,
}

/// What only the heuristics read: the measured RTTs, flap memory, and the
/// rate limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Heur {
    /// Most recent RTT sample from a genuine probe reply, in nanoseconds;
    /// sets probe spacing and challenge deadlines.
    rtt: Option<u64>,
    /// The latest RTT sample per path (nanoseconds), at most [`MAX_PATHS`]:
    /// breaks ties between paths of one class (relays above all).
    rtts: Vec<(Addr, u64)>,
    /// Flap memory per path: strikes and the time of the last (nanoseconds),
    /// at most [`MAX_PATHS`].
    flaps: Vec<(Addr, u8, u64)>,
    pub(super) limits: Limits,
}

impl Heur {
    /// No samples or rate-limited events yet (`Heur::default`, for verified
    /// callers).
    #[cfg(verus_keep_ghost)]
    pub(crate) fn empty() -> Heur {
        Heur { rtt: None, rtts: Vec::new(), flaps: Vec::new(), limits: Limits::empty() }
    }
}

} // verus!

pub(super) fn clamp(d: Duration, (lo, hi): (Duration, Duration)) -> Duration {
    d.clamp(lo, hi)
}

fn token_of(t: Token) -> u128 {
    u128::from_be_bytes(t)
}

fn token_bytes(t: u128) -> Token {
    t.to_be_bytes()
}

#[cfg(test)]
fn actions(effects: Vec<Effect>, out: &mut Vec<Action>) {
    out.extend(effects.into_iter().map(action_of));
}

pub(crate) fn action_of(e: Effect) -> Action {
    match e {
        Effect::Probe { to, token, size } => Action::Probe {
            to: to.remote(),
            token: token_bytes(token),
            size,
        },
        Effect::Reply {
            to, token, size, ..
        } => Action::ProbeReply {
            to: to.remote(),
            token: token_bytes(token),
            size,
        },
        Effect::Punch(r) => Action::Punch(r),
        Effect::Rehandshake => Action::Rehandshake,
        Effect::Keepalive => Action::Keepalive,
        Effect::Wake => Action::Wake,
        Effect::Probing(c) => Action::Note(Note::Probing {
            targets: c.into_iter().map(Addr::remote).collect(),
        }),
        Effect::Moved { from, to, why } => Action::Note(Note::Moved {
            from: from.remote(),
            to: to.remote(),
            why,
        }),
        Effect::Challenging(r) => Action::Note(Note::Challenging { remote: r.remote() }),
        Effect::Ignored => Action::Note(Note::Ignored),
        Effect::WrongAddr { from, probed } => Action::Note(Note::ReplyWrongAddr {
            from: from.remote(),
            probed: probed.remote(),
        }),
    }
}

pub(crate) fn ev_of(ev: Event) -> Ev {
    let addr = Addr::of_remote;
    let cands = |c: Candidates| c.iter().map(Addr::of).collect();
    match ev {
        Event::Rx {
            from,
            tag,
            first_ack,
        } => Ev::Rx {
            from: addr(from),
            tag,
            first_ack,
        },
        Event::Probe { from, token, size } => Ev::Probe {
            from: addr(from),
            token: token_of(token),
            size,
        },
        Event::Reply { from, token, size } => Ev::Reply {
            from: addr(from),
            token: token_of(token),
            size,
        },
        Event::Handshake {
            from,
            message2,
            cands: c,
            dead,
            epoch,
        } => Ev::Handshake {
            from: addr(from),
            message2,
            cands: cands(c),
            dead,
            epoch,
        },
        Event::PunchRequest { cands: c } => Ev::PunchRequest { cands: cands(c) },
        Event::NetworkChange => Ev::NetworkChange,
        Event::OwnCandidates => Ev::OwnCandidates,
        Event::IdleResume => Ev::IdleResume,
        Event::TrafficCheck => Ev::TrafficCheck,
        Event::Tick => Ev::Tick,
    }
}

/// Whether `a`'s flow is open: a relay's always is (its hop is a live
/// tunnel), a direct path's if it answered within [`FLOW_WARM`].
fn warm(c: &Core<Instant>, now: Instant, a: Addr) -> bool {
    a.is_relay()
        || c.paths()
            .of(a)
            .and_then(|p| p.proven_at)
            .is_some_and(|t| now.saturating_duration_since(t) < FLOW_WARM)
}

/// Whether `a` was proven smaller than its full size (`need`, capped for a
/// relay: [`kernel::need_for`]) on a still [`warm`] flow. Only such a proof
/// is followed by a full-size probe (a cold one is renewed small first).
fn warm_small(c: &Core<Instant>, now: Instant, a: Addr, need: u16) -> bool {
    c.paths().of(a).is_some_and(|p| {
        p.size < kernel::need_for(need, a) && p.proven_at.is_some() && warm(c, now, a)
    })
}

/// The full size a path must carry (`Facts::need`): the largest recent
/// packet, but at least [`FULL_MIN`].
pub fn need_of(v: &Snapshot) -> u16 {
    v.big.max(FULL_MIN)
}

/// The facts the kernel decides on at `now`: the snapshot's (with an address
/// the policy allows, for punch requests), and whether `core`'s running
/// challenge (if any) is past its deadline.
pub(crate) fn facts_of(v: &Snapshot, core: Option<&Core<Instant>>, now: Instant) -> Facts {
    Facts {
        hub: v.hub,
        leads: v.leads,
        dead: v.dead_since.is_some(),
        late: core
            .and_then(Core::challenge)
            .is_some_and(|ch| now >= ch.deadline),
        may_punch: v.allow.witness().map(|ip| Addr::of(SocketAddr::new(ip, 0))),
        need: need_of(v),
    }
}

/// The path policy: relay paths are always allowed, direct ones as the
/// snapshot's [`Allow`] says and only if a packet can come from there at
/// all ([`possible_source`]: not multicast, broadcast, or unspecified).
/// Discovery is stricter: it probes only [`usable_candidate`]s.
pub(crate) fn allows(v: &Snapshot, a: Addr) -> bool {
    a.is_relay() || {
        let s = a.socket();
        v.allowed(s) && possible_source(s.ip())
    }
}

pub(crate) fn view_of(v: &Snapshot) -> Vec<Addr> {
    v.candidates.iter().map(Addr::of).collect()
}

/// The heuristics' answers to the kernel for one step at `now`. Owns the
/// path's [`Heur`] for the step (`PeerPath::handle` lends it, the peer
/// machine swaps it in, `crate::peer::Env`).
pub(crate) struct Adv<'a, 'v, R> {
    pub(crate) now: Instant,
    pub(crate) v: &'a Snapshot<'v>,
    pub(crate) rng: &'a mut R,
    pub(crate) heur: Heur,
}

impl<R: Random> Adv<'_, '_, R> {
    fn rtt(&self) -> Duration {
        self.heur.rtt.map_or(RTT, Duration::from_nanos)
    }
}

impl Heur {
    /// When `a`'s hold ends (nanoseconds; 0: not held).
    fn hold_until(&self, a: Addr) -> u64 {
        self.flaps
            .iter()
            .find(|(b, _, _)| *b == a)
            .map_or(0, |&(_, strikes, at)| at.saturating_add(hold(strikes)))
    }

    /// Whether `a` is on hold at `now` and has not been proven since its
    /// last strike (a path that flapped and does not answer).
    fn held(&self, c: &Core<Instant>, a: Addr, now: Instant) -> bool {
        let until = self.hold_until(a);
        let struck = self
            .flaps
            .iter()
            .find(|(b, _, _)| *b == a)
            .map_or(0, |&(_, _, at)| at);
        let answered = c
            .paths()
            .of(a)
            .and_then(|p| p.proven_at)
            .is_some_and(|t| t.as_nanos() > struck);
        now.as_nanos() < until && !answered
    }

    fn strike(&mut self, a: Addr, now: Instant) {
        let now = now.as_nanos();
        let forget = u64::try_from(FORGET.as_nanos()).unwrap_or(u64::MAX);
        match self.flaps.iter_mut().find(|(b, _, _)| *b == a) {
            Some((_, strikes, at)) => {
                let until = at.saturating_add(hold(*strikes));
                *strikes = if now > until.saturating_add(forget) {
                    1
                } else {
                    strikes.saturating_add(1)
                };
                *at = now;
            }
            None => {
                if self.flaps.len() >= MAX_PATHS {
                    // Forget the oldest strike.
                    if let Some(i) = (0..self.flaps.len()).min_by_key(|&i| self.flaps[i].2) {
                        self.flaps.swap_remove(i);
                    }
                }
                self.flaps.push((a, 1, now));
            }
        }
    }

    fn sample(&mut self, a: Addr, rtt: u64) {
        match self.rtts.iter_mut().find(|(b, _)| *b == a) {
            Some((_, r)) => *r = rtt,
            None => {
                if self.rtts.len() >= MAX_PATHS {
                    self.rtts.remove(0);
                }
                self.rtts.push((a, rtt));
            }
        }
    }

    /// The latest RTT sample of path `a` (nanoseconds).
    pub fn rtt_of(&self, a: Addr) -> Option<u64> {
        self.rtts.iter().find(|(b, _)| *b == a).map(|&(_, r)| r)
    }
}

/// The hold of a path after `strikes` strikes (nanoseconds).
fn hold(strikes: u8) -> u64 {
    if strikes == 0 {
        return 0;
    }
    let d = HOLD_BASE
        .saturating_mul(1u32 << u32::from(strikes - 1).min(8))
        .min(HOLD_MAX);
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl<R: Random> Advice<Instant> for Adv<'_, '_, R> {
    fn now(&self) -> Instant {
        self.now
    }

    fn nanos(&self) -> u64 {
        self.now.as_nanos()
    }

    fn token(&mut self) -> u128 {
        token_of(self.rng.token())
    }

    fn held(&self, c: &Core<Instant>, a: Addr) -> bool {
        self.heur.held(c, a, self.now)
    }

    fn public(&self, a: Addr) -> bool {
        !a.is_relay() && self.v.class(a.socket()) == Class::Public
    }

    fn on_link(&self, a: Addr) -> bool {
        !a.is_relay() && self.v.class(a.socket()) == Class::OnLink
    }

    fn below(&self, to: Way, from: Way) -> bool {
        key_of(to, self.v) < key_of(from, self.v)
    }

    fn class(&self, c: &Core<Instant>) -> Option<Class> {
        key(c, self.v).map(|k| k.0)
    }

    /// Only a path proven at its full size is a failover target: one proven
    /// small would be refused by the kernel, shadowing a full-size one below
    /// it.
    fn best(&self, c: &Core<Instant>, except: Way) -> Option<Addr> {
        let need = need_of(self.v);
        best(c, self.now, self.v, &self.heur, |a, size| {
            Way::of_addr(a) != except && size >= kernel::need_for(need, a)
        })
        .map(|(_, a)| a)
    }

    fn climb(&mut self, c: &Core<Instant>) -> Option<Addr> {
        climb_to(c, self.now, self.v, &mut self.heur)
    }

    fn probe_back(&self, c: &Core<Instant>, s: Addr) -> bool {
        // Backed-off addresses are skipped unless we have no remote at all.
        let backed_off = backed_off(c, self.now, s) && c.remote() != Way::None;
        !backed_off && !proven(c, self.now, s) && key_of(Way::of_addr(s), self.v) > key(c, self.v)
    }

    fn hint(&self, c: &Core<Instant>, a: Addr) -> bool {
        !proven(c, self.now, a) && key_of(Way::of_addr(a), self.v) > key(c, self.v)
    }

    fn round_targets(&self, c: &Core<Instant>) -> Vec<Addr> {
        round_targets(c, self.now, self.v, &self.heur)
    }

    fn recover_targets(&self, c: &Core<Instant>) -> Vec<Addr> {
        recover_targets(c, self.v)
    }

    fn usable(&self, a: Addr) -> bool {
        a.is_relay() || usable_candidate(a.socket().ip())
    }

    fn size(&self, c: &Core<Instant>, a: Addr) -> u16 {
        let need = kernel::need_for(need_of(self.v), a);
        // Probe at full size only on a warm flow (a relay, or a direct path
        // that answered within `FLOW_WARM`): either during a failover race or
        // to complete a small proof. Cold addresses open small first.
        let race = c.challenge().is_some() && warm(c, self.now, a);
        if race || warm_small(c, self.now, a, need) {
            need
        } else {
            need.min(PROBE_SMALL)
        }
    }

    fn trim(&self, c: &Core<Instant>) -> Vec<Addr> {
        trim(c, MAX_CANDIDATES)
    }

    fn prune(&self, c: &Core<Instant>) -> Vec<Addr> {
        prune(c, self.now, self.v)
    }

    fn spacing_next(&self) -> Instant {
        self.now + spacing(self.rtt())
    }

    fn backoff_at(&mut self, failures: u32) -> Instant {
        self.now + backoff(failures, self.rng)
    }

    fn challenge_start(&self) -> (Instant, Instant) {
        liveness::challenge_start(self.now, self.rtt())
    }

    fn challenge_next(&self, ch: &kernel::Challenge<Instant>) -> Instant {
        liveness::challenge_next(self.now, ch)
    }

    fn revert_due(&self, ch: &kernel::Challenge<Instant>, live: Instant) -> bool {
        liveness::revert_due(self.now, ch, live, self.rtt())
    }

    fn climb_back(&self) -> Instant {
        self.now + CLIMB_BACK
    }

    fn poll_next(&mut self) -> Instant {
        self.now + self.rng.jitter(CHECK_INTERVAL, 200)
    }

    fn check_next(&mut self) -> Instant {
        self.now + self.rng.jitter(CHECK_INTERVAL, 500)
    }

    fn suspicion(&mut self, c: &Core<Instant>) -> Suspicion<Instant> {
        liveness::suspicion(c, self.now, self.v, self.rtt())
    }

    fn round_due(&self, c: &Core<Instant>) -> bool {
        c.round_at().is_some_and(|t| self.now >= t)
    }

    fn probe_due(&self, c: &Core<Instant>, a: Addr) -> bool {
        c.probes().of(a).is_some_and(|p| self.now >= p.next_at)
    }

    fn work_due(&self, c: &Core<Instant>) -> bool {
        work_due(c, self.now)
    }

    fn deadline(&self, ch: &kernel::Challenge<Instant>) -> bool {
        self.now >= ch.deadline
    }

    fn try_due(&self, ch: &kernel::Challenge<Instant>) -> bool {
        self.now >= ch.next_at
    }

    fn check_due(&self, c: &Core<Instant>) -> bool {
        self.now >= c.next_check()
    }

    fn in_use(&self) -> bool {
        in_use(self.now, self.v)
    }

    fn took_move(&mut self) {
        self.heur.limits.take(Limit::Moves, self.now);
    }

    fn strike(&mut self, a: Addr) {
        self.heur.strike(a, self.now);
    }

    fn punch_room(&mut self) -> bool {
        if !self.heur.limits.room(Limit::Punches, self.now) {
            return false;
        }
        self.heur.limits.take(Limit::Punches, self.now);
        true
    }

    fn measured(&mut self, a: Addr, at: Instant) {
        let rtt = self.now.saturating_duration_since(at).as_nanos();
        let rtt = u64::try_from(rtt).unwrap_or(u64::MAX);
        self.heur.rtt = Some(rtt);
        self.heur.sample(a, rtt);
    }
}

impl<R: Random> crate::peer::Env for Adv<'_, '_, R> {
    fn swap(&mut self, h: &mut Heur) {
        core::mem::swap(&mut self.heur, h);
    }

    fn fresh(&mut self) -> Heur {
        Heur::default()
    }
}

impl<R: Random> crate::tunnel::Jitter for Adv<'_, '_, R> {
    fn jitter_nanos(&mut self, d: u64, per_mille: u16) -> u64 {
        crate::tunnel::Jitter::jitter_nanos(self.rng, d, per_mille)
    }
}

fn work_due(c: &Core<Instant>, now: Instant) -> bool {
    let round = c.round_at().is_some_and(|t| now >= t);
    let probe = c.probes().entries().any(|(_, p)| now >= p.next_at);
    let challenge = c
        .challenge()
        .is_some_and(|ch| now >= ch.next_at || now >= ch.deadline);
    round || probe || challenge
}

impl PeerPath {
    pub fn new(now: Instant) -> PeerPath {
        PeerPath {
            core: Core::new(now),
            heur: Heur::default(),
        }
    }

    /// Checks structural state invariants that must hold after every event.
    pub fn check_invariants(&self) -> Result<(), String> {
        match self.broken_invariant() {
            None => Ok(()),
            Some((what, None)) => Err(what.into()),
            Some((what, Some(a))) => Err(format!("{what} for {a:?}")),
        }
    }

    /// Returns the first violated invariant without allocating.
    /// Covers `remote`, `challenge`, and `probes`; the verified kernel keeps
    /// the untimed parts, these check the timestamps too.
    pub fn broken_invariant(&self) -> Option<(&'static str, Option<SocketAddr>)> {
        let tries = |n: u8, sent: Instant, next: Instant| n == 0 || n > PROBE_TRIES || sent > next;
        if let Some(c) = self.core.challenge() {
            let r = match self.remote() {
                Remote::Direct(r) => r,
                Remote::Relay(ip) => SocketAddr::new(ip, 0),
                Remote::None => return Some(("challenge requires a remote", None)),
            };
            if c.started > c.deadline {
                return Some(("challenge deadline precedes its start", None));
            }
            if tries(c.tries, c.sent_at, c.next_at) {
                return Some(("invalid probe attempts or deadline", Some(r)));
            }
            if c.tries >= PROBE_TRIES && c.next_at < c.deadline {
                return Some(("challenge's last try waits for the deadline", None));
            }
        }
        let probes = self.core.probes();
        if let Some(a) = probes.twice() {
            return Some(("multiple probes of one address", Some(a)));
        }
        if let Some(a) = probes.find_bad(tries) {
            return Some(("invalid probe attempts or deadline", Some(a)));
        }
        None
    }

    // ---- state accessors ----------------------------------------------

    pub fn remote(&self) -> Remote {
        self.core.remote().remote()
    }

    pub fn last_class(&self) -> Option<Class> {
        self.core.class()
    }

    /// Our decision epoch.
    pub fn epoch(&self) -> u16 {
        self.core.epoch()
    }

    /// The route word our packets carry.
    pub fn tag(&self) -> RouteTag {
        self.core.tag()
    }

    pub fn leads(&self) -> bool {
        self.core.leads()
    }

    /// The source of the newest roaming packet acted on.
    pub fn heard(&self) -> Remote {
        self.core.heard().map_or(Remote::None, Addr::remote)
    }

    /// The source of the newest roaming packet seen, and when.
    pub fn live(&self) -> Option<(Remote, Instant)> {
        self.core.live().map(|(a, t)| (a.remote(), t))
    }

    /// The remote we left, while the new one is unconfirmed.
    pub fn fallback(&self) -> Remote {
        self.core.fallback().map_or(Remote::None, Addr::remote)
    }

    /// Our last retarget was our own decision.
    pub fn mine(&self) -> bool {
        self.core.mine()
    }

    /// Our last retarget waits for its first acknowledgement.
    pub fn marked(&self) -> bool {
        self.core.marked()
    }

    /// The remote proved it reaches the peer since we moved to it.
    pub fn confirmed(&self) -> bool {
        self.core.confirmed()
    }

    /// Retarget generation (wrapping).
    pub fn generation(&self) -> u32 {
        self.core.generation()
    }

    /// Most recent direct remote per address family (`[IPv4, IPv6]`).
    pub fn remembered(&self) -> [Option<SocketAddr>; 2] {
        self.core.remembered().map(|a| a.map(Addr::socket))
    }

    pub fn challenge(&self) -> Option<&Challenge> {
        self.core.challenge()
    }

    pub fn paths(&self) -> &Paths {
        self.core.paths()
    }

    pub fn probes(&self) -> &ProbeList {
        self.core.probes()
    }

    pub fn round_at(&self) -> Option<Instant> {
        self.core.round_at()
    }

    pub fn want_round(&self) -> bool {
        self.core.want_round()
    }

    pub fn seen(&self) -> Addrs {
        Addrs::sorted(self.core.seen().map(Addr::socket).collect())
    }

    /// Candidates advertised in the peer's latest handshake or punch request.
    pub fn peer(&self) -> Addrs {
        Addrs::sorted(self.core.peer().map(Addr::socket).collect())
    }

    pub fn punched(&self) -> bool {
        self.core.punched()
    }

    pub fn moved(&self) -> bool {
        self.core.moved()
    }

    pub fn change(&self) -> Change {
        self.core.change()
    }

    pub fn resumed(&self) -> bool {
        self.core.resumed()
    }

    pub fn limits(&self) -> &Limits {
        &self.heur.limits
    }

    pub fn rtt(&self) -> Duration {
        self.heur.rtt.map_or(RTT, Duration::from_nanos)
    }

    /// The latest RTT sample of a path.
    pub fn rtt_of(&self, r: Remote) -> Option<Duration> {
        Addr::of_remote(r)
            .and_then(|a| self.heur.rtt_of(a))
            .map(Duration::from_nanos)
    }

    /// Whether path `r` is on hold for flapping at `now`.
    pub fn held(&self, r: Remote, now: Instant) -> bool {
        Addr::of_remote(r).is_some_and(|a| self.heur.held(&self.core, a, now))
    }

    /// Sets the initial remote from the first handshake: its source if `v`
    /// allows it (else no path), at the peer's epoch `epoch`. The first
    /// discovery round is triggered once a sendable session exists
    /// ([`crate::peer::Peer::handle`], which starts the path itself: this
    /// is for tests of the path alone).
    #[cfg(test)]
    pub(crate) fn start(
        &mut self,
        now: Instant,
        from: Remote,
        epoch: u16,
        v: &Snapshot,
        out: &mut Vec<Action>,
    ) {
        let allowed = |a: Addr| allows(v, a);
        let mut effects = Vec::new();
        self.core
            .start(now, Addr::of_remote(from), epoch, &mut effects, &allowed);
        actions(effects, out);
    }

    pub fn gates(&self) -> Gates {
        Gates {
            remote: self.remote(),
            tag: self.core.tag(),
            heard: self.heard(),
            live: self.live().map_or(Remote::None, |(r, _)| r),
            asking: self.core.challenge().is_some(),
            moves: self.core.generation(),
            confirmed: self.core.confirmed(),
            next_check: self.core.next_check(),
        }
    }

    pub fn challenging(&self) -> bool {
        self.core.challenge().is_some()
    }

    pub fn idle(&self) -> bool {
        self.core.probes().is_empty()
            && self.core.challenge().is_none()
            && self.core.round_at().is_none()
            && !self.core.want_round()
            && !self.core.resumed()
            && self.core.change() != Change::Due
    }

    /// Returns the earliest deadline at which [`Event::Tick`] is needed.
    pub fn next_wake(&self) -> Option<Instant> {
        let look = (self.core.remote() != Way::None).then_some(self.core.suspicion_at());
        self.next_work().into_iter().chain(look).min()
    }

    /// Earliest non-polling work deadline (round, probe retry, or
    /// challenge).
    fn next_work(&self) -> Option<Instant> {
        let challenge = self.core.challenge().map(|c| c.next_at.min(c.deadline));
        let probes = self.core.probes().entries().map(|(_, p)| p.next_at);
        (self.core.round_at().into_iter())
            .chain(probes)
            .chain(challenge)
            .min()
    }

    /// Returns true if a tick has active work beyond the periodic suspicion check.
    pub fn works(&self, now: Instant) -> bool {
        self.core.want_round() || work_due(&self.core, now)
    }

    /// Known peer candidates: view candidates, peer-advertised candidates, and
    /// remembered direct remotes.
    pub fn candidates(&self, v: &Snapshot) -> Addrs {
        candidates(&self.core, v)
    }

    /// [`Self::candidates`] unioned with reflexive addresses that have probed us.
    pub fn reachable(&self, v: &Snapshot) -> Addrs {
        reachable(&self.core, v)
    }

    /// Looks up the in-flight probe or challenge whose latest attempt carried `token`.
    pub fn sent(&self, token: &Token) -> Option<Sent> {
        self.core.sent(token_of(*token)).map(|s| Sent {
            to: s.to.remote(),
            challenge: s.challenge,
            at: s.at,
            after_move: s.after_move,
            size: s.size,
        })
    }

    /// Ranking key of the active remote (`None` for no path).
    pub fn key(&self, v: &Snapshot) -> Option<Key> {
        key(&self.core, v)
    }

    pub fn class(&self, v: &Snapshot) -> Option<Class> {
        self.key(v).map(|k| k.0)
    }

    pub fn punches_taken(&self, now: crate::Instant) -> usize {
        self.heur.limits.punches_taken(now)
    }

    // ---- events -------------------------------------------------------

    /// One path step alone (for tests: [`crate::peer::Peer::handle`] steps
    /// the path in production, with its hand-offs).
    #[cfg(test)]
    pub(crate) fn handle(
        &mut self,
        now: Instant,
        ev: Event,
        v: &Snapshot,
        rng: &mut impl Random,
        out: &mut Vec<Action>,
    ) {
        let view = view_of(v);
        let allowed = |a: Addr| allows(v, a);
        let mut adv = Adv {
            now,
            v,
            rng,
            heur: core::mem::take(&mut self.heur),
        };
        let mut effects = Vec::new();
        let facts = facts_of(v, Some(&self.core), now);
        self.core
            .step(ev_of(ev), facts, &view, &mut adv, &allowed, &mut effects);
        self.heur = adv.heur;
        actions(effects, out);
    }

    // ---- test access ---------------------------------------------------

    /// Runs `f` on the kernel with this path's advice (for tests).
    #[cfg(test)]
    fn advised<R: Random, T>(
        &mut self,
        now: Instant,
        v: &Snapshot,
        rng: &mut R,
        f: impl FnOnce(&mut Core<Instant>, &mut Adv<'_, '_, R>) -> T,
    ) -> T {
        let mut adv = Adv {
            now,
            v,
            rng,
            heur: core::mem::take(&mut self.heur),
        };
        let r = f(&mut self.core, &mut adv);
        self.heur = adv.heur;
        r
    }

    #[cfg(test)]
    pub(super) fn probe(
        &mut self,
        now: Instant,
        to: Remote,
        v: &Snapshot,
        rng: &mut impl Random,
        out: &mut Vec<Action>,
    ) {
        let allowed = |a: Addr| allows(v, a);
        let mut effects = Vec::new();
        let to = Addr::of_remote(to).expect("a path");
        self.advised(now, v, rng, |core, adv| {
            core.test_probe(to, adv, &mut effects, &allowed)
        });
        actions(effects, out);
    }

    #[cfg(test)]
    pub(super) fn climb(
        &mut self,
        now: Instant,
        v: &Snapshot,
        rng: &mut impl Random,
        out: &mut Vec<Action>,
    ) {
        let allowed = |a: Addr| allows(v, a);
        let mut effects = Vec::new();
        self.advised(now, v, rng, |core, adv| {
            core.test_climb(facts_of(v, None, now), adv, &mut effects, &allowed)
        });
        actions(effects, out);
    }

    /// Takes a decision to move to `to` (see [`Core::test_move_to`]).
    #[cfg(test)]
    pub(super) fn decide(
        &mut self,
        now: Instant,
        to: Remote,
        why: Why,
        v: &Snapshot,
        rng: &mut impl Random,
        out: &mut Vec<Action>,
    ) {
        let mut effects = Vec::new();
        self.advised(now, v, rng, |core, adv| {
            core.test_move_to(Way::of(to), why, adv, &mut effects)
        });
        actions(effects, out);
    }

    /// Records a liveness verdict against `a` (flap memory).
    #[cfg(test)]
    pub(super) fn strike(&mut self, now: Instant, a: Remote) {
        self.heur.strike(Addr::of_remote(a).expect("a path"), now);
    }

    #[cfg(test)]
    pub(super) fn set_remote(&mut self, now: Instant, to: Remote, why: Why, out: &mut Vec<Action>) {
        let mut effects = Vec::new();
        self.core
            .test_set_remote(now, Way::of(to), why, &mut effects);
        actions(effects, out);
    }
}

#[cfg(test)]
mod rules_tests;

#[cfg(test)]
mod world_tests;

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::net::SocketAddr;

    use ipnet::IpNet;

    use super::*;
    use crate::Instant;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn snap(since: Option<Instant>) -> Snapshot<'static> {
        Snapshot {
            hub: true,
            leads: false,
            relays: &[],
            candidates: Addrs::default(),
            dead_since: since,
            last_peer_data: None,
            big: 0,
            last_tx: since,
            last_rx: None,
            local: &[],
            allow: Allow::Any,
        }
    }

    #[derive(Default)]
    struct TestRandom(u8);
    impl Random for TestRandom {
        fn token(&mut self) -> Token {
            self.0 += 1;
            [self.0; PROBE_TOKEN_LEN]
        }
        fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
            (lo + hi) / 2
        }
    }

    /// `Adv::deadline` checks `now >= ch.deadline` for challenges started
    /// mid-tick (running challenges at tick start use `Facts::late`).
    #[test]
    fn a_challenge_expires_at_its_deadline() {
        let at = Instant::from_nanos(1 << 40);
        let ch = kernel::Challenge {
            started: Instant::from_nanos((1 << 40) - 3_000),
            deadline: at,
            token: 7,
            tries: 1,
            sent_at: Instant::from_nanos((1 << 40) - 3_000),
            next_at: at,
            after_move: false,
            size: PROBE_SMALL,
        };
        let v = snap(None);
        let mut rng = TestRandom::default();
        for (now, expired) in [
            ((1 << 40) - 1, false),
            (1 << 40, true),
            ((1 << 40) + 1, true),
        ] {
            let adv = Adv {
                now: Instant::from_nanos(now),
                v: &v,
                rng: &mut rng,
                heur: Heur::default(),
            };
            assert_eq!(adv.deadline(&ch), expired, "now {now}");
        }
    }

    #[test]
    fn next_wake_covers_idle_observation_and_suspicion() {
        let now = Instant::now();
        let remote = sa("192.0.2.1:4242");
        let mut m = PeerPath::new(now);
        let mut rng = TestRandom::default();
        let mut out = Vec::new();
        m.start(now, Remote::Direct(remote), 0, &snap(None), &mut out);
        m.handle(now, Event::Tick, &snap(None), &mut rng, &mut out);
        assert_eq!(m.next_wake(), Some(now + CHECK_INTERVAL));
        // Outbound data updates `dead_since` outside the path machine; the
        // next poll observes it and schedules the exact suspicion deadline.
        let sent = now + CHECK_INTERVAL - Duration::from_millis(100);
        let v = snap(Some(sent));
        let observe = m.next_wake().unwrap();
        m.handle(observe, Event::Tick, &v, &mut rng, &mut out);
        let due = sent + SUSPECT.0;
        assert_eq!(m.next_wake(), Some(due));
        assert!(!m.challenging());
        m.handle(due, Event::Tick, &v, &mut rng, &mut out);
        assert!(m.challenging());
        assert_eq!(m.next_wake(), Some(due + clamp(m.rtt() * 10, DEATH) / 3));
        assert!(m.check_invariants().is_ok());
    }

    #[test]
    fn broken_invariants_are_detected() {
        let now = Instant::now();
        let mut m = PeerPath::new(now);
        assert!(m.check_invariants().is_ok());
        *m.core.challenge_mut() = Some(Challenge {
            started: now,
            deadline: now,
            token: 0,
            tries: 1,
            sent_at: now,
            next_at: now,
            after_move: false,
            size: PROBE_SMALL,
        });
        assert!(
            m.check_invariants()
                .unwrap_err()
                .contains("challenge requires a remote")
        );
        *m.core.challenge_mut() = None;
        let p = Probe {
            token: 0,
            tries: 1,
            sent_at: now,
            next_at: now,
            after_move: false,
            renewed: false,
            size: PROBE_SMALL,
        };
        let to = sa("192.0.2.1:4242");
        m.core.probes_mut().put(to, p);
        assert!(m.check_invariants().is_ok());
        m.core.probes_mut().put(to, Probe { token: 1, ..p });
        assert!(
            m.check_invariants()
                .unwrap_err()
                .contains("multiple probes")
        );
    }

    #[test]
    fn classes() {
        let local = [net("192.168.1.0/24")];
        assert_eq!(class_of(sa("192.168.1.7:4242"), &local), Class::OnLink);
        assert_eq!(class_of(sa("10.2.0.1:4242"), &local), Class::Private);
        assert_eq!(class_of(sa("100.64.3.1:4242"), &local), Class::Private);
        assert_eq!(class_of(sa("[fd00::1]:4242"), &local), Class::Private);
        assert_eq!(class_of(sa("203.0.113.5:4242"), &local), Class::Public);
        assert_eq!(class_of(sa("[2001:db8::1]:4242"), &local), Class::Public);
        assert_eq!(
            class_of(sa("[::ffff:192.168.1.7]:4242"), &local),
            Class::OnLink
        );
    }

    #[test]
    fn keys() {
        assert!(Key(Class::Private, false) > Key(Class::Public, true));
        assert!(Key(Class::Public, true) > Key(Class::Public, false));
        assert!(RELAY_KEY < Key(Class::Public, false));
    }

    #[test]
    fn bodies() {
        let t = [7u8; PROBE_TOKEN_LEN];
        assert_eq!(parse_probe(&t), Some(t));
        assert_eq!(parse_probe(&[t.as_slice(), &[0; 48]].concat()), Some(t));
        assert_eq!(parse_probe(&t[1..]), None);
    }

    #[test]
    fn gates() {
        let t = Instant::now();
        let r = Remote::Direct(sa("198.51.100.2:4242"));
        let x = Remote::Direct(sa("203.0.113.9:4242"));
        let relay = Remote::Relay("192.0.2.10".parse().unwrap());
        let tag = |epoch| RouteTag {
            epoch,
            followed: false,
            poll: false,
        };
        let g = Gates {
            remote: r,
            tag: tag(6),
            heard: r,
            live: r,
            asking: false,
            moves: 0,
            confirmed: true,
            next_check: t,
        };
        // The steady state takes no lock.
        assert!(!g.rx_needed(r, true, tag(6), false));
        assert!(!g.rx_needed(r, false, tag(7), true), "not roaming");
        assert!(!g.rx_needed(r, true, tag(6), true), "not polling");
        assert!(g.rx_needed(r, true, tag(7), false), "another epoch");
        assert!(g.rx_needed(x, true, tag(6), false), "from elsewhere");
        assert!(g.rx_needed(relay, true, tag(6), false), "a relay");
        // Polling (a retarget unacked, or a reflection to verify).
        let polling = RouteTag {
            poll: true,
            ..tag(6)
        };
        let g = Gates { tag: polling, ..g };
        assert!(g.rx_needed(r, true, tag(6), true), "the first ack");
        assert!(!g.rx_needed(r, true, tag(6), false));
        // A source acted on elsewhere than the remote (a reflection): only
        // packets from the remote, the reflection's first ack, or a
        // challenge take the lock again.
        let g = Gates {
            heard: x,
            live: x,
            ..g
        };
        assert!(!g.rx_needed(x, true, tag(6), false));
        assert!(
            g.rx_needed(x, true, tag(6), true),
            "the reflection's first ack"
        );
        assert!(g.rx_needed(r, true, tag(6), false));
        let g = Gates { asking: true, ..g };
        assert!(g.rx_needed(x, true, tag(6), false), "a challenge running");
        let g = Gates {
            remote: Remote::None,
            asking: false,
            ..g
        };
        assert!(g.rx_needed(x, true, tag(6), false), "no remote: any");
    }
}
