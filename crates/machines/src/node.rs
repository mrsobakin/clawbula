//! Pure node-level decision functions shared with `clawbula-core`.
//!
//! Verus verifies each function inside `verus!` against its contract, including
//! message-1 replay rejection ([`replay`]), `Level::Direct` gating for punch
//! requests ([`then`]) and direct handshake targets ([`round_direct`]), and
//! never transmitting on unconfirmed responder sessions ([`session`]).

use vstd::prelude::*;

use crate::isolation::Level;
use crate::path::{self, Candidates, RouteTag, Token};
use crate::tunnel::Scope;

verus! {

/// Evaluates replay protection for handshake message 1 against the newest
/// timestamp accepted from the peer's static key:
///
/// - `Some(false)`: strictly newer timestamp; may start a new session.
/// - `Some(true)`: duplicate of the newest accepted timestamp; may resend
///   message 2 if that session is still waiting ([`message1`](crate::tunnel::message1)).
/// - `None`: older timestamp (replay); drop.
pub fn replay(newest: Option<u64>, stamp: u64) -> (r: Option<bool>)
    ensures
        r == Some(false) <==> (newest is None || stamp > newest.unwrap()),
        r == Some(true) <==> (newest is Some && stamp == newest.unwrap()),
        r is None <==> (newest is Some && stamp < newest.unwrap()),
{
    match newest {
        Some(n) => if stamp == n {
            Some(true)
        } else if stamp < n {
            None
        } else {
            Some(false)
        },
        None => Some(false),
    }
}

/// Session packet classification for peer liveness timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Packet {
    /// Application IP packet; expects an answer (at minimum a keepalive).
    Data,
    /// Explicit liveness probe; always answered with a test reply (a main-lane
    /// packet with the route word's `P` bit set is answered too, rate
    /// limited).
    TestRequest,
    /// Test reply or passive keepalive; does not expect an answer.
    TestReply,
}

impl Packet {
    /// Returns whether sending this packet arms the dead-peer timer until
    /// acknowledged ([`answers`]).
    pub fn wants_answer(self) -> (r: bool)
        ensures
            r == !(self is TestReply),
    {
        !matches!(self, Packet::TestReply)
    }
}

/// Wire packet category passed to [`receive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Session(Packet),
    Probe,
    ProbeReply,
    Punch,
    /// Node-internal control packets (relay forwards, book sync).
    /// `data` is true if the packet expects a response.
    Other { data: bool },
}

/// Path probes, probe replies, and punch requests: packets that travel over
/// alternate paths.
pub open spec fn exploring(k: Kind) -> bool {
    k is Probe || k is ProbeReply || k is Punch
}

impl Kind {
    /// Returns whether this packet counts as data for peer liveness timers.
    ///
    /// Keepalives are excluded because they are themselves answers. Path probes,
    /// probe replies, and punch requests are excluded so probing an unreachable
    /// candidate never triggers dead-peer detection.
    pub fn is_data(self) -> (r: bool)
        ensures
            r == match self {
                Kind::Session(p) => !(p is TestReply),
                Kind::Other { data } => data,
                _ => false,
            },
            exploring(self) ==> !r,
    {
        match self {
            Kind::Session(p) => p.wants_answer(),
            Kind::Other { data } => data,
            Kind::Probe | Kind::ProbeReply | Kind::Punch => false,
        }
    }

    /// Returns whether the newest packet of this kind may roam the tunnel's
    /// remote address and advance the roam acknowledgement counter
    /// ([`Receive::acked`]): the main lane.
    ///
    /// Probes, probe replies, and punch requests (the side lane) intentionally
    /// travel over alternate paths, so they must not move the remote or mask
    /// earlier data; they also carry no acknowledgement (ack 0).
    pub fn roams(self) -> (r: bool)
        ensures
            r == !exploring(self),
    {
        !matches!(self, Kind::Probe | Kind::ProbeReply | Kind::Punch)
    }
}

/// Metadata for an in-flight probe matched by a probe reply (`PeerPath::sent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probed {
    /// True if this reply resolves an active remote challenge (either the
    /// challenge's own probe or another probe sent to the challenged remote
    /// after the challenge started).
    pub challenge: bool,
}

/// Returns whether a received packet proves our outgoing data is reaching the
/// peer (disarming the dead-peer timer).
///
/// Every session packet carries the highest roaming counter the peer has
/// received on that session (`acked`). Because roaming packets travel over the
/// current remote, an acknowledgement proves forward reachability regardless of
/// the return path.
///
/// Two cases count as an answer without a normal roam-counter acknowledgement:
/// - The first packet on a new session implicitly acknowledges our handshake
///   message ([`receive`]); otherwise switching to a new session while data is
///   unanswered would leave the dead-peer timer armed and trigger a redundant
///   handshake.
/// - A probe reply resolving an active remote challenge proves the remote
///   (direct or relayed) is reachable again: its token is secret, so the peer
///   received our probe over the challenged path, whatever path the reply
///   took back. Otherwise data lost before recovery would stay unanswered and
///   trigger repeated challenges.
pub fn answers(acked: bool, probed: Option<Probed>) -> (r: bool)
    ensures
        r == (acked || (probed is Some && probed.unwrap().challenge)),
{
    if acked {
        return true;
    }
    match probed {
        Some(p) => p.challenge,
        None => false,
    }
}

/// Returns whether to answer a certificate request.
///
/// Public nodes answer any request; non-public nodes only answer requests
/// forwarded by one of their lighthouses. Certificates are not secret, so peer
/// isolation does not apply.
pub fn answers_cert_request(public: bool, through_lighthouse: bool) -> (r: bool)
    ensures
        r == (public || through_lighthouse),
{
    public || through_lighthouse
}

/// Disposition for an outbound application packet ([`app`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App<S, A> {
    Send(S),
    Wait(A),
    Want,
}

/// Decides whether an application packet sends on `sending`, queues on an
/// existing `attempt`, or starts a new handshake attempt (`App::Want`).
pub fn app<S, A>(sending: Option<S>, attempt: Option<A>) -> (r: App<S, A>)
    ensures
        r == match (sending, attempt) {
            (Some(s), _) => App::Send(s),
            (None, Some(a)) => App::Wait(a),
            (None, None) => App::<S, A>::Want,
        },
{
    match (sending, attempt) {
        (Some(s), _) => App::Send(s),
        (None, Some(a)) => App::Wait(a),
        (None, None) => App::Want,
    }
}

/// Parsed session packet body relevant to [`then`]: `T` is a probe token,
/// `C` punch candidates; probes carry their size.
#[derive(Debug)]
pub enum Body<T, C> {
    Session(Packet),
    Probe(T, u16),
    ProbeReply(T, u16),
    Punch(C),
}

/// A path event [`then`] forwards (see [`path::Event`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forward<A, T, C> {
    Probe { from: A, token: T, size: u16 },
    Reply { from: A, token: T, size: u16 },
    Punch { cands: C },
}

/// Follow-up actions produced by [`then`] (at most one of `answer` or `path`).
#[derive(Debug)]
pub struct Then<A, T, C> {
    pub answer: Option<Packet>,
    pub path: Option<Forward<A, T, C>>,
}

/// Determines the follow-up action for a received session packet after
/// [`receive`]: answers test requests and main-lane packets that poll (the
/// route word's `P` bit: the caller rate limits these answers), and forwards
/// probes, probe replies, and (at `Level::Direct`) punch requests to the path
/// machine.
pub fn then<A, T, C>(body: Body<T, C>, from: A, level: Level, poll: bool) -> (r: Then<A, T, C>)
    ensures
        r.answer is Some ==> r.path is None,
        match body {
            Body::Session(p) => r.path is None && r.answer == if p is TestRequest || poll {
                Some(Packet::TestReply)
            } else {
                None
            },
            Body::Probe(token, size) => r.answer is None && r.path == Some(
                Forward::<A, T, C>::Probe { from, token, size },
            ),
            Body::ProbeReply(token, size) => r.answer is None && r.path == Some(
                Forward::<A, T, C>::Reply { from, token, size },
            ),
            // Punch requests carry addresses: only at `Level::Direct`.
            Body::Punch(cands) => r.answer is None && r.path == if level is Direct {
                Some(Forward::<A, T, C>::Punch { cands })
            } else {
                None
            },
        },
{
    match body {
        Body::Session(p) => Then {
            answer: if matches!(p, Packet::TestRequest) || poll {
                Some(Packet::TestReply)
            } else {
                None
            },
            path: None,
        },
        Body::Probe(token, size) => Then {
            answer: None,
            path: Some(Forward::Probe { from, token, size }),
        },
        Body::ProbeReply(token, size) => Then {
            answer: None,
            path: Some(Forward::Reply { from, token, size }),
        },
        Body::Punch(cands) => Then {
            answer: None,
            path: if crate::isolation::shares_candidates(level) {
                Some(Forward::Punch { cands })
            } else {
                None
            },
        },
    }
}

/// Outbound destination class for peer liveness timer accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    Remote,
    Relay,
    /// Alternate address (candidate probe or punch request).
    Elsewhere,
}

/// Returns how sending a packet updates peer liveness timers:
/// - `None`: ignored (probes, probe replies, and punch requests are not tunnel
///   traffic and must not suppress passive keepalives).
/// - `Some(true)`: counts as data (arms dead-peer timer), only when sent to
///   `Remote` or `Relay` (`Elsewhere` destinations may never reply).
/// - `Some(false)`: counts as non-data send (clears pending passive keepalive).
pub fn sent(kind: Kind, dest: Dest) -> (r: Option<bool>)
    ensures
        exploring(kind) <==> r is None,
        r == Some(true) <==> !exploring(kind) && !(dest is Elsewhere) && match kind {
            Kind::Session(p) => !(p is TestReply),
            Kind::Other { data } => data,
            _ => false,
        },
{
    match kind {
        Kind::Probe | Kind::ProbeReply | Kind::Punch => None,
        _ => Some(
            kind.is_data() && !matches!(dest, Dest::Elsewhere),
        ),
    }
}

/// Selects the session to send a path control packet on: prefers `primary`,
/// otherwise falls back to `event` only if `peer_has` is true (we initiated it
/// or already received a packet on it).
///
/// As WireGuard responder, we must never transmit on an unconfirmed session:
/// a packet could overtake message 2 (e.g. via a relay) and be dropped by the
/// initiator. Path control packets simply drop and retry once the initiator's
/// first packet confirms the session ([`CONFIRM_GAP`](crate::tunnel::CONFIRM_GAP)).
pub fn session<S>(primary: Option<S>, event: S, peer_has: bool) -> (r: Option<S>)
    ensures
        r == match primary {
            Some(p) => Some(p),
            None => if peer_has {
                Some(event)
            } else {
                None
            },
        },
        // ON_UNCONFIRMED: nothing on a session the peer may not hold yet.
        primary is None && !peer_has ==> r is None,
{
    match primary {
        Some(p) => Some(p),
        None => if peer_has {
            Some(event)
        } else {
            None
        },
    }
}

/// Selects the packet type for a keepalive.
///
/// Normally sends `TestReply` (expects no answer). While our route word polls
/// (`P`: a retarget unacknowledged, a challenge, or a reflection to verify),
/// sends `TestRequest` instead so the poll arms the dead-peer timer even
/// without application traffic.
pub fn keepalive(poll: bool) -> (r: Packet)
    ensures
        r == if poll {
            Packet::TestRequest
        } else {
            Packet::TestReply
        },
{
    if poll {
        Packet::TestRequest
    } else {
        Packet::TestReply
    }
}

/// Returns the isolation level for a handshake round: the peer's level if
/// known from its certificate, otherwise `lowest` (the most restrictive
/// configured level) so certificate requests do not leak local addresses.
pub fn round_level(peer: Option<Level>, lowest: Level) -> (r: Level)
    ensures
        r == match peer {
            Some(l) => l,
            None => lowest,
        },
{
    match peer {
        Some(l) => l,
        None => lowest,
    }
}

/// Direct send targets for a handshake message 1 ([`round_direct`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direct<A> {
    Nowhere,
    To(A),
    /// All known peer addresses, plus remembered path remotes when `remembered` is true.
    Known { remembered: bool },
}

/// Determines direct destinations for a handshake message 1 before relay sends.
///
/// Below `Level::Direct`, no direct packets are sent. For a rekey's initial
/// tries (`Scope::Remote`), sends only to the active sending session's direct
/// `remote` if present. Otherwise sends to all known addresses (plus
/// remembered path remotes if a sending session exists).
pub fn round_direct<A>(level: Level, scope: Scope, sending: bool, remote: Option<A>) -> (r: Direct<
    A,
>)
    ensures
        // Isolation: nothing direct below `Level::Direct`.
        !(level is Direct) ==> r == Direct::<A>::Nowhere,
        level is Direct ==> r == if scope is Remote && sending && remote is Some {
            Direct::To(remote.unwrap())
        } else {
            Direct::<A>::Known { remembered: sending }
        },
{
    match level {
        Level::Direct => {},
        _ => return Direct::Nowhere,
    }
    match (scope, remote) {
        (Scope::Remote, Some(a)) if sending => Direct::To(a),
        _ => Direct::Known { remembered: sending },
    }
}

} // verus!

impl Forward<path::Remote, Token, Candidates> {
    pub fn event(self) -> path::Event {
        match self {
            Forward::Probe { from, token, size } => path::Event::Probe { from, token, size },
            Forward::Reply { from, token, size } => path::Event::Reply { from, token, size },
            Forward::Punch { cands } => path::Event::PunchRequest { cands },
        }
    }
}

/// Storage and side-effect hooks required by [`receive`].
pub trait Receive {
    type Addr: Copy + PartialEq;
    /// Records receipt of the newest data packet on its session (clears
    /// quiet-peer grace).
    fn peer_data(&mut self);
    /// Updates and returns whether this packet is the newest roaming packet on
    /// its session (also tracked as the counter our outgoing packets acknowledge).
    fn roam_newest(&mut self) -> bool;
    /// Returns whether the path machine needs to process this packet (top
    /// session or newer, passing `Gates::rx_needed`).
    fn rx_needed(&mut self, from: Self::Addr, roams: bool, tag: RouteTag, first_ack: bool) -> bool;
    fn path_rx(&mut self, from: Self::Addr, tag: RouteTag, first_ack: bool);
    /// Returns whether the packet's piggybacked acknowledgement covers a
    /// roaming packet sent on this session since our data went unanswered,
    /// from a peer not behind our epoch (`tag`).
    fn acked(&mut self, tag: RouteTag) -> bool;
    /// Returns whether the packet's acknowledgement is the first past the
    /// session's move mark (it acknowledges a packet sent after our last
    /// retarget).
    fn first_ack(&mut self) -> bool;
    /// Looks up the in-flight probe matching a probe reply's token
    /// (`PeerPath::sent`).
    fn probed(&mut self) -> Option<Probed>;
    /// Updates peer liveness timers with whether this packet is `data` and
    /// whether it `answer`s our outstanding data.
    fn received(&mut self, data: bool, answer: bool);
    /// Returns `true` once on the session's first received packet.
    fn take_first_rx(&mut self) -> bool;
    /// Notifies the tunnel machine of `Event::FirstRx`.
    fn first_rx(&mut self);
}

/// Handles common per-packet bookkeeping for an authenticated session packet
/// before type-specific dispatch:
///
/// 1. Records roam-counter freshness and the arrival of the newest data
///    packet (which clears quiet-peer grace; data kinds always roam).
/// 2. Updates peer liveness timers before any path move, so the path machine
///    sees up-to-date unanswered-data state.
/// 3. Feeds roaming updates (with the route word and whether the packet is
///    the first to acknowledge our last retarget) to the path machine if
///    required by gates.
/// 4. Notifies the tunnel machine if this is the session's first packet.
pub fn receive<R: Receive>(r: &mut R, kind: Kind, from: R::Addr, tag: RouteTag) {
    let data = kind.is_data();
    let roams = kind.roams() && r.roam_newest();
    if data && roams {
        r.peer_data();
    }
    let first = r.take_first_rx();
    let acked = first || r.acked(tag);
    let first_ack = roams && r.first_ack();
    let probed = if kind == Kind::ProbeReply {
        r.probed()
    } else {
        None
    };
    r.received(data, answers(acked, probed));
    if r.rx_needed(from, roams, tag, first_ack) {
        r.path_rx(from, tag, first_ack);
    }
    if first {
        r.first_rx();
    }
}

/// Resolved outbound route for a session packet ([`route`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route<A, R> {
    To(A),
    Relay(R),
    Nowhere,
}

/// Resolves where to send a session packet: directly to `remote`, else via a
/// usable `relay`, else `Route::Nowhere` (dropped).
///
/// A dropped packet (`Route::Nowhere`) still counts as a relayed send for peer
/// timers so unanswered data arms dead-peer detection, and triggers a
/// `Why::NoPath` rehandshake on the active sending session so recovery does
/// not wait for the dead-peer timeout.
pub fn route<A, R>(remote: Option<A>, relay: impl FnOnce() -> Option<R>) -> Route<A, R> {
    match remote {
        Some(a) => Route::To(a),
        None => relay().map_or(Route::Nowhere, Route::Relay),
    }
}

/// Resolves outbound routes for a punch request: both directly to `remote` and
/// via `relay` (whichever exist), since the direct path may be broken.
pub fn punch<A, R>(remote: Option<A>, relay: Option<R>) -> [Route<A, R>; 2] {
    [
        remote.map_or(Route::Nowhere, Route::To),
        relay.map_or(Route::Nowhere, Route::Relay),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_1_replays() {
        assert_eq!(replay(None, 5), Some(false));
        assert_eq!(replay(Some(5), 6), Some(false), "newer");
        assert_eq!(replay(Some(5), 5), Some(true), "a copy");
        assert_eq!(replay(Some(5), 4), None, "a replay");
    }

    #[test]
    fn a_poll_asks_for_answers() {
        assert_eq!(keepalive(false), Packet::TestReply);
        assert_eq!(keepalive(true), Packet::TestRequest);
        assert!(Packet::TestRequest.wants_answer() && !Packet::TestReply.wants_answer());
        let answer = |body: Body<u8, ()>, poll| then(body, 1u8, Level::Direct, poll).answer;
        assert_eq!(
            answer(Body::Session(Packet::TestRequest), false),
            Some(Packet::TestReply)
        );
        assert_eq!(
            answer(Body::Session(Packet::Data), true),
            Some(Packet::TestReply),
            "a poll"
        );
        assert_eq!(answer(Body::Session(Packet::Data), false), None);
        assert_eq!(answer(Body::Session(Packet::TestReply), false), None);
        assert_eq!(
            answer(Body::Probe(7, 64), true),
            None,
            "side lane: the path answers"
        );
    }

    #[test]
    fn acknowledged_or_the_challenge() {
        let probe = |challenge| Some(Probed { challenge });
        assert!(answers(true, None), "acknowledged");
        assert!(answers(true, probe(false)), "acknowledged");
        assert!(!answers(false, None), "unacknowledged");
        assert!(!answers(false, probe(false)), "another probe's reply");
        assert!(
            answers(false, probe(true)),
            "the challenge's, over any path"
        );
    }

    struct Answered {
        probed: Option<Probed>,
        acked: bool,
        answer: Option<bool>,
        newest: bool,
        peer_data: bool,
    }

    impl Receive for Answered {
        type Addr = u8;
        fn peer_data(&mut self) {
            self.peer_data = true;
        }
        fn roam_newest(&mut self) -> bool {
            self.newest
        }
        fn rx_needed(&mut self, _: u8, _: bool, _: RouteTag, _: bool) -> bool {
            false
        }
        fn path_rx(&mut self, _: u8, _: RouteTag, _: bool) {}
        fn acked(&mut self, _: RouteTag) -> bool {
            self.acked
        }
        fn first_ack(&mut self) -> bool {
            false
        }
        fn probed(&mut self) -> Option<Probed> {
            self.probed
        }
        fn received(&mut self, _data: bool, answer: bool) {
            self.answer = Some(answer);
        }
        fn take_first_rx(&mut self) -> bool {
            false
        }
        fn first_rx(&mut self) {}
    }

    #[test]
    fn a_reply_answers_by_its_probe() {
        let answer = |from, acked| {
            let mut r = Answered {
                probed: Some(Probed { challenge: true }),
                acked,
                answer: None,
                newest: false,
                peer_data: false,
            };
            receive(&mut r, Kind::ProbeReply, from, RouteTag::default());
            r.answer.unwrap()
        };
        assert!(answer(3, false));
        assert!(answer(2, false), "through any path");
        assert!(answer(3, true));
    }

    /// Only the newest data packet on its session clears quiet grace: not
    /// a reordered one, a test reply, or a probe.
    #[test]
    fn the_newest_data_packet_clears_quiet_grace() {
        let cleared = |kind, newest| {
            let mut r = Answered {
                probed: None,
                acked: false,
                answer: None,
                newest,
                peer_data: false,
            };
            receive(&mut r, kind, 1, RouteTag::default());
            r.peer_data
        };
        let data = Kind::Other { data: true };
        assert!(cleared(data, true));
        assert!(cleared(Kind::Session(Packet::Data), true));
        assert!(!cleared(data, false), "reordered");
        assert!(!cleared(Kind::Session(Packet::TestReply), true), "not data");
        assert!(!cleared(Kind::Other { data: false }, true), "not data");
        assert!(!cleared(Kind::Probe, true), "a probe never roams");
    }

    #[test]
    fn a_rekey_tries_the_remote_first() {
        let d = Level::Direct;
        assert_eq!(round_direct(d, Scope::Remote, true, Some(1)), Direct::To(1));
        let all = Direct::Known { remembered: true };
        assert_eq!(round_direct::<u8>(d, Scope::Remote, true, None), all);
        assert_eq!(round_direct(d, Scope::All, true, Some(1)), all);
        let none = Direct::Known { remembered: false };
        assert_eq!(round_direct(d, Scope::Remote, false, Some(1)), none);
        assert_eq!(
            round_direct(Level::Relay, Scope::Remote, true, Some(1)),
            Direct::Nowhere
        );
    }
}
