//! The roaming gate (decision-epoch roaming), the 16-bit route word carried
//! in every session header ([`RouteTag`]), and the lock-free snapshot
//! published by [`PeerPath`] for the data path ([`Gates`]).
//!
//! Every session packet carries the sender's 12-bit **decision epoch** `E`.
//! `E` is parity coded (the leader mints odd values, the follower even ones,
//! so two crossing decisions never tie) and advances only on deliberate local
//! decisions (promotion, failover, revert, undo), never on a follow. A peer's
//! newer `E` is adopted with its source ([`Verdict::FollowEpoch`]); an older
//! one never moves us ([`Verdict::Hold`], `NoYank`). With equal epochs a new
//! source is followed at once (`Roam0RTT`), except when both sides just
//! followed each other behind loose per-destination NATs, where the second
//! hop reflects instead (`LooseNatStops`).
//!
//! Verus verifies [`roam_verdict`] against those rules, [`mint`] (a fresh epoch is
//! serially newer and has the minter's parity), and the [`RouteTag`] word
//! round trip.

use core::net::SocketAddr;

use vstd::prelude::*;

use crate::Instant;

use super::addr::{Addr, RELAY_TIER};
use super::*;

verus! {

/// Values of the 12-bit decision epoch: `0..EPOCHS`.
pub const EPOCHS: u16 = 4096;

/// Half the epoch space: `a` is newer than `b` when `a - b` (mod
/// [`EPOCHS`]) lies in `1..HALF`.
pub const HALF: u16 = 2048;

/// The serial distance from `b` up to `a` on 12 bits.
pub open spec fn dist(a: u16, b: u16) -> int {
    (a as int - b as int + 4096) % 4096
}

/// `e1` is at most `k` serial steps past `e0` (both 12-bit epochs; each
/// deliberate move mints one or two): [`dist`] without the modulus.
pub open spec fn ahead(e1: u16, e0: u16, k: int) -> bool {
    if e1 >= e0 {
        e1 - e0 <= k
    } else {
        e1 + 4096 - e0 <= k
    }
}

/// `a` is serially newer than `b` (12-bit serial number arithmetic). The
/// order is partial: at distance [`HALF`] neither is newer.
pub open spec fn newer(a: u16, b: u16) -> bool {
    1 <= dist(a, b) < 2048
}

/// Exact [`newer`] on two 12-bit epochs.
pub fn serial_gt(a: u16, b: u16) -> (r: bool)
    requires
        a < EPOCHS,
        b < EPOCHS,
    ensures
        r == newer(a, b),
{
    let d: u16 = if a >= b {
        a - b
    } else {
        a + (EPOCHS - b)
    };
    assert(d as int == dist(a, b));
    d != 0 && d < HALF
}

/// Newer is irreflexive and asymmetric (so `NoYank` cannot loop).
pub proof fn lemma_newer_asym(a: u16, b: u16)
    requires
        a < EPOCHS,
        b < EPOCHS,
    ensures
        !newer(a, a),
        newer(a, b) ==> !newer(b, a),
{
}

/// A fresh epoch for a local decision: one or two past `e`, odd for the
/// leader and even for the follower.
pub fn mint(e: u16, leads: bool) -> (r: u16)
    requires
        e < EPOCHS,
    ensures
        r < EPOCHS,
        newer(r, e),
        ahead(r, e, 2),
        (r % 2 == 1) == leads,
{
    let n = (e + 1) % EPOCHS;
    if (n % 2 == 1) == leads {
        n
    } else {
        (n + 1) % EPOCHS
    }
}

/// Keeps the low 12 bits: epochs off the wire are always in range.
pub fn epoch12(x: u16) -> (r: u16)
    ensures
        r < EPOCHS,
        x < EPOCHS ==> r == x,
{
    x % EPOCHS
}

/// What the newest roaming packet does to the remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Structural)]
pub enum Verdict {
    /// The peer made a newer deliberate decision: adopt its epoch and source.
    FollowEpoch,
    /// The packet predates our own decision (or sits at the antipode): ignore.
    Hold,
    /// Same epoch, nothing new: stay.
    Stay,
    /// Both sides just followed each other (loose per-destination NATs): stay.
    Reflect,
    /// Same epoch, a new source: follow it (an oblivious NAT rebind).
    Follow,
}

/// The roaming gate: our epoch `e`, the packet's `pe`, whether its
/// source differs from the last one we acted on (`edge`) or is the remote
/// (`at_remote`), whether it is the first to acknowledge our last retarget
/// (`first_ack`), whether that retarget was our own decision (`mine`), and
/// the packet's `F` bit (`peer_f`: the sender's last move followed us).
pub fn roam_verdict(
    e: u16,
    pe: u16,
    edge: bool,
    at_remote: bool,
    first_ack: bool,
    mine: bool,
    peer_f: bool,
) -> (r: Verdict)
    requires
        e < EPOCHS,
        pe < EPOCHS,
    ensures
        (r == Verdict::FollowEpoch) == newer(pe, e),
        // NoYank: an older (or antipodal) epoch never moves us.
        !newer(pe, e) && pe != e ==> r == Verdict::Hold,
        pe == e && (!edge || at_remote) ==> r == Verdict::Stay,
        // LooseNatStops: the second hop of a mutual follow reflects.
        pe == e && edge && !at_remote && first_ack && !mine && peer_f ==> r == Verdict::Reflect,
        // Roam0RTT: any other new source is followed on its first packet.
        pe == e && edge && !at_remote && !(first_ack && !mine && peer_f) ==> r == Verdict::Follow,
{
    if serial_gt(pe, e) {
        return Verdict::FollowEpoch;
    }
    if pe != e {
        return Verdict::Hold;
    }
    if !edge || at_remote {
        return Verdict::Stay;
    }
    if first_ack && !mine && peer_f {
        return Verdict::Reflect;
    }
    Verdict::Follow
}

/// The 16-bit route word of a session header: bits `0..12` the sender's
/// epoch, bit 12 `F` (the sender's last move followed us and is unacked),
/// bit 13 `P` (please answer now); bits 14 and 15 are reserved (sent as
/// zero, ignored on receipt).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Structural)]
pub struct RouteTag {
    pub epoch: u16,
    pub followed: bool,
    pub poll: bool,
}

pub open spec fn f_bit() -> u16 {
    0x1000
}

pub open spec fn p_bit() -> u16 {
    0x2000
}

impl RouteTag {
    pub open spec fn wf(self) -> bool {
        self.epoch < EPOCHS
    }

    /// The wire word.
    pub fn word(self) -> (w: u16)
        ensures
            w & 0xc000 == 0,
            self.wf() ==> RouteTag::of_spec(w) == self,
    {
        let e = self.epoch & 0x0fff;
        let f: u16 = if self.followed {
            0x1000
        } else {
            0
        };
        let p: u16 = if self.poll {
            0x2000
        } else {
            0
        };
        let w = e | f | p;
        proof {
            let ep = self.epoch;
            assert((e | f | p) & 0xc000 == 0) by (bit_vector)
                requires
                    e == ep & 0x0fff,
                    f == 0 || f == 0x1000,
                    p == 0 || p == 0x2000,
            ;
            assert((e | f | p) & 0x0fff == e) by (bit_vector)
                requires
                    e == ep & 0x0fff,
                    f == 0 || f == 0x1000,
                    p == 0 || p == 0x2000,
            ;
            assert(((e | f | p) & 0x1000 != 0) == (f == 0x1000)) by (bit_vector)
                requires
                    e == ep & 0x0fff,
                    f == 0 || f == 0x1000,
                    p == 0 || p == 0x2000,
            ;
            assert(((e | f | p) & 0x2000 != 0) == (p == 0x2000)) by (bit_vector)
                requires
                    e == ep & 0x0fff,
                    f == 0 || f == 0x1000,
                    p == 0 || p == 0x2000,
            ;
            assert(ep < 4096 ==> ep & 0x0fff == ep) by (bit_vector);
        }
        w
    }

    pub open spec fn of_spec(w: u16) -> RouteTag {
        RouteTag { epoch: w & 0x0fff, followed: w & 0x1000 != 0, poll: w & 0x2000 != 0 }
    }

    /// Decodes a wire word (reserved bits ignored).
    pub fn of_word(w: u16) -> (r: RouteTag)
        ensures
            r == RouteTag::of_spec(w),
            r.wf(),
    {
        proof {
            assert(w & 0x0fff < 4096) by (bit_vector);
        }
        RouteTag { epoch: w & 0x0fff, followed: w & 0x1000 != 0, poll: w & 0x2000 != 0 }
    }
}

/// [`Remote`] with a verified address: the active send target. A relay
/// path is named by its relay's address ([`Addr::relay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Structural)]
pub enum Way {
    /// No usable path; a rehandshake is needed.
    None,
    Relay(Addr),
    Direct(Addr),
}

/// The path a packet from `a` arrived on.
pub open spec fn way_of(a: Addr) -> Way {
    if a.tier == RELAY_TIER {
        Way::Relay(a)
    } else {
        Way::Direct(a)
    }
}

/// The address of a path, if it has one.
pub open spec fn at_of(w: Way) -> Option<Addr> {
    match w {
        Way::None => None,
        Way::Relay(a) => Some(a),
        Way::Direct(a) => Some(a),
    }
}

impl Way {
    pub fn of_addr(a: Addr) -> (w: Way)
        ensures
            w == way_of(a),
    {
        if a.tier == RELAY_TIER {
            Way::Relay(a)
        } else {
            Way::Direct(a)
        }
    }

    pub fn at(self) -> (r: Option<Addr>)
        ensures
            r == at_of(self),
    {
        match self {
            Way::None => None,
            Way::Relay(a) => Some(a),
            Way::Direct(a) => Some(a),
        }
    }
}

} // verus!

impl Way {
    pub fn of(r: Remote) -> Way {
        match r {
            Remote::None => Way::None,
            Remote::Relay(ip) => Way::Relay(Addr::relay(ip)),
            Remote::Direct(a) => Way::Direct(Addr::of(a)),
        }
    }

    pub fn remote(self) -> Remote {
        match self {
            Way::None => Remote::None,
            Way::Relay(a) | Way::Direct(a) => a.remote(),
        }
    }
}

/// Published snapshot of path state read by the data path before (and
/// instead of) taking the [`PeerPath`] lock. Immutable once published, so a
/// worker reads every field from the same kernel step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Gates {
    pub remote: Remote,
    /// The route word our packets carry: our epoch, `F`, and `P` (set while
    /// we want answers: a retarget unacked, a challenge running, or a
    /// reflection to verify).
    pub tag: RouteTag,
    /// The source of the newest roaming packet the kernel acted on.
    pub heard: Remote,
    /// The source of the newest roaming packet the kernel saw (acted on or
    /// not).
    pub live: Remote,
    /// A challenge of the remote is running: every roaming packet refreshes
    /// the live source's time (a revert needs it fresh).
    pub asking: bool,
    /// Retarget generation (wrapping): the data path's per-session move
    /// marks are valid only for the generation they were set in.
    pub moves: u32,
    /// The remote has answered since we moved to it: until then nothing we
    /// send on our own (keepalives, answers) exceeds [`UNCONFIRMED_MAX`]
    /// bytes or the size of the packet answered.
    pub confirmed: bool,
    pub next_check: Instant,
}

/// The largest keepalive or answer sent to a remote that has not answered
/// since we moved to it: an unconfirmed address may be a victim's, so
/// nothing sent there on our own may amplify a spoofer's packet.
pub const UNCONFIRMED_MAX: usize = super::kernel::UNCONFIRMED_PROBE as usize;

impl Gates {
    /// No path, epoch 0.
    pub fn blank(now: Instant) -> Gates {
        Gates {
            remote: Remote::None,
            tag: RouteTag::default(),
            heard: Remote::None,
            live: Remote::None,
            asking: false,
            moves: 0,
            confirmed: true,
            next_check: now,
        }
    }

    /// Returns whether an authenticated roaming packet from `from` with route
    /// word `peer` must be handed to the path machine ([`Event::Rx`]): when
    /// `roams` (the newest roaming packet on the top session) and either we
    /// have no remote, it carries another epoch, it acknowledges a packet
    /// sent since our last retarget or reflection while we poll for that
    /// (`first_ack`), it comes from elsewhere than the last source acted on
    /// or seen, or a challenge runs (each packet refreshes the live time a
    /// revert reads). In the steady state (one source, one epoch, nothing
    /// unacked) no packet takes the path lock.
    #[inline]
    pub fn rx_needed(&self, from: Remote, roams: bool, peer: RouteTag, first_ack: bool) -> bool {
        roams
            && (self.remote == Remote::None
                || peer.epoch != self.tag.epoch
                || (first_ack && self.tag.poll)
                || from != self.heard
                || from != self.live
                || self.asking)
    }

    /// Returns whether a periodic promotion check ([`Event::TrafficCheck`]) is
    /// due at `now`.
    #[inline]
    pub fn check_due(&self, now: Instant) -> bool {
        now >= self.next_check
    }

    /// Direct remote address, if any.
    #[inline]
    pub fn direct(&self) -> Option<SocketAddr> {
        self.remote.addr()
    }
}
