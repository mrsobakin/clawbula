//! Lock-free fast-path snapshot published by [`PeerPath`] for the data path,
//! the path clock, and the roaming gate.
//!
//! Verus verifies that [`follow`] never lets the leader follow a packet whose
//! clock has not echoed its latest move, and never follows a reflection of its
//! own follow.

use core::net::SocketAddr;

use vstd::prelude::*;

use crate::Instant;

use super::addr::Addr;
use super::*;

verus! {

/// Path clock carried in session packet headers (see `route`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Structural)]
pub struct Clock {
    pub moves: u16,
    pub echo: u16,
    pub follows: bool,
}

impl Clock {
    /// Returns the clock advanced by one move (`follows` indicates whether the
    /// move followed a peer move rather than a local decision).
    pub fn moved(self, follows: bool) -> Clock {
        Clock { moves: ((self.moves as u32 + 1) & 0x7fff) as u16, follows, ..self }
    }
}

/// [`Remote`] with a verified address: the active send target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Structural)]
pub enum Way {
    /// No usable path; a rehandshake is needed.
    None,
    Relay,
    Direct(Addr),
}

/// What the newest roaming packet does to the remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Structural)]
pub enum Verdict {
    /// Ignore it: an old clock from the same source, or (as the leader) one
    /// that predates our latest move.
    Ignore,
    /// Record it as followed but stay: a reflection of our own follow.
    Record,
    Follow,
}

pub open spec fn taken(followed: Option<(Clock, Way)>) -> Option<Clock> {
    match followed {
        Some((c, _)) => Some(c),
        None => None,
    }
}

/// Decides how the newest roaming packet from `to` with clock `peer` moves
/// us (see the `route` module docs), given our `remote`, our `clock`, the
/// last `followed` packet, and whether we `lead`.
pub fn follow(
    remote: Way,
    clock: Clock,
    followed: Option<(Clock, Way)>,
    leads: bool,
    peer: Clock,
    to: Way,
) -> (r: Verdict)
    ensures
// NoEcho: the leader never follows a packet that has not heard its
// latest move.

        remote != Way::None && leads && taken(followed) != Some(peer) && peer.echo != clock.moves
            ==> r == Verdict::Ignore,
        // Reflections of our own follow are recorded, never followed.
        remote != Way::None && leads && taken(followed) != Some(peer) && peer.follows
            && clock.follows ==> r != Verdict::Follow,
        // A repeat of the followed packet from the followed source is ignored.
        remote != Way::None && followed == Some((peer, to)) ==> r == Verdict::Ignore,
        // With no remote, any packet is followed.
        remote == Way::None ==> r == Verdict::Follow,
{
    if remote == Way::None {
        return Verdict::Follow;
    }
    let same = match followed {
        Some((c, _)) => c == peer,
        None => false,
    };
    if same {
        if followed == Some((peer, to)) {
            return Verdict::Ignore;
        }
    } else if leads {
        if peer.echo != clock.moves {
            return Verdict::Ignore;
        }
        if peer.follows && clock.follows {
            return Verdict::Record;
        }
    }
    Verdict::Follow
}

} // verus!

impl Clock {
    /// 15-bit mask for `moves`; the high wire bit carries `follows`.
    pub const MOVES: u16 = 0x7fff;
}

impl Way {
    pub fn of(r: Remote) -> Way {
        match r {
            Remote::None => Way::None,
            Remote::Relay => Way::Relay,
            Remote::Direct(a) => Way::Direct(Addr::of(a)),
        }
    }

    pub fn remote(self) -> Remote {
        match self {
            Way::None => Remote::None,
            Way::Relay => Remote::Relay,
            Way::Direct(a) => Remote::Direct(a.socket()),
        }
    }
}

/// Published snapshot of path state checked by the data path before acquiring
/// the [`PeerPath`] lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Gates {
    pub remote: Remote,
    /// Local path clock (see `route`).
    pub clock: Clock,
    /// Last accepted peer clock and source remote.
    pub followed: Option<(Clock, Remote)>,
    pub next_check: Instant,
}

impl Gates {
    /// Returns whether an authenticated roaming packet from `from` with path
    /// clock `peer` must be handed to the path machine ([`Event::Rx`]).
    ///
    /// Returns true when `roams` is set and either we have no remote, the peer
    /// has a new move counter, or the `(clock, source)` pair differs from the
    /// last accepted packet.
    #[inline]
    pub fn rx_needed(&self, from: Option<SocketAddr>, roams: bool, peer: Clock) -> bool {
        let at = from.map_or(Remote::Relay, Remote::Direct);
        roams
            && (self.remote == Remote::None
                || peer.moves != self.clock.echo
                || self.followed != Some((peer, at)))
    }

    /// Returns whether a periodic promotion check ([`Event::TrafficCheck`]) is
    /// due at `now`.
    #[inline]
    pub fn check_due(&self, now: Instant) -> bool {
        now >= self.next_check
    }
}
