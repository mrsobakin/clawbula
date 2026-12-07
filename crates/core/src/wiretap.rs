//! Test-only thread-local recorder of datagram kinds and state-machine
//! observations, allowing simulator tests and checkers to classify wire traffic
//! without adding markers to the wire format.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

use crate::node::path::{Remote, Token, Why};
use crate::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sent {
    /// Message 1's head.
    Msg1,
    /// Message 1's tail.
    Msg1Tail,
    /// Message 2's `p1`.
    Msg2,
    /// Message 2's `p2`.
    Msg2Tail,
    CertRequest,
    CertReply,
    Junk,
    PathProbe,
    PathProbeReply,
    /// An address book sync message (sent directly).
    Book(crate::wire::Inner),
}

thread_local! {
    static SENT: RefCell<HashMap<Vec<u8>, Sent>> = RefCell::new(HashMap::new());
}

pub fn record(kind: Sent, bytes: &[u8]) {
    SENT.with(|s| {
        s.borrow_mut().insert(bytes.to_vec(), kind);
    });
}

/// Returns the recorded [`Sent`] kind for `bytes`, or `None` for regular
/// session packets and unknown datagrams.
pub fn kind(bytes: &[u8]) -> Option<Sent> {
    SENT.with(|s| s.borrow().get(bytes).copied())
}

pub fn is_handshake(bytes: &[u8]) -> bool {
    matches!(
        kind(bytes),
        Some(
            Sent::Msg1
                | Sent::Msg1Tail
                | Sent::Msg2
                | Sent::Msg2Tail
                | Sent::CertRequest
                | Sent::CertReply
        )
    )
}

pub fn is_message_1(bytes: &[u8]) -> bool {
    kind(bytes) == Some(Sent::Msg1)
}

/// Path state-machine observation for [`crate::check::path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathObs {
    Start {
        remote: Remote,
    },
    ProbeSent {
        token: Token,
        to: SocketAddr,
    },
    Reply {
        token: Token,
        from: SocketAddr,
    },
    Handshake {
        from: SocketAddr,
    },
    /// Authenticated non-probe packet received from `from`.
    Authenticated {
        from: SocketAddr,
    },
    Moved {
        from: Remote,
        to: Remote,
        why: Why,
    },
    /// Non-probe tunnel traffic sent to `to`.
    Data {
        to: Remote,
    },
}

/// Session identifier pair: `(initiator_index, responder_index)`.
pub type SessionId = (u32, u32);

/// Session state-machine observation for [`crate::check::session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionObs {
    Installed {
        s: SessionId,
        expires: Instant,
        initiator: bool,
    },
    /// `evicted` is true when removed via `node::tunnel::Why::Evicted`.
    Removed {
        s: SessionId,
        evicted: bool,
    },
    Primary {
        s: Option<SessionId>,
    },
    Rekeying {
        why: crate::node::tunnel::Why,
    },
    /// Data packet arrived for session `index` (which may already be removed).
    DataArrived {
        index: u32,
    },
}

/// Relay observation for [`crate::check::relay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayObs {
    /// `direct` is true if the relay's session to `dest` used a direct path.
    Forwarded {
        sender: IpAddr,
        stamp: IpAddr,
        dest: IpAddr,
        direct: bool,
    },
    Unforwardable {
        sender: IpAddr,
        noticed: bool,
    },
    Connect {
        host: IpAddr,
    },
    /// `ours` is true if the relay is one of our configured relays or assigned
    /// for this peer.
    Accepted {
        stamp: IpAddr,
        ours: bool,
        origin: IpAddr,
    },
    NoticeHeard {
        relay: IpAddr,
        dest: IpAddr,
    },
}

/// `(node_index, peer_vpn_ip, observation)`.
pub type Obs = (usize, IpAddr, PathObs);
pub type SessObs = (usize, IpAddr, SessionObs);

thread_local! {
    static NODE: Cell<usize> = const { Cell::new(usize::MAX) };
    static JOURNAL: RefCell<Option<Vec<Obs>>> = const { RefCell::new(None) };
    static SESSIONS: RefCell<Option<Vec<SessObs>>> = const { RefCell::new(None) };
    static RELAY: RefCell<Option<Vec<(usize, RelayObs)>>> = const { RefCell::new(None) };
    static DATA: RefCell<HashSet<Vec<u8>>> = RefCell::new(HashSet::new());
}

pub fn set_node(i: usize) {
    NODE.with(|n| n.set(i));
}

/// Enables or disables observation journaling on the current thread.
pub fn journal(on: bool) {
    JOURNAL.with(|j| *j.borrow_mut() = on.then(Vec::new));
    SESSIONS.with(|j| *j.borrow_mut() = on.then(Vec::new));
    RELAY.with(|j| *j.borrow_mut() = on.then(Vec::new));
    DATA.with(|d| d.borrow_mut().clear());
}

pub fn session(peer: IpAddr, o: SessionObs) {
    SESSIONS.with(|j| {
        if let Some(j) = j.borrow_mut().as_mut() {
            j.push((NODE.with(|n| n.get()), peer, o));
        }
    });
}

pub fn relay(o: RelayObs) {
    RELAY.with(|j| {
        if let Some(j) = j.borrow_mut().as_mut() {
            j.push((NODE.with(|n| n.get()), o));
        }
    });
}

pub fn take_relay() -> Vec<(usize, RelayObs)> {
    RELAY.with(|j| {
        j.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}

pub fn take_sessions() -> Vec<SessObs> {
    SESSIONS.with(|j| {
        j.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}

fn kept() -> bool {
    SESSIONS.with(|j| j.borrow().is_some())
}

pub fn data_sent(bytes: &[u8]) {
    if kept() {
        DATA.with(|d| d.borrow_mut().insert(bytes.to_vec()));
    }
}

pub fn is_data(bytes: &[u8]) -> bool {
    kept() && DATA.with(|d| d.borrow().contains(bytes))
}

pub fn path(peer: IpAddr, o: PathObs) {
    JOURNAL.with(|j| {
        if let Some(j) = j.borrow_mut().as_mut() {
            j.push((NODE.with(|n| n.get()), peer, o));
        }
    });
}

pub fn take_path() -> Vec<Obs> {
    JOURNAL.with(|j| {
        j.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}
