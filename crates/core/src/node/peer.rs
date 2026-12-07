//! Per-peer state machine wrapper ([`PeerEntry`]) and shared session state.
//!
//! Lock order: `control` -> per-peer lock -> `hostmap` / remote lists.
//! Never hold two peer locks simultaneously. The data path only acquires a
//! peer lock for events permitted by [`super::path::Gates`] and reads all
//! other state from [`super::path::Snapshot`].

use std::sync::Arc;

use parking_lot::Mutex;

pub use clawbula_machines::peer::*;

use super::handshake_mgr::{Pending, Round};
use super::path::{Gates, PeerPath, Remote, Snapshot};
use super::session::{PeerShared, Session};
use super::tunnel::{self, Timing};

/// Locked per-peer state: the state machine, concrete objects backing its IDs,
/// shared state across active sessions (created with the first session, cleared
/// with the last), and staged snapshot fields published on unlock.
pub(crate) struct PeerState {
    pub peer: Peer,
    pub shared: Option<PeerShared>,
    /// Live sessions keyed by local index, kept in sync with
    /// [`tunnel::Tunnel::sessions`] by [`PeerState::track`].
    sessions: Vec<Arc<Session>>,
    /// Open handshake round payloads keyed by round index; holds only
    /// [`tunnel::Tunnel::open_round`] once a step's actions are tracked.
    rounds: Vec<(u32, Round)>,
    /// Queued packets and metadata for the active handshake attempt; created
    /// on first use and handed over by [`tunnel::Action::Done`].
    pending: Option<Pending>,
    /// Last `Primary` session emitted by the session machine.
    primary: Option<Arc<Session>>,
    /// Last `Top` session `(local_index, seq)` emitted by the session machine.
    top: Option<(u32, u64)>,
    /// Snapshot built during the current lock acquisition, published on release.
    built: Option<Arc<Snapshot>>,
}

impl PeerState {
    /// Returns true if the peer has an unexpired primary session at `now`.
    pub(crate) fn sends(&self, now: crate::time::Instant) -> bool {
        self.primary.as_ref().is_some_and(|p| !p.expired(now))
    }

    pub(crate) fn session(&self, id: u32) -> Option<&Arc<Session>> {
        self.sessions.iter().find(|s| s.local_index == id)
    }

    pub(crate) fn sessions(&self) -> &[Arc<Session>] {
        &self.sessions
    }

    pub(crate) fn round(&self, index: u32) -> Option<&Round> {
        (self.peer.tunnel().open_round() == Some(index))
            .then(|| {
                self.rounds
                    .iter()
                    .find(|(i, _)| *i == index)
                    .map(|(_, r)| r)
            })
            .flatten()
    }

    /// [`PeerState::round`], mutably (to buffer half of a message 2).
    pub(crate) fn round_mut(&mut self, index: u32) -> Option<&mut Round> {
        if self.peer.tunnel().open_round() != Some(index) {
            return None;
        }
        self.rounds
            .iter_mut()
            .find(|(i, _)| *i == index)
            .map(|(_, r)| r)
    }

    pub(crate) fn payload(&self) -> Option<&Pending> {
        self.pending.as_ref()
    }

    /// Stores a round built for [`tunnel::Event::Built`] before feeding the event.
    pub(crate) fn add_round(&mut self, index: u32, r: Round) {
        self.rounds.push((index, r));
    }

    pub(crate) fn pending(&mut self) -> Option<&mut Pending> {
        if !self.peer.tunnel().attempting() {
            return None;
        }
        Some(self.pending.get_or_insert_default())
    }

    /// Applies a tunnel action to the ID maps and cached `primary`/`top`,
    /// returning the resolved session/payload for execution after unlock.
    pub(crate) fn track(&mut self, a: &tunnel::Action, brought: Option<&Arc<Session>>) -> Tracked {
        use tunnel::Action as A;
        let session = match *a {
            A::Installed(id) => {
                let s = brought.filter(|s| s.local_index == id).cloned();
                if s.is_none() {
                    // The tunnel now holds a session the node cannot name:
                    // debug builds report the mismatch (`check_ids`, after
                    // every step); release builds log it and go on.
                    tracing::error!(id, "installed session was not brought");
                    debug_assert!(false, "installed session {id} was not brought");
                }
                s
            }
            A::Removed { s: id, .. } | A::Test(id) | A::Keepalive(id) => self.session(id).cloned(),
            A::Primary(id) | A::Top(id) | A::Done { on: id, .. } => {
                id.and_then(|id| self.session(id)).cloned()
            }
            _ => None,
        };
        let mut payload = None;
        match *a {
            A::Installed(_) => self.sessions.extend(session.clone()),
            A::Removed { s: id, .. } => self.sessions.retain(|s| s.local_index != id),
            A::Shut(index) => self.rounds.retain(|(i, _)| *i != index),
            A::Done { .. } => payload = Some(self.pending.take().unwrap_or_default()),
            A::Primary(_) => self.primary = session.clone(),
            A::Top(_) => self.top = session.as_ref().map(|s| (s.local_index, s.seq)),
            _ => {}
        }
        Tracked { session, payload }
    }

    /// Checks that the ID maps match the tunnel: the same live sessions, only
    /// the open round's payload, and a payload only with an attempt.
    pub(crate) fn check_ids(&self) -> Result<(), String> {
        let t = self.peer.tunnel();
        let mut ours: Vec<u32> = self.sessions.iter().map(|s| s.local_index).collect();
        let mut theirs: Vec<u32> = t.sessions().collect();
        ours.sort_unstable();
        theirs.sort_unstable();
        if ours != theirs {
            return Err(format!(
                "sessions {ours:?}, but the tunnel holds {theirs:?}"
            ));
        }
        let rounds: Vec<u32> = self.rounds.iter().map(|(i, _)| *i).collect();
        if rounds != Vec::from_iter(t.open_round()) {
            return Err(format!(
                "rounds {rounds:?}, but {:?} is open",
                t.open_round()
            ));
        }
        if self.pending.is_some() && !t.attempting() {
            return Err("a payload without an attempt".into());
        }
        Ok(())
    }

    /// Builds or reuses the snapshot reflecting the current machine state.
    /// Returns `None` while the peer has no active session.
    pub(crate) fn snapshot(&mut self) -> Option<Arc<Snapshot>> {
        let sh = self.shared.as_ref()?;
        let base = self.built.take().unwrap_or_else(|| sh.path.current());
        let gates = match self.peer.path() {
            Some(p) => p.gates(),
            None => Gates {
                remote: Remote::None,
                ..base.gates
            },
        };
        let s = base.next(gates, &self.primary, self.top);
        self.built = Some(s.clone());
        Some(s)
    }

    /// Publishes the final snapshot once per lock acquisition so the data path
    /// observes each multi-event step atomically.
    fn publish(&mut self) {
        if let Some(p) = self.peer.path() {
            debug_assert!(p.check_invariants().is_ok(), "{:?}", p.check_invariants());
        }
        debug_assert!(self.check_ids().is_ok(), "{:?}", self.check_ids());
        if let Some(s) = self.snapshot() {
            let sh = self.shared.as_ref().expect("a snapshot has a peer");
            sh.path.publish(s);
        }
        self.built = None;
    }
}

/// Concrete session/payload resolved by [`PeerState::track`] for post-unlock
/// action execution.
#[derive(Default)]
pub(crate) struct Tracked {
    pub session: Option<Arc<Session>>,
    pub payload: Option<Pending>,
}

/// Clear `primary` and publish an empty snapshot to break the `Arc` cycle
/// (`Snapshot -> Session -> SharedPath -> Snapshot`) when the peer is dropped.
impl Drop for PeerState {
    fn drop(&mut self) {
        self.primary = None;
        self.publish();
    }
}

pub struct PeerEntry {
    state: Mutex<PeerState>,
}

impl PeerEntry {
    pub(crate) fn new(timing: Timing) -> Arc<PeerEntry> {
        Arc::new(PeerEntry {
            state: Mutex::new(PeerState {
                peer: Peer::new(timing),
                shared: None,
                sessions: Vec::new(),
                rounds: Vec::new(),
                pending: None,
                primary: None,
                top: None,
                built: None,
            }),
        })
    }

    /// Runs `f` under the peer lock and publishes the resulting snapshot on unlock.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut PeerState) -> R) -> R {
        let mut st = self.state.lock();
        let r = f(&mut st);
        st.publish();
        r
    }

    pub(crate) fn with_path<R>(&self, f: impl FnOnce(&PeerPath) -> R) -> Option<R> {
        self.with(|st| st.peer.path().map(f))
    }
}
