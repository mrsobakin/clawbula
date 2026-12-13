//! Control owns one machine per primary VPN address. A dial to an alias
//! has its own attempt until the certificate identifies the primary.

pub(crate) mod io;
pub mod path;
pub(crate) mod path_io;
pub(crate) mod tunnel_io;

pub use clawbula_machines::peer::*;

use super::cells::PeerData;
use super::handshake::{Pending, Round};
use super::tunnel::{self, Timing};
use path::{Gates, Primary, Remote, Snapshot};

/// Control owns the machines and the payload of each handshake.
/// The tunnel's slots are the sole list of session IDs for this peer.
pub(crate) struct PeerState {
    pub peer: Peer,
    /// Exactly the round named by the tunnel. A replacement is owned by
    /// the event until the machine accepts it, so a stale build cannot
    /// displace the current round.
    round: Option<Box<(u32, Round)>>,
    /// Queued packets and metadata for the active handshake attempt; created
    /// on first use and handed over by [`tunnel::Action::Done`].
    pending: Option<Pending>,
}

impl PeerState {
    pub(crate) fn new(timing: Timing) -> PeerState {
        PeerState {
            peer: Peer::new(timing),
            round: None,
            pending: None,
        }
    }

    pub(crate) fn sessions(&self) -> impl Iterator<Item = u32> {
        self.peer.tunnel().sessions()
    }

    pub(crate) fn round(&self, index: u32) -> Option<&Round> {
        let (id, r) = self.round.as_deref()?;
        (*id == index).then_some(r)
    }

    pub(crate) fn round_mut(&mut self, index: u32) -> Option<&mut Round> {
        let (id, r) = self.round.as_deref_mut()?;
        (*id == index).then_some(r)
    }

    pub(crate) fn payload(&self) -> Option<&Pending> {
        self.pending.as_ref()
    }

    pub(crate) fn pending(&mut self) -> Option<&mut Pending> {
        if !self.peer.tunnel().attempting() {
            return None;
        }
        Some(self.pending.get_or_insert_default())
    }

    /// Consume handshake payloads in machine order. A stale build gets
    /// Shut for its own index. A replacement gets Shut for the old round
    /// followed by Opened for the new one.
    pub(crate) fn track(
        &mut self,
        actions: &[Action],
        mut built: Option<(u32, Round)>,
    ) -> Option<Pending> {
        use tunnel::Action as A;
        let mut done = None;
        for action in actions {
            match *action {
                Action::Tunnel(A::Shut(i)) if self.round(i).is_some() => self.round = None,
                Action::Tunnel(A::Opened(i)) => {
                    let round = built.take().expect("only Built opens a round");
                    debug_assert_eq!(round.0, i);
                    debug_assert!(self.round.is_none());
                    self.round = Some(Box::new(round));
                }
                Action::Tunnel(A::Done { .. }) => done = done.or(self.pending.take()),
                _ => {}
            }
        }
        done
    }

    /// Update the path under the cell lock after each event. Control keeps
    /// the lock through all events and actions, so workers see only the final
    /// snapshot. The machine owns both published session choices.
    pub(crate) fn publish(&self, data: Option<&mut PeerData>) -> Option<Snapshot> {
        let t = self.peer.tunnel();
        debug_assert_eq!(self.round.as_deref().map(|(i, _)| *i), t.open_round());
        debug_assert!(self.pending.is_none() || t.attempting());
        if let Some(p) = self.peer.path() {
            debug_assert!(p.check_invariants().is_ok(), "{:?}", p.check_invariants());
        }
        let data = data?;
        let base = data.shared.as_ref()?.path.load();
        let gates = match self.peer.path() {
            Some(p) => p.gates(),
            None => Gates {
                remote: Remote::None,
                ..base.gates
            },
        };
        let session = |id| data.session(id).expect("published session belongs to peer");
        let primary = t.published().map(|id| Primary {
            id,
            reject_at: session(id).reject_at(),
        });
        let top = t.published_top().map(|id| (id, session(id).seq));
        let next = base.next(gates, primary, top);
        data.shared.as_mut()?.path.publish(next);
        Some(next)
    }
}
