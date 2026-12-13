//! Peer state-machine event dispatch and action execution.
//!
//! A [`Step`] feeds one or more events to one peer's machines, each against
//! a snapshot of the node's state at that moment, and records the actions
//! with the [`Decided`] snapshot of their event. [`Env::finish_step`] then
//! executes the actions under the same peer lock with
//! the whole of `ctl`. A step owns its inputs and borrows `ctl` per call,
//! so a session receive can start one lazily, only when a packet actually
//! needs the machines.

use std::net::IpAddr;

use crate::node::handshake::{Pending, Round};
use crate::node::path::Snapshot;
use crate::node::path_io::{NodeRandom, PathInputs};
use crate::node::peer::{Action, Event};
use crate::node::session::Session;
use crate::node::tunnel;
use crate::node::{Control, Env, Transmit};
use crate::time::{Instant, Now};
use clawbula_machines::peer::Snapshot as PeerFacts;

/// What a tunnel event's new IDs stand for: the session handed over by
/// `Answered`, `Install`, or `Completed` (already in the peer's cell, awaiting
/// installation), and the payload of the round `Built` hands over.
#[derive(Default)]
pub(crate) struct Brought {
    pub session: Option<u32>,
    pub round: Option<Round>,
}

/// Post-event state captured by a step and passed to action handlers so
/// actions do not re-read live peer state.
pub(crate) struct Decided {
    snap: Option<Snapshot>,
    pub peer_has: bool,
    /// Inputs that authorize session actions, including sessions removed
    /// by this event and the exact dead-peer arming it observed.
    pub facts: tunnel::Snapshot,
    brought: Option<u32>,
    pub done: Option<Pending>,
}

impl Decided {
    pub(crate) fn session(&self, a: &tunnel::Action) -> Option<u32> {
        use tunnel::Action as A;
        // The machine has already stepped. Removed sessions may no longer
        // occupy a slot, so resolve actions against this event's inputs.
        let known = |id: &u32| self.facts.sessions.iter().any(|f| f.id == *id);
        match *a {
            A::Installed(id) => {
                let s = self.brought.filter(|s| *s == id);
                if s.is_none() {
                    // The tunnel now holds a session the node cannot name:
                    // log it in release and fail immediately in debug builds.
                    tracing::error!(id, "installed session was not brought");
                    debug_assert!(false, "installed session {id} was not brought");
                }
                s
            }
            A::Removed { s: id, .. } | A::Test(id) | A::Keepalive(id) => Some(id).filter(known),
            A::Primary(id) | A::Top(id) | A::Done { on: id, .. } => id.filter(known),
            _ => None,
        }
    }

    /// The event's snapshot (or, for a peer without one, the current one of
    /// session `hid`'s peer).
    pub(crate) fn snap(&self, ctl: &Control, hid: u32) -> Snapshot {
        debug_assert!(self.snap.is_some(), "a session of a peer without one");
        self.snap
            .or_else(|| ctl.snap_of(hid))
            .unwrap_or_else(|| Snapshot::blank(Instant::now()))
    }

    pub(crate) fn snapshot(&self) -> Option<&Snapshot> {
        self.snap.as_ref()
    }
}

/// Events fed to one peer, and their actions, until [`Env::finish_step`].
pub(crate) struct Step<'e> {
    env: &'e Env,
    key: IpAddr,
    now: Now,
    /// Target session for the step, or any active session of the peer.
    hi: Option<u32>,
    brought: Brought,
    /// The session handed over by the event (discarded at the end of the
    /// step unless installed).
    brought_id: Option<u32>,
    path: PathInputs,
    had_path: bool,
    /// Punch requests go to the queue for the next timeout instead of out
    /// at once (steps started by the data path).
    defer_punches: bool,
    /// Keep each event's output with its own inputs and resulting path.
    events: Vec<(Vec<Action>, Decided)>,
}

/// Replay each event's emitted changes independently of the tunnel slots.
#[cfg(any(test, debug_assertions))]
fn check_membership(
    mut expected: Vec<u32>,
    actions: &[Action],
    brought: Option<u32>,
    current: impl Iterator<Item = u32>,
) {
    for action in actions {
        match action {
            Action::Tunnel(tunnel::Action::Installed(id)) => {
                assert_eq!(brought, Some(*id));
                expected.push(*id);
            }
            Action::Tunnel(tunnel::Action::Removed { s, .. }) => expected.retain(|id| id != s),
            _ => {}
        }
    }
    let mut actual: Vec<_> = current.collect();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(
        expected, actual,
        "session actions disagree with tunnel slots"
    );
}

impl<'e> Step<'e> {
    /// Starts a step on `key`'s peer (created if missing).
    pub(crate) fn begin(
        env: &'e Env,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        hi: Option<u32>,
        brought: Brought,
    ) -> Step<'e> {
        let st = ctl.tunnels.entry(key);
        let brought_id = brought.session;
        // An event may carry a new session. Otherwise use the target
        // or, if none was specified, the earliest installed session.
        let data = ctl.hostmap.peer_data(key);
        let any = match hi.or(brought_id) {
            Some(id) => data.and_then(|d| d.session(id)),
            None => st
                .sessions()
                .filter_map(|id| data?.session(id))
                .min_by_key(|s| s.seq),
        };
        let had_path = st.peer.path().is_some();
        Step {
            env,
            key,
            now,
            hi: any.map(|s| s.local_index),
            brought,
            brought_id,
            path: PathInputs::new(env, ctl, any),
            had_path,
            defer_punches: false,
            events: Vec::new(),
        }
    }

    /// Defers the step's punch requests to the next timeout (data path).
    pub(crate) fn defer_punches(&mut self) {
        self.defer_punches = true;
    }

    /// The machines' view of the peer at this moment (borrowing only the
    /// step's own inputs).
    fn facts(&self, ctl: &Control, brought: Option<u32>) -> PeerFacts<'_> {
        let st = ctl.tunnels.get(self.key).expect("a stepped peer");
        let data = ctl.hostmap.peer_data(self.key);
        let timers = data.and_then(|d| d.shared.as_ref()).map(|sh| &sh.timers);
        PeerFacts {
            tunnel: self.env.tunnel_snapshot(ctl, self.now, st, data, brought),
            path: self.hi.and_then(|id| data?.session(id)).map(|hi| {
                self.path
                    .snapshot(self.env, &ctl.lighthouse, hi, timers, self.now.mono)
            }),
            declared_dead: timers.is_some_and(|t| t.declared_dead()),
        }
    }

    pub(crate) fn event(&mut self, ctl: &mut Control, ev: Event) {
        let brought = self.brought.session.take();
        let round = self.brought.round.take();
        let mut acts = Vec::new();
        #[cfg(debug_assertions)]
        let path_only = matches!(ev, Event::Path(_));
        let snap = self.facts(ctl, brought);
        let Control {
            tunnels, hostmap, ..
        } = &mut *ctl;
        let st = tunnels.get_mut(self.key).expect("a stepped peer");
        #[cfg(any(test, debug_assertions))]
        let before: Vec<_> = st.sessions().collect();
        st.peer
            .handle(self.now.mono, ev, &snap, &mut NodeRandom, &mut acts);
        // Session-machine invariants are only checked when the session machine
        // actually ran; path-only events may observe expired timers until the next tick.
        #[cfg(debug_assertions)]
        if (!path_only || acts.iter().any(|a| matches!(a, Action::Tunnel(_))))
            && let Err(e) = st
                .peer
                .tunnel()
                .check_invariants(self.now.mono, &snap.tunnel)
        {
            panic!("session machine of {}: {e}", self.key);
        }
        #[cfg(any(test, debug_assertions))]
        check_membership(before, &acts, brought, st.sessions());
        let built = match ev {
            Event::Tunnel(tunnel::Event::Built { round: Some(b), .. }) => {
                round.map(|r| (b.index, r))
            }
            _ => None,
        };
        let done = st.track(&acts, built);
        let snapshot = st.publish(hostmap.held_mut(self.key));
        if acts.is_empty() {
            return;
        }
        let peer_has = self
            .hi
            .and_then(|id| hostmap.get(id))
            .is_some_and(Session::usable);
        self.events.push((
            acts,
            Decided {
                snap: snapshot,
                peer_has,
                facts: snap.tunnel,
                brought,
                done,
            },
        ));
    }
}

impl Env {
    /// Executes the step's actions under the peer lock.
    pub(crate) fn finish_step(
        &self,
        ctl: &mut Control,
        step: Step<'_>,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        let Step {
            key,
            now,
            hi,
            brought_id,
            had_path,
            defer_punches,
            events,
            ..
        } = step;
        let st = ctl.tunnels.get(key)?;
        let started = st.peer.path().filter(|_| !had_path).map(|p| p.remote());
        let wake = st.peer.tunnel().next_wake();
        #[cfg(test)]
        if let Some(remote) = started {
            crate::wiretap::path(key, crate::wiretap::PathObs::Start { remote });
        }
        #[cfg(not(test))]
        let _ = started;
        if let Some(w) = wake {
            ctl.tunnels.timer.advance(now.mono);
            ctl.tunnels
                .timer
                .add(key, w.saturating_duration_since(now.mono));
            ctl.deadline_moved();
        }
        let mut elsewhere = None;
        let mut gone = None;
        let mut punches = Vec::new();
        let mut buf = Vec::new();
        for (actions, mut d) in events {
            for a in actions {
                match a {
                    Action::Tunnel(a) => {
                        if let Some(p) =
                            self.tunnel_action(ctl, now, key, &mut d, a, &mut gone, out)
                        {
                            elsewhere = Some(p);
                        }
                    }
                    Action::Path(a) => {
                        if let Some(h) = hi.filter(|h| ctl.hostmap.get(*h).is_some()) {
                            self.path_action(ctl, now, h, &d, a, &mut punches, &mut buf, out);
                        }
                    }
                }
            }
        }
        if let Some(vpn) = hi.and_then(|h| ctl.hostmap.get(h)).map(|h| h.vpn_addrs[0]) {
            for reason in punches {
                if defer_punches {
                    self.queue_punch(ctl, now, vpn, reason);
                } else {
                    self.request_punch(ctl, now, vpn, reason, out);
                }
            }
        }
        if ctl
            .tunnels
            .get(key)
            .is_some_and(|st| st.peer.tunnel().is_empty())
        {
            ctl.tunnels.map.remove(&key);
        }
        // Discard removed sessions and any session the step declined.
        if let Some(g) = gone {
            ctl.hostmap.discard(g);
        }
        if let Some(b) = brought_id {
            let tracked = ctl
                .tunnels
                .get(key)
                .is_some_and(|st| st.peer.tunnel().session(b).is_some());
            if !tracked {
                ctl.hostmap.discard(b);
            }
        }
        elsewhere
    }
}
