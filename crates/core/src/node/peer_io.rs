//! Peer state-machine event dispatch and action execution.
//!
//! Events are stepped under the peer lock and their actions run after the lock
//! is released, paired with the [`Decided`] snapshot captured at each event.
//! Session-machine actions require the control mutex (handshake tables,
//! lighthouses), whereas path-machine actions do not, so the data path can
//! dispatch path events without taking `control`. If a data-path event ever
//! produced a tunnel action, `peer_step` falls back to acquiring `control`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use clawbula_machines::node::Probed;

use super::handshake_mgr::{Pending, Round};
use super::path::{self, Snapshot};
use super::path_io::{NodeRandom, PathInputs};
use super::peer::{Action, Event, PeerEntry, PeerState, Tracked};
use super::session::Session;
use super::tunnel;
use super::{Control, Node, Transmit};
use crate::time::{Instant, Now};
use clawbula_machines::peer::Snapshot as PeerFacts;

/// What a tunnel event's new IDs stand for: the session handed over by
/// `Answered`, `Install`, or `Completed`, and the payload of the round
/// `Built` hands over.
#[derive(Default)]
pub(crate) struct Brought {
    pub session: Option<Arc<Session>>,
    pub round: Option<Round>,
}

/// The node state a peer step's machine snapshots are built from: loaded once
/// per lock acquisition, read again for each event.
pub(crate) struct Inputs<'a> {
    node: &'a Node,
    now: Now,
    /// Any session of the peer, for the path machine's inputs (none before
    /// the first session, when there is no path either).
    any: Option<&'a Session>,
    path: PathInputs,
}

impl<'a> Inputs<'a> {
    pub(crate) fn new(node: &'a Node, now: Now, any: Option<&'a Session>) -> Inputs<'a> {
        Inputs {
            node,
            now,
            any,
            path: PathInputs::new(node),
        }
    }

    /// The machines' view of the peer at this moment.
    fn snapshot(&self, st: &PeerState, brought: Option<&Arc<Session>>) -> PeerFacts<'_> {
        let timers = st.shared.as_ref().map(|s| &*s.timers);
        PeerFacts {
            tunnel: self.node.tunnel_snapshot(self.now, st, timers, brought),
            path: self
                .any
                .map(|hi| self.path.snapshot(self.node, hi, self.now.mono)),
            declared_dead: timers.is_some_and(|t| t.declared_dead()),
        }
    }
}

/// Post-event state captured under the peer lock and passed to action handlers
/// after unlock so actions do not re-read live peer state.
pub(crate) struct Decided {
    snap: Option<Arc<Snapshot>>,
    pub heard: bool,
    pub peer_has: bool,
    /// The dead-peer arming the event's snapshot observed, so
    /// [`tunnel::Action::Dead`] only disarms that exact arming.
    pub dead: Option<Instant>,
}

impl Decided {
    pub(crate) fn snap(&self, hi: &Session) -> Arc<Snapshot> {
        debug_assert!(self.snap.is_some(), "a session of a peer without one");
        self.snap.clone().unwrap_or_else(|| hi.path.current())
    }

    pub(crate) fn snapshot(&self) -> Option<&Arc<Snapshot>> {
        self.snap.as_ref()
    }
}

/// Accumulates events processed within a single peer-lock acquisition
/// ([`Node::peer_step`]). Only the final snapshot is published on unlock.
pub(crate) struct Step<'a, 'n> {
    st: &'a mut PeerState,
    inputs: &'a Inputs<'n>,
    /// Target session for the step, or any active session of the peer.
    hi: Option<&'a Session>,
    brought: Brought,
    now: Instant,
    #[cfg(debug_assertions)]
    key: IpAddr,
    acts: Vec<(Action, usize, Tracked)>,
    decided: Vec<Decided>,
}

impl Step<'_, '_> {
    pub(crate) fn event(&mut self, ev: Event) {
        let brought = self.brought.session.take();
        if let (Some(r), Event::Tunnel(tunnel::Event::Built { round: Some(b), .. })) =
            (self.brought.round.take(), ev)
        {
            self.st.add_round(b.index, r);
        }
        let snap = self.inputs.snapshot(self.st, brought.as_ref());
        let mut acts = Vec::new();
        #[cfg(debug_assertions)]
        let path_only = matches!(ev, Event::Path(_));
        self.st
            .peer
            .handle(self.now, ev, &snap, &mut NodeRandom, &mut acts);
        let tracked: Vec<Tracked> = acts
            .iter()
            .map(|a| match a {
                Action::Tunnel(a) => self.st.track(a, brought.as_ref()),
                Action::Path(_) => Tracked::default(),
            })
            .collect();
        // Session-machine invariants are only checked when the session machine
        // actually ran; path-only events may observe expired timers until the next tick.
        #[cfg(debug_assertions)]
        if (!path_only || acts.iter().any(|a| matches!(a, Action::Tunnel(_))))
            && let Err(e) = self
                .st
                .peer
                .tunnel()
                .check_invariants(self.now, &snap.tunnel)
        {
            panic!("session machine of {}: {e}", self.key);
        }
        let dead = snap.tunnel.dead_since;
        drop(snap);
        let snap = self.st.snapshot();
        let heard = match (&snap, &self.st.shared) {
            (Some(s), Some(sh)) => sh.path.move_heard(s),
            _ => true,
        };
        let peer_has = self.hi.is_some_and(Session::usable);
        let i = self.decided.len();
        self.decided.push(Decided {
            snap,
            heard,
            peer_has,
            dead,
        });
        self.acts
            .extend(acts.into_iter().zip(tracked).map(|(a, t)| (a, i, t)));
    }

    /// Returns metadata for the in-flight probe matching `token`, if any.
    pub(crate) fn probed(&self, token: &path::Token) -> Option<Probed<SocketAddr>> {
        let p = self.st.peer.path()?.sent(token)?;
        Some(Probed {
            to: p.to,
            challenge: p.challenge,
        })
    }

    pub(crate) fn snapshot(&mut self) -> Option<Arc<Snapshot>> {
        self.st.snapshot()
    }
}

impl Node {
    /// Feeds one event to `key`'s peer; `brought` names the event's new IDs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peer_event(
        &self,
        ctl: Option<&mut Control>,
        now: Now,
        key: IpAddr,
        entry: &Arc<PeerEntry>,
        hi: Option<&Session>,
        ev: Event,
        brought: Brought,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        // A session carried by the event stands in for `hi` until installed.
        let session = brought.session.clone();
        let hi = hi.or(session.as_deref());
        self.peer_step_with(ctl, now, key, entry, hi, brought, out, |s| s.event(ev))
            .1
    }

    /// Runs `f` under `entry`'s lock to feed one or more events, then executes
    /// the resulting actions after unlock. Returns `f`'s return value plus any
    /// [`Pending`] payload moved to another peer key ([`tunnel::End::Elsewhere`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peer_step<R>(
        &self,
        ctl: Option<&mut Control>,
        now: Now,
        key: IpAddr,
        entry: &Arc<PeerEntry>,
        hi: Option<&Session>,
        out: &mut dyn Transmit,
        f: impl FnOnce(&mut Step<'_, '_>) -> R,
    ) -> (R, Option<Pending>) {
        self.peer_step_with(ctl, now, key, entry, hi, Brought::default(), out, f)
    }

    #[allow(clippy::too_many_arguments)]
    fn peer_step_with<R>(
        &self,
        ctl: Option<&mut Control>,
        now: Now,
        key: IpAddr,
        entry: &Arc<PeerEntry>,
        hi: Option<&Session>,
        brought: Brought,
        out: &mut dyn Transmit,
        f: impl FnOnce(&mut Step<'_, '_>) -> R,
    ) -> (R, Option<Pending>) {
        let (r, owned, acts, decided, wake, started) = entry.with(|st| {
            let owned = match hi {
                Some(_) => None,
                None => st.sessions().first().cloned(),
            };
            let any = hi.or(owned.as_deref());
            let had_path = st.peer.path().is_some();
            let inputs = Inputs::new(self, now, any);
            let mut step = Step {
                st,
                inputs: &inputs,
                hi: any,
                brought,
                now: now.mono,
                #[cfg(debug_assertions)]
                key,
                acts: Vec::new(),
                decided: Vec::new(),
            };
            let r = f(&mut step);
            let Step {
                st, acts, decided, ..
            } = step;
            let started = st.peer.path().filter(|_| !had_path).map(|p| p.remote());
            let wake = st.peer.tunnel().next_wake();
            (r, owned, acts, decided, wake, started)
        });
        let any = hi.or(owned.as_deref());
        #[cfg(test)]
        if let Some(remote) = started {
            crate::wiretap::path(key, crate::wiretap::PathObs::Start { remote });
        }
        #[cfg(not(test))]
        let _ = started;
        let tunnel = acts.iter().any(|(a, ..)| matches!(a, Action::Tunnel(_)));
        let mut guard = None;
        let mut ctl = match ctl {
            Some(c) => Some(c),
            None if tunnel => {
                debug_assert!(
                    false,
                    "a data path event reached the session machine of {key}"
                );
                guard = Some(self.control.lock());
                guard.as_deref_mut()
            }
            None => None,
        };
        if let (Some(c), Some(w)) = (ctl.as_deref_mut(), wake) {
            c.tunnels.timer.advance(now.mono);
            c.tunnels
                .timer
                .add(key, w.saturating_duration_since(now.mono));
            self.wake_at(w.max(now.mono));
        }
        let mut elsewhere = None;
        let mut gone = None;
        let mut punches = Vec::new();
        let mut buf = Vec::new();
        for (a, i, t) in acts {
            let d = &decided[i];
            match a {
                Action::Tunnel(a) => {
                    let c = ctl.as_deref_mut().expect("the control mutex");
                    if let Some(p) = self.tunnel_action(c, now, key, d, a, t, &mut gone, out) {
                        elsewhere = Some(p);
                    }
                }
                Action::Path(a) => {
                    if let Some(h) = any {
                        let c = ctl.is_some();
                        self.path_action(c, now, h, d, a, &mut punches, &mut buf, out);
                    }
                }
            }
        }
        if let Some(c) = ctl {
            if let Some(h) = any {
                for reason in punches {
                    self.request_punch(c, now, h.vpn_addrs[0], reason, out);
                }
            }
            if entry.with(|st| st.peer.tunnel().is_empty()) {
                c.tunnels.remove(key, entry);
            }
        }
        drop(guard);
        (r, elsewhere)
    }
}
