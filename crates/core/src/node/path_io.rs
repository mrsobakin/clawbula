//! Node integration for the path state machine ([`super::path`]): feeds
//! events under the per-peer lock, builds its snapshots, and executes actions.
//!
//! Lock order: `control` -> per-peer lock -> `hostmap` / remote list.
//! Never acquire a peer lock while holding a hostmap guard.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::RuntimeSettings;
use super::path::{
    Action, Addrs, Allow, Class, Event, Note, PeerPath, Random, Remote, Snapshot, Token, Why,
    class_of,
};
use super::peer_io::{Brought, Decided};
use super::send::Msg;
use super::session::Session;
use super::{Control, Node, Transmit, inc};
use crate::lighthouse::RemoteAllowList;
use crate::logging::List;
use crate::time::{Instant, Now};
use crate::wire::{Inner, PROBE_TOKEN_LEN};
use ipnet::IpNet;

/// Sink for send-path events that must not emit packets directly.
pub(crate) struct NoSend;

impl Transmit for NoSend {
    fn send_udp(&mut self, dst: SocketAddr, _data: &[u8]) {
        debug_assert!(false, "a send path event sent to {dst}");
    }
    fn write_tun(&mut self, _packet: &[u8]) {}
}

/// Node configuration the path machine's snapshots read, loaded once per step.
pub(crate) struct PathInputs {
    settings: Arc<RuntimeSettings>,
    local_nets: Arc<Vec<IpNet>>,
    remote_allow: Arc<RemoteAllowList>,
}

impl PathInputs {
    pub(crate) fn new(node: &Node) -> PathInputs {
        PathInputs {
            settings: node.settings.clone(),
            local_nets: node.local_nets.load_full(),
            remote_allow: node.remote_allow.clone(),
        }
    }

    /// The path machine's view of `hi`'s peer at `now` (relays in backoff
    /// past `now` are unavailable).
    pub(crate) fn snapshot(
        &self,
        node: &Node,
        hi: &Session,
        now: Instant,
    ) -> super::path::PathFacts<'_> {
        let s = &self.settings;
        #[cfg(test)]
        let hub = s.am_lighthouse
            || node
                .tweaks
                .no_rounds
                .load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        let hub = s.am_lighthouse;
        let (cs, (mine, peer)) = (&hi.cs, hi.roles);
        let leads = (mine, cs.my_cert.public_key()) < (peer, cs.peer_cert.certificate.public_key());
        #[cfg(test)]
        let leads = node.tweaks.leads().unwrap_or(leads);
        // Below `Direct`, no direct candidates are allowed so the tunnel stays
        // relayed ([`super::isolation`]).
        let allow = if !clawbula_machines::isolation::shares_candidates(hi.level) {
            Allow::Nothing
        } else {
            self.remote_allow.rules().map_or(Allow::Any, Allow::Rules)
        };
        let t = &hi.timers;
        super::path::PathFacts {
            hub,
            leads,
            relay: node.find_relay(hi, now).is_some(),
            candidates: Addrs::of(hi.remotes.copy_addrs()),
            dead_since: t.dead_since(),
            last_peer_data: t.last_peer_data(),
            last_tx: t.last_tx(),
            last_rx: t.last_rx(),
            local: &self.local_nets,
            allow,
        }
    }
}

pub(crate) struct NodeRandom;

impl Random for NodeRandom {
    fn token(&mut self) -> Token {
        let mut t = [0u8; PROBE_TOKEN_LEN];
        crate::random::bytes(&mut t);
        t
    }

    fn between(&mut self, lo: Duration, hi: Duration) -> Duration {
        crate::random::duration(lo, hi)
    }
}

/// Class of a path to `remote` from a host on `local` networks.
fn class_of_remote(remote: Remote, local: &[IpNet]) -> Option<Class> {
    match remote {
        Remote::None => None,
        Remote::Relay => Some(Class::Relay),
        Remote::Direct(a) => Some(class_of(a, local)),
    }
}

impl Node {
    /// Dispatches a path event. When `ctl` is `Some`, punch requests are sent
    /// immediately; when `None` (data path), they are deferred to the timer thread.
    pub(crate) fn path_event(
        &self,
        ctl: Option<&mut Control>,
        now: Now,
        hi: &Session,
        out: &mut dyn Transmit,
        ev: Event,
    ) {
        #[cfg(test)]
        if let Event::Reply {
            from: Some(from),
            token,
        } = ev
        {
            let obs = crate::wiretap::PathObs::Reply { token, from };
            crate::wiretap::path(hi.vpn_addrs[0], obs);
        }
        let Some(entry) = hi.peer.upgrade() else {
            return;
        };
        self.peer_event(
            ctl,
            now,
            hi.vpn_addrs[0],
            &entry,
            Some(hi),
            super::peer::Event::Path(ev),
            Brought::default(),
            out,
        );
    }

    /// Executes one path-machine action using the step's [`Decided`] snapshot.
    /// Punch requests are appended to `punches` when `ctl` is held, or queued
    /// for the timer thread otherwise.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn path_action(
        &self,
        ctl: bool,
        now: Now,
        hi: &Session,
        d: &Decided,
        a: Action,
        punches: &mut Vec<super::punch::PunchReason>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        #[cfg(test)]
        {
            use crate::wiretap::{PathObs, path};
            match a {
                Action::Probe { to, token, .. } => {
                    path(hi.vpn_addrs[0], PathObs::ProbeSent { token, to })
                }
                Action::Note(Note::Moved { from, to, why }) => {
                    path(hi.vpn_addrs[0], PathObs::Moved { from, to, why })
                }
                _ => {}
            }
        }
        // Send on the snapshot's primary session if present, else `hi` if the peer has it.
        use clawbula_machines::node::session;
        match a {
            Action::Probe { to, token } => {
                let s = d.snap(hi);
                // Probes usually open a new flow to the candidate.
                let msg = Msg::first(Inner::PathProbe, &token);
                if let Some(on) = session(s.primary.as_deref(), hi, d.peer_has) {
                    self.send_to(now, on, &s, Some(to), msg, buf, out);
                }
            }
            Action::ProbeReply { to, token } => {
                let s = d.snap(hi);
                let msg = Msg::new(Inner::PathProbeReply, &token);
                if let Some(on) = session(s.primary.as_deref(), hi, d.peer_has) {
                    self.send_to(now, on, &s, Some(to), msg, buf, out);
                }
            }
            Action::Punch(reason) => match ctl {
                true => punches.push(reason),
                false => self.queue_punch(now, hi.vpn_addrs[0], reason),
            },
            // Handled by the peer machine forwarding to the session machine.
            Action::Rehandshake => {}
            // Send keepalive on the primary session so the peer follows our path clock.
            Action::Keepalive => {
                let s = d.snap(hi);
                if let Some(on) = session(s.primary.as_deref(), hi, d.peer_has) {
                    self.send_keepalive(now, on, &s, d.heard, buf, out);
                }
            }
            Action::Wake => self.queue_path(now, hi),
            Action::WantRelay => self.relay_refresh(now, hi, true),
            Action::Note(n) => self.path_note(now, hi, n),
        }
    }

    fn path_note(&self, now: Now, hi: &Session, n: Note) {
        match n {
            Note::Probing { candidates } => {
                inc(&self.stats.path_probe_rounds);
                tracing::debug!(peer = %hi.peer(), remote = ?hi.remote(), candidates = %List(candidates.list()), "probing paths");
            }
            Note::Moved { from, to, why } => {
                let class = self.current_class(hi);
                match why {
                    Why::Up => {
                        inc(&self.stats.path_switches);
                        tracing::info!(peer = %hi.peer(), %from, %to, path = %class, ?why, "path switched");
                    }
                    Why::Death => {
                        if to == Remote::Relay {
                            inc(&self.stats.relay_fallbacks);
                        }
                        tracing::info!(peer = %hi.peer(), %from, %to, path = %class, "path died, switched");
                    }
                    Why::Roam => {
                        inc(&self.stats.path_switches);
                        tracing::debug!(peer = %hi.peer(), %from, %to, path = %class, "path roamed with the peer");
                    }
                    Why::Handshake => {
                        tracing::debug!(peer = %hi.peer(), %from, %to, "path from the handshake");
                    }
                }
            }
            Note::Challenging { remote } => {
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "checking that the tunnel's path still works", peer = %hi.peer(), %remote);
            }
            Note::Ignored => inc(&self.stats.rx_invalid),
            Note::ReplyWrongAddr { from, probed } => {
                tracing::debug!(peer = %hi.peer(), %from, %probed, "path probe reply ignored: not from the probed address");
            }
        }
    }

    /// Schedules [`Node::path_tick`] for `hi`'s peer on the next timer pass.
    pub(crate) fn queue_path(&self, now: Now, hi: &Session) {
        let mut q = self.promotes.lock();
        let vpn = hi.vpn_addr();
        if !q.contains(&vpn) {
            q.push(vpn);
        }
        drop(q);
        self.wake_at(now.mono);
    }

    pub(crate) fn promote_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let queued = std::mem::take(&mut *self.promotes.lock());
        ctl.cm.probe_timer.advance(now.mono);
        let mut due: Vec<IpAddr> = queued;
        while let Some(vpn) = ctl.cm.probe_timer.purge() {
            if !due.contains(&vpn) {
                due.push(vpn);
            }
        }
        for vpn in due {
            // Any session of the peer shares the same path machine.
            let hi = self.hostmap.read().host_list(vpn).into_iter().next();
            if let Some(hi) = hi {
                self.path_tick(ctl, now, &hi, out);
            }
        }
    }

    /// Runs [`Event::Tick`] for `hi`'s peer and reschedules its next wake.
    pub(crate) fn path_tick(
        &self,
        ctl: &mut Control,
        now: Now,
        hi: &Session,
        out: &mut dyn Transmit,
    ) {
        // Keep relay tunnels warm while challenging a suspect remote so fallback is immediate.
        self.relay_refresh(now, hi, hi.with_path(|m| m.challenging()) == Some(true));
        self.path_event(Some(&mut *ctl), now, hi, out, Event::Tick);
        if let Some(w) = hi.with_path(|m| m.next_wake()).flatten() {
            ctl.cm
                .probe_timer
                .add(hi.vpn_addr(), w.saturating_duration_since(now.mono));
            self.wake_at(w.max(now.mono));
        }
    }

    /// Handles a data-path packet that passed [`super::path::Gates::rx_needed`].
    #[cold]
    pub(crate) fn path_rx(
        &self,
        now: Now,
        hi: &Session,
        from: Option<SocketAddr>,
        clock: crate::wire::Clock,
        out: &mut dyn Transmit,
    ) {
        self.path_event(None, now, hi, out, Event::Rx { from, clock });
    }

    /// Triggers a promotion check on traffic when `snap` indicates one is due.
    #[inline]
    pub(crate) fn promote_check(&self, now: Now, hi: &Session, snap: &Snapshot) {
        if hi.path.check_due(snap, now.mono) {
            self.path_event(None, now, hi, &mut NoSend, Event::TrafficCheck);
        }
    }

    #[cold]
    pub(crate) fn idle_resume(&self, now: Now, hi: &Session) {
        self.path_event(None, now, hi, &mut NoSend, Event::IdleResume);
    }

    #[cfg(test)]
    pub(crate) fn path_class(&self, peer: IpAddr, addr: SocketAddr) -> Option<Class> {
        self.hostmap.by_vpn_addr(peer)?;
        Some(class_of(addr, &self.local_nets.load()))
    }

    pub(crate) fn current_class(&self, hi: &Session) -> String {
        hi.with_path(|m: &PeerPath| m.remote())
            .and_then(|r| class_of_remote(r, &self.local_nets.load()))
            .map_or_else(|| "none".to_string(), |c| c.to_string())
    }
}
