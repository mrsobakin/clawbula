//! Node integration for the path state machine ([`super::path`]): feeds
//! events through peer steps, builds its snapshots, and executes actions.

use std::net::IpAddr;
use std::time::Duration;

use super::path::{
    Action, Addrs, Allow, Class, Event, Note, PeerPath, Random, Remote, Snapshot, Token, Why,
    class_of, epoch12, serial_gt,
};
use super::peer_io::{Brought, Decided};
use super::send::Msg;
use super::session::Session;
use super::timer_wheel::TimerWheel;
use super::tunnel::{CHECK_INTERVAL, DEAD_PEER_TIMEOUT};
use super::{Control, Env, Transmit};
use crate::logging::List;
use crate::time::{Instant, Now};
use crate::wire::{Inner, PROBE_TOKEN_LEN};
use ipnet::IpNet;

/// Timer resolution for path probes, switches, and remote reports.
const PROBE_TICK: Duration = Duration::from_millis(50);

/// Constructs the path-probe timer wheel, sized to cover the longest
/// suspicion window plus the death deadline so `next_wake` is not clamped early.
pub(crate) fn probe_timer() -> TimerWheel<IpAddr> {
    let max = CHECK_INTERVAL.mul_f64(1.2).max(DEAD_PEER_TIMEOUT) + Duration::from_secs(1);
    TimerWheel::new(
        PROBE_TICK,
        max.max(super::path::QUIET_SUSPECT.max(super::path::SUSPECT.1) + super::path::DEATH.1),
    )
}

/// Node state the path machine's snapshots read, taken once per step.
pub(crate) struct PathInputs {
    local_nets: Vec<IpNet>,
    /// The relays that may carry the peer's tunnel ([`Env::relays_for`]).
    relays: Vec<IpAddr>,
}

impl PathInputs {
    /// The inputs for the peer of `any` (none before its first session).
    pub(crate) fn new(env: &Env, ctl: &Control, any: Option<&Session>) -> PathInputs {
        PathInputs {
            local_nets: ctl.local_nets.clone(),
            relays: any.map_or_else(Vec::new, |hi| env.relays_for(&hi.vpn_addrs)),
        }
    }

    /// The path machine's view of `hi`'s peer at `now`.
    pub(crate) fn snapshot<'a>(
        &'a self,
        env: &'a Env,
        lighthouse: &crate::lighthouse::Lighthouse,
        hi: &Session,
        timers: Option<&super::session::PeerTimers>,
        now: Instant,
    ) -> super::path::PathFacts<'a> {
        let s = &env.settings;
        let hub = s.am_lighthouse || env.no_rounds();
        let (cs, (mine, peer)) = (&hi.cs, hi.roles);
        let leads = (mine, cs.my_cert.public_key()) < (peer, cs.peer_cert.certificate.public_key());
        #[cfg(test)]
        let leads = env.tweaks.leads().unwrap_or(leads);
        // Below `Direct`, no direct candidates are allowed so the tunnel stays
        // relayed ([`super::isolation`]).
        let allow = if !clawbula_machines::isolation::shares_candidates(hi.level) {
            Allow::Nothing
        } else {
            env.remote_allow.rules().map_or(Allow::Any, Allow::Rules)
        };
        super::path::PathFacts {
            hub,
            leads,
            relays: &self.relays,
            candidates: Addrs::of(lighthouse.remote_addrs(&hi.vpn_addrs)),
            dead_since: timers.and_then(|t| t.dead_since()),
            last_peer_data: timers.and_then(|t| t.last_peer_data()),
            big: timers.map_or(0, |t| t.big(now)),
            last_tx: timers.and_then(|t| t.last_tx()),
            last_rx: timers.and_then(|t| t.last_rx()),
            local: &self.local_nets,
            allow,
        }
    }
}

impl Env {
    /// Whether a test disabled discovery rounds (never outside tests).
    pub(crate) fn no_rounds(&self) -> bool {
        #[cfg(test)]
        return self.tweaks.no_rounds;
        #[cfg(not(test))]
        false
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
        Remote::Relay(_) => Some(Class::Relay),
        Remote::Direct(a) => Some(class_of(a, local)),
    }
}

impl Env {
    /// Dispatches a path event to session `hid`'s peer.
    pub(crate) fn path_event(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        out: &mut dyn Transmit,
        ev: Event,
    ) {
        self.path_event_with(ctl, now, hid, out, ev, false);
    }

    /// [`Env::path_event`] from the data path: punch requests wait for the
    /// next timeout.
    pub(crate) fn path_event_data(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        out: &mut dyn Transmit,
        ev: Event,
    ) {
        self.path_event_with(ctl, now, hid, out, ev, true);
    }

    fn path_event_with(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        out: &mut dyn Transmit,
        ev: Event,
        defer: bool,
    ) {
        let Some(key) = ctl.hostmap.get(hid).map(|h| h.vpn_addrs[0]) else {
            return;
        };
        #[cfg(test)]
        if let Event::Reply { from, token, .. } = ev {
            let obs = crate::wiretap::PathObs::Reply { token, from };
            crate::wiretap::path(key, obs);
        }
        let mut step =
            super::peer_io::Step::begin(self, ctl, now, key, Some(hid), Brought::default());
        if defer {
            step.defer_punches();
        }
        step.event(ctl, super::peer::Event::Path(ev));
        self.finish_step(ctl, step, out);
    }

    /// Executes one path-machine action using the step's [`Decided`]
    /// snapshot. Punch requests are appended to `punches`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn path_action(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        d: &Decided,
        a: Action,
        punches: &mut Vec<super::punch::PunchReason>,
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        #[cfg(test)]
        {
            use crate::wiretap::{PathObs, path};
            let vpn = ctl.hostmap.get(hid).map(|h| h.vpn_addrs[0]);
            if let Some(vpn) = vpn {
                match a {
                    Action::Probe { to, token, .. } => path(vpn, PathObs::ProbeSent { token, to }),
                    Action::Note(Note::Moved { from, to, why }) => {
                        path(vpn, PathObs::Moved { from, to, why })
                    }
                    _ => {}
                }
            }
        }
        // Send on the snapshot's primary session if present, else `hid` if the peer has it.
        use clawbula_machines::node::session;
        match a {
            // Side-lane packets of exactly the size the machine asks for (a
            // small probe opens a flow within `obfs::FIRST_MAX_LEN`).
            Action::Probe { to, token, size } => {
                let s = d.snap(ctl, hid);
                let msg = Msg::sized(Inner::PathProbe, &token, size);
                if let Some(on) = session(s.primary.map(|p| p.id), hid, d.peer_has) {
                    self.send_to(ctl, now, on, &s, Some(to), msg, buf, out);
                }
            }
            Action::ProbeReply { to, token, size } => {
                let s = d.snap(ctl, hid);
                let msg = Msg::sized(Inner::PathProbeReply, &token, size);
                if let Some(on) = session(s.primary.map(|p| p.id), hid, d.peer_has) {
                    self.send_to(ctl, now, on, &s, Some(to), msg, buf, out);
                }
            }
            Action::Punch(reason) => punches.push(reason),
            // Handled by the peer machine forwarding to the session machine.
            Action::Rehandshake => {}
            // Send keepalive on the primary session so the peer follows our
            // route word.
            Action::Keepalive => {
                let s = d.snap(ctl, hid);
                if let Some(on) = session(s.primary.map(|p| p.id), hid, d.peer_has) {
                    self.send_keepalive(ctl, now, on, &s, buf, out);
                }
            }
            Action::Wake => self.queue_path(ctl, now, hid),
            Action::Note(n) => self.path_note(ctl, now, hid, n),
        }
    }

    fn path_note(&self, ctl: &mut Control, now: Now, hid: u32, n: Note) {
        let class = self.current_class(ctl, hid);
        let remote = ctl
            .hostmap
            .get(hid)
            .map_or(Remote::None, |h| ctl.hostmap.remote_of(h));
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
        let stats = &mut ctl.stats;
        match n {
            Note::Probing { targets } => {
                stats.path_probe_rounds += 1;
                tracing::debug!(peer = %hi.peer(), %remote, targets = %List(&targets), "probing paths");
            }
            Note::Moved { from, to, why } => match why {
                Why::Up => {
                    stats.path_switches += 1;
                    tracing::info!(peer = %hi.peer(), %from, %to, path = %class, ?why, "path switched");
                }
                Why::Death => {
                    if matches!(to, Remote::Relay(_)) {
                        stats.relay_fallbacks += 1;
                    }
                    tracing::info!(peer = %hi.peer(), %from, %to, path = %class, "path died, switched");
                }
                Why::Revert => {
                    stats.path_switches += 1;
                    tracing::info!(peer = %hi.peer(), %from, %to, path = %class, "path unanswered, reverted");
                }
                Why::Roam => {
                    stats.path_switches += 1;
                    tracing::debug!(peer = %hi.peer(), %from, %to, path = %class, "path roamed with the peer");
                }
                Why::Handshake => {
                    tracing::debug!(peer = %hi.peer(), %from, %to, "path from the handshake");
                }
            },
            Note::Challenging { remote } => {
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "checking that the tunnel's path still works", peer = %hi.peer(), %remote);
            }
            Note::Ignored => stats.rx_invalid += 1,
            Note::ReplyWrongAddr { from, probed } => {
                tracing::debug!(peer = %hi.peer(), %from, %probed, "path probe reply ignored: not from the probed address");
            }
        }
    }

    /// Schedules [`Env::path_tick`] for session `hid`'s peer on the next timer pass.
    pub(crate) fn queue_path(&self, ctl: &mut Control, now: Now, hid: u32) {
        let _ = now;
        let Some(vpn) = ctl.hostmap.get(hid).map(|h| h.vpn_addr()) else {
            return;
        };
        if !ctl.promotes.contains(&vpn) {
            ctl.promotes.push(vpn);
            ctl.deadline_moved();
        }
    }

    pub(crate) fn promote_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        // Queued promotions first, as many as the hold takes.
        let n = ctl.promotes.len().min(ctl.timer_left);
        let queued: Vec<IpAddr> = ctl.promotes.drain(..n).collect();
        ctl.timer_left -= n;
        ctl.probe_timer.advance(now.mono);
        let mut seen: std::collections::HashSet<IpAddr> = queued.iter().copied().collect();
        let mut due: Vec<IpAddr> = queued;
        while ctl.timer_left > 0
            && let Some(vpn) = ctl.probe_timer.purge()
        {
            if seen.insert(vpn) {
                due.push(vpn);
                ctl.timer_left -= 1;
            }
        }
        for vpn in due {
            // Any session of the peer shares the same path machine.
            let hi = ctl.hostmap.first_session(vpn);
            if let Some(hi) = hi {
                self.path_tick(ctl, now, hi, out);
            }
            // Peer by peer (see `Env::timeout`).
            ctl.hostmap.release();
        }
    }

    /// The path machine of session `hid`'s peer, if it has one.
    pub(crate) fn with_path<R>(
        &self,
        ctl: &Control,
        hid: u32,
        f: impl FnOnce(&PeerPath) -> R,
    ) -> Option<R> {
        let h = ctl.hostmap.get(hid)?;
        ctl.tunnels.get(h.vpn_addr())?.peer.path().map(f)
    }

    /// Runs [`Event::Tick`] for session `hid`'s peer and reschedules its next wake.
    pub(crate) fn path_tick(&self, ctl: &mut Control, now: Now, hid: u32, out: &mut dyn Transmit) {
        // Keep relay tunnels warm while challenging a suspect remote so a
        // relay path can be proven and failed over to at once.
        if self.with_path(ctl, hid, |m| m.challenging()) == Some(true)
            && let Some(addrs) = ctl.hostmap.get(hid).map(|h| h.vpn_addrs.clone())
        {
            self.relay_refresh(ctl, now, &addrs);
        }
        self.path_event(ctl, now, hid, out, Event::Tick);
        if let Some(w) = self.with_path(ctl, hid, |m| m.next_wake()).flatten()
            && let Some(vpn) = ctl.hostmap.get(hid).map(|h| h.vpn_addr())
        {
            ctl.probe_timer
                .add(vpn, w.saturating_duration_since(now.mono));
            ctl.deadline_moved();
        }
    }

    /// Our path decision epoch toward `vpn` (0 without a session), sent in
    /// handshake payloads so a new session starts from it.
    pub(crate) fn path_epoch(&self, ctl: &Control, vpn: IpAddr) -> u16 {
        ctl.hostmap.path_to(vpn).map_or(0, |s| s.tag().epoch)
    }

    /// Epoch to echo in message 2 for a handshake carrying `peer`: `peer` if
    /// serially newer than ours or if we have no path, else ours (matching the
    /// path kernel's adoption rule so a pathless initiator does not adopt a
    /// stale epoch).
    pub(crate) fn answer_epoch(&self, ctl: &Control, vpn: IpAddr, peer: u16) -> u16 {
        let peer = epoch12(peer);
        let Some(snap) = ctl.hostmap.path_to(vpn) else {
            return peer;
        };
        let ours = snap.tag().epoch;
        if snap.remote() == Remote::None || serial_gt(peer, ours) {
            peer
        } else {
            ours
        }
    }

    /// Triggers a promotion check on traffic when `snap` indicates one is due.
    #[inline]
    pub(crate) fn promote_check(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &Snapshot,
        out: &mut dyn Transmit,
    ) {
        let due = ctl
            .shared_of_mut(hid)
            .is_some_and(|sh| sh.path.check_due(snap, now.mono));
        if due {
            self.path_event_data(ctl, now, hid, out, Event::TrafficCheck);
        }
    }

    #[cold]
    pub(crate) fn idle_resume(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        out: &mut dyn Transmit,
    ) {
        self.path_event_data(ctl, now, hid, out, Event::IdleResume);
    }

    #[cfg(test)]
    pub(crate) fn path_class(
        &self,
        ctl: &Control,
        peer: IpAddr,
        addr: std::net::SocketAddr,
    ) -> Option<Class> {
        ctl.hostmap.by_vpn_addr(peer)?;
        Some(class_of(addr, &ctl.local_nets))
    }

    pub(crate) fn current_class(&self, ctl: &Control, hid: u32) -> String {
        self.with_path(ctl, hid, |m: &PeerPath| m.remote())
            .and_then(|r| class_of_remote(r, &ctl.local_nets))
            .map_or_else(|| "none".to_string(), |c| c.to_string())
    }
}
