//! Control owns deferred work. Enqueueing also signals the timer, whose
//! deadline reflects when work can actually run. Only a timer hold owns
//! a budget, shared by its hints and both peer timer wheels.

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::punch::PunchReason;
use super::relay::{CONNECTS_PER_SEC, MAX_CONNECT_QUEUE};
use super::timer_wheel::TimerWheel;
use super::{Control, TIMER_CHUNK, tunnel};
use crate::time::Instant;

#[derive(Default)]
pub(super) struct PendingWork {
    punches: Vec<(IpAddr, PunchReason)>,
    // A session index may be reused between enqueue and the next timeout.
    rekeys: Vec<(u32, u64, tunnel::Why)>,
    promotes: VecDeque<IpAddr>,
    relays: VecDeque<IpAddr>,
    /// Expiries of the relay handshake slots in use (one second per start).
    slots: Vec<Instant>,
    /// Peers inherited on reload.
    reconnect: Vec<(Vec<IpAddr>, Option<SocketAddr>)>,
}

impl PendingWork {
    pub(super) fn deadline(&self, now: Instant) -> Option<Instant> {
        if !self.reconnect.is_empty()
            || !self.punches.is_empty()
            || !self.rekeys.is_empty()
            || !self.promotes.is_empty()
        {
            return Some(now);
        }
        if self.relays.is_empty() {
            return None;
        }
        if self.slots.len() < CONNECTS_PER_SEC {
            return Some(now);
        }
        self.slots.iter().copied().min()
    }

    pub(super) fn has_promotes(&self) -> bool {
        !self.promotes.is_empty()
    }

    pub(super) fn take_punches(&mut self) -> Vec<(IpAddr, PunchReason)> {
        std::mem::take(&mut self.punches)
    }

    pub(super) fn take_rekeys(&mut self) -> Vec<(u32, u64, tunnel::Why)> {
        std::mem::take(&mut self.rekeys)
    }

    pub(super) fn take_reconnect(&mut self) -> Vec<(Vec<IpAddr>, Option<SocketAddr>)> {
        std::mem::take(&mut self.reconnect)
    }

    #[cfg(test)]
    pub(super) fn promotes(&self) -> &VecDeque<IpAddr> {
        &self.promotes
    }

    #[cfg(test)]
    pub(super) fn rekeys(&self) -> &[(u32, u64, tunnel::Why)] {
        &self.rekeys
    }
}

impl Control {
    pub(super) fn queue_punch(&mut self, vpn: IpAddr, reason: PunchReason) {
        if !self.work.punches.iter().any(|(v, _)| *v == vpn) {
            self.work.punches.push((vpn, reason));
            self.deadline_moved();
        }
    }

    pub(super) fn queue_rekey(&mut self, hid: u32, why: tunnel::Why) {
        let Some(entry) = self.hostmap.entry(hid) else {
            return;
        };
        let session = entry.keys.epoch();
        if !self.work.rekeys.iter().any(|r| r.1 == session) {
            self.work.rekeys.push((hid, session, why));
            self.deadline_moved();
        }
    }

    pub(super) fn queue_promote(&mut self, vpn: IpAddr) {
        if !self.work.promotes.contains(&vpn) {
            self.work.promotes.push_back(vpn);
            self.deadline_moved();
        }
    }

    pub(super) fn queue_relay_connect(&mut self, host: IpAddr) {
        if self.work.relays.len() < MAX_CONNECT_QUEUE && !self.work.relays.contains(&host) {
            self.work.relays.push_back(host);
            self.deadline_moved();
        }
    }

    /// Take only requests that still need a tunnel. If the limit is reached,
    /// leave the remainder queued until the first slot expires.
    pub(super) fn next_relay_connect(&mut self, now: Instant) -> Option<IpAddr> {
        self.work.slots.retain(|&until| now < until);
        if self.work.slots.len() == CONNECTS_PER_SEC {
            return None;
        }
        while let Some(host) = self.work.relays.pop_front() {
            if self
                .hostmap
                .session_by_vpn(host)
                .is_some_and(|h| !h.expired(now))
                || self.tunnels.attempting(host)
            {
                continue;
            }
            self.work.slots.push(now + Duration::from_secs(1));
            return Some(host);
        }
        None
    }

    pub(super) fn set_reconnect(&mut self, peers: Vec<(Vec<IpAddr>, Option<SocketAddr>)>) {
        if !peers.is_empty() {
            self.work.reconnect = peers;
            self.deadline_moved();
        }
    }
}

pub(super) struct TimerBudget(usize);

impl TimerBudget {
    pub(super) fn chunk() -> Self {
        Self(TIMER_CHUNK)
    }

    pub(super) fn unlimited() -> Self {
        Self(usize::MAX)
    }

    pub(super) fn exhausted(&self) -> bool {
        self.0 == 0
    }

    pub(super) fn paths(&mut self, ctl: &mut Control, now: Instant) -> Vec<IpAddr> {
        let queue = &mut ctl.work.promotes;
        let queued = queue.drain(..self.0.min(queue.len())).collect();
        self.due(&mut ctl.probe_timer, now, queued)
    }

    pub(super) fn tunnels(&mut self, ctl: &mut Control, now: Instant) -> Vec<IpAddr> {
        self.due(&mut ctl.tunnels.timer, now, Vec::new())
    }

    /// One tick per peer in this pass, including explicit path requests.
    /// Leave unprocessed wheel entries in place for the next hold.
    fn due(
        &mut self,
        wheel: &mut TimerWheel<IpAddr>,
        now: Instant,
        mut due: Vec<IpAddr>,
    ) -> Vec<IpAddr> {
        wheel.advance(now);
        let mut seen: HashSet<_> = due.iter().copied().collect();
        while due.len() < self.0
            && let Some(vpn) = wheel.purge()
        {
            if seen.insert(vpn) {
                due.push(vpn);
            }
        }
        self.0 -= due.len();
        due
    }
}
