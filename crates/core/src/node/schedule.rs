//! Control owns deferred work. Enqueueing also signals the timer, whose
//! deadline reflects when work can actually run. Only a timer hold owns
//! a budget, shared by its hints and both peer timer wheels.

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use clawbula_machines::schedule::{Budget, RelaySlots};

use super::punch::PunchReason;
use super::relay::{CONNECTS_PER_SEC, MAX_CONNECT_QUEUE};
use super::timer_wheel::TimerWheel;
use super::{Control, TIMER_CHUNK, tunnel};
use crate::time::Instant;

/// One second in nanoseconds (matching [`Instant`]).
const RELAY_SLOT_WINDOW_NS: u64 = 1_000_000_000;

pub(super) struct PendingWork {
    punches: Vec<(IpAddr, PunchReason)>,
    // A session index may be reused between enqueue and the next timeout.
    rekeys: Vec<(u32, u64, tunnel::Why)>,
    promotes: VecDeque<IpAddr>,
    relays: VecDeque<IpAddr>,
    /// Verified sliding-window relay-connect slot tracker (1 s window).
    slots: RelaySlots,
    /// Peers inherited on reload.
    reconnect: Vec<(Vec<IpAddr>, Option<SocketAddr>)>,
}

impl Default for PendingWork {
    fn default() -> Self {
        Self {
            punches: Vec::new(),
            rekeys: Vec::new(),
            promotes: VecDeque::new(),
            relays: VecDeque::new(),
            slots: RelaySlots::new(CONNECTS_PER_SEC),
            reconnect: Vec::new(),
        }
    }
}

impl PendingWork {
    pub(super) fn deadline(&self, now: Instant) -> Option<Instant> {
        let immediate = !self.reconnect.is_empty()
            || !self.punches.is_empty()
            || !self.rekeys.is_empty()
            || !self.promotes.is_empty();
        self.slots
            .next_eligible(now, immediate, !self.relays.is_empty())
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
        self.work.slots.prune(now);
        if self.work.slots.next_eligible(now, false, true) != Some(now) {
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
            if !self.work.slots.take(now, RELAY_SLOT_WINDOW_NS) {
                self.work.relays.push_front(host);
                return None;
            }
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

pub(super) struct TimerBudget(Budget);

impl TimerBudget {
    pub(super) fn chunk() -> Self {
        Self(Budget::new(TIMER_CHUNK))
    }

    pub(super) fn unlimited() -> Self {
        Self(Budget::new(usize::MAX))
    }

    pub(super) fn exhausted(&self) -> bool {
        self.0.exhausted()
    }

    pub(super) fn paths(&mut self, ctl: &mut Control, now: Instant) -> Vec<IpAddr> {
        let queue = &mut ctl.work.promotes;
        let queued = queue.drain(..self.0.remaining().min(queue.len())).collect();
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
        let limit = self.0.remaining();
        let mut seen: HashSet<_> = due.iter().copied().collect();
        while due.len() < limit
            && let Some(vpn) = wheel.purge()
        {
            if seen.insert(vpn) {
                due.push(vpn);
            }
        }
        let taken = self.0.take(due.len());
        debug_assert_eq!(taken, due.len());
        due
    }
}
