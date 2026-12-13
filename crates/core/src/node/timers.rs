//! Peer timer rules over plain millisecond stamps
//! ([`super::session::PeerTimers`]), owned by the node and mutated through
//! `&mut` only.
//!
//! Stamps are milliseconds since the timer base plus 1 (0 means never).
//! Traffic stamps only move forward ([`set`]); a timer is armed (`tx_first`,
//! `rx_first`) only while not already armed since its answer.

use std::time::Duration;

#[inline]
pub fn stamp(elapsed: Duration) -> u64 {
    elapsed.as_millis() as u64 + 1
}

pub fn elapsed(stamp: u64) -> Option<Duration> {
    (stamp != 0).then(|| Duration::from_millis(stamp - 1))
}

/// Advances `slot` to `t` if newer, so older stamps never regress newer ones.
#[inline]
fn set(slot: &mut u64, t: u64) {
    if *slot < t {
        *slot = t;
    }
}

/// Arms `first` at `t` if `t > since` and `first` is not already armed
/// (`first <= since`).
#[inline]
fn arm(first: &mut u64, since: u64, t: u64) -> bool {
    if t <= since || *first > since {
        return false;
    }
    *first = t;
    true
}

fn some(t: u64) -> Option<u64> {
    (t != 0).then_some(t)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Stamps {
    pub last_rx: u64,
    /// Timestamp of the last inbound packet that acknowledged outbound traffic
    /// sent since `armed_at` (`node::answers`).
    pub last_answer: u64,
    pub last_tx: u64,
    /// First outbound data packet after `last_answer` (armed while `tx_first > last_answer`).
    pub tx_first: u64,
    /// Timestamp of the latest `tx_first` arming, preserved across disarms so
    /// sessions can mark their first outbound packet (`Session::tx_mark`).
    pub armed_at: u64,
    /// First inbound data packet after `last_tx` (armed while `rx_first > last_tx`).
    pub rx_first: u64,
    /// Timestamp of the peer's last data packet, used to check liveness after a challenge.
    pub peer_data: u64,
    pub declared_dead: u64,
}

impl Stamps {
    /// Records an outbound packet at `t` (`data` is false for keepalives).
    /// Returns true if this packet newly armed the dead-peer timer.
    #[inline]
    pub fn sent(&mut self, t: u64, data: bool) -> bool {
        set(&mut self.last_tx, t);
        let armed = data && arm(&mut self.tx_first, self.last_answer, t);
        if armed {
            set(&mut self.armed_at, t);
        }
        armed
    }

    #[inline]
    pub fn armed_at(&self) -> u64 {
        self.armed_at
    }

    /// Records an authenticated inbound packet at `t`. Arms the passive
    /// keepalive timer on the first unanswered `data` packet.
    #[inline]
    pub fn received(&mut self, t: u64, data: bool, answer: bool) {
        set(&mut self.last_rx, t);
        if answer {
            set(&mut self.last_answer, t);
        }
        if data {
            arm(&mut self.rx_first, self.last_tx, t);
        }
    }

    #[inline]
    pub fn peer_data(&mut self, t: u64) {
        set(&mut self.peer_data, t);
    }

    /// Disarms the dead-peer timer only if `tx_first` still equals `armed`,
    /// preserving any newer arming.
    pub fn disarm(&mut self, armed: u64) {
        if self.tx_first == armed {
            self.tx_first = 0;
        }
    }

    pub fn reset_dead(&mut self) {
        self.tx_first = 0;
    }

    pub fn mark_dead(&mut self, t: u64) {
        self.declared_dead = t;
    }

    pub fn dead_since(&self) -> Option<u64> {
        (self.tx_first > self.last_answer).then_some(self.tx_first)
    }

    pub fn keepalive_since(&self) -> Option<u64> {
        (self.rx_first > self.last_tx).then_some(self.rx_first)
    }

    pub fn declared_dead(&self) -> bool {
        self.declared_dead > self.last_answer
    }

    pub fn last_rx(&self) -> Option<u64> {
        some(self.last_rx)
    }

    pub fn last_tx(&self) -> Option<u64> {
        some(self.last_tx)
    }

    pub fn last_peer_data(&self) -> Option<u64> {
        some(self.peer_data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_only_move_forward() {
        let mut s = Stamps::default();
        s.received(5, true, true);
        s.received(3, true, true);
        assert_eq!(s.last_rx(), Some(5));
        s.sent(6, true);
        s.received(4, false, true);
        assert_eq!(s.dead_since(), Some(6), "an older answer disarms nothing");
    }

    #[test]
    fn first_unanswered_packets() {
        let mut s = Stamps::default();
        s.sent(1, false);
        assert_eq!(s.dead_since(), None, "a keepalive arms nothing");
        s.sent(2, true);
        s.sent(3, true);
        assert_eq!(s.dead_since(), Some(2), "the first unanswered one");
        s.received(3, false, true);
        assert_eq!(s.dead_since(), None, "any packet answers");
        assert_eq!(s.keepalive_since(), None, "a keepalive asks none");
        s.received(4, true, true);
        assert_eq!(s.keepalive_since(), Some(4));
        s.sent(4, true);
        assert_eq!(s.keepalive_since(), None, "sent in the same millisecond");
        assert_eq!(s.dead_since(), None, "and not after it");
        s.sent(5, true);
        s.reset_dead();
        assert_eq!(s.dead_since(), None);
        s.mark_dead(6);
        assert!(s.declared_dead());
        s.received(7, false, true);
        assert!(!s.declared_dead());
    }

    #[test]
    fn armings_land_from_what_they_judged() {
        let mut first = 5;
        assert!(!arm(&mut first, 3, 4), "the later send armed it");
        assert_eq!(first, 5);
        let mut first = 0;
        assert!(arm(&mut first, 3, 4));
        assert_eq!(first, 4);
        let mut s = Stamps::default();
        s.sent(2, true);
        s.received(3, false, true);
        s.sent(5, true);
        s.disarm(2);
        assert_eq!(s.dead_since(), Some(5));
        s.disarm(5);
        assert_eq!(s.dead_since(), None);
    }

    #[test]
    fn only_an_acknowledgement_answers() {
        let mut s = Stamps::default();
        s.sent(2, true);
        s.received(3, true, false);
        assert_eq!(s.dead_since(), Some(2));
        assert_eq!(s.last_rx(), Some(3));
        s.received(4, false, true);
        assert_eq!(s.dead_since(), None);
    }
}
