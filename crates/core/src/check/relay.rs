//! Relay invariant checker for two endpoints (sides 0 and 1) and a relay.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use crate::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Violation {
    /// An endpoint accepted a relayed packet from an untrusted relay or with a
    /// sender stamp that did not match the inner packet's origin.
    Authenticity { side: usize, stamp: IpAddr },
    /// The relay stamped an address other than the hop peer, forwarded without
    /// a path to `dest`, or made a tunnel of its own (a relay keeps no state
    /// and dials nobody for others).
    ForeignEffect { what: &'static str, addr: IpAddr },
    /// Forwarded more than `2 * budget` packets for a sender in 1s (allowing
    /// boundary overlap of two windows).
    Traffic { sender: IpAddr },
    /// A relayed packet was not delivered in a quiescent state even though
    /// both hops were working.
    Delivery { packet: u32 },
}

impl Violation {
    pub fn property(&self) -> &'static str {
        match self {
            Violation::Authenticity { .. } => "authenticity",
            Violation::ForeignEffect { .. } => "no foreign effects",
            Violation::Traffic { .. } => "bounded traffic",
            Violation::Delivery { .. } => "delivery",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Sender {
    forwards: VecDeque<Instant>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RelayCheck {
    senders: BTreeMap<IpAddr, Sender>,
    expected: BTreeSet<u32>,
    delivered: BTreeSet<u32>,
    pub violation: Option<Violation>,
}

impl RelayCheck {
    fn violate(&mut self, v: Violation) {
        self.violation.get_or_insert(v);
    }

    fn sender(&mut self, a: IpAddr) -> &mut Sender {
        self.senders.entry(a).or_default()
    }

    /// `budget` is the maximum forwards allowed per sender per 1-second window.
    pub fn forwarded(
        &mut self,
        now: Instant,
        sender: IpAddr,
        stamp: IpAddr,
        dest: IpAddr,
        reached: bool,
        budget: u32,
    ) {
        if stamp != sender {
            self.violate(Violation::ForeignEffect {
                what: "stamp",
                addr: stamp,
            });
        }
        if !reached {
            self.violate(Violation::ForeignEffect {
                what: "forward without a path",
                addr: dest,
            });
        }
        let s = self.sender(sender);
        expire(&mut s.forwards, now);
        s.forwards.push_back(now);
        let n = s.forwards.len() as u32;
        if n > 2 * budget {
            self.violate(Violation::Traffic { sender });
        }
    }

    /// The relay started a handshake with `dest`: only to one of its own
    /// relays (`own`), never for a packet it could not forward.
    pub fn dialed(&mut self, dest: IpAddr, own: bool) {
        if !own {
            self.violate(Violation::ForeignEffect {
                what: "handshake",
                addr: dest,
            });
        }
    }

    /// Prunes expired facts so equivalent histories hash equally in model checking.
    pub fn tick(&mut self, now: Instant) {
        for s in self.senders.values_mut() {
            expire(&mut s.forwards, now);
        }
        self.senders.retain(|_, s| !s.forwards.is_empty());
    }

    /// Verifies that a relayed packet arrived via a trusted relay (`ours`) and
    /// its relay `stamp` matches the inner packet's `origin`.
    pub fn accepted(&mut self, x: usize, ours: bool, stamp: IpAddr, origin: IpAddr) {
        if !ours || stamp != origin {
            self.violate(Violation::Authenticity { side: x, stamp });
        }
    }

    /// Records a sent packet; when `judged` is true (both hops healthy, no
    /// disturbance), delivery is required.
    pub fn sent(&mut self, id: u32, judged: bool) {
        if judged {
            self.expected.insert(id);
        }
    }

    pub fn delivered(&mut self, id: u32) {
        self.delivered.insert(id);
    }

    pub fn delivery(&mut self) {
        if let Some(&packet) = self.expected.iter().find(|p| !self.delivered.contains(p)) {
            self.violate(Violation::Delivery { packet });
        }
    }
}

/// Drops the forwards older than a second.
fn expire(forwards: &mut std::collections::VecDeque<Instant>, now: Instant) {
    while forwards
        .front()
        .is_some_and(|t| *t + Duration::from_secs(1) <= now)
    {
        forwards.pop_front();
    }
}
