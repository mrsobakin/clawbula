//! Session lifecycle invariant checker. `S` identifies a session as agreed by
//! both endpoints (model ID, or the indexes and a handshake fingerprint).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::hash::Hash;
use std::time::Duration;

use super::path::SIDES;
use crate::time::Instant;

/// Maximum handshakes a side may complete after the last disturbance (one to
/// re-establish the tunnel, plus one for a simultaneous-open crossing).
/// Failed attempts do not count, and path changes trigger no handshakes.
pub const CALM_HANDSHAKES: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Violation<S> {
    /// Data arrived at `side` for a session that had already been deleted
    /// (other than by slot eviction).
    SafeDeletion { side: usize, s: S },
    /// Side completed more redundant handshakes than allowed since the last
    /// disturbance.
    Storm { side: usize, handshakes: u32 },
    /// In a quiescent state, the two sides disagree on their primary session
    /// or one side is missing the other's primary session.
    Agreement { primaries: [Option<S>; 2] },
    /// In a quiescent state, a sent application packet was never delivered.
    Delivery { side: usize, packet: u32 },
}

impl<S> Violation<S> {
    pub fn property(&self) -> &'static str {
        match self {
            Violation::SafeDeletion { .. } => "safe deletion",
            Violation::Storm { .. } => "no storm",
            Violation::Agreement { .. } => "agreement",
            Violation::Delivery { .. } => "delivery",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Facts<S: Ord> {
    have: BTreeMap<S, Instant>,
    primary: Option<S>,
    handshakes: u32,
    sent: BTreeSet<u32>,
    last: Option<u32>,
}

impl<S: Ord> Default for Facts<S> {
    fn default() -> Self {
        Facts {
            have: BTreeMap::new(),
            primary: None,
            handshakes: 0,
            sent: BTreeSet::new(),
            last: None,
        }
    }
}

/// Session invariant checker for a single tunnel between sides 0 and 1.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionCheck<S: Ord> {
    sides: [Facts<S>; 2],
    /// Sessions evicted from the 3-slot session table (`node::tunnel::Why::Evicted`).
    evicted: [BTreeSet<S>; 2],
    delivered: BTreeSet<u32>,
    /// Data packets dropped because their session was evicted from the 3-slot table.
    pub evicted_losses: u32,
    pub violation: Option<Violation<S>>,
}

impl<S: Ord> Default for SessionCheck<S> {
    fn default() -> Self {
        SessionCheck {
            sides: [Facts::default(), Facts::default()],
            evicted: [BTreeSet::new(), BTreeSet::new()],
            delivered: BTreeSet::new(),
            evicted_losses: 0,
            violation: None,
        }
    }
}

impl<S: Ord + Clone + Debug + Hash> SessionCheck<S> {
    fn violate(&mut self, v: Violation<S>) {
        self.violation.get_or_insert(v);
    }

    pub fn installed(&mut self, x: usize, s: S, expires: Instant) {
        self.sides[x].have.insert(s, expires);
    }

    /// `evicted` is true for slot evictions, which are the only deletions
    /// permitted to drop in-flight packets.
    pub fn removed(&mut self, x: usize, s: &S, evicted: bool) {
        self.sides[x].have.remove(s);
        if evicted {
            self.evicted[x].insert(s.clone());
        }
    }

    pub fn primary(&mut self, x: usize, s: Option<S>) {
        self.sides[x].primary = s;
    }

    pub fn restarted(&mut self, x: usize) {
        let f = &mut self.sides[x];
        f.have.clear();
        f.primary = None;
    }

    /// Resets per-side handshake counts after a loss, restart, or scheduled rekey.
    pub fn disturbed(&mut self) {
        for f in &mut self.sides {
            f.handshakes = 0;
        }
    }

    /// Records a handshake completed by `x`, checking against `allowed` if set.
    pub fn handshake(&mut self, x: usize, allowed: Option<u32>) {
        let f = &mut self.sides[x];
        f.handshakes += 1;
        let n = f.handshakes;
        if allowed.is_some_and(|a| n > a) {
            self.violate(Violation::Storm {
                side: x,
                handshakes: n,
            });
        }
    }

    /// Checks whether the receiving side still holds session `s`. Set `judge`
    /// when no packets were lost and neither side restarted.
    pub fn data_arrived(&mut self, now: Instant, x: usize, s: &S, judge: bool) {
        let y = 1 - x;
        let alive = self.sides[y].have.get(s).is_some_and(|e| now < *e);
        if !alive && self.evicted[y].contains(s) {
            self.evicted_losses += 1;
        } else if judge && !alive {
            self.violate(Violation::SafeDeletion {
                side: y,
                s: s.clone(),
            });
        }
    }

    pub fn app_sent(&mut self, x: usize, p: u32) {
        let f = &mut self.sides[x];
        f.sent.insert(p);
        f.last = Some(p);
    }

    pub fn app_delivered(&mut self, p: u32) {
        self.delivered.insert(p);
    }

    /// Quiescent check: both sides agree on the primary session and both hold
    /// it, allowing up to `skew` near idle expiration.
    pub fn agreement(&mut self, now: Instant, skew: Duration) {
        let [a, b] = &self.sides;
        let fading = |f: &Facts<S>| {
            f.primary
                .as_ref()
                .and_then(|p| f.have.get(p))
                .is_some_and(|e| now + skew >= *e)
        };
        let has = |f: &Facts<S>, p: &Option<S>| p.as_ref().is_none_or(|p| f.have.contains_key(p));
        let same = a.primary == b.primary && has(b, &a.primary) && has(a, &b.primary);
        if !(same || (a.primary.is_none() && fading(b)) || (b.primary.is_none() && fading(a))) {
            let primaries = [a.primary.clone(), b.primary.clone()];
            self.violate(Violation::Agreement { primaries });
        }
    }

    /// Quiescent check: every sent packet was delivered; when `broken` is true
    /// (after a restart or cut), only each side's latest packet must arrive.
    pub fn delivery(&mut self, broken: bool) {
        for x in SIDES {
            let f = &self.sides[x];
            let missing = if broken {
                f.last.filter(|p| !self.delivered.contains(p))
            } else {
                f.sent.iter().find(|p| !self.delivered.contains(p)).copied()
            };
            if let Some(packet) = missing {
                self.violate(Violation::Delivery { side: x, packet });
                return;
            }
        }
    }
}
