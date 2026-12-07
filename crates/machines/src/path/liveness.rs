//! Remote liveness detection and failover: the heuristics.
//!
//! Unanswered outbound data (`node::answers`) makes the remote (direct or a
//! relay) suspect. A challenge probes the remote at full size while our
//! packets ask the peer to answer (the route word's `P` bit); if the peer is
//! heard elsewhere meanwhile, the tunnel goes back there (`revert_due`); if
//! the challenge goes unanswered past its deadline, the remote is declared
//! dead and the tunnel fails over to the best path proven at full size during
//! the challenge, or `Remote::None` (triggering a rehandshake). The
//! [`kernel`](super::kernel) runs the challenge; these functions time it.

use core::time::Duration;

use super::kernel::{Challenge, Core, Suspicion};
use super::*;
use crate::tunnel::{DEAD_PEER_TIMEOUT, KEEPALIVE_EARLIEST, KEEPALIVE_LATEST};

/// Suspicion window for a quiet peer (answered a challenge with no
/// application data since, so it may reply only via passive keepalives).
/// Replaces the 3-RTT window.
pub const QUIET_SUSPECT: Duration = Duration::from_millis(12_500);

/// Clamp range for the 3-RTT unanswered-data suspicion threshold.
pub const SUSPECT: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(3));

/// Clamp range for the 10-RTT challenge death deadline.
pub const DEATH: (Duration, Duration) = (Duration::from_secs(3), Duration::from_secs(7));

// Timer ordering: 3-RTT suspicion and probe retries finish before the earliest
// passive keepalive; quiet-peer grace outlasts the latest keepalive so healthy
// one-way flows are not re-challenged; every suspicion + death beats dead-peer.
const _: () = assert!(SUSPECT.1.as_millis() < KEEPALIVE_EARLIEST.as_millis());
const _: () = assert!(PROBE_TRIES as u128 * SPACING.1.as_millis() < KEEPALIVE_EARLIEST.as_millis());
const _: () = assert!(KEEPALIVE_LATEST.as_millis() < QUIET_SUSPECT.as_millis());
const _: () = assert!(SUSPECT.1.as_millis() + DEATH.1.as_millis() < DEAD_PEER_TIMEOUT.as_millis());
const _: () =
    assert!(QUIET_SUSPECT.as_millis() + DEATH.1.as_millis() < DEAD_PEER_TIMEOUT.as_millis());
// The quiet window is a grace: never shorter than the 3-RTT one it replaces.
const _: () = assert!(SUSPECT.1.as_millis() <= QUIET_SUSPECT.as_millis());

/// Returns true if the remote answered a challenge and no peer data has
/// arrived since that challenge started (quiet-peer grace applies).
pub(super) fn quiet(c: &Core<Instant>, v: &Snapshot) -> bool {
    c.answered()
        .is_some_and(|a| v.last_peer_data.is_none_or(|d| d < a))
}

/// Whether unanswered data makes the remote suspect at `now`: after three
/// RTTs (clamped to [`SUSPECT`]), or [`QUIET_SUSPECT`] for a quiet peer.
pub(super) fn suspicion(
    c: &Core<Instant>,
    now: Instant,
    v: &Snapshot,
    rtt: Duration,
) -> Suspicion<Instant> {
    let window = if quiet(c, v) {
        QUIET_SUSPECT
    } else {
        clamp(rtt * 3, SUSPECT)
    };
    match v.dead_since {
        None => Suspicion::Idle,
        Some(since) if now >= since + window => Suspicion::Due,
        Some(since) => Suspicion::At(since + window),
    }
}

/// `(deadline, first retry)` of a challenge starting at `now`: ten RTTs
/// (clamped to [`DEATH`]), retried at thirds.
pub(super) fn challenge_start(now: Instant, rtt: Duration) -> (Instant, Instant) {
    let d = clamp(rtt * 10, DEATH);
    (now + d, now + d / 3)
}

/// The retry after the one sent at `now` of challenge `ch`.
pub(super) fn challenge_next(now: Instant, ch: &Challenge<Instant>) -> Instant {
    // Clamp to `DEATH.0` so `d / 3` is always positive even under abstract clocks.
    let d = ch
        .deadline
        .saturating_duration_since(ch.started)
        .max(DEATH.0);
    now + d / 3
}

/// Whether to go back to where the peer was heard at `live` while the
/// remote ignores challenge `ch`: once the challenge is three RTTs old
/// (clamped to [`SUSPECT`]), if the peer was heard at least half of that
/// after the challenge began (it is audibly alive, just not on the remote).
pub(super) fn revert_due(
    now: Instant,
    ch: &Challenge<Instant>,
    live: Instant,
    rtt: Duration,
) -> bool {
    let sus = clamp(rtt * 3, SUSPECT);
    now >= ch.started + sus && live >= ch.started + sus / 2
}
