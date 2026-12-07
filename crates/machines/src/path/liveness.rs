//! Direct remote liveness detection and failover: the heuristics.
//!
//! Unanswered outbound data (`node::answers`) makes the direct remote suspect.
//! A challenge probes the remote; if it goes unanswered past its deadline, the
//! remote is declared dead and the tunnel fails over to the best path proven
//! during the challenge, a relay, or `Remote::None` (triggering a rehandshake).
//! The [`kernel`](super::kernel) runs the challenge; these functions time it.

use core::time::Duration;

use super::kernel::{Challenge, Core, Suspicion};
use super::*;
use crate::time::jitter_range;
use crate::tunnel::{DEAD_PEER_TIMEOUT, KEEPALIVE_EARLIEST, KEEPALIVE_JITTER, KEEPALIVE_TIMEOUT};

/// Extra suspicion grace for a quiet peer (one that answered a challenge but
/// sent no application data since, so it only replies via passive keepalive).
/// Sized to the maximum jittered keepalive delay.
pub const QUIET: Duration = jitter_range(KEEPALIVE_TIMEOUT, KEEPALIVE_JITTER).1;

/// Clamp range for the 3-RTT unanswered-data suspicion threshold.
pub const SUSPECT: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(3));

/// Clamp range for the 10-RTT challenge death deadline.
pub const DEATH: (Duration, Duration) = (Duration::from_secs(3), Duration::from_secs(8));

// Timer ordering invariant: suspicion and candidate probe retries complete
// before the earliest passive keepalive, and suspicion + death complete before
// the dead-peer timeout.
const _: () = assert!(SUSPECT.1.as_millis() < KEEPALIVE_EARLIEST.as_millis());
const _: () = assert!(PROBE_TRIES as u128 * SPACING.1.as_millis() < KEEPALIVE_EARLIEST.as_millis());
const _: () = assert!(SUSPECT.1.as_millis() + DEATH.1.as_millis() < DEAD_PEER_TIMEOUT.as_millis());
const _: () = assert!(DEATH.1.as_millis() < QUIET.as_millis());

/// Returns true if the remote answered a challenge and no peer data has
/// arrived since that challenge started (quiet-peer grace applies).
pub(super) fn quiet(c: &Core<Instant>, v: &Snapshot) -> bool {
    c.answered()
        .is_some_and(|a| v.last_peer_data.is_none_or(|d| d < a))
}

/// Whether unanswered data makes the direct remote suspect at `now`: after
/// three RTTs (clamped to [`SUSPECT`]), plus [`QUIET`] for a quiet peer.
pub(super) fn suspicion(
    c: &Core<Instant>,
    now: Instant,
    v: &Snapshot,
    rtt: Duration,
) -> Suspicion<Instant> {
    let quiet = if quiet(c, v) { QUIET } else { Duration::ZERO };
    let window = clamp(rtt * 3, SUSPECT) + quiet;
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
