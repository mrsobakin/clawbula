//! Active remote ranking and upward-climb selection (heuristics).
//!
//! Roaming verdicts and the 16-bit route word ([`RouteTag`]) are specified
//! and verified in [`gates`](super::gates); the [`kernel`](super::kernel)
//! executes moves and tracks liveness via acknowledgements (`node::answers`).
//!
//! Follows are never deferred, rate limited, or stalled by flap holds (holds
//! steer only our own choices: promotion, failover, and revert), so genuine
//! peer traffic reclaims the tunnel on the next packet. Instead, keepalives
//! emitted by follows or reflections share a [`REPLY_GAP`](super::REPLY_GAP)
//! pace, and unconfirmed remotes receive nothing unsolicited past
//! [`UNCONFIRMED_MAX`](super::UNCONFIRMED_MAX) bytes until they answer.

use core::time::Duration;

use super::kernel::{self, Core};
use super::*;

vstd::prelude::verus! {

/// Maximum upward path moves by the leader per [`MOVE_WINDOW`].
/// Failover moves and roaming follows are not limited by it.
pub const MAX_MOVES: usize = 6;

} // verus!

pub const MOVE_WINDOW: Duration = Duration::from_secs(60);

/// Ranking key of `r` (`None` for no path).
pub(super) fn key_of(r: Way, v: &Snapshot) -> Option<Key> {
    match r {
        Way::None => None,
        Way::Relay(_) => Some(RELAY_KEY),
        Way::Direct(a) => {
            let a = a.socket();
            Some(Key(v.class(a), is_v6(a)))
        }
    }
}

/// Ranking key of the active remote.
pub(super) fn key(c: &Core<Instant>, v: &Snapshot) -> Option<Key> {
    key_of(c.remote(), v)
}

/// The freshly proven path to climb to, if it strictly outranks the current
/// remote and (unless we have no path) the upward-move rate limit has room:
/// the best path proven at its full size (moved to now), else the best path
/// proven only small (probed at full size first: make-before-break, step
/// two) that outranks both the remote and every path proven at full size.
/// A path whose step two failed (backed off) is skipped, so the climb falls
/// through to the next one instead of being pinned below it.
pub(super) fn climb_to(
    c: &Core<Instant>,
    now: Instant,
    v: &Snapshot,
    heur: &mut Heur,
) -> Option<Addr> {
    let need = need_of(v);
    let full = |a: Addr| kernel::need_for(need, a);
    let current = key(c, v);
    let at = c.remote().at();
    let whole = best(c, now, v, heur, |a, size| size >= full(a));
    let (k, a) = match whole {
        Some((k, a)) if Some(k) > current && at != Some(a) => (k, a),
        _ => {
            let floor = current.max(whole.map(|(k, _)| k));
            best(c, now, v, heur, |a, size| {
                size < full(a) && key_of(Way::of_addr(a), v) > floor && !backed_off(c, now, a)
            })?
        }
    };
    let up = Some(k) > current && at != Some(a);
    (up && (c.remote() == Way::None || heur.limits.room(Limit::Moves, now))).then_some(a)
}
