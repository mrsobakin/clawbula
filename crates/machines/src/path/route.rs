//! Active remote selection, roaming, and path-clock synchronization.
//!
//! Every session packet carries a [`Clock`] with three fields:
//! - `moves`: the sender's 15-bit path-change counter (incremented on every
//!   non-`None` remote change, whether initiated locally or by following the
//!   peer; moving to `Remote::None` does not advance it).
//! - `follows`: whether the sender's last move was a follow of a peer move.
//! - `echo`: the `moves` value from the newest peer packet accepted.
//!
//! Because only the newest packets (by session counter) are processed, equality
//! comparisons on `Clock` suffice even across counter wraparound.
//!
//! When the newest roaming packet arrives from source `S` with clock `c` while
//! we have an active remote (if `remote == Remote::None`, any packet is
//! followed immediately):
//!
//! - If `c` equals the last accepted peer clock: ignore if from the same
//!   source; otherwise follow (the peer's source address changed, as in
//!   WireGuard).
//! - If the peer is the leader: follow unconditionally (a crossing move by the
//!   leader wins).
//! - Otherwise (we are the leader):
//!   - Ignore if `c.echo != self.clock.moves`: the packet predates our latest
//!     move and following it would oscillate between paths.
//!   - If `c.follows && self.clock.follows`: this is a reflection of our own
//!     follow behind a loose per-destination NAT (a router that maps per
//!     destination while still accepting inbound packets from any source, so
//!     each side's follow creates a new mapping). Record `(c, S)` and stay on
//!     the current remote to prevent chasing.
//!   - Otherwise: the follower made a new move after hearing ours (or followed
//!     our decision once); follow it.
//!
//! Liveness is tracked independently via packet acknowledgements
//! (`node::answers`), not via the path clock. Until the peer echoes our latest
//! move, keepalives are sent as `TestRequest` (`node::keepalive`). Local moves
//! always emit a keepalive on the new path; roaming follows emit one only when
//! outbound data is unanswered.
//!
//! The [`kernel`](super::kernel) follows packets through the verified
//! [`follow`](super::gates::follow) gate and moves the remote; these
//! functions rank paths and pick the one to climb to.

use core::time::Duration;

use super::kernel::Core;
use super::*;

vstd::prelude::verus! {

/// Maximum upward path moves by the leader per [`MOVE_WINDOW`].
/// Failover moves and roaming follows are never rate-limited.
pub const MAX_MOVES: usize = 6;

} // verus!

pub const MOVE_WINDOW: Duration = Duration::from_secs(60);

/// Ranking key of `r` (`None` for no path).
pub(super) fn key_of(r: Way, v: &Snapshot) -> Option<Key> {
    match r {
        Way::None => None,
        Way::Relay => Some(RELAY_KEY),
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

/// The best freshly proven path, if it strictly outranks the current remote
/// and (unless we have no path) the upward-move rate limit has room.
pub(super) fn climb_to(
    c: &Core<Instant>,
    now: Instant,
    v: &Snapshot,
    limits: &mut Limits,
) -> Option<Addr> {
    let (k, a) = best(c, now, v, |_| true)?;
    let a = Addr::of(a);
    let up = Some(k) > key(c, v) && c.remote() != Way::Direct(a);
    (up && (c.remote() == Way::None || limits.room(Limit::Moves, now))).then_some(a)
}
