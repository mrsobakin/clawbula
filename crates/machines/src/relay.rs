//! Pure lighthouse relay rules shared with `clawbula-core` (which supplies
//! node settings, PKI, and session lookups):
//!
//! - [`forward`]: whether a relay forwards a packet from `sender` to `dest`
//! - [`accept`]: whether the destination accepts a relayed packet
//! - [`notice`]: whether the relay sends an unreachable notice
//! - [`pick`]: which relay a node sends through
//!
//! Verus verifies exact characterizations of each function: forwards always
//! stamp the authenticated sender (`sender[0]`, never `dest`), require relay
//! mode, a valid in-network non-self/non-sender destination, a direct path, and
//! sender budget (charged iff the destination is valid and directly reachable).
//! Addresses are generic under `obeys_concrete_eq` (satisfied by `IpAddr`).

#[cfg(verus_keep_ghost)]
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;

verus! {

/// How the relay reaches a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    /// No session.
    Missing,
    /// A session without a direct remote.
    NoPath,
    Direct,
}

/// Why a relay drops a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Why {
    NotRelay,
    NotDestination,
    OverBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Forward<A> {
    /// Forward to the destination, stamped with sender address `stamp`.
    Send { stamp: A },
    Drop(Why),
    /// Drop and notify the sender; if `connect`, also start a handshake to
    /// the destination.
    Unreachable { connect: bool },
}

pub open spec fn among<A>(s: Seq<A>, x: A) -> bool {
    exists|i: int| 0 <= i < s.len() && s[i] == x
}

/// The relay forwards for `sender` to `dest` at all: it is a relay, `dest`
/// is in its networks and neither itself nor the (non-empty) sender.
pub open spec fn destination<A>(
    am_relay: bool,
    in_networks: bool,
    is_me: bool,
    sender: Seq<A>,
    dest: A,
) -> bool {
    am_relay && in_networks && !is_me && sender.len() > 0 && !among(sender, dest)
}

/// What [`forward`] decides, from the budget `b0` before to `b1` after.
#[verifier::prophetic]
pub open spec fn forwarded<A, F: FnOnce() -> bool>(
    am_relay: bool,
    in_networks: bool,
    is_me: bool,
    reach: Reach,
    sender: Seq<A>,
    dest: A,
    b0: Option<F>,
    b1: Option<F>,
    r: Forward<A>,
) -> bool {
    let valid = destination(am_relay, in_networks, is_me, sender, dest);
    let charged = valid && reach == Reach::Direct;
    &&& !am_relay ==> r == Forward::<A>::Drop(Why::NotRelay)
    &&& am_relay && !valid ==> r == Forward::<A>::Drop(Why::NotDestination)
    &&& valid && reach != Reach::Direct ==> r == (Forward::<A>::Unreachable {
        connect: reach == Reach::Missing,
    })
    // The budget is spent exactly when charged, and a charged packet is sent
    // iff the budget allowed it.
    &&& (b1 is None) == charged
    &&& !charged ==> b1 == b0
    &&& charged ==> (r == (Forward::<A>::Send { stamp: sender[0] }) && b0.unwrap().ensures(
        (),
        true,
    )) || (r == Forward::<A>::Drop(Why::OverBudget) && b0.unwrap().ensures((), false))
}

/// What [`accept`] decides: a trusted relay (one of our lighthouses, or one
/// the peer uses) stamping one of the peer's addresses.
pub open spec fn accepts<A>(own: bool, ours_for_peer: bool, stamp: A, peer_addrs: Seq<A>) -> bool {
    (own || ours_for_peer) && among(peer_addrs, stamp)
}

/// What [`pick`] decides: the first relay neither held nor unusable, and
/// `None` iff every relay was passed over.
#[verifier::prophetic]
pub open spec fn picked<A, H: Fn(A) -> Option<u64>, U: Fn(A) -> bool>(
    relays: Seq<A>,
    held_until: H,
    now: u64,
    usable: U,
    r: Option<usize>,
) -> bool {
    match r {
        Some(i) => {
            &&& i < relays.len()
            &&& exists|h: Option<u64>|
                #![trigger held_until.ensures((relays[i as int],), h)]
                held_until.ensures((relays[i as int],), h) && !held(h, now)
            &&& usable.ensures((relays[i as int],), true)
            &&& forall|j: int| 0 <= j < i ==> passed(#[trigger] relays[j], held_until, now, usable)
        },
        None => forall|j: int| 0 <= j < relays.len() ==> passed(#[trigger] relays[j], held_until, now, usable),
    }
}

fn contains<A: Copy + PartialEq>(s: &[A], x: A) -> (r: bool)
    requires
        obeys_concrete_eq::<A>(),
    ensures
        r == among(s@, x),
{
    let mut i = 0;
    while i < s.len()
        invariant
            obeys_concrete_eq::<A>(),
            i <= s.len(),
            forall|j: int| 0 <= j < i ==> s@[j] != x,
        decreases s.len() - i,
    {
        reveal(obeys_concrete_eq);
        if s[i] == x {
            return true;
        }
        i += 1;
    }
    false
}

/// Evaluates the relay forwarding rules for a packet from `sender` (the
/// authenticated addresses of its session) to `dest`, given whether we are a
/// relay, whether `dest` is in our networks and is us, and how we reach it.
///
/// `budget` charges one packet to the sender's relay budget, returning false
/// if it is exhausted; it is called (and taken from its `Option`) exactly
/// when `dest` is a valid destination reached directly.
pub fn forward<A: Copy + PartialEq, F: FnOnce() -> bool>(
    am_relay: bool,
    in_networks: bool,
    is_me: bool,
    reach: Reach,
    sender: &[A],
    dest: A,
    budget: &mut Option<F>,
) -> (r: Forward<A>)
    requires
        obeys_concrete_eq::<A>(),
        *old(budget) matches Some(f) && f.requires(()),
    ensures
        forwarded(am_relay, in_networks, is_me, reach, sender@, dest, *old(budget), *final(budget), r),
        r matches Forward::Send { stamp } ==> stamp == sender@[0] && stamp != dest && destination(
            am_relay,
            in_networks,
            is_me,
            sender@,
            dest,
        ) && reach == Reach::Direct && (*old(budget)).unwrap().ensures((), true),
        r matches Forward::Unreachable { connect } ==> destination(
            am_relay,
            in_networks,
            is_me,
            sender@,
            dest,
        ) && reach != Reach::Direct && connect == (reach == Reach::Missing),
{
    if !am_relay {
        return Forward::Drop(Why::NotRelay);
    }
    if !in_networks || is_me || sender.is_empty() || contains(sender, dest) {
        return Forward::Drop(Why::NotDestination);
    }
    match reach {
        Reach::Direct => {},
        Reach::NoPath => return Forward::Unreachable { connect: false },
        Reach::Missing => return Forward::Unreachable { connect: true },
    }
    let spend = budget.take().unwrap();
    if !spend() {
        return Forward::Drop(Why::OverBudget);
    }
    Forward::Send { stamp: sender[0] }
}

/// Evaluates the destination's acceptance of a relayed packet after inner
/// AEAD authentication: the relay must be trusted (`own`: one of our
/// lighthouses; `ours_for_peer`: one of the relays the peer uses) and its
/// stamped sender one of the peer's addresses.
pub fn accept<A: Copy + PartialEq>(own: bool, ours_for_peer: bool, stamp: A, peer_addrs: &[A]) -> (r:
    bool)
    requires
        obeys_concrete_eq::<A>(),
    ensures
        r == accepts(own, ours_for_peer, stamp, peer_addrs@),
{
    (own || ours_for_peer) && contains(peer_addrs, stamp)
}

/// Whether to send the sender an unreachable notice for decision `d`, given
/// the per-sender notice gate: exactly for an unreachable destination when
/// the gate opens.
pub fn notice<A>(d: &Forward<A>, gate: bool) -> (r: bool)
    ensures
        r == (*d is Unreachable && gate),
{
    match d {
        Forward::Unreachable { .. } => gate,
        _ => false,
    }
}

pub open spec fn held(held_until: Option<u64>, now: u64) -> bool {
    held_until matches Some(t) && now < t
}

/// Relay `r` was passed over: it was held at `now`, or found unusable.
#[verifier::prophetic]
pub open spec fn passed<A, H: Fn(A) -> Option<u64>, U: Fn(A) -> bool>(
    r: A,
    held_until: H,
    now: u64,
    usable: U,
) -> bool {
    exists|h: Option<u64>|
        #![trigger held_until.ensures((r,), h)]
        held_until.ensures((r,), h) && (held(h, now) || usable.ensures((r,), false))
}

/// Selects the first relay in `relays` that is not held back at `now`
/// (`held_until`, in nanoseconds) and is `usable`, returning its index:
/// every earlier relay was held or unusable, and `None` iff all were.
pub fn pick<A: Copy, H: Fn(A) -> Option<u64>, U: Fn(A) -> bool>(
    relays: &[A],
    held_until: H,
    now: u64,
    usable: U,
) -> (r: Option<usize>)
    requires
        forall|a: A| held_until.requires((a,)),
        forall|a: A| usable.requires((a,)),
    ensures
        picked(relays@, held_until, now, usable, r),
{
    let mut i = 0;
    while i < relays.len()
        invariant
            forall|a: A| held_until.requires((a,)),
            forall|a: A| usable.requires((a,)),
            i <= relays.len(),
            forall|j: int| 0 <= j < i ==> passed(#[trigger] relays@[j], held_until, now, usable),
        decreases relays.len() - i,
    {
        let r = relays[i];
        let h = held_until(r);
        let is_held = match h {
            Some(t) => now < t,
            None => false,
        };
        if !is_held && usable(r) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Non-vacuity: with `u32` addresses (whose `==` is equality), forwarding,
/// acceptance, and notices reach every outcome (also run by the tests).
#[cfg_attr(not(test), allow(dead_code))]
fn witness() -> (ok: bool)
    ensures
        ok,
{
    broadcast use vstd::laws_eq::group_laws_eq;

    let sender = [1u32];
    let mut yes = Some(|| -> (r: bool) ensures r { true });
    let sent = forward(true, true, false, Reach::Direct, &sender, 2u32, &mut yes);
    let mut no = Some(|| -> (r: bool) ensures !r { false });
    let spent = forward(true, true, false, Reach::Direct, &sender, 2u32, &mut no);
    let mut unused = Some(|| true);
    let back = forward(true, true, false, Reach::Direct, &sender, 1u32, &mut unused);
    let off = forward(false, true, false, Reach::Direct, &sender, 2u32, &mut unused);
    let gone = forward(true, true, false, Reach::Missing, &sender, 2u32, &mut unused);
    let lost = forward(true, true, false, Reach::NoPath, &sender, 2u32, &mut unused);
    let decisions = matches!(sent, Forward::Send { stamp: 1 })
        && matches!(spent, Forward::Drop(Why::OverBudget))
        && matches!(back, Forward::Drop(Why::NotDestination))
        && matches!(off, Forward::Drop(Why::NotRelay))
        && matches!(gone, Forward::Unreachable { connect: true })
        && matches!(lost, Forward::Unreachable { connect: false });
    let budgets = yes.is_none() && no.is_none() && unused.is_some();
    let notices = notice(&gone, true) && !notice(&gone, false) && !notice(&sent, true);
    let accepts = accept(true, false, 1u32, &sender) && accept(false, true, 1u32, &sender)
        && !accept(false, false, 1u32, &sender) && !accept(true, true, 2u32, &sender);
    decisions && budgets && notices && accepts
}

} // verus!

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Why::NotRelay => "not a relay",
            Why::NotDestination => "not a destination",
            Why::OverBudget => "over the sender's budget",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_first_free_usable_relay() {
        let held = |r: u32| (r == 1).then_some(10);
        assert_eq!(pick(&[1, 2], held, 5, |_| true), Some(1));
        assert_eq!(pick(&[1, 2], held, 10, |_| true), Some(0));
        assert_eq!(pick(&[1, 2], held, 5, |r| r == 1), None);
        assert_eq!(pick::<u32, _, _>(&[], held, 5, |_| true), None);
    }

    #[test]
    fn witness_runs() {
        assert!(witness());
    }
}
