//! Pure, stateless lighthouse relay rules shared with `clawbula-core` (which
//! supplies node settings, PKI, and session lookups):
//!
//! - [`forward`]: whether a relay forwards a packet from `sender` to `dest`
//! - [`accept`]: whether the destination accepts a relayed packet
//!
//! A relay keeps no per-pair state and sends nothing back: it forwards or
//! drops. Which relay a node sends through is a path choice (every relay is
//! a path of its own, `crate::path`), not a relay rule.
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
    /// No session, or a session without a direct remote.
    Missing,
    Direct,
}

/// Why a relay drops a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Why {
    NotRelay,
    NotDestination,
    /// The destination is valid but the relay has no direct path to it.
    Unreachable,
    OverBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Forward<A> {
    /// Forward to the destination, stamped with sender address `stamp`.
    Send { stamp: A },
    Drop(Why),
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
    &&& valid && reach != Reach::Direct ==> r == Forward::<A>::Drop(Why::Unreachable)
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
        r == Forward::<A>::Drop(Why::Unreachable) ==> destination(
            am_relay,
            in_networks,
            is_me,
            sender@,
            dest,
        ) && reach != Reach::Direct,
{
    if !am_relay {
        return Forward::Drop(Why::NotRelay);
    }
    if !in_networks || is_me || sender.is_empty() || contains(sender, dest) {
        return Forward::Drop(Why::NotDestination);
    }
    if let Reach::Missing = reach {
        return Forward::Drop(Why::Unreachable);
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

/// Non-vacuity: with `u32` addresses (whose `==` is equality), forwarding
/// and acceptance reach every outcome (also run by the tests).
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
    let decisions = matches!(sent, Forward::Send { stamp: 1 })
        && matches!(spent, Forward::Drop(Why::OverBudget))
        && matches!(back, Forward::Drop(Why::NotDestination))
        && matches!(off, Forward::Drop(Why::NotRelay))
        && matches!(gone, Forward::Drop(Why::Unreachable));
    let budgets = yes.is_none() && no.is_none() && unused.is_some();
    let accepts = accept(true, false, 1u32, &sender) && accept(false, true, 1u32, &sender)
        && !accept(false, false, 1u32, &sender) && !accept(true, true, 2u32, &sender);
    decisions && budgets && accepts
}

} // verus!

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Why::NotRelay => "not a relay",
            Why::NotDestination => "not a destination",
            Why::Unreachable => "no direct session with the destination",
            Why::OverBudget => "over the sender's budget",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_runs() {
        assert!(witness());
    }
}
