//! A session packet's receive, written once for both sides of the node's
//! locks ([`crate::node::cells`]).
//!
//! [`plan`] decides everything from the peer's state without changing it:
//! it checks the packet's shape and runs the verified receive rules
//! ([`clawbula_machines::node::receive`]) on *copies* of what they change
//! (the session's [`RxMarks`] and the peer's timers), recording the peer
//! machine steps they ask for ([`Steps`]). A plan with no step is a
//! [`Plan::Local`], which holds no steps and is all a data step on the
//! peer's cell alone ([`crate::node::datapath`]) can commit
//! ([`Local::commit`]). A plan with steps is a [`Plan::Control`]: the cell
//! hands its packet on untouched, and only the node can commit it
//! ([`Rx::commit`] is visible to [`crate::node::outside`] alone), then runs
//! its steps. So "does this need control" is read off the run of the rules
//! that the receive keeps ([`Steps::none`], which names every step), and
//! in a local plan no step runs, so everything after the rules reads the
//! state the plan read.

use std::ops::Range;

use clawbula_machines::node::{self as rules, Probed, Receive};

use crate::firewall::{ConntrackCache, DropReason};
use crate::node::conn_state::OpenedHeader;
use crate::node::path::{Remote, Snapshot, Token};
use crate::node::relay::Via;
use crate::node::session::{PeerShared, RxMarks, Session};
use crate::node::timers::Stamps;
use crate::node::{Env, SortKey, Stats, Transmit};
use crate::packet::ParsedPacket;
use crate::time::Now;
use crate::wire::{self, HEADER_LEN, Inner, RouteTag};

/// Why an authenticated session packet is dropped.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Refused {
    /// A direct packet of a peer isolated to the lighthouses.
    Isolated,
    /// A relayed packet not through one of our relays or the peer's path.
    Relay,
    /// A reserved inner type (logged).
    Reserved(#[allow(dead_code)] u8),
    /// A relay packet inside a relay packet.
    Nested,
    /// A packet to relay from a peer whose relay budget is spent: dropped
    /// whatever its destination ([`clawbula_machines::relay::forward`]
    /// drops every packet it would charge to a spent budget, and every
    /// other one too), so it never takes the control lock.
    RelayBudget,
    /// A framed message longer than its packet.
    Frame,
}

/// What a receive's commit keeps and its delivery reads: the same for a
/// plan of either kind ([`Plan`]).
pub(crate) struct Kept {
    pub h: OpenedHeader,
    pub wire_len: usize,
    pub refused: Option<Refused>,
    pub kind: Inner,
    pub from: Remote,
    pub snap: Snapshot,
    /// The plaintext.
    pub plain: Range<usize>,
    /// The rules' run on copies of what they change.
    marks: RxMarks,
    stamps: Stamps,
}

/// What a plan asks of the node beyond its commit: everything a step on the
/// peer's cell cannot do.
#[derive(Default)]
pub(crate) struct Steps {
    /// Neither a data packet nor, on a relay, one to relay: the node acts
    /// on its kind (and on the framed body, [`Rx::body`]).
    pub control_kind: bool,
    /// Arrived through a relay.
    pub relayed: bool,
    /// A probe reply's token, for the path machine.
    pub token: Option<Token>,
    /// What the rules asked of the peer's machines.
    pub path_rx: Option<(Remote, RouteTag, bool)>,
    pub first_rx: bool,
    /// A promotion check due on inbound data ([`crate::node::path::SharedPath`]).
    pub promote: bool,
    /// A poll on a main-lane packet to answer.
    pub poll: bool,
    /// A dropped packet would be rejected back to its sender along a path
    /// only the node sends on (a relay, or none).
    pub reject: bool,
}

impl Steps {
    /// Whether nothing is asked of the node. Every field is bound by name,
    /// so a step left out of the decision does not compile (an unused
    /// binding, denied), and neither does a new step until it is decided.
    pub fn none(&self) -> bool {
        let Steps {
            control_kind,
            relayed,
            token,
            path_rx,
            first_rx,
            promote,
            poll,
            reject,
        } = self;
        !(*control_kind
            || *relayed
            || token.is_some()
            || path_rx.is_some()
            || *first_rx
            || *promote
            || *poll
            || *reject)
    }

    /// Whether the peer's machines take a step.
    pub fn machines(&self) -> bool {
        self.path_rx.is_some() || self.first_rx || self.token.is_some()
    }
}

/// A session packet's receive, planned on its peer's state ([`plan`]).
pub(crate) enum Plan {
    /// Nothing for the node: a step on the peer's cell commits it
    /// ([`Local::commit`]).
    Local(Local),
    /// Steps for the node: only the node commits it ([`Rx::commit`]), then
    /// runs them.
    Control(Rx),
}

/// A plan with nothing for the node: refused (dropped and counted), or a
/// direct data packet the rules take without the machines, with no check,
/// answer or reject due. It holds no step, so none can be lost.
pub(crate) struct Local(Kept);

/// A plan for the node: what it keeps, and its steps.
pub(crate) struct Rx {
    pub kept: Kept,
    pub steps: Steps,
    /// The framed body (or the plaintext).
    pub body: Range<usize>,
}

impl Plan {
    /// The plan as the node runs it (a local plan, with no steps).
    pub fn into_rx(self) -> Rx {
        match self {
            Plan::Local(Local(kept)) => Rx {
                body: kept.plain.clone(),
                kept,
                steps: Steps::default(),
            },
            Plan::Control(rx) => rx,
        }
    }
}

impl Local {
    pub fn kept(&self) -> &Kept {
        &self.0
    }

    /// [`commit`] on the peer's cell.
    pub fn commit(
        &self,
        hi: &mut Session,
        sh: &mut PeerShared,
        via: Via,
        now: Now,
        s: &mut Stats,
    ) -> bool {
        commit(hi, sh, &self.0, via, now, s)
    }
}

impl Rx {
    /// [`commit`] by the node, which then runs the steps (only the node can
    /// call it: the cell cannot commit a plan with steps).
    pub(super) fn commit(
        &self,
        hi: &mut Session,
        sh: &mut PeerShared,
        via: Via,
        now: Now,
        s: &mut Stats,
    ) -> bool {
        commit(hi, sh, &self.kept, via, now, s)
    }
}

/// Plans the receive of an authenticated session packet (`h`, plaintext at
/// `HEADER_LEN` of `buf`) on session `hi` of the peer with shared state
/// `sh`, arriving by `via` (`relays`: it may carry a relay hop). `probe`
/// looks up a probe reply's probe (the node's path machine; a data step
/// passes none and hands such packets on). Changes nothing. Not `full`
/// (a cell's call), a plan known to be the node's comes back before the
/// rules run.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan(
    env: &Env,
    hi: &Session,
    sh: &PeerShared,
    via: Via,
    relays: bool,
    now: Now,
    buf: &[u8],
    h: OpenedHeader,
    probe: impl FnOnce(&Token) -> Option<Probed>,
    full: bool,
) -> Plan {
    let from = env.via_remote(via);
    let snap = sh.path.load();
    let plain = HEADER_LEN..HEADER_LEN + h.plain_len;
    let mut kept = Kept {
        h,
        wire_len: buf.len(),
        refused: None,
        kind: Inner::Ip,
        from,
        snap,
        plain: plain.clone(),
        marks: hi.rx,
        stamps: sh.timers.stamps(),
    };
    let mut body = plain.clone();
    // Relayed packets must come from a trusted relay naming this peer: one
    // of ours, or the relay the peer's path already uses.
    let path = |_: &crate::node::relay::Relayed| from == snap.remote() || from == snap.gates.heard;
    let kind = Inner::from_byte(buf[HEADER_LEN]);
    kept.refused = if !clawbula_machines::isolation::takes(hi.level, via.is_relayed()) {
        Some(Refused::Isolated)
    } else if !via.accepts(&hi.vpn_addrs, path) {
        Some(Refused::Relay)
    } else {
        match kind {
            None => Some(Refused::Reserved(buf[HEADER_LEN])),
            Some(Inner::RelayForward) if !relays => Some(Refused::Nested),
            Some(Inner::RelayForward)
                if env.settings.am_lighthouse && hi.relay_exhausted(now.mono, env.relay_pps()) =>
            {
                Some(Refused::RelayBudget)
            }
            Some(k) if k.is_framed() => match wire::frame_body(&buf[plain.clone()]) {
                Some(b) => {
                    let start = HEADER_LEN + wire::FRAME_LEN;
                    body = start..start + b.len();
                    None
                }
                None => Some(Refused::Frame),
            },
            Some(_) => None,
        }
    };
    if kept.refused.is_some() {
        // Dropped by the commit, after the replay window: nothing else.
        return Plan::Local(Local(kept));
    }
    kept.kind = kind.expect("not refused");
    let mut steps = Steps {
        control_kind: !(kept.kind == Inner::Ip
            || (kept.kind == Inner::RelayForward && env.settings.am_lighthouse)),
        relayed: via.is_relayed(),
        ..Steps::default()
    };
    if kept.kind == Inner::PathProbeReply {
        steps.token = crate::node::path::parse_probe(&buf[body.clone()]);
    }
    if !full && !steps.none() {
        // Steps only accumulate: this plan is the node's whatever the rules
        // say, and a cell hands its packet on untouched (the node plans it
        // in full).
        return Plan::Control(Rx { kept, steps, body });
    }
    let mut trial = Trial {
        marks: &mut kept.marks,
        stamps: &mut kept.stamps,
        stamp: sh.timers.stamp(now.mono),
        hi,
        snap: &kept.snap,
        now,
        counter: h.counter,
        ack: h.ack,
        probed: steps.token.as_ref().and_then(probe),
        path_rx: None,
        first_rx: false,
    };
    rules::receive(&mut trial, kept.kind.rule_kind(), from, h.tag);
    (steps.path_rx, steps.first_rx) = (trial.path_rx, trial.first_rx);
    // A main-lane packet with the `P` bit asks for an answer (data and
    // relay packets alike: the node answers either, [`rules::then`]).
    steps.poll = h.tag.poll && sh.timers.poll_due(now.mono);
    if kept.kind == Inner::Ip {
        // Promotion checks run on inbound data too, so receive-only flows
        // promote; a packet the firewall drops may be rejected.
        steps.promote = sh.path.is_check_due(&kept.snap, now.mono);
        // A reject to a confirmed direct remote is planned on the cell
        // ([`Env::reply`]); one by relay or with no path is the node's.
        steps.reject = env.firewall.inbound_send_reject()
            && kept.snap.gates.confirmed
            && !matches!(kept.snap.remote(), Remote::Direct(_));
    }
    if steps.none() {
        Plan::Local(Local(kept))
    } else {
        Plan::Control(Rx { kept, steps, body })
    }
}

/// The receive's part on the peer's own state, for both sides: the replay
/// window, then the plan's refusal (counted) or its rules' changes kept.
/// Returns whether the packet counts (and the plan goes on).
fn commit(
    hi: &mut Session,
    sh: &mut PeerShared,
    rx: &Kept,
    via: Via,
    now: Now,
    stats: &mut Stats,
) -> bool {
    if hi.cs.accept(rx.h.counter).is_none() {
        crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping packets that fail to authenticate", peer = %hi.peer(), from = %via, counter = rx.h.counter);
        stats.rx_auth_failed += 1;
        return false;
    }
    sh.traffic.on_rx(rx.wire_len);
    if let Some(r) = rx.refused {
        match r {
            Refused::Relay | Refused::RelayBudget => stats.relay_drops += 1,
            _ => stats.rx_invalid += 1,
        }
        crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping an authenticated packet", peer = %hi.peer(), from = %via, why = ?r);
        return false;
    }
    #[cfg(test)]
    {
        let key = hi.vpn_addrs[0];
        if let Some(r) = via.relay {
            let ours = r.own || rx.from == rx.snap.remote() || rx.from == rx.snap.gates.heard;
            crate::wiretap::relay(crate::wiretap::RelayObs::Accepted {
                stamp: r.stamp,
                ours,
                origin: key,
            });
        }
        if !rx.kind.is_path_probe() {
            let from = rx.from;
            crate::wiretap::path(key, crate::wiretap::PathObs::Authenticated { from });
        }
    }
    hi.rx = rx.marks;
    sh.timers.set_stamps(rx.stamps);
    true
}

/// Whether the peer wants a rekey for session `hi` after a receive (an
/// initiator's session past its receive age, at most once per
/// `rekey_retry`).
pub(crate) fn rekey_wanted(env: &Env, hi: &Session, sh: &mut PeerShared, now: Now) -> bool {
    hi.rx_rekey_due(now.mono)
        && hi.cs.initiator
        && sh.take_rekey_try(now.mono, env.settings.rekey_retry)
}

/// A data packet's plaintext, its trailing data padding trimmed by the IP
/// header's payload length.
pub(crate) fn plaintext<'b>(rx: &Kept, buf: &'b [u8]) -> &'b [u8] {
    let plain = &buf[rx.plain.clone()];
    match crate::packet::ip_len(plain) {
        Some(n) => &plain[..n],
        None => plain,
    }
}

/// Delivers a data packet's plaintext to the TUN if the inbound firewall
/// takes it (`Err`: dropped, counted; the caller may reject it).
#[allow(clippy::too_many_arguments)]
pub(crate) fn deliver(
    env: &Env,
    hi: &Session,
    cache: Option<&mut ConntrackCache>,
    stats: &mut Stats,
    rx: &Kept,
    buf: &[u8],
    now: Now,
    out: &mut dyn Transmit,
) -> Result<(), DropReason> {
    let plain = plaintext(rx, buf);
    let fw = match ParsedPacket::parse(plain, true) {
        Ok(p) => p,
        Err(e) => {
            stats.rx_invalid += 1;
            tracing::trace!(peer = %hi.peer(), error = %e, "dropping an invalid inbound packet");
            return Ok(());
        }
    };
    let peer = hi.cs.peer_info(&hi.vpn_addrs);
    if let Err(reason) = env.firewall.check(now.mono, &fw, true, &peer, cache) {
        stats.fw_drops_in += 1;
        crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "firewall dropped inbound packets", peer = %hi.peer(), packet = %fw, %reason);
        return Err(reason);
    }
    let key = SortKey {
        epoch: hi.cs.keys().epoch(),
        counter: rx.h.counter,
    };
    out.write_tun_ordered(plain, key);
    Ok(())
}

/// The receive rules' view of a session packet: they read and change the
/// plan's copies; the steps they ask for are recorded for the node.
struct Trial<'a> {
    marks: &'a mut RxMarks,
    stamps: &'a mut Stamps,
    stamp: u64,
    hi: &'a Session,
    snap: &'a Snapshot,
    now: Now,
    counter: u64,
    ack: u64,
    probed: Option<Probed>,
    path_rx: Option<(Remote, RouteTag, bool)>,
    first_rx: bool,
}

impl Receive for Trial<'_> {
    type Addr = Remote;

    fn peer_data(&mut self) {
        self.stamps.peer_data(self.stamp);
    }

    fn roam_newest(&mut self) -> bool {
        self.marks.roam_newest(self.counter)
    }

    fn rx_needed(&mut self, from: Remote, roams: bool, tag: RouteTag, first_ack: bool) -> bool {
        let hi = self.hi;
        self.snap
            .rx_needed(from, hi.local_index, hi.seq, roams, tag, first_ack)
    }

    fn path_rx(&mut self, from: Remote, tag: RouteTag, first_ack: bool) {
        self.path_rx = Some((from, tag, first_ack));
    }

    /// An acknowledgement counts only from a peer not behind our epoch. A
    /// peer behind it has not taken our last decision, so its ack may cover
    /// only packets sent along the path we left. A peer follows a move on
    /// the first packet that brings it, so it is behind only until one
    /// lands, or for as long as its policy refuses our new source (it then
    /// stays put, epoch and all); its data still clears quiet grace
    /// (`peer_data`) meanwhile.
    fn acked(&mut self, tag: RouteTag) -> bool {
        let ours = self.snap.tag().epoch;
        !crate::node::path::serial_gt(ours, tag.epoch)
            && self.hi.acked(self.stamps.armed_at(), self.ack)
    }

    fn first_ack(&mut self) -> bool {
        self.hi.first_ack(self.snap.generation(), self.ack)
    }

    fn probed(&mut self) -> Option<Probed> {
        self.probed.take()
    }

    fn received(&mut self, data: bool, answer: bool) {
        self.marks.note_rx(self.now.mono);
        self.stamps.received(self.stamp, data, answer);
    }

    fn take_first_rx(&mut self) -> bool {
        self.marks.take_first_rx()
    }

    fn first_rx(&mut self) {
        self.first_rx = true;
    }
}
