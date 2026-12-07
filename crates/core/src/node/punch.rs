//! NAT hole-punch requests sent over an existing session (direct and relayed).
//!
//! Because idle tunnels do not send keepalives to pin NAT mappings open, a peer
//! asks the remote side to probe its candidates whenever NAT holes may have
//! expired:
//! - [`PunchReason::NetworkChange`]: local underlay addresses changed.
//! - [`PunchReason::IdleResume`]: traffic resumes after [`IDLE_PUNCH_AFTER`].
//! - [`PunchReason::Promotion`]: a probe round includes public candidates.
//! - [`PunchReason::Recovery`]: the current remote stopped answering.
//!
//! Triggering is controlled by the path machine and disabled on hubs and
//! toward lighthouses.

use std::net::IpAddr;

use clawbula_machines::node::{self, Route};

use super::path::Remote;
pub use super::path::{IDLE_PUNCH_AFTER, PunchReason};
use super::send::Msg;
use super::{Control, Node, Transmit};
use crate::time::Now;
use crate::wire::Inner;

impl Node {
    /// Queues a punch request to `vpn` for the next timer pass (called from data path).
    pub(crate) fn queue_punch(&self, now: Now, vpn: IpAddr, reason: PunchReason) {
        let mut q = self.punch_queue.lock();
        if !q.iter().any(|(v, _)| *v == vpn) {
            q.push((vpn, reason));
        }
        drop(q);
        self.wake_at(now.mono);
    }

    /// Sends a punch request containing our local candidates to `vpn` over the
    /// routes selected by [`node::punch`].
    pub(crate) fn request_punch(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        reason: PunchReason,
        out: &mut dyn Transmit,
    ) {
        let Some(hi) = self.hostmap.by_vpn_addr(vpn) else {
            return;
        };
        // Lighthouses have static addresses (no NAT to punch); restricted
        // isolation levels do not share candidates.
        if ctl.lighthouse.is_any_lighthouse_addr(&hi.vpn_addrs)
            || !clawbula_machines::isolation::shares_candidates(hi.level)
        {
            return;
        }
        let mut body = Vec::new();
        crate::codec::encode_cands(&mut body, &ctl.lighthouse.own_candidates());
        let msg = Msg::new(Inner::Punch, &body);
        let mut buf = Vec::new();
        let snap = hi.path.load();
        let (mut direct, mut relayed) = (false, false);
        let relay = self.some_relay(&hi, &snap, now.mono);
        // Anti-amplification: a direct remote that has not answered since we
        // moved to it gets no punch request (it carries our candidates); the
        // relay does.
        let direct_to = snap.direct().filter(|_| snap.gates.confirmed);
        for to in node::punch(direct_to, relay) {
            match to {
                Route::To(a) => {
                    let to = Some(Remote::Direct(a));
                    direct = self.send_to(now, &hi, &snap, to, msg, &mut buf, out);
                }
                Route::Relay(r) => {
                    let to = Some(Remote::Relay(r));
                    relayed = self.send_to(now, &hi, &snap, to, msg, &mut buf, out);
                }
                Route::Nowhere => {}
            }
        }
        if direct || relayed {
            super::inc(&self.stats.punch_requests);
        }
        tracing::debug!(peer = %hi.peer(), ?reason, direct, relayed, "asked the peer to punch");
    }

    /// Delivers `event` to every primary tunnel's path machine, including lighthouses.
    pub(crate) fn path_event_all(
        &self,
        ctl: &mut Control,
        now: Now,
        out: &mut dyn Transmit,
        event: super::path::Event,
    ) {
        for hi in self.hostmap.primaries() {
            self.path_event(Some(&mut *ctl), now, &hi, out, event);
        }
    }
}
