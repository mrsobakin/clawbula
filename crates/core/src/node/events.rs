//! Info-level tunnel lifecycle logs (up, down, unreachable). A tunnel logs as up
//! on its first authenticated packet so unanswered or replayed handshakes do not log.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::path::Remote;
use super::{Control, Env};
use crate::logging::{Dur, List};
use crate::time::Now;

const MAX_UNREACHABLE: usize = 1024;

/// Peers already logged as unreachable since their last active tunnel.
#[derive(Default)]
pub(crate) struct Unreachable(HashSet<IpAddr>);

impl Unreachable {
    /// Returns true if `vpn` was not already marked unreachable.
    pub fn mark(&mut self, vpn: IpAddr) -> bool {
        if self.0.len() >= MAX_UNREACHABLE {
            self.0.clear();
        }
        self.0.insert(vpn)
    }

    pub fn clear(&mut self, vpn: IpAddr) {
        self.0.remove(&vpn);
    }
}

impl Env {
    fn relay_name(&self, ctl: &Control, r: std::net::IpAddr) -> String {
        match ctl.hostmap.session_by_vpn(r) {
            Some(rh) => rh.peer().to_string(),
            None => r.to_string(),
        }
    }

    /// Logs the tunnel as up on its first authenticated packet (no-op if already up).
    pub(crate) fn log_tunnel_up(&self, ctl: &mut Control, now: Now, hid: u32) {
        let Some(vpn) = ctl.hostmap.get(hid).map(|h| h.vpn_addr()) else {
            return;
        };
        ctl.unreachable.clear(vpn);
        if !ctl
            .shared_of_mut(hid)
            .is_some_and(|sh| sh.mark_up(now.mono))
        {
            return;
        }
        let path = self.current_class(ctl, hid);
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
        let psks = &self.pki.credential.psks;
        let fallback_psk = !psks.is_primary(hi.cs.psk_id);
        let msg = if ctl.lighthouse.is_any_lighthouse_addr(&hi.vpn_addrs) {
            "lighthouse reachable"
        } else {
            "tunnel up"
        };
        match ctl.hostmap.remote_of(hi) {
            Remote::Direct(remote) => tracing::info!(peer = %hi.peer(), %path, %remote, "{msg}"),
            Remote::Relay(r) => {
                tracing::info!(peer = %hi.peer(), %path, via = %self.relay_name(ctl, r), "{msg}")
            }
            Remote::None => tracing::info!(peer = %hi.peer(), %path, via = "none", "{msg}"),
        }
        if fallback_psk {
            tracing::info!(
                peer = %hi.peer(),
                psk = %crate::logging::Opt(&hi.cs.psk_id),
                "tunnel uses the fallback pre-shared key; update the peer's [psk] keys"
            );
        }
    }

    /// Logs when the last session with a peer ends (`up_since`: when its
    /// peer's tunnel first came up). Unconfirmed tunnels log only at debug.
    pub(crate) fn log_tunnel_down(
        &self,
        ctl: &Control,
        now: Now,
        hid: u32,
        up_since: Option<crate::time::Instant>,
        reason: super::tunnel::Why,
    ) {
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
        let Some(since) = up_since else {
            tracing::debug!(peer = %hi.peer(), %reason, "unconfirmed tunnel dropped");
            return;
        };
        let up_for = Dur(now.mono.saturating_duration_since(since));
        if ctl.lighthouse.is_any_lighthouse_addr(&hi.vpn_addrs) {
            tracing::info!(peer = %hi.peer(), %reason, %up_for, "lighthouse unreachable");
        } else {
            tracing::info!(peer = %hi.peer(), %reason, %up_for, "tunnel down");
        }
    }
}

/// Details of a timed-out handshake for [`log_unreachable`].
pub(crate) struct TimedOut<'a> {
    pub vpn: IpAddr,
    pub lighthouse: bool,
    /// Underlay addresses tried in the final message 1.
    pub tried: &'a [SocketAddr],
    pub relays: usize,
    pub attempts: u32,
    pub after: Duration,
    pub rekey: bool,
}

/// Logs a handshake timeout: once at info per peer until a tunnel comes up,
/// and at debug on every timeout.
pub(crate) fn log_unreachable(unreachable: &mut Unreachable, t: TimedOut<'_>) {
    let TimedOut {
        vpn,
        lighthouse,
        tried,
        relays,
        attempts,
        after,
        rekey,
    } = t;
    let after = Dur(after);
    tracing::debug!(peer = %vpn, attempts, rekey, %after, tried = %List(tried), relays, "handshake timed out");
    if !unreachable.mark(vpn) {
        return;
    }
    let reason = if tried.is_empty() && relays == 0 {
        "no known address"
    } else {
        "no answer to the handshake"
    };
    let addrs = tried.len();
    if lighthouse {
        tracing::info!(peer = %vpn, reason, %after, addrs, relays, "lighthouse unreachable");
    } else {
        tracing::info!(peer = %vpn, reason, %after, addrs, relays, "peer unreachable");
    }
}
