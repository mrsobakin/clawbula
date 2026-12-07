//! Info-level tunnel lifecycle logs (up, down, unreachable). A tunnel logs as up
//! on its first authenticated packet so unanswered or replayed handshakes do not log.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::path::Remote;
use super::session::Session;
use super::{Control, Node};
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

impl Node {
    fn relay_name(&self, r: std::net::IpAddr) -> String {
        match self.hostmap.by_vpn_addr(r) {
            Some(rh) => rh.peer().to_string(),
            None => r.to_string(),
        }
    }

    /// Logs the tunnel as up on its first authenticated packet (no-op if already up).
    pub(crate) fn log_tunnel_up(&self, ctl: &mut Control, now: Now, hi: &Session) {
        ctl.unreachable.clear(hi.vpn_addr());
        if !hi.mark_up(now.mono) {
            return;
        }
        let path = self.current_class(hi);
        let psks = &self.pki.credential.psks;
        let fallback_psk = !psks.is_primary(hi.cs.psk_id);
        let msg = if ctl.lighthouse.is_any_lighthouse_addr(&hi.vpn_addrs) {
            "lighthouse reachable"
        } else {
            "tunnel up"
        };
        match hi.remote() {
            Remote::Direct(remote) => tracing::info!(peer = %hi.peer(), %path, %remote, "{msg}"),
            Remote::Relay(r) => {
                tracing::info!(peer = %hi.peer(), %path, via = %self.relay_name(r), "{msg}")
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

    /// Logs when the last session with a peer ends. Unconfirmed tunnels log only at debug.
    pub(crate) fn log_tunnel_down(
        &self,
        ctl: &Control,
        now: Now,
        hi: &Session,
        reason: super::tunnel::Why,
    ) {
        let Some(since) = hi.up_since() else {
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
