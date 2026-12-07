//! Path-probe timer wheel and session certificate re-validation.

use std::net::IpAddr;
use std::time::Duration;

use super::Node;
use super::session::Session;
use super::timer_wheel::TimerWheel;
use super::tunnel::DEAD_PEER_TIMEOUT;
use crate::cert::CertError;
use crate::time::Now;

pub use super::tunnel::CHECK_INTERVAL;

/// Timer resolution for path probes, switches, and remote reports.
const PROBE_TICK: Duration = Duration::from_millis(50);

pub struct ConnManager {
    /// Peer VPN addresses with pending path-machine timers.
    pub probe_timer: TimerWheel<IpAddr>,
}

impl Default for ConnManager {
    fn default() -> Self {
        ConnManager::new()
    }
}

impl ConnManager {
    pub fn new() -> ConnManager {
        let max = CHECK_INTERVAL.mul_f64(1.2).max(DEAD_PEER_TIMEOUT) + Duration::from_secs(1);
        ConnManager {
            // Size the wheel to cover the longest suspicion window (a quiet
            // peer's, or the clamped 3-RTT one) plus the death deadline, so
            // next_wake is not clamped early.
            probe_timer: TimerWheel::new(
                PROBE_TICK,
                max.max(
                    super::path::QUIET_SUSPECT.max(super::path::SUSPECT.1) + super::path::DEATH.1,
                ),
            ),
        }
    }
}

impl Node {
    /// Returns `Some(reason)` if the peer's certificate should disconnect the
    /// session. Blocklisted peers, peers whose issuing CA left the pool or is
    /// outside its validity window (an expired CA: no timer drops its book
    /// partition, so this periodic check is what evicts its sessions), and
    /// certificates the address book has superseded with another key or
    /// revoked (read from the published snapshot, without `control`), are
    /// always dropped; other validation errors only drop when
    /// `pki.disconnect_invalid` is set.
    pub(crate) fn is_invalid_certificate(&self, now: Now, hi: &Session) -> Option<&'static str> {
        let pki = &self.pki;
        let peer = &hi.cs.peer_cert;
        let book = self.book.load();
        if let Some(why) =
            super::book_io::superseded(book.resolve(pki.state.ca_pool(), hi.vpn_addrs[0]), hi)
        {
            tracing::debug!(peer = %hi.peer(), fingerprint = %peer.fingerprint, reason = why, "the address book displaced the peer certificate");
            return Some(why);
        }
        match pki
            .state
            .ca_pool()
            .verify_cached_certificate(now.unix_secs(), peer)
        {
            Ok(()) => None,
            Err(CertError::BlockListed) => {
                tracing::debug!(peer = %hi.peer(), fingerprint = %peer.fingerprint, "peer certificate is blocklisted");
                Some("certificate blocklisted")
            }
            Err(e @ (CertError::CaNotFound | CertError::RootExpired | CertError::NoIssuer)) => {
                tracing::info!(peer = %hi.peer(), error = %e, fingerprint = %peer.fingerprint, "peer certificate issuer is no longer trusted");
                Some("issuer no longer trusted")
            }
            Err(e) => {
                if pki.state.disconnect_invalid() {
                    tracing::info!(peer = %hi.peer(), error = %e, fingerprint = %peer.fingerprint, "peer certificate is no longer valid");
                    Some("certificate no longer valid")
                } else {
                    None
                }
            }
        }
    }
}
