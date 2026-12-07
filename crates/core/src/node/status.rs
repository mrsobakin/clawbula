//! On-demand operator status snapshot (similar to `wg show`).
//!
//! Timestamps are Unix milliseconds relative to [`NodeStatus::now`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ipnet::IpNet;
use serde::{Serialize, Serializer};

use super::Node;
use super::session::Session;
use crate::time::{Instant, Now};

#[derive(Debug, Clone, Serialize)]
pub struct NodeStatus {
    pub now: u64,
    pub name: String,
    pub fingerprint: String,
    pub networks: Vec<IpNet>,
    pub unsafe_networks: Vec<IpNet>,
    pub groups: Vec<String>,
    pub cert_not_after: u64,
    pub network_id: String,
    pub am_lighthouse: bool,
    pub lighthouses: Vec<IpAddr>,
    /// Number of connected peers (populated only on lighthouses).
    pub known_hosts: Option<usize>,
    pub peers: Vec<PeerStatus>,
    pub handshakes: Vec<HandshakeStatus>,
    #[serde(serialize_with = "as_map")]
    pub stats: Vec<(&'static str, u64)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerStatus {
    pub name: String,
    pub vpn_addrs: Vec<IpAddr>,
    pub fingerprint: String,
    pub groups: Vec<String>,
    pub cert_not_after: u64,
    pub ca: Option<String>,
    pub lighthouse: bool,
    /// Direct underlay address, or `None` when relayed.
    pub remote: Option<SocketAddr>,
    /// Active relay VPN address when `remote` is `None`.
    pub relay: Option<IpAddr>,
    /// Path class (`on-link`, `private`, `public`, `relay`, or `none`).
    pub path: String,
    pub relaying_for: Vec<IpAddr>,
    /// Timestamp of the latest completed handshake (including rekeys).
    pub latest_handshake: u64,
    /// Timestamp of the first authenticated packet (preserved across rekeys).
    pub up_since: Option<u64>,
    pub last_rx: Option<u64>,
    pub last_tx: Option<u64>,
    pub initiator: bool,
    /// True if the primary session uses a fallback PSK.
    pub fallback_psk: bool,
    /// Active session count (may exceed 1 during a rekey).
    pub sessions: usize,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HandshakeStatus {
    pub vpn_addr: IpAddr,
    pub started: u64,
    pub attempts: u64,
    pub rekey: bool,
}

fn as_map<S: Serializer>(pairs: &[(&'static str, u64)], s: S) -> Result<S::Ok, S::Error> {
    s.collect_map(pairs.iter().map(|(k, v)| (k, v)))
}

fn unix_ms(now: Now, t: Instant) -> u64 {
    let ago = now.mono.saturating_duration_since(t).as_millis() as u64;
    (now.unix_nanos / 1_000_000).saturating_sub(ago)
}

impl Node {
    /// Builds a status snapshot, briefly acquiring `control` then `hostmap` (off data path).
    pub fn status(&self, now: Now) -> NodeStatus {
        let (am_lighthouse, lighthouses, known_hosts, mut handshakes) = {
            let ctl = self.control.lock();
            let lh = &ctl.lighthouse;
            let handshakes: Vec<HandshakeStatus> = ctl
                .tunnels
                .map
                .iter()
                .filter_map(|(vpn, m)| {
                    let (tries, started, rekey) =
                        m.with(|st| st.peer.tunnel().attempt_progress())?;
                    Some(HandshakeStatus {
                        vpn_addr: *vpn,
                        started: unix_ms(now, started),
                        attempts: tries as u64,
                        rekey,
                    })
                })
                .collect();
            let known = lh.am_lighthouse().then(|| self.hostmap.primaries().len());
            (
                lh.am_lighthouse(),
                lh.lighthouses().to_vec(),
                known,
                handshakes,
            )
        };
        handshakes.sort_by_key(|h| h.vpn_addr);

        // Deduplicate multi-address peers by their shared `relay_state` Arc.
        let primaries = self.hostmap.primaries();
        let all = self.hostmap.all();
        let peer_key = |s: &Session| Arc::as_ptr(&s.relay_state) as usize;
        let mut sessions: HashMap<usize, (usize, Instant)> = HashMap::new();
        for s in &all {
            let e = sessions.entry(peer_key(s)).or_insert((0, s.created));
            e.0 += 1;
            e.1 = e.1.max(s.created);
        }
        let mut seen = std::collections::HashSet::new();
        let mut peers: Vec<PeerStatus> = primaries
            .iter()
            .filter(|s| seen.insert(peer_key(s)))
            .map(|s| {
                let (count, latest) = sessions
                    .get(&peer_key(s))
                    .copied()
                    .unwrap_or((1, s.created));
                self.peer_status(now, s, count, latest, &lighthouses)
            })
            .collect();
        peers.sort_by(|a, b| (&a.name, &a.vpn_addrs).cmp(&(&b.name, &b.vpn_addrs)));

        let pki = self.pki.load();
        let cert = &pki.cert;
        NodeStatus {
            now: now.unix_nanos / 1_000_000,
            name: cert.name().to_string(),
            fingerprint: cert.fingerprint(),
            networks: cert.networks().to_vec(),
            unsafe_networks: cert.unsafe_networks().to_vec(),
            groups: cert.groups().to_vec(),
            cert_not_after: cert.not_after().saturating_mul(1000),
            network_id: pki.credential.psks.network_id(),
            am_lighthouse,
            lighthouses,
            known_hosts,
            peers,
            handshakes,
            stats: self.stats.snapshot(),
        }
    }

    fn peer_status(
        &self,
        now: Now,
        s: &Session,
        sessions: usize,
        latest: Instant,
        lighthouses: &[IpAddr],
    ) -> PeerStatus {
        let cert = &s.cs.peer_cert;
        let remote = s.remote();
        let relay = match remote {
            Some(_) => None,
            None => self
                .find_relay(s, now.mono)
                .and_then(|via| via.hop(now.mono).map(|h| h.vpn_addrs[0])),
        };
        let traffic = s.traffic.get();
        PeerStatus {
            name: cert.certificate.name().to_string(),
            vpn_addrs: s.vpn_addrs.clone(),
            fingerprint: cert.fingerprint.clone(),
            groups: cert.certificate.groups().to_vec(),
            cert_not_after: cert.certificate.not_after().saturating_mul(1000),
            ca: s.cs.ca_name.clone(),
            lighthouse: s.vpn_addrs.iter().any(|a| lighthouses.contains(a)),
            remote,
            relay,
            path: self.current_class(s),
            relaying_for: s.relay.seen(now.mono),
            latest_handshake: unix_ms(now, latest),
            up_since: s.up_since().map(|t| unix_ms(now, t)),
            last_rx: s.timers.last_rx().map(|t| unix_ms(now, t)),
            last_tx: s.timers.last_tx().map(|t| unix_ms(now, t)),
            initiator: s.cs.initiator,
            fallback_psk: !self.pki.load().credential.psks.is_primary(s.cs.psk_id),
            sessions,
            rx_bytes: traffic.rx_bytes,
            rx_packets: traffic.rx_packets,
            tx_bytes: traffic.tx_bytes,
            tx_packets: traffic.tx_packets,
        }
    }
}
