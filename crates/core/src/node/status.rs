//! On-demand operator status snapshot (similar to `wg show`).
//!
//! Timestamps are Unix milliseconds relative to [`NodeStatus::now`].

use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::{Serialize, Serializer};

use super::session::Session;
use super::{Control, Env, Node};
use crate::time::{Instant, Now};

#[derive(Debug, Clone, Default, Serialize)]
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
    /// Builds a status snapshot. Each peer's cell is held only while its
    /// own part is read, so a status of many peers stalls no peer's data
    /// path for long.
    pub fn status(&mut self, now: Now) -> NodeStatus {
        let ctl = &self.ctl;
        let lh = &ctl.lighthouse;
        let mut handshakes: Vec<HandshakeStatus> = ctl
            .tunnels
            .map
            .iter()
            .filter_map(|(vpn, p)| {
                let (tries, started, rekey) = p.peer.tunnel().attempt_progress()?;
                Some(HandshakeStatus {
                    vpn_addr: *vpn,
                    started: unix_ms(now, started),
                    attempts: tries as u64,
                    rekey,
                })
            })
            .collect();
        let primaries = ctl.hostmap.primaries();
        let known_hosts = lh.am_lighthouse().then_some(primaries.len());
        let (am_lighthouse, lighthouses) = (lh.am_lighthouse(), lh.lighthouses().to_vec());
        handshakes.sort_by_key(|h| h.vpn_addr);

        // primaries() groups sessions by the peer's first VPN address.
        // Count all its live sessions during the same cell hold.
        let mut last = None;
        let mut peers = Vec::with_capacity(primaries.len());
        for id in primaries {
            let ctl = &self.ctl;
            if let Some(s) = ctl.hostmap.get(id)
                && last != Some(s.vpn_addr())
            {
                last = Some(s.vpn_addr());
                peers.push(self.env.peer_status(ctl, now, s, &lighthouses));
            }
            self.ctl.hostmap.release();
        }
        peers.sort_by(|a, b| (&a.name, &a.vpn_addrs).cmp(&(&b.name, &b.vpn_addrs)));
        let (env, ctl) = (&self.env, &self.ctl);

        let pki = &env.pki;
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
            stats: {
                // The node's counters and the data path's.
                let mut st = self.env.data_stats.get();
                st.add(&ctl.stats);
                st.snapshot()
            },
        }
    }
}

impl Env {
    fn peer_status(
        &self,
        ctl: &Control,
        now: Now,
        s: &Session,
        lighthouses: &[IpAddr],
    ) -> PeerStatus {
        let cert = &s.cs.peer_cert;
        let r = ctl.hostmap.remote_of(s);
        let (remote, relay) = (r.addr(), r.relay());
        let data = ctl
            .hostmap
            .peer_data(s.vpn_addr())
            .expect("primary session's cell");
        let live = data.sessions.iter().filter(|h| h.live);
        let sessions = live.clone().count();
        let latest = live.map(|h| h.created).max().expect("live primary");
        let sh = data.shared.as_ref();
        let traffic = sh.map(|sh| sh.traffic.get()).unwrap_or_default();
        let timers = sh.map(|sh| &sh.timers);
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
            path: self.current_class(ctl, s.local_index),
            relaying_for: s.relaying_for(now.mono),
            latest_handshake: unix_ms(now, latest),
            up_since: sh.and_then(|sh| sh.up_since()).map(|t| unix_ms(now, t)),
            last_rx: timers.and_then(|t| t.last_rx()).map(|t| unix_ms(now, t)),
            last_tx: timers.and_then(|t| t.last_tx()).map(|t| unix_ms(now, t)),
            initiator: s.cs.initiator,
            fallback_psk: !self.pki.credential.psks.is_primary(s.cs.psk_id),
            sessions,
            rx_bytes: traffic.rx_bytes,
            rx_packets: traffic.rx_packets,
            tx_bytes: traffic.tx_bytes,
            tx_packets: traffic.tx_packets,
        }
    }
}
