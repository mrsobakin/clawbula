//! Handshake cryptography, message 1/2 handling, responder filtering, and
//! queued packets while a tunnel is establishing. Retry timing and lifecycle
//! transitions live in the session machine ([`super::tunnel`]).
//!
//! Each retry builds a fresh message 1 (new ephemeral key, local index, and
//! timestamp) and supersedes the previous round. Within a single round, the
//! exact same message 1 bytes are sent to every candidate address and relay so
//! the ephemeral key's AES-GCM nonce is never reused. Responders reply to
//! duplicates of an unconfirmed session's message 1 with the cached message 2;
//! the initiator adopts whichever reply arrives first. When two PSKs are
//! configured, the first [`FALLBACK_AFTER`](crate::crypto::FALLBACK_AFTER)
//! rounds use the primary key and later rounds alternate so `[new, old]`
//! reaches peers on either key.
//!
//! Building message 1 requires the peer's static key ([`super::keys`]). If
//! unknown, a round sends a certificate request ([`crate::handshake::cert_request`])
//! instead and immediately retries once a reply supplies the key. If the cached
//! key is doubted, the round sends a certificate request alongside message 1
//! ([`Round::ask`]).
//!
//! Inbound message 1 validation order: timestamp freshness and replay check
//! ([`ReplayTable::judge`]) before certificate verification, then isolation and
//! relay checks, then duplicate/crossing/new classification ([`message1`]).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use clawbula_machines::isolation;
use parking_lot::RwLock;

use super::conn_state::{ConnectionState, Peer};
use super::keys::KeyCache;
use super::path::role_preference;
use super::relay::Via;
use super::replay::{ReplayTable, Stale};
use super::send::Msg;
use super::session::{Reply, Session, SessionInit};
use super::tunnel::{Answer, Event, Message1, Order, Why, message1};
use super::{Control, Node, PkiSnapshot, Stats, Transmit, inc};
use crate::cert::{CachedCertificate, Certificate};
use crate::config::Level;
use crate::crypto::dh::PublicKey;
use crate::firewall::PeerNetworks;
use crate::handshake::{Completed, HandshakeError, Initiator, Msg1, Pad, cert_request};
use crate::lighthouse::RemoteList;
use crate::logging::List;
use crate::overlay::Relation;
use crate::packet::ParsedPacket;
use crate::time::{Instant, Now};
use crate::wire::Inner;

/// Maximum outbound packets queued per pending handshake.
pub const MAX_CACHED_PACKETS: usize = 100;

/// Unanswered retry count after which the initiator logs a diagnostic hint
/// (mismatched PSK, protocol version, cert request mismatch, or clock skew
/// beyond [`MAX_CLOCK_SKEW`](super::MAX_CLOCK_SKEW)), once per attempt.
pub const PSK_HINT_AFTER: i64 = 6;

#[derive(Debug, Clone)]
pub struct CachedPacket {
    pub kind: Inner,
    pub packet: Vec<u8>,
    /// True for TUN packets (run outbound firewall on flush); false for control messages.
    pub firewall: bool,
}

#[derive(Debug)]
pub enum Hello {
    Msg1 {
        init: Box<Initiator>,
        my_cert: Arc<Certificate>,
    },
    CertRequest(Box<cert_request::Pending>),
}

/// One handshake retry round: wire bytes (`stage0`) and reply reader state.
#[derive(Debug)]
pub struct Round {
    pub(crate) hello: Hello,
    pub stage0: Vec<u8>,
    /// Optional certificate request sent alongside message 1 when the cached
    /// key is doubted; uses its own reply index tracked in [`Pending::asked`].
    pub(crate) ask: Option<(Box<cert_request::Pending>, Vec<u8>)>,
}

pub(crate) type Reader<'a> =
    Result<(&'a Initiator, &'a Arc<Certificate>), &'a cert_request::Pending>;

impl Round {
    /// Returns the reader for a reply carrying `index`, matching either this
    /// round's `hello` (index == `round`) or its companion `ask` request.
    pub(crate) fn reader(&self, round: u32, index: u32) -> Option<Reader<'_>> {
        if index == round {
            return Some(match &self.hello {
                Hello::Msg1 { init, my_cert } => Ok((init, my_cert)),
                Hello::CertRequest(req) => Err(req),
            });
        }
        let (req, _) = self.ask.as_ref().filter(|(req, _)| req.id == index)?;
        Some(Err(req))
    }
}

/// Node-side state attached to a session-machine handshake attempt.
#[derive(Default)]
pub struct Pending {
    /// Direct remotes tried in the previous round.
    pub last_remotes: Vec<SocketAddr>,
    /// Relays tried in the previous round.
    pub last_relays: Vec<IpAddr>,
    pub packet_store: Vec<CachedPacket>,
    pub remotes: Option<Arc<RemoteList>>,
    pub(crate) hinted: bool,
    /// Index of the companion certificate request ([`Round::ask`]) registered in `by_index`.
    pub(crate) asked: Option<u32>,
    /// Number of `Msg1` rounds built in this attempt (separate from `CertRequest`
    /// tries so the first `Msg1` after a `CertReply` uses the default length range).
    pub(crate) msg1_tries: u8,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("queued", &self.packet_store.len())
            .field("last_remotes", &self.last_remotes)
            .finish_non_exhaustive()
    }
}

impl Pending {
    pub fn cache_packet(&mut self, p: CachedPacket, stats: &Stats) {
        if self.packet_store.len() < MAX_CACHED_PACKETS {
            self.packet_store.push(p);
            tracing::trace!(
                queued = self.packet_store.len(),
                "packet queued until the handshake completes"
            );
        } else {
            inc(&stats.cached_packets_dropped);
            tracing::trace!(
                queued = self.packet_store.len(),
                "packet dropped, the handshake queue is full"
            );
        }
    }
}

/// Maps pending local index -> peer VPN address, mirrored into a lock-free
/// lookup set so the data path can classify message 2 without `control`.
pub struct PendingIndexes {
    map: HashMap<u32, IpAddr>,
    shared: Arc<RwLock<HashSet<u32>>>,
}

impl PendingIndexes {
    fn new() -> PendingIndexes {
        PendingIndexes {
            map: HashMap::new(),
            shared: Default::default(),
        }
    }

    pub fn get(&self, idx: &u32) -> Option<&IpAddr> {
        self.map.get(idx)
    }

    pub fn contains_key(&self, idx: &u32) -> bool {
        self.map.contains_key(idx)
    }

    pub fn insert(&mut self, idx: u32, vpn: IpAddr) {
        self.map.insert(idx, vpn);
        self.shared.write().insert(idx);
    }

    pub fn remove(&mut self, idx: &u32) -> Option<IpAddr> {
        let r = self.map.remove(idx);
        if r.is_some() {
            self.shared.write().remove(idx);
        }
        r
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(crate) fn shared(&self) -> Arc<RwLock<HashSet<u32>>> {
        self.shared.clone()
    }
}

pub struct Handshakes {
    /// Local index -> peer key owning the pending round.
    pub by_index: PendingIndexes,
    pub replay: ReplayTable,
    pub keys: KeyCache,
}

impl Handshakes {
    pub fn new() -> Handshakes {
        Handshakes {
            by_index: PendingIndexes::new(),
            replay: ReplayTable::default(),
            keys: KeyCache::default(),
        }
    }
}

pub(crate) fn generate_index() -> u32 {
    #[cfg(not(test))]
    use ring::rand::SecureRandom;
    use ring::rand::SystemRandom;
    let rng = SystemRandom::new();
    let mut b = [0u8; 4];
    loop {
        // In tests, draw from the seeded RNG when configured.
        #[cfg(test)]
        {
            let _ = &rng;
            crate::random::bytes(&mut b);
        }
        #[cfg(not(test))]
        rng.fill(&mut b).expect("system rng");
        let i = u32::from_be_bytes(b);
        if i != 0 {
            return i;
        }
    }
}

/// Recombines the peer certificate with the authenticated Noise static key and
/// verifies it against the CA pool.
fn verify_peer(
    pki: &PkiSnapshot,
    now_secs: u64,
    raw_cert: &[u8],
    peer_static: &PublicKey,
) -> Result<Peer, crate::cert::CertError> {
    let c = Certificate::recombine(raw_cert, peer_static)?;
    let cc = pki.state.ca_pool().verify_certificate(now_secs, c)?;
    Ok(Arc::new(cc))
}

fn peer_label<'a>(peer: &'a CachedCertificate, vpn_addrs: &[IpAddr]) -> crate::logging::Peer<'a> {
    crate::logging::Peer {
        name: peer.certificate.name(),
        addr: vpn_addrs
            .first()
            .copied()
            .or_else(|| peer.certificate.networks().first().map(|n| n.addr()))
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
    }
}

/// Rate-limited warning for a peer that knows our PSK but presented an invalid certificate.
fn refuse_cert(
    now: Instant,
    from: Via<'_>,
    raw: &[u8],
    peer_static: &[u8],
    e: &crate::cert::CertError,
) {
    if !tracing::enabled!(tracing::Level::WARN) {
        return;
    }
    let name = Certificate::recombine(raw, peer_static)
        .map(|c| c.name().to_string())
        .unwrap_or_default();
    crate::rate_limited!(WARN, now, from.addr.ip(), "handshake refused: invalid peer certificate", %from, cert_name = name, error = %e);
}

fn refuse_own_addr(now: Instant, from: Via<'_>, peer: &CachedCertificate) {
    crate::rate_limited!(
        WARN,
        now,
        from.addr.ip(),
        "handshake refused: the peer certificate claims one of our addresses",
        %from,
        cert_name = peer.certificate.name(),
        fingerprint = %peer.fingerprint
    );
}

impl Node {
    /// Allocates a non-zero local index unused by any active session or pending round.
    pub(crate) fn allocate_index(&self, by_index: &PendingIndexes) -> Option<u32> {
        for _ in 0..32 {
            let i = generate_index();
            if self.index_free(by_index, i) {
                return Some(i);
            }
        }
        tracing::error!("failed to generate a unique local index");
        None
    }

    pub(crate) fn index_free(&self, by_index: &PendingIndexes, i: u32) -> bool {
        i != 0 && !by_index.contains_key(&i) && !self.hostmap.read().indexes.contains_key(&i)
    }

    /// Returns a strictly monotonic wall-clock timestamp for outbound message 1
    /// so small backward clock steps do not look like replays to peers. If the
    /// wall clock jumps backward past [`MAX_CLOCK_SKEW`](super::MAX_CLOCK_SKEW),
    /// resets to `now` so RTC-less hosts are not permanently wedged on skew.
    pub(crate) fn next_handshake_time(&self, now: Now) -> u64 {
        let skew = super::MAX_CLOCK_SKEW.as_nanos() as u64;
        let mut last = self.hs_time.load(std::sync::atomic::Ordering::Relaxed);
        loop {
            let jumped_back = last.saturating_sub(now.unix_nanos) > skew;
            let t = if jumped_back {
                now.unix_nanos.max(1)
            } else {
                now.unix_nanos.max(last.saturating_add(1))
            };
            match self.hs_time.compare_exchange_weak(
                last,
                t,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if jumped_back {
                        tracing::warn!(
                            by = %crate::logging::Dur(std::time::Duration::from_nanos(
                                last - now.unix_nanos
                            )),
                            "wall clock jumped backward past max skew; resetting handshake timestamp"
                        );
                    }
                    return t;
                }
                Err(l) => last = l,
            }
        }
    }

    fn ca_name_for(pki: &PkiSnapshot, cert: &CachedCertificate) -> Option<String> {
        pki.state
            .ca_pool()
            .cas()
            .get(&cert.signer_fingerprint)
            .map(|c| c.certificate.name().to_string())
    }

    /// Ensures a handshake attempt is running for `vpn` when no unexpired session
    /// exists. Returns an unexpired session if one remains, otherwise invokes `cb`
    /// with the pending attempt payload (e.g. to queue packets).
    pub(crate) fn start_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        out: &mut dyn Transmit,
        cb: impl FnOnce(&mut Pending),
    ) -> Option<Arc<Session>> {
        let key = self.tunnel_key(vpn);
        if self.peer_level(&ctl.hs.keys, vpn, now) == Level::None {
            tracing::trace!(peer = %vpn, "no handshake: isolation");
            return None;
        }
        // Lighthouses have no relays, so skip initiating when no underlay address
        // is known; the host's next keepalive will re-establish the tunnel.
        if !ctl.tunnels.attempting(key)
            && ctl.lighthouse.am_lighthouse()
            && ctl.lighthouse.query(vpn).is_none_or(|r| r.is_empty())
        {
            tracing::debug!(peer = %vpn, "no handshake: no known address");
            return None;
        }
        self.tunnel_event(ctl, now, key, Event::Want, out);
        if let Some(hi) = self
            .hostmap
            .by_vpn_addr(vpn)
            .filter(|h| !h.expired(now.mono))
        {
            return Some(hi);
        }
        ctl.tunnels.pending(key, cb);
        None
    }

    /// Returns the isolation level for `vpn`, defaulting to `Direct` while its
    /// certificate is unknown.
    pub(crate) fn peer_level(&self, keys: &KeyCache, vpn: IpAddr, now: Now) -> Level {
        keys.cert(vpn, now.unix_secs())
            .map_or(Level::Direct, |c| self.level_of(&c.certificate))
    }

    /// Returns the isolation level used when sending handshake/cert-request rounds
    /// to `vpn`. Before a peer's certificate is known, falls back to the strictest
    /// configured rule so direct packets are never sent to a potentially isolated peer.
    pub(crate) fn sending_level(&self, keys: &KeyCache, vpn: IpAddr, now: Now) -> Level {
        let peer = match keys.cert(vpn, now.unix_secs()) {
            Some(c) => Some(self.level_of(&c.certificate)),
            // Lighthouses always use Direct (see `level_of`).
            None if self.settings.load().relays.contains(&vpn) => Some(Level::Direct),
            None => None,
        };
        clawbula_machines::node::round_level(peer, self.isolation.lowest())
    }

    /// Returns the effective isolation level for `cert`. Configured relays are
    /// always `Direct`; on a lighthouse (which has no relays), `Relay` becomes `None`.
    pub(crate) fn level_of(&self, cert: &Certificate) -> Level {
        let s = self.settings.load();
        if cert.networks().iter().any(|n| s.relays.contains(&n.addr())) {
            return Level::Direct;
        }
        match self.isolation.level(cert) {
            Level::Relay if s.am_lighthouse => Level::None,
            l => l,
        }
    }

    /// Forwards a data-path rekey request to the peer's session machine.
    pub(crate) fn start_rekey(
        &self,
        ctl: &mut Control,
        now: Now,
        hi: &Session,
        why: Why,
        out: &mut dyn Transmit,
    ) {
        self.tunnel_event(
            ctl,
            now,
            hi.vpn_addrs[0],
            Event::Rekey {
                index: hi.local_index,
                why,
            },
            out,
        );
    }

    /// Extracts the peer's VPN addresses and whether any overlap our VPN networks;
    /// returns `None` if the certificate has no networks or claims one of our own.
    fn validate_peer_cert(
        pki: &PkiSnapshot,
        now: Instant,
        from: Via<'_>,
        cert: &CachedCertificate,
    ) -> Option<(Vec<IpAddr>, bool)> {
        let networks = cert.certificate.networks();
        if networks.is_empty() {
            crate::rate_limited!(WARN, now, from.addr.ip(), "handshake refused: the peer certificate has no networks", %from, cert_name = cert.certificate.name());
            return None;
        }
        let mut vpn_addrs = Vec::with_capacity(networks.len());
        let mut any_common = false;
        for n in networks {
            let a = n.addr();
            if pki.state.is_vpn_addr(a) {
                refuse_own_addr(now, from, cert);
                return None;
            }
            vpn_addrs.push(a);
            if pki.state.in_vpn_networks(a) {
                any_common = true;
            }
        }
        Some((vpn_addrs, any_common))
    }

    /// Responder handling for a PSK-authenticated message 1. The new session stays
    /// unconfirmed (in the session machine's `next` slot) until the initiator sends
    /// its first authenticated packet; copies of the same message 1 get the cached
    /// message 2.
    pub(crate) fn begin_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via<'_>,
        msg1: Msg1,
        out: &mut dyn Transmit,
    ) {
        let payload = msg1.payload();
        let stamp = msg1.stamp();
        let peer_static = *msg1.peer_static();
        let replayed = || {
            inc(&self.stats.handshakes_replayed);
            tracing::debug!(%from, "handshake refused: timestamp is not newer than the last accepted handshake");
        };
        let copy = match ctl.hs.replay.judge(&peer_static, stamp, now.unix_nanos) {
            Ok(copy) => copy,
            Err(Stale::Replayed) => return replayed(),
            Err(Stale::Skewed(skew)) => {
                inc(&self.stats.handshakes_stale);
                crate::rate_limited!(INFO, now.mono, from.addr.ip(), "handshake refused: clock skew", %from, error = %skew);
                return;
            }
        };
        let pki = self.pki.load_full();
        let peer = match verify_peer(&pki, now.unix_secs(), &payload.cert, &peer_static) {
            Ok(p) => p,
            Err(e) => {
                refuse_cert(now.mono, from, &payload.cert, &peer_static, &e);
                return;
            }
        };
        let Some((vpn_addrs, any_common)) = Self::validate_peer_cert(&pki, now.mono, from, &peer)
        else {
            return;
        };
        let level = self.level_of(&peer.certificate);
        let relay_ok = from.is_relayed() && {
            let used = self
                .hostmap
                .by_vpn_addr(vpn_addrs[0])
                .map(|h| h.relay_state.relay_addrs())
                .unwrap_or_default();
            from.accepts(&vpn_addrs, &used)
        };
        // Relayed message 1s must arrive via an accepted relay naming this sender.
        if !isolation::takes(level, from.is_relayed()) || from.is_relayed() && !relay_ok {
            crate::rate_limited!(DEBUG, now.mono, vpn_addrs[0], "handshake refused: isolation, or not through one of our relays naming the peer", %from, peer = %peer_label(&peer, &vpn_addrs), ?level);
            return;
        }
        if self.lighthouse_impostor(ctl, &peer, &vpn_addrs, from, now.mono) {
            return;
        }
        let waiting = ctl.tunnels.answered(vpn_addrs[0]).filter(|s| {
            s.reply
                .as_ref()
                .is_some_and(|r| r.ephemeral == *msg1.ephemeral())
        });
        let order = Order {
            time: stamp,
            initiator: peer_static,
        };
        let ours_wins = !vpn_addrs.iter().all(|a| ctl.tunnels.answers(*a, order));
        let verdict = message1(copy, waiting.is_some(), ours_wins);
        match verdict {
            Message1::Replayed => return replayed(),
            Message1::Again => {
                // Re-send the cached message 2 back along the path this copy arrived on.
                let hi = waiting.expect("a waiting session");
                inc(&self.stats.handshakes_resent);
                let msg2 = &hi.reply.as_ref().expect("reply").msg2;
                self.send_handshake_response(now, from, msg2, &hi, out);
                return;
            }
            // Record the timestamp even when crossed so duplicates are still rejected.
            Message1::Crossed | Message1::Answer => {
                let not_after = peer.certificate.not_after();
                ctl.hs
                    .replay
                    .accept(&peer_static, stamp, not_after, now.unix_secs());
            }
        }
        if verdict == Message1::Crossed {
            inc(&self.stats.handshakes_crossed);
            tracing::debug!(%from, peer = %peer_label(&peer, &vpn_addrs), "handshake not answered: ours crosses it and wins");
            return;
        }
        let Some(local_index) = self.allocate_index(&ctl.hs.by_index) else {
            return;
        };
        let ephemeral = *msg1.ephemeral();
        let (cands, peer_cands) = if isolation::shares_candidates(level) {
            (
                ctl.lighthouse.own_candidates(),
                super::path::Candidates::new(&payload.cands),
            )
        } else {
            Default::default()
        };
        let role = role_preference(
            self.settings.load().am_lighthouse,
            vpn_addrs.iter().any(|a| ctl.lighthouse.is_static_host(*a)),
        );
        let (mut resp, completed) = match msg1.respond(
            &pki.credential,
            (local_index, role),
            &cands,
            Pad::Random,
        ) {
            Ok(x) => x,
            Err(e) => {
                let level_warn = matches!(e, HandshakeError::ReplyTooLarge { .. });
                if level_warn {
                    crate::rate_limited!(WARN, now.mono, from.addr.ip(), "cannot answer a handshake without sending more than it; the initiator's next attempt may be long enough", %from, peer = %peer_label(&peer, &vpn_addrs), error = %e);
                } else {
                    tracing::error!(%from, error = %e, "failed to build handshake message 2");
                }
                return;
            }
        };
        if self.mask_index {
            let key = crate::wire::index_key(&completed.peer_static);
            if !crate::wire::mask_index(&key, &mut resp) {
                tracing::error!(%from, len = resp.len(), "handshake message 2 too short to mask its index");
                return;
            }
        }
        #[cfg(test)]
        crate::wiretap::record(crate::wiretap::Sent::Msg2, &resp);
        let remote_index = completed.peer.index;
        let roles = (completed.role, completed.peer.role);
        let hi = self.session_from(
            &pki,
            now.mono,
            completed,
            peer,
            pki.cert.clone(),
            &vpn_addrs,
        );
        let hi = Arc::new(Session::new(SessionInit {
            peer: ctl.tunnels.entry(vpn_addrs[0]),
            reply: Some(Reply {
                ephemeral,
                msg2: resp.clone().into_boxed_slice(),
            }),
            vpn_addrs: vpn_addrs.clone(),
            local_index,
            remote_index,
            cs: hi,
            remotes: ctl.lighthouse.query_cache(&vpn_addrs),
            expires: true,
            remote: from.direct_addr(),
            cands: peer_cands,
            roles,
            level,
            epoch: out.epoch(),
            now: now.mono,
        }));
        hi.relay_state
            .set_advertised(&self.relays_for(&hi.vpn_addrs));
        tracing::debug!(
            peer = %hi.peer(), %from,
            fingerprint = %hi.cs.peer_cert.fingerprint,
            psk = %crate::logging::Opt(&hi.cs.psk_id),
            common_networks = any_common,
            "handshake answered"
        );

        ctl.hs.keys.proven(&hi.cs.peer_cert, now.mono);
        let ev = Event::Answered(hi.local_index);
        self.tunnel_event_on(ctl, now, hi.vpn_addrs[0], ev, &hi, out);
        #[cfg(test)]
        if let Some(a) = from.direct_addr() {
            let obs = crate::wiretap::PathObs::Handshake { from: a };
            crate::wiretap::path(hi.vpn_addrs[0], obs);
        }
        self.send_handshake_response(now, from, &resp, &hi, out);
        hi.remotes.refresh_from_handshake(&hi.vpn_addrs);
        inc(&self.stats.handshakes_completed);
        {
            let t = self.hostmap.read();
            self.check_duplicate_addrs(ctl, &t, &hi, now.mono);
        }
        if ctl.lighthouse.is_any_lighthouse_addr(&hi.vpn_addrs) {
            // Immediately query the lighthouse so it reports our observed address.
            self.with_lighthouse(ctl, now, out, |lh, io| lh.keepalive(now, io));
        }
    }

    /// Processes a certificate-request reply for `vpn`. Verifies the certificate,
    /// caches the key, and triggers an immediate retry if an attempt was waiting.
    pub(crate) fn offered_cert(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        der: &[u8],
        out: &mut dyn Transmit,
    ) {
        let pki = self.pki.load_full();
        let cert = Certificate::unmarshal(der)
            .and_then(|c| pki.state.ca_pool().verify_certificate(now.unix_secs(), c));
        let cert = match cert {
            Ok(c) => c,
            Err(e) => {
                crate::rate_limited!(DEBUG, now.mono, vpn, "ignoring a certificate reply that does not verify", peer = %vpn, error = %e);
                return;
            }
        };
        let addrs: Vec<IpAddr> = cert
            .certificate
            .networks()
            .iter()
            .map(|n| n.addr())
            .collect();
        if !addrs.contains(&vpn) {
            crate::rate_limited!(DEBUG, now.mono, vpn, "ignoring a certificate reply for another host", peer = %vpn);
            return;
        };
        if addrs.iter().any(|a| pki.state.is_vpn_addr(*a)) {
            return;
        }
        if addrs
            .iter()
            .any(|&a| a != vpn && ctl.lighthouse.is_lighthouse_addr(a))
        {
            return;
        }
        // Only trigger an immediate retry when this reply supplies a new key
        // for `vpn` (duplicate replies arrive from multiple addresses).
        if ctl.hs.keys.offered(&Arc::new(cert), now, Some(vpn)) {
            let tunnel = self.tunnel_key(vpn);
            if ctl.tunnels.attempting(tunnel) {
                self.tunnel_event(ctl, now, tunnel, Event::Retry, out);
            }
        }
    }

    fn session_from(
        &self,
        pki: &PkiSnapshot,
        now: Instant,
        c: Completed,
        peer: Peer,
        my_cert: Arc<Certificate>,
        vpn_addrs: &[IpAddr],
    ) -> ConnectionState {
        let overlay = pki.state.overlay();
        for n in peer.certificate.unsafe_networks() {
            if overlay.relation(n) == Relation::Inside {
                crate::rate_limited!(
                    WARN,
                    now,
                    peer.certificate.name(),
                    "peer certificate has an unsafe network inside the overlay range, ignoring it",
                    peer = %peer_label(&peer, vpn_addrs),
                    unsafe_network = %n,
                    overlay = %List(overlay.networks())
                );
            }
        }
        let peer_networks = PeerNetworks::new(
            pki.state.vpn_networks(),
            overlay,
            peer.certificate.networks(),
            peer.certificate.unsafe_networks(),
        );
        let ca_name = Self::ca_name_for(pki, &peer);
        ConnectionState::from_completed(c, peer, my_cert, peer_networks, ca_name, self.mask_index)
    }

    /// Handles a datagram matching a pending handshake or cert-request index.
    pub(crate) fn handle_msg2(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via<'_>,
        index: u32,
        packet: &[u8],
        out: &mut dyn Transmit,
    ) {
        if let Some(addr) = from.direct_addr()
            && !ctl.lighthouse.remote_allow_list().allow(addr.ip())
        {
            crate::rate_limited!(DEBUG, now.mono, addr.ip(), "handshake refused: lighthouse.remote_allow_list denies the address", %from);
            return;
        }
        let Some(vpn) = ctl.hs.by_index.get(&index).copied() else {
            return;
        };
        self.continue_handshake(ctl, now, from, vpn, index, packet, out);
    }

    #[allow(clippy::too_many_arguments)]
    fn continue_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via<'_>,
        vpn: IpAddr,
        index: u32,
        packet: &[u8],
        out: &mut dyn Transmit,
    ) {
        let pki = self.pki.load_full();
        let got = ctl.tunnels.with(vpn, |st| {
            let open = st.peer.tunnel().open_round()?;
            let reader = st.round(open)?.reader(open, index)?;
            // Relayed replies must arrive via one of our relays or one we sent
            // message 1 through; the relay stamp is verified after cert parsing.
            let last_relays = st.payload().map_or(&[][..], |p| &p.last_relays[..]);
            if let Some(r) = from.relay
                && !r.own
                && !r.hop.vpn_addrs.iter().any(|a| last_relays.contains(a))
            {
                tracing::debug!(peer = %vpn, %from, "dropping handshake message 2: not through a relay we use");
                return None;
            }
            match reader {
                // Do not mutate round state until message 2 authenticates and
                // its certificate verifies, so forged replies cannot abort the round.
                Ok((init, my_cert)) => match init.read_msg2(packet) {
                    Ok(c) => Some(Ok((c, my_cert.clone()))),
                    Err(e) => {
                        inc(&self.stats.handshakes_msg2_rejected);
                        tracing::debug!(peer = %vpn, %from, error = %e, "dropping handshake message 2");
                        None
                    }
                },
                Err(req) => {
                    let cert = req.read(packet);
                    if cert.is_none() {
                        tracing::debug!(peer = %vpn, %from, "dropping a certificate reply that does not open");
                        return None;
                    }
                    Some(Err(cert))
                }
            }
        });
        let Some(Some(got)) = got else {
            return;
        };
        let (completed, my_cert) = match got {
            Ok(x) => x,
            Err(cert) => {
                if let Some(der) = cert {
                    self.offered_cert(ctl, now, vpn, &der, out);
                }
                return;
            }
        };
        let peer = match verify_peer(
            &pki,
            now.unix_secs(),
            &completed.peer.cert,
            &completed.peer_static,
        ) {
            Ok(p) => p,
            Err(e) => {
                inc(&self.stats.handshakes_msg2_rejected);
                refuse_cert(
                    now.mono,
                    from,
                    &completed.peer.cert,
                    &completed.peer_static,
                    &e,
                );
                return;
            }
        };
        let remote_index = completed.peer.index;
        let level = self.level_of(&peer.certificate);
        if !isolation::takes(level, from.is_relayed()) {
            tracing::debug!(peer = %vpn, %from, ?level, "dropping handshake message 2: isolation");
            return;
        }
        let peer_cands = if isolation::shares_candidates(level) {
            super::path::Candidates::new(&completed.peer.cands)
        } else {
            Default::default()
        };
        let networks = peer.certificate.networks().to_vec();
        let mut vpn_addrs = Vec::with_capacity(networks.len());
        let mut any_common = false;
        for n in &networks {
            let a = n.addr();
            if pki.state.is_vpn_addr(a) {
                refuse_own_addr(now.mono, from, &peer);
                return;
            }
            vpn_addrs.push(a);
            if pki.state.in_vpn_networks(a) {
                any_common = true;
            }
        }
        // Reject if the responder's certificate no longer includes the target
        // address; the attempt will time out and re-query the key.
        if !vpn_addrs.contains(&vpn) {
            inc(&self.stats.handshakes_msg2_rejected);
            crate::rate_limited!(INFO, now.mono, vpn, "handshake answered with a certificate for other addresses", peer = %vpn, answered_by = %peer_label(&peer, &vpn_addrs), %from);
            return;
        }
        if let Some(r) = from.relay
            && !vpn_addrs.contains(&r.stamp)
        {
            tracing::debug!(peer = %vpn, %from, "dropping handshake message 2: the relay names another peer");
            return;
        }
        // Ignore an impostor's answer so the real lighthouse's message 2 can still complete.
        if self.lighthouse_impostor(ctl, &peer, &vpn_addrs, from, now.mono) {
            return;
        }
        let roles = (completed.role, completed.peer.role);
        let cs = self.session_from(&pki, now.mono, completed, peer.clone(), my_cert, &vpn_addrs);
        let (tries, started, rekey) = ctl
            .tunnels
            .with(vpn, |st| st.peer.tunnel().attempt_progress())
            .flatten()
            .expect("the round is open");
        let queued = ctl
            .tunnels
            .pending(vpn, |p| p.packet_store.len())
            .unwrap_or(0);
        tracing::debug!(
            peer = %peer_label(&peer, &vpn_addrs), %from,
            fingerprint = %peer.fingerprint,
            psk = %crate::logging::Opt(&cs.psk_id),
            common_networks = any_common,
            after = %crate::logging::Dur(now.mono.duration_since(started)),
            tries,
            rekey,
            queued,
            "handshake completed"
        );
        let remotes = ctl
            .tunnels
            .pending(vpn, |p| p.remotes.clone())
            .flatten()
            .unwrap_or_else(|| ctl.lighthouse.query_cache(&vpn_addrs));
        let hi = Arc::new(Session::new(SessionInit {
            peer: ctl.tunnels.entry(vpn_addrs[0]),
            vpn_addrs,
            local_index: index,
            remote_index,
            cs,
            remotes,
            reply: None,
            expires: true,
            remote: from.direct_addr(),
            cands: peer_cands,
            roles,
            level,
            epoch: out.epoch(),
            now: now.mono,
        }));
        hi.relay_state
            .set_advertised(&self.relays_for(&hi.vpn_addrs));
        if let Some(r) = from.relay {
            hi.relay_state.learn(self.relay_id(r.hop));
        }
        inc(&self.stats.handshakes_completed);
        ctl.hs.keys.proven(&hi.cs.peer_cert, now.mono);
        {
            let t = self.hostmap.read();
            self.check_duplicate_addrs(ctl, &t, &hi, now.mono);
        }
        // Install the session, send confirmation to the responder, and flush queued packets.
        let key = hi.vpn_addrs[0];
        #[cfg(test)]
        if let Some(a) = from.direct_addr() {
            let obs = crate::wiretap::PathObs::Handshake { from: a };
            crate::wiretap::path(key, obs);
        }
        if key == vpn {
            let answer = Answer::Peer(hi.local_index);
            let ev = Event::Completed {
                round: index,
                answer,
            };
            self.tunnel_event_on(ctl, now, vpn, ev, &hi, out);
        } else {
            let answer = Answer::Elsewhere;
            let p = self.tunnel_event(
                ctl,
                now,
                vpn,
                Event::Completed {
                    round: index,
                    answer,
                },
                out,
            );
            let ev = Event::Install(hi.local_index);
            self.tunnel_event_on(ctl, now, key, ev, &hi, out);
            if let Some(p) = p
                && !p.packet_store.is_empty()
            {
                self.flush_cached_packets(now, &hi, &hi.path.load(), p.packet_store, out);
            }
        }
        hi.remotes.refresh_from_handshake(&hi.vpn_addrs);
        if ctl.lighthouse.is_any_lighthouse_addr(&hi.vpn_addrs) {
            self.with_lighthouse(ctl, now, out, |lh, io| lh.keepalive(now, io));
        }
    }

    /// Sends packets queued during a handshake attempt over `hi` using `snap`.
    pub(crate) fn flush_cached_packets(
        &self,
        now: Now,
        hi: &Session,
        snap: &super::path::Snapshot,
        store: Vec<CachedPacket>,
        out: &mut dyn Transmit,
    ) {
        let mut buf = vec![0u8; super::MTU + super::HEADROOM + super::TAILROOM];
        let fw = self.firewall.load();
        for cp in store {
            if cp.firewall {
                let fp = match ParsedPacket::parse(&cp.packet, false) {
                    Ok(fp) => fp,
                    Err(e) => {
                        tracing::warn!(error = %e, "error while parsing outgoing packet for firewall check");
                        continue;
                    }
                };
                if let Err(reason) =
                    fw.check(now.mono, &fp, false, &hi.cs.peer_info(&hi.vpn_addrs), None)
                {
                    tracing::debug!(fw_packet = %fp, %reason, "dropping cached packet");
                    continue;
                }
            }
            let msg = Msg::new(cp.kind, &cp.packet);
            if self.send_to(now, hi, snap, None, msg, &mut buf, out) {
                inc(&self.stats.cached_packets_sent);
            }
        }
    }

    fn send_handshake_response(
        &self,
        now: Now,
        to: Via<'_>,
        msg: &[u8],
        hi: &Session,
        out: &mut dyn Transmit,
    ) {
        match to.relay {
            None => out.send_udp(to.addr, msg),
            Some(r) => {
                hi.relay_state.learn(self.relay_id(r.hop));
                self.send_via(now, &r.hop.path.load(), r.hop, r.stamp, msg, out);
            }
        }
        tracing::trace!(peer = %hi.peer(), to = %to, "handshake answer sent");
    }

    /// Confirms `hi` on its first authenticated inbound packet and logs the tunnel up.
    pub(crate) fn confirm_session(
        &self,
        ctl: &mut Control,
        now: Now,
        hi: &Arc<Session>,
        out: &mut dyn Transmit,
    ) {
        let ev = Event::FirstRx(hi.local_index);
        self.tunnel_event(ctl, now, hi.vpn_addrs[0], ev, out);
        if self.hostmap.read().contains(hi) {
            self.log_tunnel_up(ctl, now, hi);
        }
    }
}
