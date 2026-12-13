//! Handshake cryptography, message 1/2 handling, responder filtering, and
//! queued packets while a tunnel is establishing. Retry timing and lifecycle
//! transitions live in the session machine ([`super::tunnel`]).
//!
//! Each retry builds a fresh message 1 (new X25519 and ML-KEM ephemeral keys,
//! local index, and timestamp) and supersedes the previous round. Within a
//! single round, the exact same head and tail bytes are sent to every
//! candidate address and relay, all heads before all tails, so no AES-GCM
//! nonce is reused. When two PSKs are configured, the first
//! [`FALLBACK_AFTER`](crate::crypto::FALLBACK_AFTER) rounds use the primary
//! key and later rounds alternate so `[new, old]` reaches peers on either key.
//!
//! Building message 1 requires the peer's static key: the usable winner for
//! its address in the address book ([`super::book_io`]). If there is none, a
//! round sends a certificate request ([`crate::handshake::cert_request`])
//! instead and immediately retries once a reply supplies the key. From the
//! second message 1 of an attempt on (the first went unanswered), a
//! certificate request goes alongside it ([`Round::ask`]), so a peer that took a new key while we were
//! away (with no lighthouse to tell us) is still reached.
//!
//! # Responder
//!
//! A head is checked in this order: `mac1` (no DH, computed once), then
//! whether its ephemeral key is a head already waiting or a message 1
//! already answered (an exact copy, same length and SHA-256, has its new
//! path checked against the known peer and recorded or sent `p1`; any other
//! datagram under that key is dropped), then the DHs and payload, the
//! timestamp ([`ReplayTable::judge`]), the certificate (verified for the
//! book before `control` is taken, and not outranked by the book),
//! isolation, relay and initial-sync checks. A head that passes waits as a
//! [`PendingHead`] for its tail; one that fails is dropped, and its tail then
//! matches nothing. Nothing on head alone touches replay state, keys, or the
//! session machine.
//!
//! A tail is opened outside `control` (path checks, AEAD, ML-KEM key
//! validation), then, under `control`, its head is taken and classified
//! ([`message1`]), and its certificate is merged into the address book and
//! must then be the book's winner for its address
//! ([`Env::admit_handshake_cert`]); an answer caches `p1`/`p2` on the waiting session
//! ([`Reply`]), sends `p1` along every recorded head path and `p2` along the
//! tail's. A byte-identical copy of the tail gets `p2` again. A tail that
//! overtook its head matches nothing and is held briefly
//! ([`super::halves::OrphanTails`]); storing the head takes every datagram
//! held under its tail id, and they go through the same tail path once
//! `control` is released ([`Env::feed_orphans`]). One that fails to open is
//! dropped and the head keeps waiting for its real tail.
//!
//! # Initiator
//!
//! `p1`/`p2` are told apart and authenticated by their MACs before anything
//! changes; the first verified part waits in the round ([`Round::half`])
//! until the other arrives. A pair that does not open (halves of two
//! replies, after a responder restart) keeps the newer half. A complete
//! message 2 (or a certificate reply) has its certificate verified with
//! `control` released; the session is installed under `control` again, if
//! its round is still open and the book's winner for the address is the
//! certificate presented.

pub(crate) mod halves;
mod initiator;
pub(crate) mod released;
mod responder;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use clawbula_machines::isolation;

use super::conn_state::{ConnectionState, Peer};
#[cfg(test)]
pub(crate) use super::halves::HALF_TTL;
pub(crate) use super::halves::PendingIndexes;
use super::hostmap::HostMap;
use super::path::{Candidates, Remote, RolePreference};
use super::relay::{OwnedVia, Via};
use super::replay::ReplayTable;
use super::session::{PeerShared, Reply, Session, SessionInit};
use super::tunnel::{Event, Why};
use super::{Control, Env, PkiSnapshot, Stats, Transmit};
use crate::book::{Book, BookEntry};
use crate::cert::{CachedCertificate, Certificate};
use crate::config::Level;
use crate::firewall::PeerNetworks;
use crate::handshake::{Completed, Initiator, Part, cert_request};
use crate::logging::List;
use crate::overlay::Relation;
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
        init: Arc<Initiator>,
        my_cert: Arc<Certificate>,
    },
    CertRequest(Box<cert_request::Pending>),
}

/// One handshake retry round: wire bytes and reply reader state. Dropping it
/// zeroes the round's ephemeral X25519 and ML-KEM secrets.
pub struct Round {
    pub(crate) hello: Hello,
    /// Sent to every destination first: the head or certificate request
    /// (and [`Round::ask`]'s request).
    pub first: Vec<u8>,
    /// Sent to every destination after all `first`s: the tail, if any.
    pub second: Option<Vec<u8>>,
    /// Certificate request sent alongside message 1 from an attempt's second
    /// message 1 on (a peer that changed keys answers it with its new
    /// certificate); uses its own reply index tracked in [`Pending::asked`].
    pub(crate) ask: Option<(Box<cert_request::Pending>, Vec<u8>)>,
    /// The verified part of message 2 that came first, with its path.
    pub(crate) half: Option<(Part, Vec<u8>, OwnedVia)>,
}

impl std::fmt::Debug for Round {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Round")
            .field("hello", &self.hello)
            .field("half", &self.half.as_ref().map(|(p, b, _)| (p, b.len())))
            .finish_non_exhaustive()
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
    /// The vpn addresses whose remote list the attempt dials.
    pub remotes: Option<Vec<IpAddr>>,
    pub(crate) hinted: bool,
    /// Index of the companion certificate request ([`Round::ask`]) registered in `by_index`.
    pub(crate) asked: Option<u32>,
    /// Message 1 rounds built in this attempt: from the second on (the
    /// first went unanswered), a certificate request rides along.
    pub(crate) msg1_rounds: u8,
    /// The number of the last round build this attempt planned (from
    /// [`super::Control::next_build`]): a released build commits only if it
    /// is still the attempt's latest ([`super::released`]).
    pub(crate) build: u64,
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
    pub fn cache_packet(&mut self, p: CachedPacket, stats: &mut Stats) {
        if self.packet_store.len() < MAX_CACHED_PACKETS {
            self.packet_store.push(p);
            tracing::trace!(
                queued = self.packet_store.len(),
                "packet queued until the handshake completes"
            );
        } else {
            stats.cached_packets_dropped += 1;
            tracing::trace!(
                queued = self.packet_store.len(),
                "packet dropped, the handshake queue is full"
            );
        }
    }
}

pub struct Handshakes {
    /// Every pending index: our rounds by local index, peers' heads, answers
    /// and refusals by tail id.
    pub by_index: PendingIndexes,
    pub replay: ReplayTable,
    /// Tails that overtook their head ([`super::halves::OrphanTails`]).
    pub orphan_tails: super::halves::OrphanTails,
    /// The last message 1 timestamp we sent (Unix nanoseconds, monotonic).
    pub time: u64,
    /// The last round build's number ([`Pending::build`]).
    pub next_build: u64,
}

impl Handshakes {
    pub fn new() -> Handshakes {
        Handshakes {
            by_index: PendingIndexes::new(),
            replay: ReplayTable::default(),
            orphan_tails: Default::default(),
            time: 0,
            next_build: 0,
        }
    }

    pub(crate) fn alloc_build(&mut self) -> u64 {
        self.next_build += 1;
        self.next_build
    }
}

/// A completed handshake as the session it becomes (its keys derived, the
/// peer's networks resolved): from the PKI snapshot alone, so it runs with
/// the control lock released ([`super::released`]).
pub(crate) struct PreparedSession {
    local_index: u32,
    remote_index: u32,
    cs: ConnectionState,
    roles: (RolePreference, RolePreference),
    peer_epoch: u16,
    cands: Candidates,
}

impl PreparedSession {
    pub(crate) fn new(
        pki: &PkiSnapshot,
        now: Instant,
        c: Completed,
        peer: Peer,
        my_cert: Arc<Certificate>,
    ) -> Self {
        let overlay = pki.state.overlay();
        for n in peer.certificate.unsafe_networks() {
            if overlay.relation(n) == Relation::Inside {
                crate::rate_limited!(
                    WARN,
                    now,
                    peer.certificate.name(),
                    "peer certificate has an unsafe network inside the overlay range, ignoring it",
                    peer = %peer_label(&peer),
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
        let ca_name = Env::ca_name_for(pki, &peer);
        Self {
            local_index: c.local_index,
            remote_index: c.peer.index,
            roles: (c.role, c.peer.role),
            peer_epoch: c.peer.epoch,
            cands: Candidates::new(&c.peer.cands),
            cs: ConnectionState::from_completed(c, peer, my_cert, peer_networks, ca_name),
        }
    }

    /// Apply the path and isolation decision only after the control-side rechecks.
    fn into_init(
        self,
        vpn_addrs: &[IpAddr],
        level: Level,
        remote: Remote,
        reply: Option<Reply>,
        now: Instant,
        epoch: u64,
    ) -> SessionInit {
        SessionInit {
            vpn_addrs: vpn_addrs.to_vec(),
            local_index: self.local_index,
            remote_index: self.remote_index,
            cs: self.cs,
            roles: self.roles,
            peer_epoch: self.peer_epoch,
            cands: if isolation::shares_candidates(level) {
                self.cands
            } else {
                Candidates::EMPTY
            },
            remote,
            level,
            reply,
            now,
            epoch,
            expires: true,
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
        #[cfg(test)]
        let i = crate::random::fold_index(i);
        if i != 0 {
            return i;
        }
    }
}

fn peer_label(peer: &CachedCertificate) -> crate::logging::Peer<'_> {
    crate::logging::Peer {
        name: peer.certificate.name(),
        addr: peer
            .certificate
            .networks()
            .first()
            .map(|n| n.addr())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
    }
}

/// Rate-limited warning for a peer that knows our PSK but presented an invalid certificate.
fn refuse_cert(now: Instant, from: Via, raw: &[u8], e: &crate::cert::CertError) {
    if !tracing::enabled!(tracing::Level::WARN) {
        return;
    }
    let name = Certificate::unmarshal(raw)
        .map(|c| c.name().to_string())
        .unwrap_or_default();
    crate::rate_limited!(WARN, now, from.addr.ip(), "handshake refused: invalid peer certificate", %from, cert_name = name, error = %e);
}

fn refuse_own_addr(now: Instant, from: Via, peer: &CachedCertificate) {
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

/// Allocates a non-zero local index unused by any live session or pending index.
pub(crate) fn allocate_index(by_index: &PendingIndexes, hostmap: &HostMap) -> Option<u32> {
    #[cfg(test)]
    if let Some(i) = crate::random::freed_indexes()
        .into_iter()
        .find(|&i| index_free(by_index, hostmap, i))
    {
        return Some(i);
    }
    for _ in 0..32 {
        let i = generate_index();
        if index_free(by_index, hostmap, i) {
            return Some(i);
        }
    }
    tracing::error!("failed to generate a unique local index");
    None
}

pub(crate) fn index_free(by_index: &PendingIndexes, hostmap: &HostMap, i: u32) -> bool {
    i != 0 && !by_index.contains_key(&i) && hostmap.get(i).is_none()
}

/// Returns a strictly monotonic wall-clock timestamp for outbound message 1
/// (`last`: the previous one) so small backward clock steps do not look like
/// replays to peers. If the wall clock jumps backward past
/// [`MAX_CLOCK_SKEW`](super::MAX_CLOCK_SKEW), resets to `now` so RTC-less
/// hosts are not permanently wedged on skew.
pub(crate) fn next_handshake_time(last: &mut u64, now: Now) -> u64 {
    let skew = super::MAX_CLOCK_SKEW.as_nanos() as u64;
    let jumped_back = last.saturating_sub(now.unix_nanos) > skew;
    let t = if jumped_back {
        now.unix_nanos.max(1)
    } else {
        now.unix_nanos.max(last.saturating_add(1))
    };
    if jumped_back {
        tracing::warn!(
            by = %crate::logging::Dur(std::time::Duration::from_nanos(*last - now.unix_nanos)),
            "wall clock jumped backward past max skew; resetting handshake timestamp"
        );
    }
    *last = t;
    t
}

impl Env {
    /// Allocates a non-zero local index unused by any active session or pending round.
    pub(crate) fn allocate_index(&self, ctl: &Control) -> Option<u32> {
        allocate_index(&ctl.hs.by_index, &ctl.hostmap)
    }

    fn ca_name_for(pki: &PkiSnapshot, cert: &CachedCertificate) -> Option<String> {
        pki.state
            .ca_pool()
            .cas()
            .get(&cert.signer_fingerprint)
            .map(|c| c.certificate.name().to_string())
    }

    /// Builds a session for the certificate's primary address (creating its shared state
    /// with the first session) and puts it in the peer cell, not yet
    /// installed. Returns its local index.
    pub(crate) fn new_session(&self, ctl: &mut Control, init: SessionInit) -> u32 {
        let id = init.local_index;
        let (now, epoch, vpn) = (init.now, init.epoch, init.vpn_addrs[0]);
        let seq = ctl.next_seq;
        ctl.next_seq += 1;
        let st = ctl.tunnels.entry(vpn);
        let data = ctl.hostmap.peer_data_mut(vpn);
        let sh = data
            .shared
            .get_or_insert_with(|| PeerShared::new(now, epoch));
        let s = Session::new(init, sh, seq);
        st.publish(Some(data));
        ctl.hostmap.insert(s);
        id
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
        cb: impl FnOnce(&mut Pending, &mut Stats),
    ) -> Option<u32> {
        let key = self.tunnel_key(ctl, vpn);
        if self.peer_level(&ctl.book.table, vpn, now) == Level::None {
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
        if let Some(hi) = ctl
            .hostmap
            .session_by_vpn(vpn)
            .filter(|h| !h.expired(now.mono))
        {
            return Some(hi.local_index);
        }
        cb(ctl.tunnels.pending(key)?, &mut ctl.stats);
        None
    }

    /// The usable certificate for `vpn` in `book`.
    pub(crate) fn peer_entry<'a>(
        &self,
        book: &'a Book,
        vpn: IpAddr,
        now: Now,
    ) -> Option<&'a BookEntry> {
        book.resolve_usable(self.pki.state.ca_pool(), vpn, now.unix_secs())
    }

    /// Returns the isolation level for `vpn`, defaulting to `Direct` while its
    /// certificate is unknown.
    pub(crate) fn peer_level(&self, book: &Book, vpn: IpAddr, now: Now) -> Level {
        self.peer_entry(book, vpn, now)
            .map_or(Level::Direct, |e| self.level_of(e.cert()))
    }

    /// Returns the isolation level used when sending handshake/cert-request rounds
    /// to `vpn`. Before a peer's certificate is known, falls back to the strictest
    /// configured rule so direct packets are never sent to a potentially isolated peer.
    pub(crate) fn sending_level(&self, book: &Book, vpn: IpAddr, now: Now) -> Level {
        let peer = match self.peer_entry(book, vpn, now) {
            Some(e) => Some(self.level_of(e.cert())),
            // Lighthouses always use Direct (see `level_of`).
            None if self.settings.relays.contains(&vpn) => Some(Level::Direct),
            None => None,
        };
        clawbula_machines::node::round_level(peer, self.isolation.lowest())
    }

    /// Returns the effective isolation level for `cert`. Configured relays are
    /// always `Direct`; on a lighthouse (which has no relays), `Relay` becomes `None`.
    pub(crate) fn level_of(&self, cert: &Certificate) -> Level {
        let s = &self.settings;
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
        hid: u32,
        why: Why,
        out: &mut dyn Transmit,
    ) {
        let Some(key) = ctl.hostmap.get(hid).map(|h| h.vpn_addrs[0]) else {
            return;
        };
        self.tunnel_event(ctl, now, key, Event::Rekey { index: hid, why }, out);
    }

    /// Extracts the peer's VPN addresses and whether any overlap our VPN networks;
    /// returns `None` if the certificate has no networks or claims one of our own.
    fn validate_peer_cert(
        pki: &PkiSnapshot,
        now: Instant,
        from: Via,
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

    /// Whether a packet from `from` may come from the peer `vpn_addrs` at
    /// isolation `level`: the remote allow list (direct packets), isolation,
    /// and for relayed packets an accepted relay naming the peer.
    fn path_ok(&self, hosts: &HostMap, from: Via, vpn_addrs: &[IpAddr], level: Level) -> bool {
        if let Some(a) = from.direct_addr()
            && !self.remote_allow.allow(a.ip())
        {
            return false;
        }
        if !isolation::takes(level, from.is_relayed()) {
            return false;
        }
        // A relay that is not ours is trusted only as the peer's path.
        from.accepts(vpn_addrs, |r| {
            let relay = Remote::Relay(r.relay_id);
            hosts
                .path_to(vpn_addrs[0])
                .is_some_and(|snap| relay == snap.remote() || relay == snap.gates.heard)
        })
    }
}
