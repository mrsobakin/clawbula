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

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use clawbula_machines::isolation;

use super::book_io::PeerCert;
use super::conn_state::{ConnectionState, Peer};
use super::halves::{
    Fingerprint, HeadCrypto, Known, Orphan, OrphanVia, PendingHead, PendingKind, ReplyRef,
    Unstored, fingerprint, same_bytes,
};
pub(crate) use super::halves::{HALF_TTL, PendingIndexes};
use super::hostmap::HostMap;
use super::path::{Candidates, Remote, RolePreference, role_preference};
use super::relay::{OwnedVia, Via};
use super::released::{Msg2Error, Msg2Job, Msg2Result};
use super::replay::{ReplayTable, Stale};
use super::send::Msg;
use super::session::{PeerShared, Reply, Session, SessionInit};
use super::tunnel::{Answer, Event, Message1, Order, Why, message1};
use super::{Control, Env, PkiSnapshot, Stats, Transmit};
use crate::book::{Book, BookEntry};
use crate::cert::{CachedCertificate, CertError, Certificate};
use crate::config::Level;
use crate::crypto::dh::PublicKey;
use crate::firewall::PeerNetworks;
use crate::handshake::{Completed, HandshakeError, Head, Initiator, Msg1, Part, cert_request};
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
        init: Arc<Initiator>,
        my_cert: Arc<Certificate>,
    },
    CertRequest(Box<cert_request::Pending>),
}

/// What a datagram for one of our rounds turned out to be.
enum Got {
    /// A certificate reply, still to verify.
    Cert(Vec<u8>),
    /// Both parts of message 2, to read with the control lock released.
    Pair(Box<super::released::Msg2Pair>),
    /// Authenticated, and buffered or dropped.
    Held,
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
    /// Tail ids whose message 2 is being built with the control lock
    /// released ([`Env::answered`]), with the copies of their tail that
    /// came meanwhile (each answered as a copy once it is answered).
    pub answering: std::collections::HashMap<u32, Vec<(OwnedVia, Vec<u8>)>>,
}

impl Handshakes {
    pub fn new() -> Handshakes {
        Handshakes {
            by_index: PendingIndexes::new(),
            replay: ReplayTable::default(),
            answering: std::collections::HashMap::new(),
        }
    }

    /// Holds a copy of tail `id`'s datagram while its message 2 is built:
    /// true if it is being built.
    pub(crate) fn hold_copy(&mut self, id: u32, via: Via, buf: &[u8]) -> bool {
        let Some(held) = self.answering.get_mut(&id) else {
            return false;
        };
        if held.len() < super::halves::MAX_HEAD_VIAS {
            held.push((via.to_owned(), buf.to_vec()));
        }
        true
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
        if self.peer_level(&ctl.book, vpn, now) == Level::None {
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

    /// Handles a datagram under the ephemeral key `e` of a head that already
    /// waits for its tail or was answered, arriving along `from`. Only an
    /// exact copy (length and SHA-256 `fp` of the head) is a copy: the
    /// initiator sends one head per `e`, so anything else is dropped and a
    /// PSK holder cannot reflect `p1` with short forgeries. An exact copy's
    /// path is checked against the authenticated peer, then recorded
    /// (waiting: it gets `p1` too) or sent the cached `p1`. Returns false if
    /// `e` is unknown.
    pub(crate) fn head_copy(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        e: &PublicKey,
        fp: &Fingerprint,
        out: &mut dyn Transmit,
    ) -> bool {
        match ctl.hs.by_index.known(e, now.mono) {
            None => false,
            Some(Known::Head(h)) => {
                let c = &h.crypto;
                if !same_bytes(&c.head_fp, fp) {
                    crate::rate_limited!(DEBUG, now.mono, c.vpn_addrs[0], "handshake copy refused: not the head it names", %from, peer = %peer_label(&c.peer));
                } else if !self.path_ok(&ctl.hostmap, from, &c.vpn_addrs, c.level) {
                    crate::rate_limited!(DEBUG, now.mono, c.vpn_addrs[0], "handshake copy refused: path not allowed for the peer", %from, peer = %peer_label(&c.peer));
                } else if h.vias.len() < super::halves::MAX_HEAD_VIAS
                    && !h.vias.iter().any(|v| v.same(from))
                {
                    h.vias.push(from.to_owned());
                }
                true
            }
            Some(Known::Reply(r)) => {
                let Some(hid) = ctl.tunnels.answered(r.vpn).filter(|s| *s == r.session) else {
                    return false;
                };
                let Some(hi) = ctl.hostmap.get(hid) else {
                    return false;
                };
                let Some(reply) = hi.reply.as_ref().filter(|x| x.ephemeral == *e) else {
                    return false;
                };
                if !same_bytes(&reply.head_fp, fp) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: not the head it names", %from, peer = %hi.peer());
                } else if !self.path_ok(&ctl.hostmap, from, &hi.vpn_addrs, hi.level) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: path not allowed for the peer", %from, peer = %hi.peer());
                } else if reply.p1.len() <= fp.0 {
                    self.resend(ctl, now, from, hid, |r| &r.p1, out);
                }
                true
            }
        }
    }

    /// Responder handling for a head read (DHs, payload), with its
    /// datagram's fingerprint and its certificate checked
    /// ([`verify_peer_cert`]). A head that passes waits for its tail; one
    /// refused is dropped. Never touches replay state, keys or the session
    /// machine.
    pub(crate) fn accept_head(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        (head, fp): (Head, Fingerprint),
        checked: Result<PeerCert, CertError>,
        out: &mut dyn Transmit,
    ) -> Option<(u32, Vec<Orphan>)> {
        if self.head_copy(ctl, now, from, head.ephemeral(), &fp, out) {
            return None;
        }
        let id = head.tail_id();
        let peer_static = *head.peer_static();
        let stamp = head.stamp();
        match ctl.hs.replay.judge(&peer_static, stamp, now.unix_nanos) {
            Ok(false) => {}
            // A copy of an accepted stamp under another ephemeral key, or older.
            Ok(true) | Err(Stale::Replayed) => {
                self.replayed(ctl, from);
                return None;
            }
            Err(Stale::Skewed(skew)) => {
                ctl.stats.handshakes_stale += 1;
                crate::rate_limited!(INFO, now.mono, from.addr.ip(), "handshake refused: clock skew", %from, error = %skew);
                return None;
            }
        }
        let checked = match checked {
            Ok(c) => c,
            Err(e) => {
                refuse_cert(now.mono, from, &head.payload().cert, &e);
                return None;
            }
        };
        let peer = &checked.peer;
        let addrs = Self::validate_peer_cert(&self.pki, now.mono, from, peer)?;
        // Checked again, and merged, when the tail comes.
        if self.book_outranks(ctl, &checked.book) {
            ctl.stats.handshakes_superseded += 1;
            crate::rate_limited!(INFO, now.mono, addrs.0[0], "handshake refused: the address book holds a newer certificate or a revocation for the peer", %from, peer = %peer_label(peer), fingerprint = %peer.fingerprint);
            return None;
        }
        if self.sync_holds(ctl, addrs.0[0]) {
            ctl.stats.handshakes_held += 1;
            crate::rate_limited!(DEBUG, now.mono, addrs.0[0], "handshake held: waiting for the initial address book sync", %from, peer = %peer_label(peer));
            return None;
        }
        let level = self.level_of(&peer.certificate);
        // Relayed heads must arrive via an accepted relay naming this sender
        // (the same head may still come along an allowed path).
        if !self.path_ok(&ctl.hostmap, from, &addrs.0, level) {
            crate::rate_limited!(DEBUG, now.mono, addrs.0[0], "handshake refused: isolation, or not through one of our relays naming the peer", %from, peer = %peer_label(peer), ?level);
            return None;
        }
        let crypto = Arc::new(HeadCrypto::new((head, fp), checked, addrs, level));
        let expires = now.mono + HALF_TTL;
        let pending = PendingHead {
            crypto,
            vias: vec![from.to_owned()],
            expires,
        };
        match ctl
            .hs
            .by_index
            .add_head((peer_static, stamp), pending, now.mono)
        {
            Ok(()) => {
                ctl.deadline_moved();
                tracing::trace!(%from, tail_id = id, "handshake head waits for its tail");
                // Its tail may have overtaken it.
                let orphans = ctl.orphan_tails.take(id, now.mono);
                Some((id, orphans))
            }
            // Never replace a live index; the initiator's next round draws another.
            Err(Unstored::Taken) => {
                tracing::debug!(%from, tail_id = id, "handshake head dropped: its tail id is taken");
                None
            }
            Err(why) => {
                crate::rate_limited!(DEBUG, now.mono, from.addr.ip(), "handshake head refused", %from, ?why);
                None
            }
        }
    }

    /// Feeds datagrams held under tail id `id` (taken once a head for `id`
    /// was stored) through the normal tail paths. Each goes where the
    /// classification sends `id` at that moment: the waiting head's tail
    /// path until one opens, then the answered message 1's copy path (`p2`
    /// again only for a byte-identical copy); anything else drops the rest.
    /// So a forged datagram held under a real tail id never shadows the real
    /// tail. A relayed one whose hop session is gone is dropped.
    pub(crate) fn feed_orphans(
        &self,
        ctl: &mut Control,
        now: Now,
        id: u32,
        orphans: Vec<Orphan>,
        out: &mut dyn Transmit,
    ) {
        for o in orphans {
            let Some(via) = self.orphan_via(ctl, now, o.via) else {
                continue;
            };
            let kind = ctl.hs.by_index.kind(id).cloned();
            match kind {
                Some(PendingKind::Tail) => {
                    self.handle_tail(ctl, now, via, id, &o.bytes, None);
                }
                Some(PendingKind::Reply(r)) => {
                    self.handle_tail_copy(ctl, now, via, r.session, &o.bytes, out);
                }
                _ => return,
            }
        }
    }

    /// The path an orphan came by, its relay hop re-resolved: `None` if that
    /// session is gone or expired.
    fn orphan_via(&self, ctl: &Control, now: Now, via: OrphanVia) -> Option<OwnedVia> {
        match via {
            OrphanVia::Direct(addr) => Some(OwnedVia { addr, relay: None }),
            OrphanVia::Relayed {
                addr,
                hop,
                hop_vpn,
                stamp,
                own,
            } => {
                let s = ctl
                    .hostmap
                    .by_index(hop)
                    .filter(|s| s.vpn_addrs[0] == hop_vpn && !s.expired(now.mono))?;
                Some(OwnedVia {
                    addr,
                    relay: Some(super::relay::Relayed {
                        hop,
                        hop_vpn,
                        relay_id: self.relay_id(s),
                        stamp,
                        own,
                    }),
                })
            }
        }
    }

    fn replayed(&self, ctl: &mut Control, from: Via) {
        ctl.stats.handshakes_replayed += 1;
        tracing::debug!(%from, "handshake refused: timestamp is not newer than the last accepted handshake");
    }

    /// A datagram starting with the tail id `id` of a waiting head. Checks
    /// the path, then has the tail opened (AEAD, ML-KEM key validation) with
    /// the control lock released ([`Env::read_tail`] commits it), so forged
    /// tails never take it (the head waits for its real tail until it
    /// expires). `or_head`: one that does not open is then tried as a head
    /// (a datagram, not an orphan), its message 1 rate limit spent if so.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_tail(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        id: u32,
        buf: &[u8],
        or_head: Option<bool>,
    ) {
        let crypto = ctl.hs.by_index.head(id).expect("pending tail").clone();
        if !self.path_ok(&ctl.hostmap, from, &crypto.vpn_addrs, crypto.level) {
            crate::rate_limited!(DEBUG, now.mono, crypto.vpn_addrs[0], "handshake tail refused: path not allowed for the peer", %from, peer = %peer_label(&crypto.peer));
            return;
        }
        let job = super::released::TailJob {
            id,
            crypto,
            via: from.to_owned(),
            buf: buf.to_vec(),
            or_head,
        };
        ctl.released.push(super::released::Job::Tail(Box::new(job)));
    }

    /// Commits a tail read with the control lock released: answers it
    /// ([`Env::answer_tail`]); one that does not open is tried as a head
    /// if it may be one.
    pub(crate) fn read_tail(
        &self,
        ctl: &mut Control,
        now: Now,
        j: super::released::TailJob,
        r: Result<Msg1, HandshakeError>,
        out: &mut dyn Transmit,
    ) {
        let (from, id, crypto) = (j.via.as_via(), j.id, &j.crypto);
        match r {
            Ok(msg1) => {
                self.note_now(ctl, now);
                self.answer_tail(ctl, now, from, (id, crypto), msg1, &j.buf, out);
            }
            Err(HandshakeError::BadKemKey) => {
                // The tail opened: the initiator itself sent an invalid key.
                ctl.stats.handshakes_bad_kem_key += 1;
                crate::rate_limited!(INFO, now.mono, crypto.vpn_addrs[0], "handshake refused: invalid ML-KEM key", %from, peer = %peer_label(&crypto.peer));
                self.note_now(ctl, now);
                ctl.hs.by_index.take_head(id, crypto, now.mono);
            }
            Err(e) => {
                tracing::trace!(%from, error = %e, "a datagram for a waiting head is not its tail");
                if let Some(admitted) = j.or_head
                    && crate::wire::is_msg1_len(j.buf.len())
                {
                    self.handle_msg1(ctl, now, from, &j.buf, false, admitted, out);
                }
            }
        }
    }

    /// Answers a complete message 1 (its head `crypto` waiting under tail id
    /// `id`, its `tail` just opened). The new session stays unconfirmed (in
    /// the session machine's `next` slot) until the initiator's first
    /// authenticated packet; copies of the head and tail get the cached parts.
    #[allow(clippy::too_many_arguments)]
    fn answer_tail(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        (id, crypto): (u32, &Arc<HeadCrypto>),
        msg1: Msg1,
        tail: &[u8],
        out: &mut dyn Transmit,
    ) {
        // Gone if a newer head replaced it, or it expired; or answered
        // meanwhile (a copy of the tail read on another worker): the copy
        // path then, as for any copy of an answered tail.
        let Some(pending) = ctl.hs.by_index.take_head(id, crypto, now.mono) else {
            if let Some(PendingKind::Reply(r)) = ctl.hs.by_index.kind(id).cloned() {
                self.handle_tail_copy(ctl, now, from, r.session, tail, out);
            } else {
                ctl.hs.hold_copy(id, from, tail);
            }
            return;
        };
        let (peer, vpn_addrs, level) = (&crypto.peer, &crypto.vpn_addrs, crypto.level);
        let peer_static = *crypto.head.peer_static();
        let stamp = crypto.head.stamp();
        let copy = match ctl.hs.replay.judge(&peer_static, stamp, now.unix_nanos) {
            Ok(copy) => copy,
            Err(Stale::Replayed) => {
                self.replayed(ctl, from);
                return;
            }
            Err(Stale::Skewed(skew)) => {
                ctl.stats.handshakes_stale += 1;
                crate::rate_limited!(INFO, now.mono, from.addr.ip(), "handshake refused: clock skew", %from, error = %skew);
                return;
            }
        };
        if self.sync_holds(ctl, vpn_addrs[0]) {
            ctl.stats.handshakes_held += 1;
            return;
        }
        // A waiting session for this ephemeral key would have caught the head
        // as a copy, so this is a new message 1 (or a replay of one).
        let order = Order {
            time: stamp,
            initiator: peer_static,
        };
        let ours_wins = !vpn_addrs.iter().all(|a| ctl.tunnels.answers(*a, order));
        let verdict = message1(copy, false, ours_wins);
        match verdict {
            Message1::Replayed | Message1::Again => {
                self.replayed(ctl, from);
                return;
            }
            // Record the timestamp even when crossed so copies are still rejected.
            Message1::Crossed | Message1::Answer => {
                let not_after = peer.certificate.not_after();
                ctl.hs
                    .replay
                    .accept(&peer_static, stamp, not_after, now.unix_secs());
            }
        }
        if verdict == Message1::Crossed {
            ctl.stats.handshakes_crossed += 1;
            tracing::debug!(%from, peer = %peer_label(peer), "handshake not answered: ours crosses it and wins");
            return;
        }
        // Re-checked against the book it installs under: the certificate
        // must be the winner for its address once merged (older sessions it
        // supersedes are evicted here).
        if !self.admit_handshake_cert(ctl, now, &crypto.book, out) {
            return;
        }
        let Some(local_index) = self.allocate_index(ctl) else {
            return;
        };
        let payload = msg1.payload();
        let cands = if isolation::shares_candidates(level) {
            ctl.lighthouse.own_candidates()
        } else {
            Vec::new()
        };
        let role = role_preference(
            self.settings.am_lighthouse,
            vpn_addrs.iter().any(|a| ctl.lighthouse.is_static_host(*a)),
        );
        let hello = (
            local_index,
            role,
            self.answer_epoch(ctl, vpn_addrs[0], payload.epoch),
        );
        // Message 2 is built with the control lock released, its index
        // reserved meanwhile ([`Env::answered`] commits it).
        ctl.hs.by_index.reserve(local_index);
        ctl.hs.answering.insert(id, Vec::new());
        let job = super::released::RespondJob {
            msg1: Some(msg1),
            pki: self.pki.clone(),
            hello,
            cands,
            id,
            crypto: crypto.clone(),
            vias: pending.vias,
            from: from.to_owned(),
            tail_fp: fingerprint(tail),
            order,
            now_mono: now.mono,
        };
        ctl.released
            .push(super::released::Job::Respond(Box::new(job)));
    }

    /// Commits message 2 built with the control lock released, re-checking
    /// what may have changed since its message 1 was accepted: the book
    /// still holds the certificate admitted (not outranked by a newer one or
    /// a revocation), our own handshake toward the peer has not crossed it
    /// and won, and the initial sync does not hold the peer back. A failed
    /// re-check drops it (the initiator's next round goes through).
    pub(crate) fn answered(
        &self,
        ctl: &mut Control,
        now: Now,
        j: super::released::RespondJob,
        respond: Result<super::released::Answer, HandshakeError>,
        out: &mut dyn Transmit,
    ) {
        let super::released::RespondJob {
            hello: (local_index, ..),
            id,
            crypto,
            vias,
            from,
            tail_fp,
            order,
            ..
        } = j;
        let from = from.as_via();
        ctl.hs.by_index.unreserve(local_index);
        // Copies of the tail that came while it was built: answered as
        // copies once it is answered (dropped with it if it is not).
        let copies = ctl.hs.answering.remove(&id).unwrap_or_default();
        let e = *crypto.head.ephemeral();
        let (peer, vpn_addrs, level) = (&crypto.peer, &crypto.vpn_addrs, crypto.level);
        if self.book_outranks(ctl, &crypto.book) {
            ctl.stats.handshakes_superseded += 1;
            #[cfg(test)]
            crate::wiretap::seam_dropped("message 2 for a certificate the book outranks now");
            return;
        }
        if !vpn_addrs.iter().all(|a| ctl.tunnels.answers(*a, order)) {
            ctl.stats.handshakes_crossed += 1;
            #[cfg(test)]
            crate::wiretap::seam_dropped("message 2 crossed by our own handshake");
            tracing::debug!(%from, peer = %peer_label(peer), "handshake not answered: ours crossed it meanwhile and wins");
            return;
        }
        if self.sync_holds(ctl, vpn_addrs[0]) {
            ctl.stats.handshakes_held += 1;
            return;
        }
        let (p1, p2, completed) = match respond {
            Ok(x) => x,
            Err(e) => {
                crate::rate_limited!(WARN, now.mono, from.addr.ip(), "cannot answer a handshake", %from, peer = %peer_label(peer), error = %e);
                return;
            }
        };
        #[cfg(test)]
        {
            crate::wiretap::record(crate::wiretap::Sent::Msg2, &p1);
            crate::wiretap::record(crate::wiretap::Sent::Msg2Tail, &p2);
        }
        debug_assert_eq!(completed.local_index, local_index);
        // Prefer a direct path: the first head's, else the tail's.
        let remote = vias
            .iter()
            .find_map(|v| v.as_via().direct_addr())
            .map_or_else(|| self.via_remote(from), Remote::Direct);
        let key = vpn_addrs[0];
        let reply = Reply {
            ephemeral: e,
            tail_id: id,
            head_fp: crypto.head_fp,
            tail_fp,
            p1: p1.clone().into_boxed_slice(),
            p2: p2.clone().into_boxed_slice(),
            resends: 0,
        };
        let init =
            completed.into_init(vpn_addrs, level, remote, Some(reply), now.mono, out.epoch());
        let hid = self.new_session(ctl, init);
        if let Some(hi) = ctl.hostmap.get(hid) {
            tracing::debug!(
                peer = %hi.peer(), %from,
                fingerprint = %hi.cs.peer_cert.fingerprint,
                psk = %crate::logging::Opt(&hi.cs.psk_id),
                common_networks = crypto.any_common,
                "handshake answered"
            );
        }
        ctl.deadline_moved();
        ctl.hs.by_index.add_reply(
            id,
            ReplyRef {
                vpn: key,
                session: local_index,
                ephemeral: e,
            },
        );
        // Answered can move the path immediately. Record the authenticated
        // source before the machine uses it, just as on the initiator.
        #[cfg(test)]
        {
            let obs = crate::wiretap::PathObs::Handshake { from: remote };
            crate::wiretap::path(key, obs);
        }
        let ev = Event::Answered(hid);
        self.tunnel_event_on(ctl, now, key, ev, hid, out);
        if ctl.tunnels.answered(key) != Some(hid) {
            ctl.hs.by_index.forget_reply(id, local_index);
        }
        for v in &vias {
            self.send_handshake_response(ctl, now, v.as_via(), &p1, hid, out);
        }
        self.send_handshake_response(ctl, now, from, &p2, hid, out);
        for (via, buf) in copies {
            self.handle_tail_copy(ctl, now, via.as_via(), hid, &buf, out);
        }
        ctl.lighthouse.refresh_remote(vpn_addrs);
        ctl.stats.handshakes_completed += 1;
        if ctl.lighthouse.is_any_lighthouse_addr(vpn_addrs) {
            // Immediately query the lighthouse so it reports our observed address.
            self.with_lighthouse(ctl, now, out, |lh, io| lh.keepalive(now, io));
        }
    }

    /// A datagram starting with the tail id of an answered message 1 whose
    /// session `session` waits: an exact copy of the tail (same length and
    /// SHA-256, so a truncated or altered one never amplifies) gets the
    /// cached `p2` along its path. Returns false if it is not that tail (the
    /// caller tries it as a head).
    pub(crate) fn handle_tail_copy(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        session: u32,
        buf: &[u8],
        out: &mut dyn Transmit,
    ) -> bool {
        let Some(hi) = ctl.hostmap.by_index(session) else {
            return false;
        };
        let Some(reply) = hi.reply.as_ref() else {
            return false;
        };
        if buf.len() != reply.tail_fp.0 || !same_bytes(&reply.tail_fp, &fingerprint(buf)) {
            return false;
        }
        if !self.path_ok(&ctl.hostmap, from, &hi.vpn_addrs, hi.level) {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: path not allowed for the peer", %from, peer = %hi.peer());
            return true;
        }
        self.resend(ctl, now, from, session, |r| &r.p2, out);
        true
    }

    fn resend(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        session: u32,
        part: impl FnOnce(&Reply) -> &[u8],
        out: &mut dyn Transmit,
    ) {
        if let Some(reply) = ctl.hostmap.get_mut(session).and_then(|h| h.reply.as_mut())
            && reply.take_resend()
        {
            let packet = part(reply).to_vec();
            ctl.stats.handshakes_resent += 1;
            self.send_handshake_response(ctl, now, from, &packet, session, out);
        }
    }

    /// Deregisters session `hid`'s cached reply (its tail id) once it is no
    /// longer the waiting session: confirmed, expired or evicted.
    pub(crate) fn settle_reply(&self, ctl: &mut Control, hid: u32) {
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
        let Some(r) = hi.reply.as_ref() else {
            return;
        };
        let tail_id = r.tail_id;
        let waiting = ctl.tunnels.answered(hi.vpn_addrs[0]) == Some(hid);
        if !waiting {
            ctl.hs.by_index.forget_reply(tail_id, hid);
        }
    }

    /// Processes a certificate-request reply for `vpn`, verified
    /// ([`verify_peer_cert`]): merges it into the address book and acts on
    /// the outcome ([`Env::merge_offered`]); a newly known key retries a
    /// waiting attempt at once.
    pub(crate) fn offered_cert(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        checked: Result<PeerCert, CertError>,
        out: &mut dyn Transmit,
    ) {
        let checked = match checked {
            Ok(c) => c,
            Err(e) => {
                crate::rate_limited!(DEBUG, now.mono, vpn, "ignoring a certificate reply that does not verify", peer = %vpn, error = %e);
                return;
            }
        };
        let addr = checked.book.addr();
        if addr != vpn {
            crate::rate_limited!(DEBUG, now.mono, vpn, "ignoring a certificate reply for another host", peer = %vpn);
            return;
        }
        if self.pki.state.is_vpn_addr(addr) {
            return;
        }
        self.merge_offered(ctl, now, checked.book, out);
    }

    /// Handles a datagram matching our round or certificate request `index`
    /// (a part of message 2 or a certificate reply). Returns false if it does
    /// not authenticate, so the caller can try it as a head.
    pub(crate) fn handle_msg2(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        (index, vpn): (u32, IpAddr),
        packet: &[u8],
    ) -> bool {
        if let Some(addr) = from.direct_addr()
            && !self.remote_allow.allow(addr.ip())
        {
            crate::rate_limited!(DEBUG, now.mono, addr.ip(), "handshake refused: lighthouse.remote_allow_list denies the address", %from);
            return true;
        }
        self.note_now(ctl, now);
        let Some(got) = self.read_reply(ctl, from, vpn, index, packet) else {
            return false;
        };
        // Reading message 2 (DHs, decapsulation) and verifying a
        // certificate run with the control lock released ([`super::released`]).
        let (pki, now_secs) = (self.pki.clone(), now.unix_secs());
        match got {
            Got::Held => {}
            Got::Cert(der) => {
                let job = super::released::CertJob {
                    vpn,
                    der,
                    pki,
                    now_secs,
                };
                ctl.released.push(super::released::Job::Cert(Box::new(job)));
            }
            Got::Pair(pair) => {
                let job = super::released::Msg2Job {
                    vpn,
                    index,
                    pair: *pair,
                    pki,
                    now_secs,
                    now_mono: now.mono,
                };
                ctl.released.push(super::released::Job::Msg2(Box::new(job)));
            }
        }
        true
    }

    /// Reads a datagram for round (or certificate request) `index` of the
    /// attempt for `vpn`: `None` if it does not authenticate.
    fn read_reply(
        &self,
        ctl: &mut Control,
        from: Via,
        vpn: IpAddr,
        index: u32,
        packet: &[u8],
    ) -> Option<Got> {
        let st = ctl.tunnels.get_mut(vpn)?;
        let open = st.peer.tunnel().open_round()?;
        // Relayed replies must arrive via one of our relays or one we sent
        // message 1 through; the relay stamp is verified after cert parsing.
        let last_relays = st.payload().map_or(&[][..], |p| &p.last_relays[..]);
        let relay_ok = match from.relay {
            Some(r) if !r.own => ctl
                .hostmap
                .get(r.hop)
                .is_some_and(|h| h.vpn_addrs.iter().any(|a| last_relays.contains(a))),
            _ => true,
        };
        let round = st.round_mut(open)?;
        let req = if index == open {
            match &round.hello {
                Hello::CertRequest(req) => Some(req),
                Hello::Msg1 { .. } => None,
            }
        } else {
            Some(&round.ask.as_ref().filter(|(req, _)| req.id == index)?.0)
        };
        if let Some(req) = req {
            let cert = req.read(packet)?;
            if !relay_ok {
                tracing::debug!(peer = %vpn, %from, "dropping a certificate reply: not through a relay we use");
                return Some(Got::Held);
            }
            return Some(Got::Cert(cert));
        }
        let Hello::Msg1 { init, my_cert } = &round.hello else {
            return None;
        };
        // Unauthenticated datagrams never change the round.
        let part = init.part(packet)?;
        if !relay_ok {
            tracing::debug!(peer = %vpn, %from, "dropping handshake message 2: not through a relay we use");
            return Some(Got::Held);
        }
        let other = match round.half.take() {
            Some((p, b, v)) if p != part => (b, v),
            kept => {
                // The first of its part, or another copy (or reply) of
                // the part already held: hold the newer, unless that only
                // trades a direct path for a relayed one.
                let keep_old = kept.as_ref().is_some_and(|(_, b, v)| {
                    b[..] == *packet && v.relay.is_none() && from.is_relayed()
                });
                round.half = match keep_old {
                    true => kept,
                    false => Some((part, packet.to_vec(), from.to_owned())),
                };
                return Some(Got::Held);
            }
        };
        let (b, v) = other;
        let (p1, p2, vias) = match part {
            Part::P1 => (packet.to_vec(), b, [from.to_owned(), v]),
            Part::P2 => (b, packet.to_vec(), [v, from.to_owned()]),
        };
        Some(Got::Pair(Box::new(super::released::Msg2Pair {
            init: init.clone(),
            p1,
            p2,
            my_cert: my_cert.clone(),
            vias,
            newer: part,
        })))
    }

    /// Commit only to the same open round. A later round may reuse
    /// its index, so also check the identity of the initiator.
    pub(crate) fn complete_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        job: Msg2Job,
        result: Msg2Result,
        out: &mut dyn Transmit,
    ) {
        let Msg2Job {
            vpn, index, pair, ..
        } = job;
        let round = ctl
            .tunnels
            .get_mut(vpn)
            .filter(|st| st.peer.tunnel().open_round() == Some(index))
            .and_then(|st| st.round_mut(index));
        let Some(round) = round.filter(
            |r| matches!(&r.hello, Hello::Msg1 { init, .. } if Arc::ptr_eq(init, &pair.init)),
        ) else {
            #[cfg(test)]
            crate::wiretap::seam_dropped("message 2 for a round that ended");
            return;
        };
        let vias = pair.vias;
        // Prefer the direct path for the session: `p1`'s, else `p2`'s.
        let via = vias
            .iter()
            .find(|v| v.relay.is_none())
            .unwrap_or(&vias[0])
            .as_via();
        let (completed, book) = match result {
            Ok(x) => x,
            Err(Msg2Error::Parts(e)) => {
                // A restart between halves can mix replies. Keep only the newer half.
                let [a, b] = vias;
                round.half = Some(match pair.newer {
                    Part::P1 => (Part::P1, pair.p1, a),
                    Part::P2 => (Part::P2, pair.p2, b),
                });
                ctl.stats.handshakes_msg2_rejected += 1;
                tracing::debug!(peer = %vpn, error = %e, "handshake message 2 parts do not match; keeping the newer");
                return;
            }
            Err(Msg2Error::Cert(e, cert)) => {
                ctl.stats.handshakes_msg2_rejected += 1;
                refuse_cert(now.mono, via, &cert, &e);
                return;
            }
        };
        debug_assert_eq!(completed.local_index, index);
        let peer = &completed.cs.peer_cert;
        let level = self.level_of(&peer.certificate);
        if let Some(v) = vias
            .iter()
            .find(|v| !isolation::takes(level, v.relay.is_some()))
        {
            tracing::debug!(peer = %vpn, from = %v.as_via(), ?level, "dropping handshake message 2: isolation");
            return;
        }
        let Some((vpn_addrs, any_common)) =
            Self::validate_peer_cert(&self.pki, now.mono, via, peer)
        else {
            return;
        };
        // Reject if the responder's certificate no longer includes the target
        // address; the attempt will time out and re-query the key.
        if !vpn_addrs.contains(&vpn) {
            ctl.stats.handshakes_msg2_rejected += 1;
            crate::rate_limited!(INFO, now.mono, vpn, "handshake answered with a certificate for other addresses", peer = %vpn, answered_by = %peer_label(peer), from = %via);
            return;
        }
        if let Some(v) = vias.iter().find(|v| {
            v.relay
                .as_ref()
                .is_some_and(|r| !vpn_addrs.contains(&r.stamp))
        }) {
            tracing::debug!(peer = %vpn, from = %v.as_via(), "dropping handshake message 2: the relay names another peer");
            return;
        }
        if self.sync_holds(ctl, vpn_addrs[0]) {
            ctl.stats.handshakes_held += 1;
            return;
        }
        // Checked against the book before the session is installed; a
        // superseded or revoked answer is ignored so a newer certificate's
        // message 2 can still complete the round. Older sessions this
        // certificate supersedes are evicted here.
        if !self.admit_handshake_cert(ctl, now, &book, out) {
            ctl.stats.handshakes_msg2_rejected += 1;
            return;
        }
        let Some(st) = ctl.tunnels.get(vpn) else {
            return;
        };
        let Some((tries, started, rekey)) = st.peer.tunnel().attempt_progress() else {
            return;
        };
        let queued = st.payload().map_or(0, |p| p.packet_store.len());
        tracing::debug!(
            peer = %peer_label(peer), from = %via,
            fingerprint = %peer.fingerprint,
            psk = %crate::logging::Opt(&completed.cs.psk_id),
            common_networks = any_common,
            after = %crate::logging::Dur(now.mono.duration_since(started)),
            tries,
            rekey,
            queued,
            "handshake completed"
        );
        let key = vpn_addrs[0];
        let remote = self.via_remote(via);
        let init = completed.into_init(&vpn_addrs, level, remote, None, now.mono, out.epoch());
        let hid = self.new_session(ctl, init);
        ctl.stats.handshakes_completed += 1;
        // Install the session, send confirmation to the responder, and flush queued packets.
        #[cfg(test)]
        {
            let obs = crate::wiretap::PathObs::Handshake { from: remote };
            crate::wiretap::path(key, obs);
        }
        if key == vpn {
            let answer = Answer::Peer(hid);
            let ev = Event::Completed {
                round: index,
                answer,
            };
            self.tunnel_event_on(ctl, now, vpn, ev, hid, out);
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
            let ev = Event::Install(hid);
            self.tunnel_event_on(ctl, now, key, ev, hid, out);
            if let Some(p) = p
                && !p.packet_store.is_empty()
                && let Some(snap) = ctl.snap_of(hid)
            {
                self.flush_cached_packets(ctl, now, hid, &snap, p.packet_store, out);
            }
        }
        ctl.lighthouse.refresh_remote(&vpn_addrs);
        if ctl.lighthouse.is_any_lighthouse_addr(&vpn_addrs) {
            self.with_lighthouse(ctl, now, out, |lh, io| lh.keepalive(now, io));
        }
    }

    /// Sends packets queued during a handshake attempt over `hid` using `snap`.
    pub(crate) fn flush_cached_packets(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &super::path::Snapshot,
        store: Vec<CachedPacket>,
        out: &mut dyn Transmit,
    ) {
        let mut buf = vec![0u8; super::MTU + super::HEADROOM + super::TAILROOM];
        for cp in store {
            if cp.firewall {
                let fp = match ParsedPacket::parse(&cp.packet, false) {
                    Ok(fp) => fp,
                    Err(e) => {
                        tracing::warn!(error = %e, "error while parsing outgoing packet for firewall check");
                        continue;
                    }
                };
                let Some(hi) = ctl.hostmap.get(hid) else {
                    return;
                };
                let peer = hi.cs.peer_info(&hi.vpn_addrs);
                if let Err(reason) = self.firewall.check(now.mono, &fp, false, &peer, None) {
                    tracing::debug!(fw_packet = %fp, %reason, "dropping cached packet");
                    continue;
                }
            }
            let msg = Msg::new(cp.kind, &cp.packet);
            if self.send_to(ctl, now, hid, snap, None, msg, &mut buf, out) {
                ctl.stats.cached_packets_sent += 1;
            }
        }
    }

    fn send_handshake_response(
        &self,
        ctl: &mut Control,
        now: Now,
        to: Via,
        msg: &[u8],
        hid: u32,
        out: &mut dyn Transmit,
    ) {
        match to.relay {
            None => out.send_udp(to.addr, msg),
            Some(r) => {
                if let Some(snap) = ctl.snap_of(r.hop) {
                    let hop = super::relay::Hop { snap, id: r.hop };
                    self.send_via(ctl, now, &hop, r.stamp, msg, out);
                }
            }
        }
        if let Some(hi) = ctl.hostmap.get(hid) {
            tracing::trace!(peer = %hi.peer(), to = %to, "handshake answer sent");
        }
    }
}
