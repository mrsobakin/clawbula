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
//! isolation, relay and initial-sync checks. A head that passes waits as a [`PendingHead`] for its tail; one
//! that fails has its tail id absorbed ([`PendingKind::Drop`]), unless only
//! its path was refused (a copy may still come along an allowed one).
//! Nothing on head alone touches replay state, keys, or the session machine.
//!
//! A tail is opened outside `control` (path checks, AEAD, ML-KEM key
//! validation), then, under `control`, its head is taken and classified
//! ([`message1`]), and its certificate is merged into the address book and
//! must then be the book's winner for its address
//! ([`Node::admit_handshake_cert`]); an answer caches `p1`/`p2` on the waiting session
//! ([`Reply`]), sends `p1` along every recorded head path and `p2` along the
//! tail's. A byte-identical copy of the tail gets `p2` again. A tail that
//! overtook its head matches nothing and is held briefly
//! ([`super::halves::OrphanTails`]); storing the head takes every datagram
//! held under its tail id, and they go through the same tail path once
//! `control` is released ([`Node::feed_orphans`]).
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

use super::book_io::{PeerCert, verify_peer_cert};
use super::conn_state::{ConnectionState, Peer};
use super::halves::{
    Fingerprint, HeadCrypto, Known, Orphan, OrphanVia, PendingHead, PendingKind, ReplyRef,
    Unstored, fingerprint, same_bytes,
};
pub(crate) use super::halves::{HALF_TTL, PendingIndexes};
use super::path::role_preference;
use super::relay::{OwnedVia, Via};
use super::replay::{ReplayTable, Stale};
use super::send::Msg;
use super::session::{Reply, Session, SessionInit};
use super::tunnel::{Answer, Event, Message1, Order, Why, message1};
use super::{Control, Node, PkiSnapshot, Stats, Transmit, inc};
use crate::book::{Book, BookEntry};
use crate::cert::{CachedCertificate, CertError, Certificate};
use crate::config::Level;
use crate::crypto::dh::PublicKey;
use crate::firewall::PeerNetworks;
use crate::handshake::{
    Completed, HandshakeError, Head, Initiator, Msg1, Pad2, Part, cert_request,
};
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

/// What a datagram for one of our rounds turned out to be.
enum Got {
    /// A certificate reply, still to verify.
    Cert(Vec<u8>),
    /// Message 2 complete, with the paths `p1` and `p2` came by.
    Done(Box<Completed>, Arc<Certificate>, [OwnedVia; 2]),
    /// Authenticated, and buffered or dropped.
    Held,
}

/// A complete message 2 for round `index` of the attempt for `vpn`.
struct Done {
    vpn: IpAddr,
    index: u32,
    completed: Completed,
    my_cert: Arc<Certificate>,
    vias: [OwnedVia; 2],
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
    pub remotes: Option<Arc<RemoteList>>,
    pub(crate) hinted: bool,
    /// Index of the companion certificate request ([`Round::ask`]) registered in `by_index`.
    pub(crate) asked: Option<u32>,
    /// Message 1 rounds built in this attempt: from the second on (the
    /// first went unanswered), a certificate request rides along.
    pub(crate) msg1_rounds: u8,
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

pub struct Handshakes {
    /// Every pending index: our rounds by local index, peers' heads, answers
    /// and refusals by tail id.
    pub by_index: PendingIndexes,
    pub replay: ReplayTable,
}

impl Handshakes {
    pub fn new() -> Handshakes {
        Handshakes {
            by_index: PendingIndexes::new(),
            replay: ReplayTable::default(),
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
fn refuse_cert(now: Instant, from: Via<'_>, raw: &[u8], e: &crate::cert::CertError) {
    if !tracing::enabled!(tracing::Level::WARN) {
        return;
    }
    let name = Certificate::unmarshal(raw)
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

    /// The usable certificate for `vpn` in `book`.
    pub(crate) fn peer_entry<'a>(
        &self,
        book: &'a Book,
        vpn: IpAddr,
        now: Now,
    ) -> Option<&'a BookEntry> {
        book.resolve_usable(self.pki.load().state.ca_pool(), vpn, now.unix_secs())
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

    /// Whether a packet from `from` may come from the peer `vpn_addrs` at
    /// isolation `level`: the remote allow list (direct packets), isolation,
    /// and for relayed packets an accepted relay naming the peer.
    fn path_ok(&self, from: Via<'_>, vpn_addrs: &[IpAddr], level: Level) -> bool {
        if let Some(a) = from.direct_addr()
            && !self.remote_allow.load().allow(a.ip())
        {
            return false;
        }
        if !isolation::takes(level, from.is_relayed()) {
            return false;
        }
        !from.is_relayed() || {
            let used = self
                .hostmap
                .by_vpn_addr(vpn_addrs[0])
                .map(|h| h.relay_state.relay_addrs())
                .unwrap_or_default();
            from.accepts(vpn_addrs, &used)
        }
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
        from: Via<'_>,
        e: &PublicKey,
        fp: &Fingerprint,
        out: &mut dyn Transmit,
    ) -> bool {
        match ctl.hs.by_index.known(e, now.mono) {
            None => false,
            Some(Known::Head(h)) => {
                let c = &h.crypto;
                if !same_bytes(&c.head_fp, fp) {
                    crate::rate_limited!(DEBUG, now.mono, c.vpn_addrs[0], "handshake copy refused: not the head it names", %from, peer = %peer_label(&c.peer, &c.vpn_addrs));
                } else if !self.path_ok(from, &c.vpn_addrs, c.level) {
                    crate::rate_limited!(DEBUG, now.mono, c.vpn_addrs[0], "handshake copy refused: path not allowed for the peer", %from, peer = %peer_label(&c.peer, &c.vpn_addrs));
                } else if h.vias.len() < super::halves::MAX_HEAD_VIAS
                    && !h.vias.iter().any(|v| v.same(from))
                {
                    h.vias.push(from.to_owned());
                }
                true
            }
            Some(Known::Reply(r)) => {
                let Some(hi) = ctl
                    .tunnels
                    .answered(r.vpn)
                    .filter(|s| s.local_index == r.session)
                else {
                    return false;
                };
                let Some(reply) = hi.reply.as_ref().filter(|x| x.ephemeral == *e) else {
                    return false;
                };
                if !same_bytes(&reply.head_fp, fp) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: not the head it names", %from, peer = %hi.peer());
                } else if !self.path_ok(from, &hi.vpn_addrs, hi.level) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: path not allowed for the peer", %from, peer = %hi.peer());
                } else if reply.p1.len() <= fp.0 && reply.take_resend() {
                    // Re-send the cached `p1` back along the path this copy came by.
                    inc(&self.stats.handshakes_resent);
                    self.send_handshake_response(now, from, &reply.p1, &hi, out);
                }
                true
            }
        }
    }

    /// Responder handling for a head read (DHs, payload) outside `control`,
    /// with its datagram's fingerprint and its certificate checked
    /// ([`verify_peer_cert`]) outside `control` too. A head that passes waits for its
    /// tail; one refused has its tail id absorbed (unless only its path was
    /// refused). Never touches replay
    /// state, keys or the session machine. Returns the stored head's tail id
    /// and every datagram held under it ([`super::halves::OrphanTails`]):
    /// the caller feeds them to [`Node::feed_orphans`] once `control` is
    /// released, so no AEAD or ML-KEM work runs under it.
    pub(crate) fn accept_head(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via<'_>,
        (head, fp): (Head, Fingerprint),
        checked: Result<PeerCert, CertError>,
        out: &mut dyn Transmit,
    ) -> Option<(u32, Vec<Orphan>)> {
        // A copy may have been stored by another worker meanwhile.
        if self.head_copy(ctl, now, from, head.ephemeral(), &fp, out) {
            return None;
        }
        let id = head.tail_id();
        let refuse = |ctl: &mut Control| {
            ctl.hs.by_index.add_drop(id, now.mono);
            None
        };
        let peer_static = *head.peer_static();
        let stamp = head.stamp();
        match ctl.hs.replay.judge(&peer_static, stamp, now.unix_nanos) {
            Ok(false) => {}
            // A copy of an accepted stamp under another ephemeral key, or older.
            Ok(true) | Err(Stale::Replayed) => {
                self.replayed(from);
                return refuse(ctl);
            }
            Err(Stale::Skewed(skew)) => {
                inc(&self.stats.handshakes_stale);
                crate::rate_limited!(INFO, now.mono, from.addr.ip(), "handshake refused: clock skew", %from, error = %skew);
                return refuse(ctl);
            }
        }
        let pki = self.pki.load_full();
        let checked = match checked {
            Ok(c) => c,
            Err(e) => {
                refuse_cert(now.mono, from, &head.payload().cert, &e);
                return refuse(ctl);
            }
        };
        let peer = checked.peer.clone();
        let Some(addrs) = Self::validate_peer_cert(&pki, now.mono, from, &peer) else {
            return refuse(ctl);
        };
        // Checked again, and merged, when the tail comes.
        if self.book_outranks(ctl, &checked.book) {
            inc(&self.stats.handshakes_superseded);
            crate::rate_limited!(INFO, now.mono, addrs.0[0], "handshake refused: the address book holds a newer certificate or a revocation for the peer", %from, peer = %peer_label(&peer, &addrs.0), fingerprint = %peer.fingerprint);
            return refuse(ctl);
        }
        if self.sync_holds(ctl, addrs.0[0]) {
            inc(&self.stats.handshakes_held);
            crate::rate_limited!(DEBUG, now.mono, addrs.0[0], "handshake held: waiting for the initial address book sync", %from, peer = %peer_label(&peer, &addrs.0));
            return refuse(ctl);
        }
        let level = self.level_of(&peer.certificate);
        // Relayed heads must arrive via an accepted relay naming this sender.
        // Refused for its path alone, the same head may still come along an
        // allowed one (direct and relayed copies race), so its tail id is
        // not absorbed.
        if !self.path_ok(from, &addrs.0, level) {
            crate::rate_limited!(DEBUG, now.mono, addrs.0[0], "handshake refused: isolation, or not through one of our relays naming the peer", %from, peer = %peer_label(&peer, &addrs.0), ?level);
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
                self.wake_at(expires);
                tracing::trace!(%from, tail_id = id, "handshake head waits for its tail");
                // Its tail may have overtaken it. Taken after the head is in
                // the registry; see `Node::feed_orphans` for the race.
                let orphans = self.orphan_tails.lock().take(id, now.mono);
                Some((id, orphans))
            }
            // Never replace a live index; the initiator's next round draws another.
            Err(Unstored::Taken) => {
                tracing::debug!(%from, tail_id = id, "handshake head dropped: its tail id is taken");
                None
            }
            Err(why) => {
                crate::rate_limited!(DEBUG, now.mono, from.addr.ip(), "handshake head refused", %from, ?why);
                refuse(ctl)
            }
        }
    }

    fn replayed(&self, from: Via<'_>) {
        inc(&self.stats.handshakes_replayed);
        tracing::debug!(%from, "handshake refused: timestamp is not newer than the last accepted handshake");
    }

    /// Feeds datagrams held under tail id `id` (taken once a head for `id`
    /// was stored) through the normal tail paths, outside `control`. Each
    /// goes where the registry sends `id` at that moment: the waiting head's
    /// tail path until one opens, then the answered message 1's copy path
    /// (`p2` again only for a byte-identical copy); anything else drops the
    /// rest. So a forged datagram held under a real tail id never shadows
    /// the real tail. A relayed one whose hop session is gone is dropped.
    ///
    /// Race with a worker holding a tail as the head is stored: the head's
    /// worker writes the registry (`add_head`) before taking orphans, and the
    /// tail's worker re-reads the registry after holding (see
    /// `Node::handle_msg1`). Both steps take the `orphan_tails` lock, which
    /// orders them: whichever takes it second sees the other's effect, so a
    /// held tail is always picked up by one of them.
    pub(crate) fn feed_orphans(
        &self,
        now: Now,
        id: u32,
        orphans: Vec<Orphan>,
        out: &mut dyn Transmit,
    ) {
        for o in orphans {
            let Some(via) = self.orphan_via(now, o.via) else {
                continue;
            };
            let kind = self.pending_indexes.read().get(&id).cloned();
            match kind {
                Some(PendingKind::Tail(crypto)) => {
                    self.tail(now, via.as_via(), id, crypto, &o.bytes, false, out);
                }
                Some(PendingKind::Reply(session)) => {
                    self.handle_tail_copy(now, via.as_via(), session, &o.bytes, out);
                }
                _ => return,
            }
        }
    }

    /// The path an orphan came by, its relay hop re-resolved: `None` if that
    /// session is gone or expired.
    fn orphan_via(&self, now: Now, via: OrphanVia) -> Option<OwnedVia> {
        match via {
            OrphanVia::Direct(addr) => Some(OwnedVia { addr, relay: None }),
            OrphanVia::Relayed {
                addr,
                hop,
                hop_vpn,
                stamp,
                own,
            } => {
                let s = self
                    .hostmap
                    .by_index(hop)
                    .filter(|s| s.vpn_addrs[0] == hop_vpn && !s.expired(now.mono))?;
                Some(OwnedVia {
                    addr,
                    relay: Some((s, stamp, own)),
                })
            }
        }
    }

    /// A datagram starting with the tail id `id` of a waiting head. Checks
    /// the path and opens the tail (AEAD, ML-KEM key validation) outside
    /// `control`, so forged tails never take it; answers under it. Returns
    /// false if the tail does not open (the caller tries it as a head).
    pub(crate) fn handle_tail(
        &self,
        now: Now,
        from: Via<'_>,
        id: u32,
        crypto: Arc<HeadCrypto>,
        buf: &[u8],
        out: &mut dyn Transmit,
    ) -> bool {
        self.tail(now, from, id, crypto, buf, true, out)
    }

    /// [`Node::handle_tail`]; a tail that does not open counts against the
    /// head's [`MAX_TAIL_FAILS`](super::halves::MAX_TAIL_FAILS) only if
    /// `count` (not for orphans: they are bounded by the orphan caps and
    /// tried once each, and a burst of forgeries held under a real tail id
    /// must not drop the head before its real tail is tried).
    #[allow(clippy::too_many_arguments)]
    fn tail(
        &self,
        now: Now,
        from: Via<'_>,
        id: u32,
        crypto: Arc<HeadCrypto>,
        buf: &[u8],
        count: bool,
        out: &mut dyn Transmit,
    ) -> bool {
        if !self.path_ok(from, &crypto.vpn_addrs, crypto.level) {
            crate::rate_limited!(DEBUG, now.mono, crypto.vpn_addrs[0], "handshake tail refused: path not allowed for the peer", %from, peer = %peer_label(&crypto.peer, &crypto.vpn_addrs));
            return true;
        }
        let msg1 = match crypto.head.read_tail(buf) {
            Ok(m) => m,
            Err(HandshakeError::BadKemKey) => {
                // The tail opened: the initiator itself sent an invalid key.
                inc(&self.stats.handshakes_bad_kem_key);
                crate::rate_limited!(INFO, now.mono, crypto.vpn_addrs[0], "handshake refused: invalid ML-KEM key", %from, peer = %peer_label(&crypto.peer, &crypto.vpn_addrs));
                self.note_now(now);
                let mut ctl = self.control.lock();
                if ctl.hs.by_index.take_head(id, &crypto, now.mono).is_some() {
                    ctl.hs.by_index.unlist_e(crypto.head.ephemeral(), id);
                }
                return true;
            }
            Err(e) => {
                tracing::trace!(%from, error = %e, "a datagram for a waiting head is not its tail");
                if count && crypto.failed() {
                    self.note_now(now);
                    self.control.lock().hs.by_index.forget_head_of(id, &crypto);
                }
                return false;
            }
        };
        self.note_now(now);
        let mut ctl = self.control.lock();
        self.answer_tail(&mut ctl, now, from, (id, &crypto), msg1, buf, out);
        true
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
        from: Via<'_>,
        (id, crypto): (u32, &Arc<HeadCrypto>),
        msg1: Msg1,
        tail: &[u8],
        out: &mut dyn Transmit,
    ) {
        // Gone if another worker answered it, a newer head replaced it, or
        // it expired.
        let Some(pending) = ctl.hs.by_index.take_head(id, crypto, now.mono) else {
            return;
        };
        let e = *crypto.head.ephemeral();
        // The taken tail id is absorbed unless answered.
        let refuse = |ctl: &mut Control| ctl.hs.by_index.unlist_e(&e, id);
        let (peer, vpn_addrs, level) = (&crypto.peer, &crypto.vpn_addrs, crypto.level);
        let peer_static = *crypto.head.peer_static();
        let stamp = crypto.head.stamp();
        let copy = match ctl.hs.replay.judge(&peer_static, stamp, now.unix_nanos) {
            Ok(copy) => copy,
            Err(Stale::Replayed) => {
                self.replayed(from);
                return refuse(ctl);
            }
            Err(Stale::Skewed(skew)) => {
                inc(&self.stats.handshakes_stale);
                crate::rate_limited!(INFO, now.mono, from.addr.ip(), "handshake refused: clock skew", %from, error = %skew);
                return refuse(ctl);
            }
        };
        if self.sync_holds(ctl, vpn_addrs[0]) {
            inc(&self.stats.handshakes_held);
            return refuse(ctl);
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
                self.replayed(from);
                return refuse(ctl);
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
            inc(&self.stats.handshakes_crossed);
            tracing::debug!(%from, peer = %peer_label(peer, vpn_addrs), "handshake not answered: ours crosses it and wins");
            return refuse(ctl);
        }
        // Re-checked under `control` against the book it installs under: the
        // certificate must be the winner for its address once merged (older
        // sessions it supersedes are evicted here).
        if !self.admit_handshake_cert(ctl, now, &crypto.book, out) {
            return refuse(ctl);
        }
        let Some(local_index) = self.allocate_index(&ctl.hs.by_index) else {
            return refuse(ctl);
        };
        let payload = msg1.payload();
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
        let pki = self.pki.load_full();
        let respond = msg1.respond(&pki.credential, (local_index, role), &cands, Pad2::Random);
        let (mut p1, mut p2, completed) = match respond {
            Ok(x) => x,
            Err(e) => {
                crate::rate_limited!(WARN, now.mono, from.addr.ip(), "cannot answer a handshake", %from, peer = %peer_label(peer, vpn_addrs), error = %e);
                return refuse(ctl);
            }
        };
        if self.mask_index {
            // Each part masks its own index, after its MAC (which skips it).
            let key = crate::wire::index_key(&completed.peer_static);
            if !crate::wire::mask_index(&key, &mut p1) || !crate::wire::mask_index(&key, &mut p2) {
                tracing::error!(%from, "handshake message 2 too short to mask its index");
                return refuse(ctl);
            }
        }
        #[cfg(test)]
        {
            crate::wiretap::record(crate::wiretap::Sent::Msg2, &p1);
            crate::wiretap::record(crate::wiretap::Sent::Msg2Tail, &p2);
        }
        let remote_index = completed.peer.index;
        let roles = (completed.role, completed.peer.role);
        // Prefer a direct path: the first head's, else the tail's.
        let remote = pending
            .vias
            .iter()
            .find_map(|v| v.as_via().direct_addr())
            .or(from.direct_addr());
        let cs = self.session_from(
            &pki,
            now.mono,
            completed,
            peer.clone(),
            pki.cert.clone(),
            vpn_addrs,
        );
        let hi = Arc::new(Session::new(SessionInit {
            peer: ctl.tunnels.entry(vpn_addrs[0]),
            reply: Some(Reply {
                ephemeral: e,
                tail_id: id,
                head_fp: crypto.head_fp,
                tail_fp: fingerprint(tail),
                p1: p1.into_boxed_slice(),
                p2: p2.into_boxed_slice(),
                resends: Default::default(),
            }),
            vpn_addrs: vpn_addrs.clone(),
            local_index,
            remote_index,
            cs,
            remotes: ctl.lighthouse.query_cache(vpn_addrs),
            expires: true,
            remote,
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
            common_networks = crypto.any_common,
            "handshake answered"
        );
        let key = hi.vpn_addrs[0];
        ctl.hs.by_index.add_reply(
            id,
            ReplyRef {
                vpn: key,
                session: local_index,
                ephemeral: e,
            },
        );
        let ev = Event::Answered(hi.local_index);
        self.tunnel_event_on(ctl, now, key, ev, &hi, out);
        if !ctl
            .tunnels
            .answered(key)
            .is_some_and(|s| Arc::ptr_eq(&s, &hi))
        {
            ctl.hs.by_index.forget_reply(id, local_index);
        }
        #[cfg(test)]
        if let Some(a) = remote {
            let obs = crate::wiretap::PathObs::Handshake { from: a };
            crate::wiretap::path(key, obs);
        }
        let reply = hi.reply.as_ref().expect("just cached");
        for v in &pending.vias {
            self.send_handshake_response(now, v.as_via(), &reply.p1, &hi, out);
        }
        self.send_handshake_response(now, from, &reply.p2, &hi, out);
        hi.remotes.refresh_from_handshake(&hi.vpn_addrs);
        inc(&self.stats.handshakes_completed);
        if ctl.lighthouse.is_any_lighthouse_addr(&hi.vpn_addrs) {
            // Immediately query the lighthouse so it reports our observed address.
            self.with_lighthouse(ctl, now, out, |lh, io| lh.keepalive(now, io));
        }
    }

    /// A datagram starting with the tail id of an answered message 1 whose
    /// session `session` waits: an exact copy of the tail (same length and
    /// SHA-256, so a truncated or altered one never amplifies) gets the
    /// cached `p2` along its path. No `control` needed. Returns false if it
    /// is not that tail (the caller tries it as a head).
    pub(crate) fn handle_tail_copy(
        &self,
        now: Now,
        from: Via<'_>,
        session: u32,
        buf: &[u8],
        out: &mut dyn Transmit,
    ) -> bool {
        let Some(hi) = self.hostmap.by_index(session) else {
            return false;
        };
        let Some(reply) = hi.reply.as_ref() else {
            return false;
        };
        if buf.len() != reply.tail_fp.0 || !same_bytes(&reply.tail_fp, &fingerprint(buf)) {
            return false;
        }
        if !self.path_ok(from, &hi.vpn_addrs, hi.level) {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: path not allowed for the peer", %from, peer = %hi.peer());
        } else if reply.take_resend() {
            inc(&self.stats.handshakes_resent);
            self.send_handshake_response(now, from, &reply.p2, &hi, out);
        }
        true
    }

    /// Deregisters `hi`'s cached reply (its tail id) once it is no longer
    /// the waiting session: confirmed, expired or evicted.
    pub(crate) fn settle_reply(&self, ctl: &mut Control, hi: &Session) {
        let Some(r) = hi.reply.as_ref() else {
            return;
        };
        let waiting = ctl
            .tunnels
            .answered(hi.vpn_addrs[0])
            .is_some_and(|s| std::ptr::eq(&*s, hi));
        if !waiting {
            ctl.hs.by_index.forget_reply(r.tail_id, hi.local_index);
        }
    }

    /// Processes a certificate-request reply for `vpn`, verified outside
    /// `control` ([`verify_peer_cert`]): merges it into the address book and
    /// acts on the outcome ([`Node::merge_offered`]); a newly known key
    /// retries a waiting attempt at once.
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
        if self.pki.load().state.is_vpn_addr(addr) {
            return;
        }
        self.merge_offered(ctl, now, checked.book, out);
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

    /// Handles a datagram matching our round or certificate request `index`
    /// (a part of message 2 or a certificate reply). Returns false if it does
    /// not authenticate, so the caller can try it as a head. The certificate
    /// of a complete message 2 or a reply is verified with `control`
    /// released.
    pub(crate) fn handle_msg2(
        &self,
        now: Now,
        from: Via<'_>,
        index: u32,
        packet: &[u8],
        out: &mut dyn Transmit,
    ) -> bool {
        if let Some(addr) = from.direct_addr()
            && !self.remote_allow.load().allow(addr.ip())
        {
            crate::rate_limited!(DEBUG, now.mono, addr.ip(), "handshake refused: lighthouse.remote_allow_list denies the address", %from);
            return true;
        }
        self.note_now(now);
        let (vpn, got) = {
            let mut ctl = self.control.lock();
            let Some(vpn) = ctl.hs.by_index.get(&index).copied() else {
                return false;
            };
            match self.read_reply(&mut ctl, from, vpn, index, packet) {
                Some(got) => (vpn, got),
                None => return false,
            }
        };
        let pki = self.pki.load_full();
        match got {
            Got::Held => {}
            Got::Cert(der) => {
                let checked = verify_peer_cert(&pki, now.unix_secs(), &der, None);
                let mut ctl = self.control.lock();
                self.offered_cert(&mut ctl, now, vpn, checked, out);
            }
            Got::Done(c, my_cert, vias) => {
                let checked =
                    verify_peer_cert(&pki, now.unix_secs(), &c.peer.cert, Some(&c.peer_static));
                let mut ctl = self.control.lock();
                let done = Done {
                    vpn,
                    index,
                    completed: *c,
                    my_cert,
                    vias,
                };
                self.complete_handshake(&mut ctl, now, done, checked, out);
            }
        }
        true
    }

    /// Reads a datagram for round (or certificate request) `index` of the
    /// attempt for `vpn`: `None` if it does not authenticate.
    fn read_reply(
        &self,
        ctl: &mut Control,
        from: Via<'_>,
        vpn: IpAddr,
        index: u32,
        packet: &[u8],
    ) -> Option<Got> {
        let got = ctl.tunnels.with(vpn, |st| {
            let open = st.peer.tunnel().open_round()?;
            // Relayed replies must arrive via one of our relays or one we sent
            // message 1 through; the relay stamp is verified after cert parsing.
            let last_relays = st.payload().map_or(&[][..], |p| &p.last_relays[..]);
            let relay_ok = match from.relay {
                Some(r) if !r.own => r.hop.vpn_addrs.iter().any(|a| last_relays.contains(a)),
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
                Part::P1 => (packet, &b[..], [from.to_owned(), v.clone()]),
                Part::P2 => (&b[..], packet, [v.clone(), from.to_owned()]),
            };
            match init.read_msg2(p1, p2) {
                Ok(c) => Some(Got::Done(Box::new(c), my_cert.clone(), vias)),
                Err(e) => {
                    // Halves of two replies (the responder restarted between
                    // them): keep the newer half and wait for its partner.
                    inc(&self.stats.handshakes_msg2_rejected);
                    tracing::debug!(peer = %vpn, %from, error = %e, "handshake message 2 parts do not match; keeping the newer");
                    round.half = Some((part, packet.to_vec(), from.to_owned()));
                    Some(Got::Held)
                }
            }
        });
        got.flatten()
    }

    /// Installs the session of a complete message 2 whose certificate was
    /// verified outside `control` (`checked`), if its round is still open
    /// and the book, re-checked here under `control`, does not outrank the
    /// certificate.
    fn complete_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        done: Done,
        checked: Result<PeerCert, CertError>,
        out: &mut dyn Transmit,
    ) {
        let Done {
            vpn,
            index,
            completed,
            my_cert,
            vias,
        } = done;
        // Prefer the direct path for the session: `p1`'s, else `p2`'s.
        let via = vias
            .iter()
            .find(|v| v.relay.is_none())
            .unwrap_or(&vias[0])
            .as_via();
        let open = ctl
            .tunnels
            .with(vpn, |st| st.peer.tunnel().open_round())
            .flatten();
        if open != Some(index) {
            tracing::debug!(peer = %vpn, from = %via, "dropping handshake message 2: its round ended while the certificate was checked");
            return;
        }
        let pki = self.pki.load_full();
        let checked = match checked {
            Ok(c) => c,
            Err(e) => {
                inc(&self.stats.handshakes_msg2_rejected);
                refuse_cert(now.mono, via, &completed.peer.cert, &e);
                return;
            }
        };
        let peer = checked.peer.clone();
        let remote_index = completed.peer.index;
        let level = self.level_of(&peer.certificate);
        if let Some(v) = vias
            .iter()
            .find(|v| !isolation::takes(level, v.relay.is_some()))
        {
            tracing::debug!(peer = %vpn, from = %v.as_via(), ?level, "dropping handshake message 2: isolation");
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
                refuse_own_addr(now.mono, via, &peer);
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
            crate::rate_limited!(INFO, now.mono, vpn, "handshake answered with a certificate for other addresses", peer = %vpn, answered_by = %peer_label(&peer, &vpn_addrs), from = %via);
            return;
        }
        if let Some(v) = vias
            .iter()
            .find(|v| v.relay.as_ref().is_some_and(|r| !vpn_addrs.contains(&r.1)))
        {
            tracing::debug!(peer = %vpn, from = %v.as_via(), "dropping handshake message 2: the relay names another peer");
            return;
        }
        if self.sync_holds(ctl, vpn_addrs[0]) {
            inc(&self.stats.handshakes_held);
            return;
        }
        // Checked against the book under `control` before the session is
        // installed; a superseded or revoked answer is ignored so a newer
        // certificate's message 2 can still complete the round. Older
        // sessions this certificate supersedes are evicted here.
        if !self.admit_handshake_cert(ctl, now, &checked.book, out) {
            inc(&self.stats.handshakes_msg2_rejected);
            return;
        }
        let roles = (completed.role, completed.peer.role);
        let cs = self.session_from(&pki, now.mono, completed, peer.clone(), my_cert, &vpn_addrs);
        let Some((tries, started, rekey)) = ctl
            .tunnels
            .with(vpn, |st| st.peer.tunnel().attempt_progress())
            .flatten()
        else {
            return;
        };
        let queued = ctl
            .tunnels
            .pending(vpn, |p| p.packet_store.len())
            .unwrap_or(0);
        tracing::debug!(
            peer = %peer_label(&peer, &vpn_addrs), from = %via,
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
            remote: via.direct_addr(),
            cands: peer_cands,
            roles,
            level,
            epoch: out.epoch(),
            now: now.mono,
        }));
        hi.relay_state
            .set_advertised(&self.relays_for(&hi.vpn_addrs));
        for v in &vias {
            if let Some((hop, _, _)) = &v.relay {
                hi.relay_state.learn(self.relay_id(hop));
            }
        }
        inc(&self.stats.handshakes_completed);
        // Install the session, send confirmation to the responder, and flush queued packets.
        let key = hi.vpn_addrs[0];
        #[cfg(test)]
        if let Some(a) = via.direct_addr() {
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
        self.settle_reply(ctl, hi);
        if self.hostmap.read().contains(hi) {
            self.log_tunnel_up(ctl, now, hi);
        }
    }
}
