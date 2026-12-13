//! Pending indexes: what the first four bytes of a pre-session datagram stand
//! for, and the responder's state between the halves of a message.
//!
//! [`PendingIndexes`] owns every entry and classifies a 4-byte index as a
//! [`PendingKind`] with one map lookup. Workers share its immutable shards
//! for membership checks. Only control holds the pending heads and keys.
//!
//! - **Our rounds** ([`PendingKind::Round`], [`PendingKind::CertReply`]):
//!   message 2 parts and certificate replies carry the round's index.
//! - **Heads waiting for their tail** ([`PendingKind::Tail`], by tail id):
//!   a [`PendingHead`] holds a verified head for at most [`HALF_TTL`]; it
//!   never touches replay state, session keys or the session machine. At
//!   most [`MAX_HEADS`] in all and one per initiator static key (a strictly
//!   newer stamp replaces the older head).
//! - **Answered message 1s** ([`PendingKind::Reply`], by tail id): the
//!   waiting session holding the cached reply, until it is confirmed,
//!   expires or is evicted.
//!
//! Anything else under a tail id (the tail of a refused or replaced head, a
//! tail that overtook its head, a forged tail) matches nothing and falls
//! through to the head check; one of tail length is then held briefly in
//! [`OrphanTails`] (outside the registry) in case its head comes next, and
//! a stored head takes and tries every datagram held under its tail id. A
//! tail id never replaces a live entry: a head whose tail id is taken is
//! dropped, and the initiator's next round draws another.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::book::VerifiedBookCert;
use crate::config::Level;
use crate::crypto::dh::PublicKey;
use crate::handshake::Head;
use crate::node::book_io::PeerCert;
use crate::node::conn_state::Peer;
use crate::node::relay::OwnedVia;
use crate::node::shards::Sharded;
use crate::time::Instant;

/// How long a head waits for its tail.
pub(crate) const HALF_TTL: Duration = Duration::from_secs(2);
/// Heads waiting for their tails, in all. Each lives only for the gap
/// between its datagrams, so this carries thousands of handshakes a second;
/// beyond it heads are refused and the initiators' next rounds recover.
pub(crate) const MAX_HEADS: usize = 1024;
/// Paths a head's copies arrived on (each gets `p1`).
pub(crate) const MAX_HEAD_VIAS: usize = 4;
/// Unmatched datagrams of tail length held in case their head comes next.
pub(crate) const MAX_ORPHAN_TAILS: usize = 256;
/// Of those, held from any one source (underlay address, or the stamped
/// sender of a relayed datagram), so one flooder cannot evict the rest.
pub(crate) const MAX_ORPHANS_PER_SOURCE: usize = 4;

/// The length and SHA-256 of a datagram: what an exact copy must match.
pub(crate) type Fingerprint = (usize, [u8; 32]);

/// The [`Fingerprint`] of `b`.
pub(crate) fn fingerprint(b: &[u8]) -> Fingerprint {
    let d = ring::digest::digest(&ring::digest::SHA256, b);
    (b.len(), d.as_ref().try_into().expect("32-byte SHA-256"))
}

/// Whether `b` is exactly the datagram fingerprinted `fp` (length, then
/// SHA-256 compared in constant time).
pub(crate) fn same_bytes((len, hash): &Fingerprint, b: &Fingerprint) -> bool {
    *len == b.0 && crate::crypto::noise::constant_time_eq(hash, &b.1)
}

/// What a pending index stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingKind {
    /// Our message 1 round towards this peer: `p1`/`p2` carry its index
    /// (masked).
    Round(IpAddr),
    /// Our certificate request: its reply carries this id (never masked).
    CertReply(IpAddr),
    /// A peer's verified head waiting for its tail.
    Tail,
    /// An answered message 1 whose session (our local index) waits.
    Reply(Arc<ReplyRef>),
}

/// A tail worker borrows these immutable inputs across the lock boundary.
/// Only [`PendingIndexes::take_head`] can commit the resulting answer.
pub(crate) struct HeadCrypto {
    pub head: Head,
    /// The head datagram's length and SHA-256: only an exact copy of it is
    /// a copy (and gets `p1`), so a PSK holder cannot reflect `p1` with
    /// short forgeries under the same ephemeral key.
    pub head_fp: Fingerprint,
    /// The verified certificate (as admitted to the book, merged when the
    /// tail comes), its addresses, and the isolation level.
    pub peer: Peer,
    pub book: VerifiedBookCert,
    pub vpn_addrs: Vec<IpAddr>,
    pub any_common: bool,
    pub level: Level,
}

impl HeadCrypto {
    pub fn new(
        (head, head_fp): (Head, Fingerprint),
        PeerCert { peer, book }: PeerCert,
        (vpn_addrs, any_common): (Vec<IpAddr>, bool),
        level: Level,
    ) -> HeadCrypto {
        HeadCrypto {
            head,
            head_fp,
            peer,
            book,
            vpn_addrs,
            any_common,
            level,
        }
    }
}

/// A verified head waiting for its tail.
pub(crate) struct PendingHead {
    pub crypto: Arc<HeadCrypto>,
    /// The paths its copies came by, the first one's first.
    pub vias: Vec<OwnedVia>,
    pub expires: Instant,
}

/// An answered message 1: which waiting session holds its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReplyRef {
    pub vpn: IpAddr,
    pub session: u32,
    pub ephemeral: PublicKey,
}

/// What a head's ephemeral key is known as.
pub(crate) enum Known<'a> {
    Head(&'a mut PendingHead),
    Reply(ReplyRef),
}

/// Why a head was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unstored {
    /// Its tail id is 0 or already stands for something.
    Taken,
    /// [`MAX_HEADS`] are waiting.
    Full,
    /// A head with a newer or equal stamp from the same static key waits.
    Older,
}

/// Every pending index, owned by the node, with its classification.
pub(crate) struct PendingIndexes {
    /// The sole directory of assigned indexes. Reservations made before
    /// public-key work completes are deliberately invisible to workers.
    pub(in crate::node) kinds: Sharded<u32, PendingKind>,
    /// Bounded separately so expiry only visits waiting heads.
    heads: HashMap<u32, PendingHead>,
    /// Tail ids by the initiator's ephemeral key (heads and replies).
    by_e: HashMap<PublicKey, u32>,
    /// Head tail ids by the initiator's static key, with the head's stamp.
    by_static: HashMap<PublicKey, (u32, u64)>,
    /// Indexes of rounds being built with the control lock released
    /// ([`crate::node::released`]): taken, standing for nothing yet.
    reserved: std::collections::HashSet<u32>,
}

/// A local index reserved in [`PendingIndexes`] for a released handshake job.
/// Not `Copy`: the inner index can only be reclaimed via [`PendingIndexes::unreserve`],
/// preventing leaked reservations on commit.
#[derive(Debug)]
pub(crate) struct ReservedIndex(u32);

impl ReservedIndex {
    #[inline]
    pub(crate) fn index(&self) -> u32 {
        self.0
    }
}

impl PendingIndexes {
    pub fn new() -> PendingIndexes {
        Self {
            kinds: Sharded::new(0),
            heads: HashMap::new(),
            by_e: HashMap::new(),
            by_static: HashMap::new(),
            reserved: Default::default(),
        }
    }

    /// Takes `idx` for a round being built (the caller allocated it free).
    pub fn reserve(&mut self, idx: u32) -> ReservedIndex {
        self.reserved.insert(idx);
        ReservedIndex(idx)
    }

    /// The indexes reserved now.
    #[cfg(test)]
    pub fn reserved(&self) -> Vec<u32> {
        self.reserved.iter().copied().collect()
    }

    /// Gives back a reserved index and returns its value.
    pub fn unreserve(&mut self, r: ReservedIndex) -> u32 {
        self.reserved.remove(&r.0);
        r.0
    }

    /// What `idx` stands for, if anything.
    #[inline]
    pub fn kind(&self, idx: u32) -> Option<&PendingKind> {
        self.kinds.get(&idx)
    }

    #[cfg(test)]
    pub fn indexes(&self) -> impl Iterator<Item = u32> + '_ {
        self.kinds.iter().map(|(id, _)| *id)
    }

    pub fn head(&self, id: u32) -> Option<&Arc<HeadCrypto>> {
        self.heads.get(&id).map(|h| &h.crypto)
    }

    pub fn get(&self, idx: &u32) -> Option<&IpAddr> {
        match self.kind(*idx)? {
            PendingKind::Round(vpn) | PendingKind::CertReply(vpn) => Some(vpn),
            _ => None,
        }
    }

    pub fn contains_key(&self, idx: &u32) -> bool {
        self.reserved.contains(idx) || self.kind(*idx).is_some()
    }

    pub fn insert(&mut self, idx: u32, vpn: IpAddr, cert: bool) {
        debug_assert!(!self.contains_key(&idx) || self.get(&idx).is_some());
        self.kinds.insert(
            idx,
            if cert {
                PendingKind::CertReply(vpn)
            } else {
                PendingKind::Round(vpn)
            },
        );
    }

    pub fn unlist(&mut self, index: u32, vpn: IpAddr) {
        if self.get(&index) == Some(&vpn) {
            self.kinds.remove(&index);
        }
    }

    /// Stores `head` under its tail id, replacing an older head from the same
    /// static key `(peer, stamp)`.
    pub fn add_head(
        &mut self,
        (peer, stamp): (PublicKey, u64),
        head: PendingHead,
        now: Instant,
    ) -> Result<(), Unstored> {
        let id = head.crypto.head.tail_id();
        if id == 0 || self.contains_key(&id) {
            return Err(Unstored::Taken);
        }
        if let Some(&(old, old_stamp)) = self.by_static.get(&peer) {
            if old_stamp >= stamp {
                return Err(Unstored::Older);
            }
            self.remove_head(old);
        }
        if self.heads.len() >= MAX_HEADS {
            self.expire(now);
            if self.heads.len() >= MAX_HEADS {
                return Err(Unstored::Full);
            }
        }
        self.by_e.insert(*head.crypto.head.ephemeral(), id);
        self.by_static.insert(peer, (id, stamp));
        self.kinds.insert(id, PendingKind::Tail);
        self.heads.insert(id, head);
        Ok(())
    }

    /// What the initiator ephemeral key `e` is known as: a waiting head or an
    /// answered message 1. Expired heads are not.
    pub fn known(&mut self, e: &PublicKey, now: Instant) -> Option<Known<'_>> {
        let id = *self.by_e.get(e)?;
        if let Some(PendingKind::Reply(r)) = self.kind(id) {
            return Some(Known::Reply(**r));
        }
        let h = self.heads.get_mut(&id).filter(|h| now < h.expires)?;
        Some(Known::Head(h))
    }

    /// Removes and returns the head with tail id `id` if it is still the one
    /// whose crypto is `crypto` and has not expired, deregistering its tail
    /// id and ephemeral key together. Only a committed answer registers
    /// the key again, through [`PendingIndexes::add_reply`].
    pub fn take_head(
        &mut self,
        id: u32,
        crypto: &Arc<HeadCrypto>,
        now: Instant,
    ) -> Option<PendingHead> {
        let h = self.heads.get(&id)?;
        if !Arc::ptr_eq(&h.crypto, crypto) || now >= h.expires {
            return None;
        }
        self.remove_head(id)
    }

    fn remove_head(&mut self, id: u32) -> Option<PendingHead> {
        let h = self.heads.remove(&id)?;
        self.by_static.remove(h.crypto.head.peer_static());
        self.kinds.remove(&id);
        self.unlist_e(h.crypto.head.ephemeral(), id);
        Some(h)
    }

    pub fn add_reply(&mut self, id: u32, r: ReplyRef) {
        self.by_e.insert(r.ephemeral, id);
        self.kinds.insert(id, PendingKind::Reply(Arc::new(r)));
    }

    pub fn forget_reply(&mut self, id: u32, session: u32) {
        if let Some(PendingKind::Reply(r)) = self.kind(id)
            && r.session == session
        {
            let e = r.ephemeral;
            self.kinds.remove(&id);
            self.unlist_e(&e, id);
        }
    }

    /// Forgets that `e` stands for tail id `id`.
    fn unlist_e(&mut self, e: &PublicKey, id: u32) {
        if self.by_e.get(e) == Some(&id) {
            self.by_e.remove(e);
        }
    }

    /// Drops expired heads.
    pub fn expire(&mut self, now: Instant) {
        let heads: Vec<u32> = self
            .heads
            .iter()
            .filter(|(_, h)| now >= h.expires)
            .map(|(id, _)| *id)
            .collect();
        for id in heads {
            self.remove_head(id);
        }
    }

    /// When the next head expires.
    pub fn next_expiry(&self) -> Option<Instant> {
        self.heads.values().map(|h| h.expires).min()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.indexes().filter(|id| self.get(id).is_some()).count()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    pub fn halves(&self) -> (usize, usize) {
        (
            self.heads.len(),
            self.kinds
                .values()
                .filter(|k| matches!(k, PendingKind::Reply(_)))
                .count(),
        )
    }

    /// Check both directions of the head, static-key, ephemeral-key and
    /// assigned-index relations, including while an answer is being built.
    #[cfg(test)]
    pub fn check(&self) -> Result<(), String> {
        if self.heads.len() != self.by_static.len() {
            return Err("head/static count mismatch".into());
        }
        let (heads, replies) = self.halves();
        if self.by_e.len() != heads + replies {
            return Err("head/reply ephemeral key count mismatch".into());
        }
        for (id, h) in &self.heads {
            let head = &h.crypto.head;
            if self.kind(*id) != Some(&PendingKind::Tail)
                || head.tail_id() != *id
                || self.by_static.get(head.peer_static()).map(|x| x.0) != Some(*id)
                || self.by_e.get(head.ephemeral()) != Some(id)
            {
                return Err(format!("unlisted head {id:#x}"));
            }
        }
        for (id, kind) in self.kinds.iter() {
            if matches!(kind, PendingKind::Tail) && !self.heads.contains_key(id) {
                return Err(format!("missing head {id:#x}"));
            }
            if let PendingKind::Reply(r) = kind
                && self.by_e.get(&r.ephemeral) != Some(id)
            {
                return Err(format!("unlisted reply {id:#x}"));
            }
        }
        Ok(())
    }
}

/// The path an orphan tail came by, without pinning the relay session: a
/// relayed one names its hop by local index and address and is dropped at
/// pickup if that session is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrphanVia {
    Direct(SocketAddr),
    Relayed {
        /// The relay's underlay address.
        addr: SocketAddr,
        /// The hop session's local index and first VPN address.
        hop: u32,
        hop_vpn: IpAddr,
        /// The sender VPN address the relay stamped.
        stamp: IpAddr,
        /// Whether the relay is one of our lighthouses.
        own: bool,
    },
}

impl OrphanVia {
    pub fn of(via: crate::node::relay::Via) -> OrphanVia {
        match via.relay {
            None => OrphanVia::Direct(via.addr),
            Some(r) => OrphanVia::Relayed {
                addr: via.addr,
                hop: r.hop,
                hop_vpn: r.hop_vpn,
                stamp: r.stamp,
                own: r.own,
            },
        }
    }

    /// The source it counts against: the underlay address, or the stamped
    /// sender of a relayed datagram (as the message 1 rate limit does).
    pub fn source(&self) -> IpAddr {
        match self {
            OrphanVia::Direct(a) => a.ip(),
            OrphanVia::Relayed { stamp, .. } => *stamp,
        }
    }
}

/// A datagram held by [`OrphanTails`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Orphan {
    pub id: u32,
    pub bytes: Vec<u8>,
    pub via: OrphanVia,
    expires: Instant,
}

/// Datagrams of tail length that matched nothing, kept for [`HALF_TTL`] in
/// case they are tails that overtook their head (each half of message 1 takes
/// its own route through the network). A head that is stored takes every
/// datagram held under its tail id ([`OrphanTails::take`]) and they go
/// through the normal tail path after `control` is released; anything else
/// ages out (also on the timer, [`OrphanTails::purge`]).
///
/// Unauthenticated, so bounded: at most [`MAX_ORPHAN_TAILS`] (the oldest
/// evicted first) and [`MAX_ORPHANS_PER_SOURCE`] per source (that source's
/// oldest evicted first); their sources already passed the message 1 rate
/// limit. A forged datagram under a real tail id never shadows the real
/// tail: all are taken and each is tried. A leaf lock: nothing is acquired
/// while it is held.
#[derive(Default)]
pub(crate) struct OrphanTails {
    held: VecDeque<Orphan>,
    /// Datagrams held per source.
    per_source: HashMap<IpAddr, usize>,
}

impl OrphanTails {
    /// Holds `tail`, which came along `via`, under its first four bytes.
    /// Returns when it expires, or `None` if it has no index.
    pub fn hold(&mut self, tail: &[u8], via: OrphanVia, now: Instant) -> Option<Instant> {
        let id = crate::wire::index(tail)?;
        self.purge(now);
        let source = via.source();
        if self.per_source.get(&source).copied().unwrap_or(0) >= MAX_ORPHANS_PER_SOURCE
            && let Some(i) = self.held.iter().position(|o| o.via.source() == source)
        {
            self.remove(i);
        }
        if self.held.len() >= MAX_ORPHAN_TAILS {
            self.remove(0);
        }
        let expires = now + HALF_TTL;
        *self.per_source.entry(source).or_default() += 1;
        self.held.push_back(Orphan {
            id,
            bytes: tail.to_vec(),
            via,
            expires,
        });
        Some(expires)
    }

    /// Takes every unexpired datagram held under tail id `id`, oldest first.
    pub fn take(&mut self, id: u32, now: Instant) -> Vec<Orphan> {
        self.purge(now);
        let mut taken = Vec::new();
        let mut i = 0;
        while i < self.held.len() {
            if self.held[i].id == id {
                taken.extend(self.remove(i));
            } else {
                i += 1;
            }
        }
        taken
    }

    /// Drops expired datagrams. Workers hold with their own clocks, so the
    /// queue is only roughly in expiry order: scan it all (it is small).
    pub fn purge(&mut self, now: Instant) {
        let per_source = &mut self.per_source;
        self.held.retain(|o| {
            let keep = now < o.expires;
            if !keep {
                uncount(per_source, o.via.source());
            }
            keep
        });
    }

    /// When the next held datagram expires.
    pub fn next_expiry(&self) -> Option<Instant> {
        self.held.iter().map(|o| o.expires).min()
    }

    fn remove(&mut self, i: usize) -> Option<Orphan> {
        let o = self.held.remove(i)?;
        uncount(&mut self.per_source, o.via.source());
        Some(o)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Checks the per-source counts and caps (tests).
    #[cfg(test)]
    pub fn check(&self) -> Result<(), String> {
        let mut counts: HashMap<IpAddr, usize> = HashMap::new();
        for o in &self.held {
            *counts.entry(o.via.source()).or_default() += 1;
        }
        if counts != self.per_source {
            return Err(format!("counts {counts:?}, tracked {:?}", self.per_source));
        }
        if self.held.len() > MAX_ORPHAN_TAILS
            || counts.values().any(|&n| n > MAX_ORPHANS_PER_SOURCE)
        {
            return Err("over a cap".into());
        }
        Ok(())
    }
}

fn uncount(per_source: &mut HashMap<IpAddr, usize>, source: IpAddr) {
    if let Some(n) = per_source.get_mut(&source) {
        *n -= 1;
        if *n == 0 {
            per_source.remove(&source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::CachedCertificate;
    use crate::cert::test_helpers::{new_test_ca, new_test_cert};
    use crate::crypto::{Psk, PskSet, dh};
    use crate::handshake::{Credential, Initiator, Pad, StaticKeys, read_head};
    use crate::node::path::RolePreference;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// A real head (read by a responder) and its peer, to relabel.
    fn fixture() -> (Head, Vec<u8>, PeerCert) {
        let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
        let net: ipnet::IpNet = "10.0.0.1/24".parse().unwrap();
        let host = new_test_cert(&ca, "a", 0, u64::MAX / 2, &[net], &[], &[]);
        let psks = PskSet::configured(vec![Psk::new([3; 32])]).unwrap();
        let cred = |priv_key: dh::PrivateKey| Credential {
            cert: host.cert.marshal(),
            keys: StaticKeys::new(priv_key),
            psks: psks.clone(),
        };
        let (ic, rc) = (
            cred(dh::generate_private().unwrap()),
            cred(dh::generate_private().unwrap()),
        );
        let hello = (1, RolePreference::Either, 0);
        let (_, head, _) = Initiator::new(
            &ic,
            ic.psks.primary(),
            rc.keys.public(),
            9,
            hello,
            &[],
            Pad::Random,
        )
        .unwrap();
        let read = read_head(&rc, &head).unwrap();
        let mut pool = crate::cert::CaPool::new();
        pool.add_ca(ca.cert.clone(), 1).unwrap();
        let book = crate::book::verify_for_book(&pool, host.cert.clone()).unwrap();
        let peer = Arc::new(CachedCertificate {
            certificate: Arc::new(host.cert),
            inverted_groups: Default::default(),
            fingerprint: String::new(),
            signer_fingerprint: String::new(),
        });
        let peer = PeerCert { peer, book };
        (read, head, peer)
    }

    /// Distinct keys from a counter.
    fn key(n: u32, tag: u8) -> PublicKey {
        let mut k = [tag; 32];
        k[..4].copy_from_slice(&n.to_be_bytes());
        k
    }

    struct Heads {
        head: Head,
        bytes: Vec<u8>,
        peer: PeerCert,
    }

    impl Heads {
        fn new() -> Heads {
            let (head, bytes, peer) = fixture();
            Heads { head, bytes, peer }
        }

        /// A pending head from static key `s` (as a number) under tail id
        /// `id`, with its own ephemeral key.
        fn make(&self, id: u32, s: u32, now: Instant) -> (PublicKey, PendingHead) {
            let e = key(id, 0xee);
            let head = self.head.relabeled(id, e, key(s, 0x55));
            let crypto = HeadCrypto::new(
                (head, fingerprint(&self.bytes)),
                self.peer.clone(),
                (vec![ip("10.0.0.1")], true),
                Level::Direct,
            );
            let pending = PendingHead {
                crypto: Arc::new(crypto),
                vias: Vec::new(),
                expires: now + HALF_TTL,
            };
            (key(s, 0x55), pending)
        }
    }

    fn shared(p: &PendingIndexes, id: u32) -> Option<String> {
        p.kind(id).map(|k| format!("{k:?}"))
    }

    #[test]
    fn a_newer_head_replaces_the_older_one() {
        let h = Heads::new();
        let now = Instant::now();
        let mut p = PendingIndexes::new();
        let (s, a) = h.make(10, 1, now);
        let ea = *a.crypto.head.ephemeral();
        p.add_head((s, 5), a, now).unwrap();
        // Older or equal stamps from the same static key are refused.
        for stamp in [4, 5] {
            let (s, x) = h.make(12, 1, now);
            assert_eq!(p.add_head((s, stamp), x, now), Err(Unstored::Older));
        }
        let (s, b) = h.make(11, 1, now);
        let eb = *b.crypto.head.ephemeral();
        p.add_head((s, 6), b, now).unwrap();
        assert_eq!(p.halves(), (1, 0));
        assert_eq!(shared(&p, 10), None, "its tail id stands for nothing");
        assert_eq!(shared(&p, 11).as_deref(), Some("Tail"));
        assert!(p.known(&ea, now).is_none(), "the old head is gone");
        assert!(matches!(p.known(&eb, now), Some(Known::Head(_))));
        p.check().unwrap();
        // Tail ids that stand for something, and 0, are taken.
        for id in [0, 11] {
            let (s, x) = h.make(id, 2, now);
            assert_eq!(p.add_head((s, 1), x, now), Err(Unstored::Taken), "{id}");
        }
        p.check().unwrap();
        // The head ages out.
        p.expire(now + HALF_TTL);
        assert_eq!(p.halves(), (0, 0));
        assert!(p.known(&eb, now).is_none() && p.by_e.is_empty());
        p.check().unwrap();
    }

    #[test]
    fn heads_are_capped() {
        let h = Heads::new();
        let now = Instant::now();
        let mut p = PendingIndexes::new();
        for i in 0..MAX_HEADS as u32 {
            let (s, x) = h.make(i + 1, i, now);
            p.add_head((s, 1), x, now).unwrap();
        }
        let later = now + Duration::from_millis(500);
        let (s, x) = h.make(5000, 5000, later);
        assert_eq!(p.add_head((s, 1), x, later), Err(Unstored::Full));
        assert_eq!(p.halves(), (MAX_HEADS, 0));
        p.check().unwrap();
        // Room again once they expire (expired heads go on the next add).
        let later = now + HALF_TTL;
        let (s, x) = h.make(5000, 5000, later);
        p.add_head((s, 1), x, later).unwrap();
        assert_eq!(p.halves(), (1, 0));
        p.check().unwrap();
    }

    #[test]
    fn a_taken_head_is_answered_or_forgotten() {
        let h = Heads::new();
        let now = Instant::now();
        let mut p = PendingIndexes::new();
        let (s, x) = h.make(7, 1, now);
        let crypto = x.crypto.clone();
        let e = *crypto.head.ephemeral();
        p.add_head((s, 1), x, now).unwrap();
        assert!(matches!(p.known(&e, now), Some(Known::Head(_))));
        // Only the stored crypto takes it.
        let (_, other) = h.make(7, 1, now);
        assert!(p.take_head(7, &other.crypto, now).is_none());
        assert!(p.take_head(7, &crypto, now).is_some());
        assert!(p.take_head(7, &crypto, now).is_none(), "once");
        assert_eq!(p.halves(), (0, 0));
        assert_eq!(shared(&p, 7), None);
        p.check().unwrap();
        // A taken head is unknown until its answer commits.
        let mut q = PendingIndexes::new();
        let (s, x) = h.make(9, 2, now);
        let c9 = x.crypto.clone();
        let e9 = *c9.head.ephemeral();
        q.add_head((s, 1), x, now).unwrap();
        q.take_head(9, &c9, now).unwrap();
        assert!(q.known(&e9, now).is_none());
        assert!(q.by_e.is_empty() && q.halves() == (0, 0));
        q.check().unwrap();
        // Answered: a reply until its session lets go.
        let r = ReplyRef {
            vpn: ip("10.0.0.1"),
            session: 42,
            ephemeral: e,
        };
        p.add_reply(7, r);
        assert_eq!(p.halves(), (0, 1));
        assert!(matches!(p.known(&e, now), Some(Known::Reply(_))));
        p.check().unwrap();
        p.forget_reply(7, 41);
        assert_eq!(p.halves(), (0, 1), "another session's");
        p.forget_reply(7, 42);
        assert_eq!(p.halves(), (0, 0));
        assert!(p.known(&e, now).is_none());
        p.check().unwrap();
    }

    fn direct(s: &str) -> OrphanVia {
        OrphanVia::Direct(addr(s))
    }

    fn tail(id: u32, fill: u8) -> Vec<u8> {
        let mut t = vec![fill; 1000];
        t[..4].copy_from_slice(&id.to_be_bytes());
        t
    }

    #[test]
    fn orphans_are_capped_per_source_and_in_all() {
        let now = Instant::now();
        let mut o = OrphanTails::default();
        // One source keeps only its newest `MAX_ORPHANS_PER_SOURCE`.
        for i in 0..6u32 {
            o.hold(&tail(i, 0), direct("198.51.100.1:1"), now).unwrap();
        }
        assert_eq!(o.len(), MAX_ORPHANS_PER_SOURCE);
        assert!(o.take(0, now).is_empty() && o.take(1, now).is_empty());
        o.check().unwrap();
        // Ports do not make another source; a relayed one counts by stamp.
        o.hold(&tail(9, 0), direct("198.51.100.1:2"), now).unwrap();
        assert_eq!(o.len(), MAX_ORPHANS_PER_SOURCE);
        let relayed = |stamp: &str| OrphanVia::Relayed {
            addr: addr("198.51.100.1:1"),
            hop: 1,
            hop_vpn: ip("10.0.0.9"),
            stamp: ip(stamp),
            own: true,
        };
        for _ in 0..3 {
            o.hold(&tail(10, 0), relayed("10.0.0.5"), now).unwrap();
            o.hold(&tail(11, 0), relayed("10.0.0.6"), now).unwrap();
        }
        assert_eq!(o.len(), MAX_ORPHANS_PER_SOURCE + 6);
        o.check().unwrap();
        // Many sources: the oldest go first, the total stays capped, and a
        // flooder never holds more than its share.
        let mut o = OrphanTails::default();
        o.hold(&tail(1, 1), direct("192.0.2.1:1"), now).unwrap();
        for i in 0..MAX_ORPHAN_TAILS as u32 {
            let src = format!("203.0.113.{}:1", i % 250);
            o.hold(&tail(1000 + i, 0), direct(&src), now).unwrap();
        }
        assert_eq!(o.len(), MAX_ORPHAN_TAILS);
        assert!(o.take(1, now).is_empty(), "evicted");
        o.check().unwrap();
    }

    #[test]
    fn every_orphan_under_an_id_is_taken() {
        let now = Instant::now();
        let mut o = OrphanTails::default();
        o.hold(&tail(5, 1), direct("198.51.100.1:1"), now).unwrap();
        o.hold(&tail(6, 0), direct("198.51.100.2:1"), now).unwrap();
        o.hold(&tail(5, 2), direct("198.51.100.3:1"), now).unwrap();
        assert!(o.hold(&[1, 2], direct("198.51.100.3:1"), now).is_none());
        let got = o.take(5, now);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].bytes[4], got[1].bytes[4]), (1, 2), "oldest first");
        assert_eq!(got[1].via, direct("198.51.100.3:1"));
        assert_eq!(o.len(), 1);
        assert!(o.take(5, now).is_empty());
        o.check().unwrap();
    }

    #[test]
    fn orphans_expire() {
        let now = Instant::now();
        let mut o = OrphanTails::default();
        let t = o.hold(&tail(5, 0), direct("198.51.100.1:1"), now).unwrap();
        assert_eq!(t, now + HALF_TTL);
        let later = now + Duration::from_millis(500);
        o.hold(&tail(6, 0), direct("198.51.100.1:1"), later)
            .unwrap();
        assert_eq!(o.next_expiry(), Some(t));
        o.purge(now + HALF_TTL);
        assert_eq!(o.len(), 1);
        assert_eq!(o.next_expiry(), Some(later + HALF_TTL));
        assert!(
            o.take(6, later + HALF_TTL).is_empty(),
            "taken only unexpired"
        );
        assert_eq!((o.len(), o.next_expiry()), (0, None));
        o.check().unwrap();
    }
}
