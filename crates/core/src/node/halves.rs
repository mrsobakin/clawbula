//! Pending indexes: what the first four bytes of a pre-session datagram stand
//! for, and the responder's state between the halves of a message.
//!
//! The registry ([`Registry`]) maps a 4-byte index to a [`PendingKind`]. It is
//! a leaf `RwLock` written only under `control` (through [`PendingIndexes`],
//! which owns every entry) and read by workers without `control`, so each
//! datagram is classified with one read lock. Entries:
//!
//! - **Our rounds** ([`PendingKind::Round`], [`PendingKind::CertReply`]):
//!   message 2 parts and certificate replies carry the round's index.
//! - **Heads waiting for their tail** ([`PendingKind::Tail`], by tail id):
//!   a [`PendingHead`] holds a verified head for at most [`HALF_TTL`]; it
//!   never touches replay state, session keys or the session machine. At
//!   most [`MAX_HEADS`] in all and one per initiator static key (a strictly
//!   newer stamp replaces the older head, whose tail id becomes a
//!   [`PendingKind::Drop`]).
//! - **Answered message 1s** ([`PendingKind::Reply`], by tail id): the
//!   waiting session holding the cached reply, until it is confirmed,
//!   expires or is evicted.
//! - **Refused heads** ([`PendingKind::Drop`], by tail id): their tails are
//!   absorbed silently for [`HALF_TTL`], at most [`MAX_DROPS`].
//!
//! A tail id never replaces a live entry: a head whose tail id is taken is
//! dropped, and the initiator's next round draws another.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use parking_lot::RwLock;

use super::book_io::PeerCert;
use super::conn_state::Peer;
use super::relay::OwnedVia;
use crate::book::VerifiedBookCert;
use crate::config::Level;
use crate::crypto::dh::PublicKey;
use crate::handshake::Head;
use crate::time::Instant;

/// How long a head waits for its tail, and a refused head's tail id is
/// absorbed.
pub(crate) const HALF_TTL: Duration = Duration::from_secs(2);
/// Heads waiting for their tails, in all. Each lives only for the gap
/// between its datagrams, so this carries thousands of handshakes a second;
/// beyond it heads are refused and the initiators' next rounds recover.
pub(crate) const MAX_HEADS: usize = 1024;
/// Refused heads whose tails are absorbed.
pub(crate) const MAX_DROPS: usize = 1024;
/// Paths a head's copies arrived on (each gets `p1`).
pub(crate) const MAX_HEAD_VIAS: usize = 4;
/// Tails that may fail to open before their head is dropped.
pub(crate) const MAX_TAIL_FAILS: u8 = 8;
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
#[derive(Clone)]
pub(crate) enum PendingKind {
    /// Our message 1 round towards this peer: `p1`/`p2` carry its index
    /// (masked or not).
    Round(IpAddr),
    /// Our certificate request: its reply carries this id (never masked).
    CertReply,
    /// A peer's verified head waiting for its tail.
    Tail(Arc<HeadCrypto>),
    /// An answered message 1 whose session (our local index) waits.
    Reply(u32),
    /// A refused head's tail id.
    Drop,
}

impl std::fmt::Debug for PendingKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PendingKind::Round(a) => write!(f, "Round({a})"),
            PendingKind::CertReply => f.write_str("CertReply"),
            PendingKind::Tail(_) => f.write_str("Tail"),
            PendingKind::Reply(i) => write!(f, "Reply({i})"),
            PendingKind::Drop => f.write_str("Drop"),
        }
    }
}

/// The lock-free classification map; see the module docs.
pub(crate) type Registry = Arc<RwLock<HashMap<u32, PendingKind>>>;

/// The immutable part of a pending head, shared with workers that open its
/// tail outside `control` (only `fails` changes, by saturating CAS). Racing
/// workers may each open a valid tail, but only the one whose
/// [`PendingIndexes::take_head`] succeeds under `control` answers: that take
/// is the commit point, so a head is answered at most once.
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
    /// Tails that failed to open (saturating at [`MAX_TAIL_FAILS`]).
    fails: AtomicU8,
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
            fails: AtomicU8::new(0),
        }
    }

    /// Counts a tail that failed to open; true once the head has had
    /// [`MAX_TAIL_FAILS`].
    pub fn failed(&self) -> bool {
        let n = self
            .fails
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(1).min(MAX_TAIL_FAILS))
            })
            .unwrap_or(MAX_TAIL_FAILS);
        n.saturating_add(1) >= MAX_TAIL_FAILS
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
#[derive(Debug, Clone, Copy)]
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

/// Every pending index, owned under `control`, mirrored into the shared
/// [`Registry`].
pub(crate) struct PendingIndexes {
    /// Our rounds and certificate requests, by index: the peer they are for.
    rounds: HashMap<u32, IpAddr>,
    heads: HashMap<u32, PendingHead>,
    replies: HashMap<u32, ReplyRef>,
    drops: HashMap<u32, Instant>,
    /// Tail ids by the initiator's ephemeral key (heads and replies).
    by_e: HashMap<PublicKey, u32>,
    /// Head tail ids by the initiator's static key, with the head's stamp.
    by_static: HashMap<PublicKey, (u32, u64)>,
    shared: Registry,
}

impl PendingIndexes {
    pub fn new() -> PendingIndexes {
        PendingIndexes {
            rounds: HashMap::new(),
            heads: HashMap::new(),
            replies: HashMap::new(),
            drops: HashMap::new(),
            by_e: HashMap::new(),
            by_static: HashMap::new(),
            shared: Default::default(),
        }
    }

    pub(crate) fn shared(&self) -> Registry {
        self.shared.clone()
    }

    /// The peer of our round or certificate request `idx`.
    pub fn get(&self, idx: &u32) -> Option<&IpAddr> {
        self.rounds.get(idx)
    }

    /// Whether `idx` stands for anything.
    pub fn contains_key(&self, idx: &u32) -> bool {
        self.rounds.contains_key(idx)
            || self.heads.contains_key(idx)
            || self.replies.contains_key(idx)
            || self.drops.contains_key(idx)
    }

    /// Registers our round (`cert = false`) or certificate request towards
    /// `vpn`. The caller allocated `idx` free.
    pub fn insert(&mut self, idx: u32, vpn: IpAddr, cert: bool) {
        debug_assert!(!self.contains_key(&idx) || self.rounds.contains_key(&idx));
        self.rounds.insert(idx, vpn);
        let kind = match cert {
            true => PendingKind::CertReply,
            false => PendingKind::Round(vpn),
        };
        self.shared.write().insert(idx, kind);
    }

    /// Deregisters our round or certificate request `idx`.
    pub fn remove(&mut self, idx: &u32) -> Option<IpAddr> {
        let r = self.rounds.remove(idx);
        if r.is_some() {
            self.shared.write().remove(idx);
        }
        r
    }

    /// Stores `head` under its tail id, replacing an older head from the same
    /// static key `(peer, stamp)`: the older head's tail id is absorbed
    /// ([`PendingKind::Drop`], even past [`MAX_DROPS`]: it only takes a
    /// head's place), so its late tail is dropped quietly.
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
            self.forget_head(old);
            self.drops.insert(old, now + HALF_TTL);
            self.shared.write().insert(old, PendingKind::Drop);
        }
        if self.heads.len() >= MAX_HEADS {
            self.expire(now);
            if self.heads.len() >= MAX_HEADS {
                return Err(Unstored::Full);
            }
        }
        self.by_e.insert(*head.crypto.head.ephemeral(), id);
        self.by_static.insert(peer, (id, stamp));
        self.shared
            .write()
            .insert(id, PendingKind::Tail(head.crypto.clone()));
        self.heads.insert(id, head);
        Ok(())
    }

    /// What the initiator ephemeral key `e` is known as: a waiting head or an
    /// answered message 1. Expired heads are not.
    pub fn known(&mut self, e: &PublicKey, now: Instant) -> Option<Known<'_>> {
        let id = *self.by_e.get(e)?;
        if let Some(r) = self.replies.get(&id) {
            return Some(Known::Reply(*r));
        }
        let h = self.heads.get_mut(&id).filter(|h| now < h.expires)?;
        Some(Known::Head(h))
    }

    /// Removes and returns the head with tail id `id` if it is still the one
    /// whose crypto is `crypto` and has not expired. Its tail id is absorbed
    /// ([`PendingKind::Drop`], even past [`MAX_DROPS`]: it only takes a
    /// head's place) until [`PendingIndexes::add_reply`] answers it; its
    /// ephemeral key stays known until then or [`PendingIndexes::unlist_e`].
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
        let h = self.heads.remove(&id)?;
        let peer = *h.crypto.head.peer_static();
        if self.by_static.get(&peer).is_some_and(|(t, _)| *t == id) {
            self.by_static.remove(&peer);
        }
        self.drops.insert(id, now + HALF_TTL);
        self.shared.write().insert(id, PendingKind::Drop);
        Some(h)
    }

    /// Drops the head with tail id `id`, if any, and deregisters it.
    pub fn forget_head(&mut self, id: u32) {
        let Some(h) = self.heads.remove(&id) else {
            return;
        };
        let peer = *h.crypto.head.peer_static();
        if self.by_static.get(&peer).is_some_and(|(t, _)| *t == id) {
            self.by_static.remove(&peer);
        }
        self.unlist_e(h.crypto.head.ephemeral(), id);
        self.shared.write().remove(&id);
    }

    /// Drops the head with tail id `id` if it is still the one whose crypto
    /// is `crypto` (a worker counted its last failed tail).
    pub fn forget_head_of(&mut self, id: u32, crypto: &Arc<HeadCrypto>) {
        if self
            .heads
            .get(&id)
            .is_some_and(|h| Arc::ptr_eq(&h.crypto, crypto))
        {
            self.forget_head(id);
        }
    }

    /// Registers an answered message 1 (taken head `id`).
    pub fn add_reply(&mut self, id: u32, r: ReplyRef) {
        self.drops.remove(&id);
        self.by_e.insert(r.ephemeral, id);
        self.replies.insert(id, r);
        self.shared
            .write()
            .insert(id, PendingKind::Reply(r.session));
    }

    /// Deregisters the answered message 1 `id` if session `session` holds it.
    pub fn forget_reply(&mut self, id: u32, session: u32) {
        let Some(r) = self.replies.get(&id).filter(|r| r.session == session) else {
            return;
        };
        let e = r.ephemeral;
        self.replies.remove(&id);
        self.unlist_e(&e, id);
        self.shared.write().remove(&id);
    }

    /// Absorbs a refused head's tail id `id` for [`HALF_TTL`], unless it
    /// stands for something else or [`MAX_DROPS`] are held.
    pub fn add_drop(&mut self, id: u32, now: Instant) {
        let ours = |s: &Self| {
            !s.rounds.contains_key(&id)
                && !s.heads.contains_key(&id)
                && !s.replies.contains_key(&id)
        };
        if id == 0 || !ours(self) {
            return;
        }
        if self.drops.len() >= MAX_DROPS && !self.drops.contains_key(&id) {
            self.expire(now);
            if self.drops.len() >= MAX_DROPS {
                return;
            }
        }
        self.drops.insert(id, now + HALF_TTL);
        self.shared.write().insert(id, PendingKind::Drop);
    }

    /// Forgets that `e` stands for tail id `id`.
    pub fn unlist_e(&mut self, e: &PublicKey, id: u32) {
        if self.by_e.get(e) == Some(&id) {
            self.by_e.remove(e);
        }
    }

    /// Drops expired heads and drop entries.
    pub fn expire(&mut self, now: Instant) {
        let heads: Vec<u32> = self
            .heads
            .iter()
            .filter(|(_, h)| now >= h.expires)
            .map(|(id, _)| *id)
            .collect();
        for id in heads {
            self.forget_head(id);
        }
        let drops: HashSet<u32> = self
            .drops
            .iter()
            .filter(|(_, t)| now >= **t)
            .map(|(id, _)| *id)
            .collect();
        if !drops.is_empty() {
            let mut shared = self.shared.write();
            for id in &drops {
                self.drops.remove(id);
                shared.remove(id);
            }
            drop(shared);
            // A taken head's ephemeral key may still name its absorbed id.
            self.by_e.retain(|_, id| !drops.contains(id));
        }
    }

    /// When the next head or drop entry expires.
    pub fn next_expiry(&self) -> Option<Instant> {
        let heads = self.heads.values().map(|h| h.expires);
        heads.chain(self.drops.values().copied()).min()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.rounds.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.rounds.is_empty()
    }

    /// Entries of each kind: heads, replies, drops (tests).
    #[cfg(test)]
    pub fn halves(&self) -> (usize, usize, usize) {
        (self.heads.len(), self.replies.len(), self.drops.len())
    }

    /// Checks that the shared registry mirrors the owned maps exactly.
    #[cfg(test)]
    pub fn check(&self) -> Result<(), String> {
        let shared = self.shared.read();
        let owned = self.rounds.len() + self.heads.len() + self.replies.len() + self.drops.len();
        if shared.len() != owned {
            return Err(format!("{} shared entries, {owned} owned", shared.len()));
        }
        for (id, k) in shared.iter() {
            let ok = match k {
                PendingKind::Round(a) => self.rounds.get(id) == Some(a),
                PendingKind::CertReply => self.rounds.contains_key(id),
                PendingKind::Tail(c) => self
                    .heads
                    .get(id)
                    .is_some_and(|h| Arc::ptr_eq(c, &h.crypto)),
                PendingKind::Reply(s) => self.replies.get(id).is_some_and(|r| r.session == *s),
                PendingKind::Drop => self.drops.contains_key(id),
            };
            if !ok {
                return Err(format!("{id:#x} is {k:?} only in the shared registry"));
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
    pub fn of(via: super::relay::Via<'_>) -> OrphanVia {
        match via.relay {
            None => OrphanVia::Direct(via.addr),
            Some(r) => OrphanVia::Relayed {
                addr: via.addr,
                hop: r.hop.local_index,
                hop_vpn: r.hop.vpn_addrs[0],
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
        let hello = (1, RolePreference::Either);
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
        p.shared.read().get(&id).map(|k| format!("{k:?}"))
    }

    #[test]
    fn a_newer_head_absorbs_the_older_ones_tail_id() {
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
        assert_eq!(p.halves(), (1, 0, 1));
        assert_eq!(shared(&p, 10).as_deref(), Some("Drop"));
        assert_eq!(shared(&p, 11).as_deref(), Some("Tail"));
        assert!(p.known(&ea, now).is_none(), "the old head is gone");
        assert!(matches!(p.known(&eb, now), Some(Known::Head(_))));
        p.check().unwrap();
        // Tail ids that stand for something, and 0, are taken.
        for id in [0, 10, 11] {
            let (s, x) = h.make(id, 2, now);
            assert_eq!(p.add_head((s, 1), x, now), Err(Unstored::Taken), "{id}");
        }
        p.check().unwrap();
        // The absorbed id ages out.
        p.expire(now + HALF_TTL);
        assert_eq!(p.halves(), (0, 0, 0));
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
        assert_eq!(p.halves(), (MAX_HEADS, 0, 0));
        p.check().unwrap();
        // Room again once they expire (expired heads go on the next add).
        let later = now + HALF_TTL;
        let (s, x) = h.make(5000, 5000, later);
        p.add_head((s, 1), x, later).unwrap();
        assert_eq!(p.halves(), (1, 0, 0));
        p.check().unwrap();
    }

    #[test]
    fn drops_are_capped_absorbed_and_expire() {
        let h = Heads::new();
        let now = Instant::now();
        let mut p = PendingIndexes::new();
        let (s, x) = h.make(7, 1, now);
        p.add_head((s, 1), x, now).unwrap();
        p.insert(8, ip("10.0.0.9"), false);
        // Never over a live entry, nor 0.
        for id in [0, 7, 8] {
            p.add_drop(id, now);
        }
        assert_eq!(p.halves(), (1, 0, 0));
        for id in 100..100 + MAX_DROPS as u32 {
            p.add_drop(id, now);
        }
        assert_eq!(p.halves(), (1, 0, MAX_DROPS));
        p.add_drop(99, now);
        assert_eq!(shared(&p, 99), None, "past the cap");
        assert_eq!(shared(&p, 100).as_deref(), Some("Drop"));
        p.check().unwrap();
        // Expiry frees them (and the head).
        p.expire(now + HALF_TTL);
        assert_eq!(p.halves(), (0, 0, 0));
        p.add_drop(99, now + HALF_TTL);
        assert_eq!(p.halves(), (0, 0, 1));
        assert_eq!(p.len(), 1, "our round stays");
        p.check().unwrap();
    }

    #[test]
    fn a_taken_head_is_absorbed_then_answered_or_forgotten() {
        let h = Heads::new();
        let now = Instant::now();
        let mut p = PendingIndexes::new();
        let (s, x) = h.make(7, 1, now);
        let crypto = x.crypto.clone();
        let e = *crypto.head.ephemeral();
        p.add_head((s, 1), x, now).unwrap();
        // Only the stored crypto takes it.
        let (_, other) = h.make(7, 1, now);
        assert!(p.take_head(7, &other.crypto, now).is_none());
        assert!(p.take_head(7, &crypto, now).is_some());
        assert!(p.take_head(7, &crypto, now).is_none(), "once");
        assert_eq!(p.halves(), (0, 0, 1));
        p.check().unwrap();
        // Unanswered: the drop and its ephemeral key age out together.
        let mut q = PendingIndexes::new();
        let (s, x) = h.make(9, 2, now);
        let c9 = x.crypto.clone();
        let e9 = *c9.head.ephemeral();
        q.add_head((s, 1), x, now).unwrap();
        q.take_head(9, &c9, now).unwrap();
        assert_eq!(q.by_e.get(&e9), Some(&9));
        q.expire(now + HALF_TTL);
        assert!(q.by_e.is_empty() && q.halves() == (0, 0, 0));
        q.check().unwrap();
        // Answered: a reply until its session lets go.
        let r = ReplyRef {
            vpn: ip("10.0.0.1"),
            session: 42,
            ephemeral: e,
        };
        p.add_reply(7, r);
        assert_eq!(p.halves(), (0, 1, 0));
        assert!(matches!(p.known(&e, now), Some(Known::Reply(_))));
        p.check().unwrap();
        p.forget_reply(7, 41);
        assert_eq!(p.halves(), (0, 1, 0), "another session's");
        p.forget_reply(7, 42);
        assert_eq!(p.halves(), (0, 0, 0));
        assert!(p.known(&e, now).is_none());
        p.check().unwrap();
    }

    #[test]
    fn a_head_is_dropped_after_its_last_failed_tail() {
        let h = Heads::new();
        let now = Instant::now();
        let mut p = PendingIndexes::new();
        let (s, x) = h.make(7, 1, now);
        let crypto = x.crypto.clone();
        p.add_head((s, 1), x, now).unwrap();
        for n in 1..MAX_TAIL_FAILS {
            assert!(!crypto.failed(), "{n}");
        }
        assert!(crypto.failed());
        assert!(crypto.failed(), "saturates");
        // Only the crypto it holds drops it.
        let (_, other) = h.make(7, 1, now);
        p.forget_head_of(7, &other.crypto);
        assert_eq!(p.halves(), (1, 0, 0));
        p.forget_head_of(7, &crypto);
        assert_eq!(p.halves(), (0, 0, 0));
        assert_eq!(shared(&p, 7), None);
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
