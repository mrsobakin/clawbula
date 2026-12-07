//! Node integration of the address book ([`crate::book`]).
//!
//! # Ownership
//!
//! The [`Book`] lives in [`Control`] (`ctl.book`): every merge, reconcile
//! and the session work they trigger run under `control`, so a merge and
//! the evictions it implies are one atomic step, and a handshake is checked
//! against the book it installs under ([`Node::admit_handshake_cert`]).
//! After every change the book is published as an immutable
//! [`BookSnapshot`] in `Node::book` (an `ArcSwap`) for lock-free readers:
//! the data path's periodic session check, and the persistence writer.
//!
//! Certificates are verified ([`crate::book::verify_for_book`], an Ed25519
//! signature check) before `control` is taken; only the merge runs under it.
//!
//! # Persistence
//!
//! A [`BookStore`] holds where the book is written and a
//! [`WriteThrottle`]. Publishing marks the throttle dirty; the timer thread
//! writes the latest snapshot at most once per
//! [`store::WRITE_INTERVAL`] after releasing `control`, and once more at
//! shutdown ([`Node::flush_book`]).
//!
//! # Initial sync
//!
//! Every trusted CA starts unsynced unless the node has no configured
//! lighthouses; a CA becomes synced through [`Node::mark_ca_synced`] (the
//! sync walk) or once `book.sync_timeout` passes. With `book.require_sync`,
//! handshakes with peers other than configured lighthouses are held
//! ([`Node::sync_holds`]) until every trusted CA is synced.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

use super::conn_state::Peer;
use super::session::Session;
use super::tunnel::{Event, Why};
use super::{Control, Node, PkiSnapshot, Transmit, inc};
use crate::book::store::{self, WriteThrottle};
use crate::book::{
    Book, BookEntry, BookSnapshot, CaId, MergeOutcome, VerifiedBookCert, verify_for_book,
};
use crate::cert::{CaPool, CachedCertificate, CertError, Certificate};
use crate::config::BookConfig;
use crate::crypto::dh::PublicKey;
use crate::time::{Instant, Now};

/// A peer certificate verified outside `control` for a handshake: admitted
/// to the book and usable now, with its static key checked.
#[derive(Debug, Clone)]
pub(crate) struct PeerCert {
    pub peer: Peer,
    pub book: VerifiedBookCert,
}

/// Parses `der` and admits it ([`verify_for_book`], timeless); then checks
/// that it is usable at `now` (a certificate, not a revocation, inside its
/// validity window, not blocklisted, issued by a CA inside its own validity
/// window, as [`CaPool::verify_certificate`] requires) and that its key is
/// `peer_static` (the authenticated Noise static key), if given.
pub(crate) fn verify_peer_cert(
    pki: &PkiSnapshot,
    now_secs: u64,
    der: &[u8],
    peer_static: Option<&PublicKey>,
) -> Result<PeerCert, CertError> {
    verify_peer_cert_in(pki.state.ca_pool(), now_secs, der, peer_static)
}

/// [`verify_peer_cert`] against `pool`.
pub(crate) fn verify_peer_cert_in(
    pool: &CaPool,
    now_secs: u64,
    der: &[u8],
    peer_static: Option<&PublicKey>,
) -> Result<PeerCert, CertError> {
    let book = verify_for_book(pool, Certificate::unmarshal(der)?)?;
    // Admission reads no clock (so books converge across clocks). A usable
    // entry implies an active CA (the kernel's `lemma_usable_ca_active`);
    // checked first anyway, so an expired CA reports as such.
    if book.ca().expired(now_secs) {
        return Err(CertError::RootExpired);
    }
    let e = book.entry();
    if e.is_revocation() {
        return Err(CertError::EmptyPublicKey);
    }
    if !e.usable(now_secs) {
        return Err(CertError::Expired);
    }
    if pool.is_blocklisted(e.fingerprint()) {
        return Err(CertError::BlockListed);
    }
    if peer_static.is_some_and(|k| e.public_key() != k) {
        return Err(CertError::StaticKeyMismatch);
    }
    let peer = Arc::new(CachedCertificate::verified(
        e.cert().clone(),
        e.fingerprint().to_string(),
        book.ca().fingerprint(),
    ));
    Ok(PeerCert { peer, book })
}

/// Whether `new` grants less than `old` (or changes an attribute the
/// firewall matches on: networks, name, issuer, groups, or unsafe
/// networks). A session admitted under `old` keeps its firewall flows
/// (and the peer could keep `old` by never rehandshaking), so such a
/// renewal must evict rather than rekey.
pub(crate) fn permissions_narrowed(old: &Certificate, new: &Certificate) -> bool {
    old.networks() != new.networks()
        || old.name() != new.name()
        || old.issuer() != new.issuer()
        || old.groups().iter().any(|g| !new.groups().contains(g))
        || old
            .unsafe_networks()
            .iter()
            .any(|n| !new.unsafe_networks().contains(n))
}

/// Why a session's certificate no longer stands against the book's winner
/// for its address: a revocation, a certificate with another key, or a
/// same-key renewal that narrows its permissions ([`permissions_narrowed`]).
/// A same-key renewal granting at least as much does not displace a
/// session.
pub(crate) fn superseded(winner: Option<&BookEntry>, s: &Session) -> Option<&'static str> {
    let w = winner?;
    let cert = &s.cs.peer_cert.certificate;
    if w.is_revocation() {
        Some("certificate revoked")
    } else if w.public_key() != cert.public_key() {
        Some("certificate superseded")
    } else if permissions_narrowed(cert, w.cert()) {
        Some(PERMISSIONS_CHANGED)
    } else {
        None
    }
}

const PERMISSIONS_CHANGED: &str = "certificate permissions changed";

/// Initial-sync state of the trusted CAs (see the module docs).
#[derive(Debug, Clone)]
pub(crate) struct BookSync {
    /// Trusted CAs counted as synced.
    synced: HashSet<CaId>,
    /// When the current sync grace period started (startup, or a reload
    /// that added a CA).
    started: Instant,
    /// `book.sync_timeout`.
    timeout: Duration,
    /// `book.require_sync`.
    require: bool,
}

impl BookSync {
    pub fn new(cfg: &BookConfig, pool: &CaPool, lighthouses: bool, now: Instant) -> BookSync {
        let synced = if lighthouses {
            HashSet::new()
        } else {
            ca_ids(pool).collect()
        };
        BookSync {
            synced,
            started: now,
            timeout: cfg.sync_timeout,
            require: cfg.require_sync,
        }
    }

    fn deadline(&self) -> Instant {
        self.started
            .checked_add(self.timeout)
            .unwrap_or(Instant::from_nanos(u64::MAX))
    }

    /// Every CA of `pool` is synced.
    pub fn all_synced(&self, pool: &CaPool) -> bool {
        ca_ids(pool).all(|id| self.synced.contains(&id))
    }

    pub fn is_synced(&self, ca: CaId) -> bool {
        self.synced.contains(&ca)
    }

    /// `book.require_sync`.
    pub fn require(&self) -> bool {
        self.require
    }
}

fn ca_ids(pool: &CaPool) -> impl Iterator<Item = CaId> + '_ {
    pool.cas().values().map(|c| c.certificate.ca_id())
}

/// What a reloaded node takes over from the node it replaces
/// ([`Node::inherit_book`]).
pub(crate) struct InheritedBook {
    book: Book,
    sync: BookSync,
    /// The old node's `no_news` (kept for the CAs still trusted).
    no_news: super::sync::BoundedMap<(IpAddr, CaId), crate::codec::book::Digest>,
    /// The old node's trusted CAs.
    trusted: HashSet<CaId>,
    store: Arc<BookStore>,
}

impl InheritedBook {
    /// Copies `old`'s book state (takes `old.control`: call it before
    /// taking the new node's).
    pub fn of(old: &Node) -> InheritedBook {
        let (book, sync, no_news) = {
            let c = old.control.lock();
            (c.book.clone(), c.book_sync.clone(), c.sync.no_news.clone())
        };
        InheritedBook {
            book,
            sync,
            no_news,
            trusted: ca_ids(old.pki.load().state.ca_pool()).collect(),
            store: old.book_store.load_full(),
        }
    }
}

/// Where the book is written, and when. Shared by a node and the nodes that
/// replace it on reload, so their writes never interleave.
///
/// Lock order: `writing` -> `writes`. `writes` is a leaf (also taken under
/// `control` to mark the book dirty); `writing` is held across the disk
/// write and never taken under `control` or any node lock.
#[derive(Debug, Default)]
pub(crate) struct BookStore {
    writing: Mutex<()>,
    writes: Mutex<Writes>,
}

#[derive(Debug, Default)]
struct Writes {
    /// The book file (`None`: RAM only).
    path: Option<PathBuf>,
    throttle: WriteThrottle,
}

impl BookStore {
    /// When the next write is due, if one is pending.
    pub fn next_write(&self, now: Instant) -> Option<Instant> {
        let w = self.writes.lock();
        w.path.as_ref()?;
        w.throttle.next_write(now)
    }

    /// The book file, if any.
    pub fn path(&self) -> Option<PathBuf> {
        self.writes.lock().path.clone()
    }
}

impl Node {
    /// The latest published book: a lock-free, immutable view.
    pub fn book_snapshot(&self) -> Arc<BookSnapshot> {
        self.book.load_full()
    }

    /// The file the book is written to (`None`: RAM only).
    pub fn book_path(&self) -> Option<PathBuf> {
        self.book_store.load().path()
    }

    /// Publishes `ctl.book` after a change, and marks it for writing.
    ///
    /// Commit point: the snapshot is stored before the throttle counts the
    /// change (under the `writes` lock), and `save_book` takes its token
    /// under `writes` before loading the snapshot, so a write whose token
    /// covers a change always writes a snapshot that contains it.
    ///
    /// Then wakes the timer for the write, so an idle node writes a merge
    /// one [`store::WRITE_INTERVAL`] later at most.
    pub(crate) fn publish_book(&self, ctl: &mut Control) {
        self.book.store(Arc::new(ctl.book.snapshot()));
        self.refresh_advert();
        self.book_store.load().writes.lock().throttle.mark_dirty();
        let now = self.last_now.lock().unwrap_or_else(Instant::now);
        if let Some(t) = self.book_write_deadline(now) {
            self.wake_at(t);
        }
    }

    /// Publishes `ctl.book` without marking it for writing (it matches what
    /// is on disk, or there is nothing new to write).
    fn publish_clean(&self, ctl: &mut Control) {
        self.book.store(Arc::new(ctl.book.snapshot()));
        self.refresh_advert();
    }

    /// Admits our own certificate (startup, reload), warning if it was
    /// signed for the future (beyond [`crate::book::MAX_CLOCK_SKEW`]).
    fn admit_own(&self, ctl: &mut Control, now: Now) -> MergeOutcome {
        let pki = self.pki.load();
        match verify_for_book(pki.state.ca_pool(), pki.cert.clone()) {
            Ok(v) => {
                let e = v.entry();
                if e.signed_ahead(now.unix_secs()) {
                    tracing::warn!(fingerprint = %e.fingerprint(), not_before = e.meta().nb, now = now.unix_secs(), "our own certificate's notBefore is more than 300s in the future: it is admitted to the book and outranks our older certificates at once, but no peer accepts it until then; check this host's clock or the signing clock");
                }
                ctl.book.merge(v)
            }
            Err(e) => {
                tracing::debug!(error = %e, "our own certificate is not admitted to the book");
                MergeOutcome::Unchanged
            }
        }
    }

    /// Fills a new node's book: our own certificate, published.
    pub(crate) fn init_book(&self, ctl: &mut Control, now: Now) {
        self.admit_own(ctl, now);
        self.publish_clean(ctl);
        self.refresh_synced_flag(ctl);
    }

    /// Merges a book read at startup (the file and seed of
    /// [`store::open`]; a reload's seed) and, if it has one, adopts its file
    /// for writing. The book is marked for writing only if it now differs
    /// from the file it adopts (or, adopting none, from the book before).
    pub fn attach_book(&self, opened: store::Opened, now: Now) {
        let mut ctl = self.control.lock();
        let pki = self.pki.load();
        let reference = if opened.path.is_some() {
            opened.on_disk
        } else {
            ctl.book.clone()
        };
        ctl.book.absorb(opened.book);
        ctl.book.reconcile_pool(pki.state.ca_pool());
        self.admit_own(&mut ctl, now);
        if let Some(path) = opened.path {
            self.book_store.load().writes.lock().path = Some(path);
        }
        if ctl.book.same_entries(&reference) {
            self.publish_clean(&mut ctl);
        } else {
            self.publish_book(&mut ctl);
        }
    }

    /// Merges a certificate offered by a peer (a certificate reply), already
    /// verified, and acts on the outcome. An attempt waiting for a key for
    /// its address retries at once.
    pub(crate) fn merge_offered(
        &self,
        ctl: &mut Control,
        now: Now,
        v: VerifiedBookCert,
        out: &mut dyn Transmit,
    ) -> MergeOutcome {
        let ip = v.addr();
        let outcome = ctl.book.merge(v);
        if outcome.changed() {
            self.publish_book(ctl);
        }
        self.act_on_merge(ctl, now, ip, outcome, true, out);
        outcome
    }

    /// Merges a handshake peer's certificate (verified outside `control`)
    /// and checks, against `ctl.book` under `control`, that it is the winner
    /// for its address: a certificate the book outranks (an older one, or
    /// one revoked) is refused. Sessions it supersedes are evicted first.
    pub(crate) fn admit_handshake_cert(
        &self,
        ctl: &mut Control,
        now: Now,
        v: &VerifiedBookCert,
        out: &mut dyn Transmit,
    ) -> bool {
        let ip = v.addr();
        let outcome = ctl.book.merge(v.clone());
        if outcome.changed() {
            self.publish_book(ctl);
        }
        let pki = self.pki.load();
        let wins = ctl
            .book
            .resolve(pki.state.ca_pool(), ip)
            .is_some_and(|w| w.meta() == v.entry().meta());
        if !wins {
            inc(&self.stats.handshakes_superseded);
            crate::rate_limited!(INFO, now.mono, ip, "handshake refused: the address book holds a newer certificate or a revocation for the peer", peer = %ip, fingerprint = %v.entry().fingerprint());
            return false;
        }
        self.act_on_merge(ctl, now, ip, outcome, false, out);
        true
    }

    /// Whether the book outranks `v` for its address already (a check on a
    /// head alone, which changes nothing; the merge comes with the tail).
    pub(crate) fn book_outranks(&self, ctl: &Control, v: &VerifiedBookCert) -> bool {
        let pki = self.pki.load();
        ctl.book
            .resolve(pki.state.ca_pool(), v.addr())
            .is_some_and(|w| {
                let m = *v.entry().meta();
                *w.meta() != m
                    && clawbula_machines::book::resolve_slice(&[*w.meta(), m]) == Some(*w.meta())
            })
    }

    /// Acts on a merge for `ip`: a new key or a revocation evicts the
    /// address's sessions (flushing their connection tracking) and restarts
    /// a running attempt with the new key; a same-key renewal has the live
    /// session rehandshake, keeping connection tracking; a newly known key
    /// restarts a waiting attempt (`offered` merges only: a handshake brings
    /// its own session).
    pub(crate) fn act_on_merge(
        &self,
        ctl: &mut Control,
        now: Now,
        ip: IpAddr,
        outcome: MergeOutcome,
        offered: bool,
        out: &mut dyn Transmit,
    ) {
        match outcome {
            MergeOutcome::Rekeyed | MergeOutcome::Revoked => {
                let why = match outcome {
                    MergeOutcome::Revoked => "certificate revoked",
                    _ => "certificate superseded",
                };
                self.evict_peer(ctl, now, ip, why, out);
                if offered {
                    self.retry_attempt(ctl, now, ip, out);
                }
            }
            MergeOutcome::Renewed => {
                let pki = self.pki.load();
                let Some(w) = ctl.book.resolve(pki.state.ca_pool(), ip).cloned() else {
                    return;
                };
                let key = self.tunnel_key(ip);
                let mut narrowed = self
                    .hostmap
                    .read()
                    .host_list(ip)
                    .iter()
                    .any(|s| permissions_narrowed(&s.cs.peer_cert.certificate, w.cert()));
                if !narrowed {
                    narrowed = ctl
                        .tunnels
                        .with(key, |st| {
                            st.sessions().iter().any(|s| {
                                permissions_narrowed(&s.cs.peer_cert.certificate, w.cert())
                            })
                        })
                        .unwrap_or(false);
                }
                if narrowed {
                    // A rekey would leave the old flows (and, if the peer
                    // never rehandshakes, the old groups) in force.
                    self.evict_peer(ctl, now, ip, PERMISSIONS_CHANGED, out);
                    if offered {
                        self.retry_attempt(ctl, now, ip, out);
                    }
                } else if offered
                    && let Some(hi) = self.hostmap.by_vpn_addr(ip)
                    && w.fingerprint() != hi.cs.peer_cert.fingerprint
                {
                    tracing::debug!(peer = %hi.peer(), "the peer certificate was renewed; rehandshaking to pick it up");
                    self.start_rekey(ctl, now, &hi, Why::Age, out);
                }
            }
            MergeOutcome::Added if offered => self.retry_attempt(ctl, now, ip, out),
            _ => {}
        }
    }

    /// Restarts a running attempt for `ip` at once (its next round uses the
    /// key the book now holds, and its old round's index is dropped).
    fn retry_attempt(&self, ctl: &mut Control, now: Now, ip: IpAddr, out: &mut dyn Transmit) {
        let key = self.tunnel_key(ip);
        if ctl.tunnels.attempting(key) {
            self.tunnel_event(ctl, now, key, Event::Retry, out);
        }
    }

    /// Evicts every session of `ip` (current, previous and unconfirmed) and
    /// flushes their connection tracking. Pending heads are refused when
    /// their tail is checked against the book.
    ///
    /// Without a session, a running attempt is left alone: an offered merge
    /// restarts it with the book's new key ([`Node::retry_attempt`]), and on
    /// the handshake path the certificate being admitted is the one the
    /// handshake authenticated (closing the attempt would abort the very
    /// round completing on the initiator; on the responder, the crossing
    /// attempt resolves through the tunnel machine's `Answered`).
    pub(crate) fn evict_peer(
        &self,
        ctl: &mut Control,
        now: Now,
        ip: IpAddr,
        why: &'static str,
        out: &mut dyn Transmit,
    ) {
        let key = self.tunnel_key(ip);
        let mut sessions: Vec<Arc<Session>> = self.hostmap.read().host_list(ip);
        if let Some(Some(tracked)) = ctl.tunnels.with(key, |st| {
            (!st.sessions().is_empty()).then(|| st.sessions().to_vec())
        }) {
            sessions.extend(tracked);
        }
        if sessions.is_empty() {
            return;
        }
        let mut ids: Vec<u64> = sessions.iter().map(|s| s.cs.peer_id).collect();
        ids.sort_unstable();
        ids.dedup();
        inc(&self.stats.book_evictions);
        tracing::info!(peer = %ip, reason = why, "evicting the peer's sessions");
        if ctl.tunnels.map.contains_key(&key) {
            self.tunnel_event(
                ctl,
                now,
                key,
                Event::Close {
                    why: Why::Invalid(why),
                },
                out,
            );
        }
        let fw = self.firewall.load();
        for id in ids {
            fw.flush_peer(id);
        }
    }

    /// Whether certificate `peer`, of a session that ran on the retiring
    /// node, may carry over to this one (reload): still verified by the new
    /// pool and not displaced in the reconciled book.
    pub(crate) fn carries_over(&self, ctl: &Control, peer: &Peer, now: Now) -> bool {
        let pki = self.pki.load();
        let pool = pki.state.ca_pool();
        let Some(addr) = peer.certificate.networks().first().map(|n| n.addr()) else {
            return false;
        };
        if pki.state.is_vpn_addr(addr)
            || pool
                .verify_cached_certificate(now.unix_secs(), peer)
                .is_err()
        {
            return false;
        }
        ctl.book.resolve(pool, addr).is_none_or(|w| {
            !w.is_revocation()
                && w.public_key() == peer.certificate.public_key()
                && !permissions_narrowed(&peer.certificate, w.cert())
        })
    }

    /// Takes over the book of the retiring node (reload, `old` taken by
    /// [`InheritedBook::of`] before our `control`, so two nodes' `control`
    /// locks never nest): its entries reconciled with the new CA pool
    /// (timeless: only CAs removed from the pool lose their partitions, so a
    /// clock that jumped forward drops nothing), our
    /// (possibly new) certificate, and the sync state of the CAs still
    /// trusted; a CA new to the pool (not in the old one) starts unsynced
    /// and restarts the grace period. The book file is shared, and marked
    /// for writing only if the book changed.
    pub(crate) fn inherit_book(&self, ctl: &mut Control, old: InheritedBook, now: Now) {
        let InheritedBook {
            book,
            sync,
            no_news,
            trusted: old_trusted,
            store,
        } = old;
        let pki = self.pki.load();
        let pool = pki.state.ca_pool();
        let own = std::mem::replace(&mut ctl.book, book);
        let r = ctl.book.reconcile_pool(pool);
        if !r.dropped_cas.is_empty() {
            tracing::info!(
                cas = r.dropped_cas.len(),
                entries = r.dropped_entries,
                unrevoked = r.unrevoked.len(),
                "dropped the book entries of CAs removed from the pool"
            );
        }
        let before = ctl.book.clone();
        ctl.book.absorb(own);
        self.admit_own(ctl, now);
        let changed = !r.dropped_cas.is_empty() || !ctl.book.same_entries(&before);
        let trusted: HashSet<CaId> = ca_ids(pool).collect();
        if self.settings.load().relays.is_empty() {
            ctl.book_sync.synced = trusted.clone();
        } else {
            let added = trusted.iter().any(|id| !old_trusted.contains(id));
            ctl.book_sync.synced = sync.synced.intersection(&trusted).copied().collect();
            ctl.book_sync.started = if added { now.mono } else { sync.started };
        }
        ctl.sync.inherit_no_news(no_news, &trusted);
        self.book_store.store(store);
        if changed {
            self.publish_book(ctl);
        } else {
            self.publish_clean(ctl);
        }
        self.refresh_synced_flag(ctl);
    }

    /// Timer work: ends the sync grace period. (A CA's expiry needs none:
    /// the book keeps its partition, and the periodic session check,
    /// [`Node::is_invalid_certificate`], evicts the sessions it issued.)
    pub(crate) fn book_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let pki = self.pki.load_full();
        let pool = pki.state.ca_pool();
        if !ctl.book_sync.all_synced(pool) && now.mono >= ctl.book_sync.deadline() {
            tracing::debug!("book sync grace period over: every trusted CA counts as synced");
            ctl.book_sync.synced.extend(ca_ids(pool));
            self.refresh_synced_flag(ctl);
            self.release_held(ctl, now, out);
        }
    }

    /// The next instant [`Node::book_tick`] has work.
    pub(crate) fn book_deadline(&self, ctl: &Control) -> Option<Instant> {
        let pki = self.pki.load();
        (!ctl.book_sync.all_synced(pki.state.ca_pool())).then(|| ctl.book_sync.deadline())
    }

    /// Marks the trusted CA `ca` synced (a sync walk finished, or a
    /// lighthouse advertised our digest); once every trusted CA is, held
    /// handshakes go ahead.
    pub fn mark_ca_synced(&self, ca: CaId, now: Now, out: &mut impl Transmit) {
        if self.is_retired() {
            return;
        }
        self.note_now(now);
        let mut ctl = self.control.lock();
        self.mark_synced_locked(&mut ctl, ca, now, out);
    }

    /// [`Node::mark_ca_synced`] under `control`.
    pub(crate) fn mark_synced_locked(
        &self,
        ctl: &mut Control,
        ca: CaId,
        now: Now,
        out: &mut dyn Transmit,
    ) {
        let pki = self.pki.load_full();
        if !ca_ids(pki.state.ca_pool()).any(|id| id == ca) || !ctl.book_sync.synced.insert(ca) {
            return;
        }
        tracing::debug!(ca_id = %hex::encode(ca), "the address book is synced for a CA");
        self.refresh_synced_flag(ctl);
        if ctl.book_sync.all_synced(pki.state.ca_pool()) {
            self.release_held(ctl, now, out);
        }
    }

    /// Restarts every running attempt once the book is synced, so attempts
    /// held by `book.require_sync` send at once.
    fn release_held(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        if !ctl.book_sync.require {
            return;
        }
        let keys: Vec<IpAddr> = ctl.tunnels.map.keys().copied().collect();
        for key in keys {
            if ctl.tunnels.attempting(key) {
                self.tunnel_event(ctl, now, key, Event::Retry, out);
            }
        }
    }

    /// Whether a handshake with `vpn` waits for the initial sync: with
    /// `book.require_sync`, until every trusted CA is synced, except with
    /// configured lighthouses.
    /// A lighthouse's derived IPv6 alias counts as the lighthouse.
    pub(crate) fn sync_holds(&self, ctl: &Control, vpn: IpAddr) -> bool {
        if !ctl.book_sync.require {
            return false;
        }
        let pki = self.pki.load();
        let pool = pki.state.ca_pool();
        !ctl.lighthouse
            .is_lighthouse_addr(pool.aliases().canonical(vpn))
            && !ctl.book_sync.all_synced(pool)
    }

    /// Writes the book if a write is due at `now` (or, with `force`, if any
    /// change is unwritten), reading the published snapshot without
    /// `control`. Returns the result of the write, if one was made.
    pub fn save_book(&self, now: Instant, force: bool) -> Option<io::Result<()>> {
        let store = self.book_store.load_full();
        let _writing = store.writing.lock();
        // Checked under `writing`: a node retired (replaced on reload) after
        // an earlier check must not write its stale snapshot, nor advance
        // the throttle its successor shares, once the successor may have.
        if self.is_retired() && !force {
            return None;
        }
        let (path, token) = {
            let w = store.writes.lock();
            let path = w.path.clone()?;
            let due = w.throttle.due(now) || (force && w.throttle.is_dirty());
            if !due {
                return None;
            }
            (path, w.throttle.begin())
        };
        // Loaded after the token was taken: covers every change it counts.
        let snap = self.book.load_full();
        let r = store::save(&path, &snap);
        let mut w = store.writes.lock();
        match &r {
            Ok(()) => w.throttle.wrote(token, now),
            Err(e) => {
                w.throttle.failed(now);
                crate::rate_limited!(WARN, now, 0u8, "failed to write the address book", path = %path.display(), error = %e);
            }
        }
        Some(r)
    }

    /// Writes any unwritten change of the book (clean shutdown).
    pub fn flush_book(&self) -> Option<io::Result<()>> {
        let now = self.last_now.lock().unwrap_or_else(Instant::now);
        self.save_book(now, true)
    }

    /// The usable key for `vpn` in the book at `now_secs` (tests).
    #[cfg(test)]
    pub(crate) fn book_key(&self, vpn: IpAddr, now_secs: u64) -> Option<PublicKey> {
        let ctl = self.control.lock();
        let pki = self.pki.load();
        ctl.book
            .resolve_usable(pki.state.ca_pool(), vpn, now_secs)
            .and_then(|e| crate::crypto::dh::key_from_slice(e.public_key()))
    }

    /// When the next book write is due.
    pub(crate) fn book_write_deadline(&self, now: Instant) -> Option<Instant> {
        self.book_store.load().next_write(now)
    }
}
