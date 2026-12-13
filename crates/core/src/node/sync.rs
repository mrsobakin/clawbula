//! Address book sync: a stateless responder and a hardened single requester
//! over the session messages of [`crate::codec::book`].
//!
//! # Advertising
//!
//! Every `TestRequest` and `TestReply` we send (passive keepalives
//! included) carries a `book_block`: for each CA in the pool, expired or
//! not (at most [`MAX_BLOCK_CAS`], which is the pool's [`MAX_CAS`]), its id
//! and digest ([`Advert`], recomputed on every publish of the book). Sync
//! reads no clock: an expired CA's partition (its revocations above all) is
//! advertised and served like any other. A changed book therefore rides the
//! next keepalive of every session, and a lost one is made up by the next.
//!
//! # Responder
//!
//! `BookList` and `BookGet` are answered from the published [`BookSnapshot`]
//! and the node's [`Advert`] under the control lock, for any peer with a session,
//! about any CA in the pool, expired or not (resolved by its full
//! fingerprint; an unknown or untrusted `ca_id` is dropped silently). Both share
//! the per-peer [`BOOK_RATE`] bucket.
//!
//! # Requester
//!
//! All requester state ([`SyncState`]) lives in [`Control`]: at most one walk
//! ([`ActiveSync`]) with one request in flight, paced at [`BOOK_RATE`]. A
//! walk lists the peer's partition of one CA page by page from the top
//! (`BookList`), fetches the entries that outrank ours (`BookGet`, up to 8 at
//! a time), and stops as soon as our digest matches the advertised one, the
//! rest of our listing matches the rest of the peer's (`rest_digest`), or the
//! listing ends. A page that is not strictly descending below the cursor, a
//! `BookCerts` with a bad count, or a certificate that fails admission or
//! names another address or CA aborts the walk and backs the peer off
//! exponentially ([`BACKOFF_MIN`] to [`BACKOFF_MAX`]); so do the
//! [`MAX_WALK_PAGES`] limit, a timeout and an unanswered request, but only
//! when the walk changed nothing (one that made progress clears the
//! backoff instead). A walk that changed nothing and still disagrees
//! records [`NO_NEWS_TTL`] of `no_news` for that peer, CA and digest.
//! Mismatches seen while a walk runs queue in `pending` (a configured
//! lighthouse preempts a walk against another peer); a queued walk against
//! a backed-off peer that is not a configured lighthouse is dropped, so
//! backed-off peers cannot hold the queue. The pacing bucket is kept per
//! peer across walks.
//!
//! `BookCerts` is accepted only as the answer to the walk's in-flight
//! `BookGet` (same peer, `req_id`, and CA; anything else is dropped before
//! any signature check). The control lock covers validation and merge.
//! Each accepted reply advances to a fresh request or ends the walk
//! before another answer can run.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use super::send::Msg;
use super::session::Session;
use super::{Control, Env, Node, Transmit};
use crate::book::{
    BookSnapshot, CaId, Cursor, MAX_CLOCK_SKEW, MergeOutcome, VerifiedBookCert, unix_i64,
    verify_for_book,
};
use crate::cert::{CaPool, CertError, Certificate, MAX_CAS};
use crate::codec::book::{
    BookCerts, BookGet, BookList, BookSummary, Digest, MAX_BLOCK_CAS, MAX_BOOK_BODY, MAX_GET,
    encode_block, encode_certs,
};
use crate::ratelimit::{Bucket, Rate, TOKEN};
use crate::time::{Instant, Now};
use crate::wire::Inner;

/// Per-peer rate of `BookList` and `BookGet` requests answered (shared), and
/// the rate a requester paces its own requests at.
pub const BOOK_RATE: Rate = Rate::new(64, 128);
/// The in-flight request is sent again after this long without an answer.
pub const RETRY_AFTER: Duration = Duration::from_secs(1);
/// Resends of one request before the walk is abandoned.
pub const MAX_RETRIES: u32 = 3;
/// Most pages one walk lists.
pub const MAX_WALK_PAGES: u32 = 2000;
/// Longest walk of a CA not yet synced.
pub const MAX_WALK_TIME_COLD: Duration = Duration::from_secs(30);
/// Longest walk of a synced CA.
pub const MAX_WALK_TIME: Duration = Duration::from_secs(15);
/// How long a walk that found nothing new suppresses walking the same peer,
/// CA and digest again.
pub const NO_NEWS_TTL: Duration = Duration::from_secs(300);
pub const MAX_NO_NEWS: usize = 256;
/// Most queued walks.
pub const MAX_PENDING: usize = 32;
/// First and largest backoff of a peer whose walk failed.
pub const BACKOFF_MIN: Duration = Duration::from_secs(5);
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);
pub const MAX_BACKOFFS: usize = 256;
// Every CA of the pool fits one `book_block`.
const _: () = assert!(MAX_BLOCK_CAS == MAX_CAS);
/// How long an idle peer's requester pacing bucket is kept (it refills in
/// two seconds).
const PACE_TTL: Duration = Duration::from_secs(10);

/// A map of at most `cap` entries, each with an expiry: expired entries
/// read as absent and are purged on insert; inserting into a full map
/// evicts the entry closest to expiry.
#[derive(Debug, Clone)]
pub(crate) struct BoundedMap<K, V> {
    cap: usize,
    map: HashMap<K, (V, Instant)>,
}

impl<K: Hash + Eq + Copy, V> BoundedMap<K, V> {
    pub fn new(cap: usize) -> Self {
        BoundedMap {
            cap,
            map: HashMap::new(),
        }
    }

    pub fn get(&self, k: &K, now: Instant) -> Option<&V> {
        self.map
            .get(k)
            .filter(|(_, until)| now < *until)
            .map(|(v, _)| v)
    }

    pub fn insert(&mut self, k: K, v: V, until: Instant, now: Instant) {
        self.map.retain(|_, (_, t)| now < *t);
        if self.map.len() >= self.cap
            && !self.map.contains_key(&k)
            && let Some(old) = self
                .map
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| *k)
        {
            self.map.remove(&old);
        }
        self.map.insert(k, (v, until));
    }

    pub fn remove(&mut self, k: &K) {
        self.map.remove(k);
    }

    pub fn retain(&mut self, mut f: impl FnMut(&K, &V) -> bool) {
        self.map.retain(|k, (v, _)| f(k, v));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// An imported certificate's address, name, fingerprint and revocation
/// flag, captured before the merge consumes it.
type ImportedParts = (IpAddr, String, String, bool);

/// One CA of the pool (expired or not) as advertised.
#[derive(Debug, Clone)]
pub(crate) struct AdvertCa {
    pub id: CaId,
    pub ca: Arc<Certificate>,
    pub fp32: [u8; 32],
    /// Our digest of its partition.
    pub digest: Digest,
}

/// The CAs of the pool (expired or not) and our digests of them,
/// recomputed on every publish of the book (under `control`) and read
/// lock-free.
#[derive(Debug, Clone, Default)]
pub(crate) struct Advert {
    pub cas: Vec<AdvertCa>,
}

impl Advert {
    fn of(pool: &CaPool, snap: &BookSnapshot) -> Advert {
        let mut cas: Vec<AdvertCa> = pool
            .cas()
            .values()
            .map(|c| {
                let ca = c.certificate.clone();
                let fp32 = ca.fingerprint_bytes();
                AdvertCa {
                    id: ca.ca_id(),
                    fp32,
                    digest: snap.digest_for(&ca),
                    ca,
                }
            })
            .collect();
        cas.sort_unstable_by_key(|c| c.id);
        Advert { cas }
    }

    /// The CA `id` of the pool, expired or not.
    pub fn ca(&self, id: CaId) -> Option<&AdvertCa> {
        self.cas.iter().find(|c| c.id == id)
    }

    /// The `book_block` of every CA of the pool.
    pub fn block(&self) -> Vec<u8> {
        let cas: Vec<(CaId, Digest)> = self.cas.iter().map(|c| (c.id, c.digest)).collect();
        let mut b = Vec::with_capacity(1 + cas.len() * 16);
        encode_block(&mut b, &cas);
        b
    }
}

/// Pacing delays either a first send or a resend. Only a request that
/// has already been sent may accept an answer while waiting for a token.
#[derive(Debug, Clone, Copy)]
enum NextRequest {
    Send(Instant),
    Retry(Instant),
}

/// The running walk.
#[derive(Debug)]
pub(crate) struct ActiveSync {
    pub peer: IpAddr,
    /// The peer is a configured lighthouse whose certificate stands in our
    /// book (when the walk started).
    pub is_lh: bool,
    pub ca_id: CaId,
    ca: Arc<Certificate>,
    pub target: Digest,
    pub req_id: u32,
    /// List after this cursor once the current page has been fetched.
    cursor: Cursor,
    /// Digest following this page, absent on the last page.
    rest: Option<Digest>,
    /// A nonempty queue requests its first MAX_GET entries. An empty
    /// queue requests a listing. Replies consume only the returned prefix.
    pub want: VecDeque<IpAddr>,
    pub started: Instant,
    pub deadline: Instant,
    next: NextRequest,
    pub retries: u32,
    pub pages: u32,
    pub changed: bool,
    /// The peer's sessions are gone: abandon the walk on the next tick.
    gone: bool,
    pace: Bucket,
}

impl ActiveSync {
    fn accepts(&self, peer: IpAddr, req_id: u32, ca_id: CaId) -> bool {
        self.peer == peer
            && self.req_id == req_id
            && self.ca_id == ca_id
            && (self.retries > 0 || matches!(self.next, NextRequest::Retry(_)))
    }

    pub(super) fn requested(&self) -> impl ExactSizeIterator<Item = IpAddr> + '_ {
        self.want.iter().copied().take(MAX_GET)
    }
}

/// The requester's state, in [`Control`].
#[derive(Debug)]
pub(crate) struct SyncState {
    pub active: Option<ActiveSync>,
    pub pending: VecDeque<(IpAddr, CaId, Digest)>,
    pub no_news: BoundedMap<(IpAddr, CaId), Digest>,
    /// Peer to (backed off until, last backoff).
    pub backoff: BoundedMap<IpAddr, (Instant, Duration)>,
    /// Configured lighthouses to the CAs of the last `book_block` each sent.
    lh_cas: HashMap<IpAddr, HashSet<CaId>>,
    /// Requester pacing buckets of peers walked lately, kept across walks.
    pace: BoundedMap<IpAddr, Bucket>,
    /// Walks finished, aborted (counters for tests and status).
    pub walks_done: u64,
    pub walks_failed: u64,
}

impl Default for SyncState {
    fn default() -> Self {
        SyncState {
            active: None,
            pending: VecDeque::new(),
            no_news: BoundedMap::new(MAX_NO_NEWS),
            backoff: BoundedMap::new(MAX_BACKOFFS),
            lh_cas: HashMap::new(),
            pace: BoundedMap::new(MAX_BACKOFFS),
            walks_done: 0,
            walks_failed: 0,
        }
    }
}

impl SyncState {
    fn backed_off(&self, peer: IpAddr, now: Instant) -> Option<Instant> {
        self.backoff
            .get(&peer, now)
            .map(|(until, _)| *until)
            .filter(|until| now < *until)
    }

    fn no_news(&self, peer: IpAddr, ca: CaId, digest: &Digest, now: Instant) -> bool {
        self.no_news.get(&(peer, ca), now) == Some(digest)
    }

    /// Keeps only the `no_news` of CAs in `trusted` (reload).
    pub fn inherit_no_news(
        &mut self,
        old: BoundedMap<(IpAddr, CaId), Digest>,
        trusted: &HashSet<CaId>,
    ) {
        self.no_news = old;
        self.no_news.retain(|(_, ca), _| trusted.contains(ca));
    }
}

fn fresh_req_id() -> u32 {
    loop {
        let mut b = [0u8; 4];
        crate::random::bytes(&mut b);
        let id = u32::from_be_bytes(b);
        if id != 0 {
            return id;
        }
    }
}

/// How long until `b` holds a token at `rate`.
fn token_wait(b: &Bucket, now: Instant, rate: Rate) -> Duration {
    let credit = b.credit_at(now, rate);
    let missing = TOKEN.saturating_sub(credit);
    Duration::from_nanos(missing.div_ceil(rate.per_sec.max(1)))
}

/// Whether a listed `(nb, keyless, fp8)` outranks our entry `local`.
fn outranks(e: &crate::codec::book::SummaryEntry, local: Option<&crate::book::BookEntry>) -> bool {
    let Some(l) = local else {
        return true;
    };
    let m = l.meta();
    let fp8: [u8; 8] = m.fp32[..8].try_into().expect("8 bytes");
    (e.nb, e.keyless, e.fp8) > (m.nb, m.keyless, fp8)
}

/// Book status for `clawbula book status`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BookStatus {
    /// The book file, `None` for RAM only.
    pub path: Option<String>,
    pub require_sync: bool,
    pub synced: bool,
    pub cas: Vec<BookCaStatus>,
    pub entries: Vec<BookEntryStatus>,
    /// The running walk, if any.
    pub walk: Option<BookWalkStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BookCaStatus {
    pub ca_id: String,
    pub name: String,
    pub fingerprint: String,
    pub synced: bool,
    /// Inside its validity window now (an expired CA's partition is kept,
    /// advertised and resolved: its revocations keep shadowing).
    pub active: bool,
    pub entries: usize,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BookEntryStatus {
    pub addr: IpAddr,
    pub name: String,
    pub ca_id: String,
    pub fingerprint: String,
    /// `cert` or `revocation`.
    pub kind: &'static str,
    pub not_before: i64,
    pub not_after: i64,
    /// `usable`, `expired`, `not_yet_valid`, `blocklisted`, `revoked`
    /// (a revocation that wins its address), or `shadowed` (outranked under
    /// another CA).
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct BookWalkStatus {
    pub peer: IpAddr,
    pub ca_id: String,
    pub pages: u32,
    pub pending: usize,
}

/// What `clawbula book import` did with one certificate.
#[derive(Debug, Clone, Serialize)]
pub struct ImportedEntry {
    pub addr: IpAddr,
    pub name: String,
    pub fingerprint: String,
    pub revocation: bool,
    /// The merge outcome: `unchanged`, `shadowed`, `added`, `renewed`,
    /// `rekeyed` or `revoked`.
    pub outcome: &'static str,
}

/// The result of [`Node::book_import`].
#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub entries: Vec<ImportedEntry>,
    /// Entries of this batch whose merge evicts the sessions with their
    /// address (`rekeyed` or `revoked`).
    pub evicted: u64,
}

fn outcome_name(o: MergeOutcome) -> &'static str {
    match o {
        MergeOutcome::Unchanged => "unchanged",
        MergeOutcome::Shadowed => "shadowed",
        MergeOutcome::Added => "added",
        MergeOutcome::Renewed => "renewed",
        MergeOutcome::Rekeyed => "rekeyed",
        MergeOutcome::Revoked => "revoked",
    }
}

impl Node {
    /// Whether every trusted CA counts as synced.
    pub fn book_synced(&self) -> bool {
        self.ctl.synced_all
    }

    /// `clawbula book import` ([`Env::book_import`]).
    pub fn book_import(
        &mut self,
        now: Now,
        ders: &[Vec<u8>],
        force: bool,
        out: &mut impl Transmit,
    ) -> Result<ImportReport, String> {
        let r = self.env.book_import(&mut self.ctl, now, ders, force, out);
        self.publish();
        r
    }

    /// `clawbula book status`.
    pub fn book_status(&self, now: Now) -> BookStatus {
        self.env.book_status(&self.ctl, now)
    }

    #[cfg(test)]
    pub(crate) fn with_sync<R>(&mut self, f: impl FnOnce(&mut SyncState) -> R) -> R {
        f(&mut self.ctl.sync)
    }

    #[cfg(test)]
    pub(crate) fn read_sync<R>(&self, f: impl FnOnce(&SyncState) -> R) -> R {
        f(&self.ctl.sync)
    }
}

impl Env {
    /// Recomputes the advert from the published snapshot (after every publish).
    pub(crate) fn refresh_advert(&self, ctl: &mut Control) {
        ctl.advert = Arc::new(Advert::of(self.pki.state.ca_pool(), &ctl.book_snap));
    }

    /// Our `book_block`: the body of a `TestRequest`, and the tail of every
    /// `TestReply`.
    pub(crate) fn book_block(&self, ctl: &Control) -> Vec<u8> {
        ctl.advert.block()
    }

    /// Mirrors `ctl.book_sync` into the flag.
    pub(crate) fn refresh_synced_flag(&self, ctl: &mut Control) {
        let pki = &self.pki;
        ctl.synced_all = ctl.book_sync.all_synced(pki.state.ca_pool());
    }

    /// Whether `hi` is a session with a configured lighthouse whose
    /// certificate is not superseded or revoked in our book.
    fn standing_lighthouse(&self, ctl: &Control, hi: &Session) -> bool {
        let peer = hi.vpn_addrs[0];
        if !self.settings.relays.contains(&peer) {
            return false;
        }
        let pki = &self.pki;
        super::book_io::superseded(ctl.book_snap.resolve(pki.state.ca_pool(), peer), hi).is_none()
    }

    /// Handles a `book_block` a peer advertised (in a `TestRequest` or
    /// `TestReply`): marks CAs synced on a configured lighthouse's word, and
    /// starts or queues walks for the CAs whose digests differ from ours.
    /// Takes `control` only if there is something to do.
    pub(crate) fn on_book_block(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        block: &[(CaId, Digest)],
        out: &mut dyn Transmit,
    ) {
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
        let peer = hi.vpn_addrs[0];
        let adv = ctl.advert.clone();
        let mut matched = Vec::new();
        let mut differ = Vec::new();
        for (id, d) in block {
            if let Some(c) = adv.ca(*id) {
                if c.digest == *d {
                    matched.push(*id);
                } else {
                    differ.push((*id, *d));
                }
            }
        }
        let lh = self.standing_lighthouse(ctl, hi);
        if differ.is_empty() && (!lh || ctl.synced_all) {
            return;
        }
        self.note_now(ctl, now);
        let ctl = &mut *ctl;
        if lh {
            ctl.sync
                .lh_cas
                .insert(peer, block.iter().map(|(id, _)| *id).collect());
            for id in matched {
                self.mark_synced_locked(ctl, id, now, out);
            }
            self.untrusted_by_lighthouses(ctl, now, out);
        }
        for (id, d) in differ {
            self.sync_trigger(ctl, now, peer, lh, id, d, out);
        }
    }

    /// Marks synced every trusted CA that every configured lighthouse
    /// advertised a `book_block` without (none of them trusts it).
    fn untrusted_by_lighthouses(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let lhs = self.settings.relays.clone();
        if lhs.is_empty() || !lhs.iter().all(|l| ctl.sync.lh_cas.contains_key(l)) {
            return;
        }
        let ids: Vec<CaId> = ctl
            .advert
            .cas
            .iter()
            .map(|c| c.id)
            .filter(|id| lhs.iter().all(|l| !ctl.sync.lh_cas[l].contains(id)))
            .collect();
        for id in ids {
            self.mark_synced_locked(ctl, id, now, out);
        }
    }

    /// A peer advertised `target` for CA `ca_id`, which differs from ours:
    /// walk it now, preempt a walk against a non-lighthouse for a
    /// lighthouse, or queue it.
    #[allow(clippy::too_many_arguments)]
    fn sync_trigger(
        &self,
        ctl: &mut Control,
        now: Now,
        peer: IpAddr,
        is_lh: bool,
        ca_id: CaId,
        target: Digest,
        out: &mut dyn Transmit,
    ) {
        let adv = ctl.advert.clone();
        let Some(ca) = adv.ca(ca_id) else {
            return;
        };
        if ca.digest == target {
            return;
        }
        if let Some(a) = ctl.sync.active.as_mut()
            && a.peer == peer
            && a.ca_id == ca_id
        {
            a.target = target;
            return;
        }
        if ctl.sync.no_news(peer, ca_id, &target, now.mono)
            || ctl.sync.backed_off(peer, now.mono).is_some()
        {
            return;
        }
        match &ctl.sync.active {
            None => {
                if !self.start_walk(ctl, now, peer, is_lh, ca, target, out) {
                    self.drain_pending(ctl, now, out);
                }
            }
            Some(a) if !a.is_lh && is_lh => {
                let old = ctl.sync.active.take().expect("checked");
                self.keep_pace(ctl, now, &old);
                tracing::debug!(peer = %old.peer, lighthouse = %peer, "a lighthouse preempts the book sync walk");
                ctl.sync
                    .pending
                    .retain(|p| (p.0, p.1) != (old.peer, old.ca_id));
                ctl.sync
                    .pending
                    .push_front((old.peer, old.ca_id, old.target));
                ctl.sync.pending.truncate(MAX_PENDING);
                if !self.start_walk(ctl, now, peer, is_lh, ca, target, out) {
                    self.drain_pending(ctl, now, out);
                }
            }
            Some(_) => {
                let p = &mut ctl.sync.pending;
                if let Some(e) = p.iter_mut().find(|e| (e.0, e.1) == (peer, ca_id)) {
                    e.2 = target;
                } else if p.len() < MAX_PENDING {
                    p.push_back((peer, ca_id, target));
                }
            }
        }
    }

    /// Starts a walk of `peer`'s partition of `ca`; false if the peer has no
    /// session.
    #[allow(clippy::too_many_arguments)]
    fn start_walk(
        &self,
        ctl: &mut Control,
        now: Now,
        peer: IpAddr,
        is_lh: bool,
        ca: &AdvertCa,
        target: Digest,
        out: &mut dyn Transmit,
    ) -> bool {
        if ctl
            .hostmap
            .session_by_vpn(peer)
            .is_none_or(|h| h.expired(now.mono))
        {
            return false;
        }
        let time = if ctl.book_sync.is_synced(ca.id) {
            MAX_WALK_TIME
        } else {
            MAX_WALK_TIME_COLD
        };
        tracing::debug!(%peer, ca_id = %hex::encode(ca.id), lighthouse = is_lh, "book sync walk started");
        ctl.sync.active = Some(ActiveSync {
            peer,
            is_lh,
            ca_id: ca.id,
            ca: ca.ca.clone(),
            target,
            req_id: fresh_req_id(),
            cursor: Cursor::START,
            want: VecDeque::new(),
            rest: None,
            started: now.mono,
            deadline: now.mono + time,
            next: NextRequest::Send(now.mono),
            retries: 0,
            pages: 0,
            changed: false,
            gone: false,
            pace: ctl
                .sync
                .pace
                .get(&peer, now.mono)
                .copied()
                .unwrap_or_else(|| Bucket::full(BOOK_RATE, now.mono)),
        });
        self.send_request(ctl, now, out);
        true
    }

    /// Sends the active walk's current request (paced at [`BOOK_RATE`]).
    fn send_request(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let Some(a) = ctl.sync.active.as_mut() else {
            return;
        };
        if !a.pace.check(now.mono, BOOK_RATE) {
            a.next = NextRequest::Send(now.mono + token_wait(&a.pace, now.mono, BOOK_RATE));
            return;
        }
        a.next = NextRequest::Retry(now.mono + RETRY_AFTER);
        let mut body = Vec::with_capacity(160);
        let kind = if a.want.is_empty() {
            BookList {
                req_id: a.req_id,
                ca_id: a.ca_id,
                after: a.cursor,
            }
            .encode(&mut body);
            Inner::BookList
        } else {
            BookGet {
                req_id: a.req_id,
                ca_id: a.ca_id,
                addrs: a.requested().collect(),
            }
            .encode(&mut body);
            Inner::BookGet
        };
        let peer = a.peer;
        match ctl
            .hostmap
            .session_by_vpn(peer)
            .filter(|h| !h.expired(now.mono))
            .map(|h| h.local_index)
        {
            Some(hid) => {
                // Anti-amplification: nothing of ours beyond the unconfirmed
                // bound to a remote that has not answered since we moved to
                // it (it may be a victim's address); the retry asks again.
                if let Some(snap) = ctl.snap_of(hid)
                    && snap.gates.confirmed
                {
                    let msg = Msg::new(kind, &body);
                    let mut buf = vec![0u8; msg.buf_len()];
                    self.send_to(ctl, now, hid, &snap, None, msg, &mut buf, out);
                }
            }
            None => self.abort_walk(ctl, now, false, "the peer has no session", out),
        }
    }

    /// Abandons the active walk, backing its peer off if `backoff`, and
    /// starts the next pending one.
    fn abort_walk(
        &self,
        ctl: &mut Control,
        now: Now,
        backoff: bool,
        why: &'static str,
        out: &mut dyn Transmit,
    ) {
        let Some(a) = ctl.sync.active.take() else {
            return;
        };
        ctl.sync.walks_failed += 1;
        self.keep_pace(ctl, now, &a);
        if !backoff && a.changed {
            // It made progress: whatever cut it short, the peer answers.
            ctl.sync.backoff.remove(&a.peer);
        }
        if backoff {
            let prev = ctl.sync.backoff.get(&a.peer, now.mono).map(|(_, d)| *d);
            let d = prev.map_or(BACKOFF_MIN, |d| (d * 2).min(BACKOFF_MAX));
            let until = now.mono + d;
            ctl.sync
                .backoff
                .insert(a.peer, (until, d), until + BACKOFF_MAX, now.mono);
            crate::rate_limited!(INFO, now.mono, a.peer, "book sync walk failed; backing off", peer = %a.peer, ca_id = %hex::encode(a.ca_id), reason = why, backoff = ?d);
        } else {
            tracing::debug!(peer = %a.peer, reason = why, "book sync walk abandoned");
        }
        self.drain_pending(ctl, now, out);
    }

    /// Ends the active walk normally (the listing ended or matched).
    fn finish_walk(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let Some(a) = ctl.sync.active.take() else {
            return;
        };
        ctl.sync.walks_done += 1;
        self.keep_pace(ctl, now, &a);
        let snap = ctl.book_snap.clone();
        let mine = snap.digest_for(&a.ca);
        if a.changed {
            ctl.sync.backoff.remove(&a.peer);
        } else if mine != a.target {
            ctl.sync.no_news.insert(
                (a.peer, a.ca_id),
                a.target,
                now.mono + NO_NEWS_TTL,
                now.mono,
            );
        }
        tracing::debug!(peer = %a.peer, ca_id = %hex::encode(a.ca_id), pages = a.pages, changed = a.changed, matched = mine == a.target, took = ?(now.mono - a.started), "book sync walk finished");
        if a.is_lh
            && let Some(hi) = ctl.hostmap.session_by_vpn(a.peer)
            && self.standing_lighthouse(ctl, hi)
        {
            self.mark_synced_locked(ctl, a.ca_id, now, out);
        }
        self.drain_pending(ctl, now, out);
    }

    /// Keeps the pacing bucket of the walk `a` ended for the peer's next
    /// walk.
    fn keep_pace(&self, ctl: &mut Control, now: Now, a: &ActiveSync) {
        ctl.sync
            .pace
            .insert(a.peer, a.pace, now.mono + PACE_TTL, now.mono);
    }

    /// Starts the first pending walk that may run: drops the ones now
    /// suppressed or without a session, and the ones against a backed-off
    /// peer that is not a configured lighthouse (a lighthouse's wait for
    /// its backoff to end).
    fn drain_pending(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let adv = ctl.advert.clone();
        let relays = &self.settings.relays;
        let mut i = 0;
        while ctl.sync.active.is_none() && i < ctl.sync.pending.len() {
            let (peer, ca_id, target) = ctl.sync.pending[i];
            if ctl.sync.backed_off(peer, now.mono).is_some() {
                if relays.contains(&peer) {
                    i += 1;
                } else {
                    ctl.sync.pending.remove(i);
                }
                continue;
            }
            ctl.sync.pending.remove(i);
            let Some(ca) = adv.ca(ca_id) else {
                continue;
            };
            if ca.digest == target || ctl.sync.no_news(peer, ca_id, &target, now.mono) {
                continue;
            }
            let is_lh = ctl
                .hostmap
                .session_by_vpn(peer)
                .is_some_and(|h| self.standing_lighthouse(ctl, h));
            self.start_walk(ctl, now, peer, is_lh, ca, target, out);
        }
    }

    /// Timer work of the walk: deadlines, retries, paced sends, and pending
    /// walks whose backoff ended.
    pub(crate) fn sync_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        if let Some(a) = ctl.sync.active.as_mut() {
            // A walk that made progress ends without a backoff.
            let stuck = !a.changed;
            if a.gone {
                self.abort_walk(ctl, now, false, "the peer's sessions closed", out);
            } else if now.mono >= a.deadline {
                self.abort_walk(ctl, now, stuck, "timed out", out);
            } else if matches!(a.next, NextRequest::Send(t) if t <= now.mono) {
                self.send_request(ctl, now, out);
            } else if matches!(a.next, NextRequest::Retry(t) if t <= now.mono) {
                if a.retries >= MAX_RETRIES {
                    self.abort_walk(ctl, now, stuck, "no answer", out);
                } else {
                    a.retries += 1;
                    self.send_request(ctl, now, out);
                }
            }
        }
        if ctl.sync.active.is_none() {
            self.drain_pending(ctl, now, out);
        }
    }

    /// The next instant [`Env::sync_tick`] has work.
    pub(crate) fn sync_deadline(&self, ctl: &Control) -> Option<Instant> {
        match &ctl.sync.active {
            Some(a) => {
                let (NextRequest::Send(t) | NextRequest::Retry(t)) = a.next;
                Some(a.deadline.min(t))
            }
            None => {
                let now = ctl.last_now?;
                ctl.sync
                    .pending
                    .iter()
                    .filter_map(|p| ctl.sync.backoff.get(&p.0, now).map(|(t, _)| *t))
                    .min()
            }
        }
    }

    /// The peer `peer` has no session left: forget its `no_news` and
    /// lighthouse report, its pending walks, and abandon a walk against it.
    pub(crate) fn sync_peer_gone(&self, ctl: &mut Control, peer: IpAddr) {
        ctl.sync.no_news.retain(|(p, _), _| *p != peer);
        ctl.sync.lh_cas.remove(&peer);
        ctl.sync.pending.retain(|p| p.0 != peer);
        if let Some(a) = ctl.sync.active.as_mut()
            && a.peer == peer
        {
            a.gone = true;
        }
    }

    // ---- requester: answers ----------------------------------------------

    /// Handles a `BookSummary`: queues the entries that outrank ours, then
    /// fetches them or moves on.
    pub(crate) fn on_book_summary(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        body: &[u8],
        out: &mut dyn Transmit,
    ) {
        let Ok(s) = BookSummary::decode(body) else {
            ctl.stats.rx_invalid += 1;
            return;
        };
        let Some(peer) = ctl.hostmap.get(hid).map(|h| h.vpn_addrs[0]) else {
            return;
        };
        self.note_now(ctl, now);
        let Some(a) = ctl.sync.active.as_mut() else {
            return;
        };
        if !a.accepts(peer, s.req_id, s.ca_id) || !a.want.is_empty() {
            return;
        }
        let mut prev = a.cursor;
        for e in &s.entries {
            let c = e.cursor();
            if c >= prev {
                return self.abort_walk(ctl, now, true, "a listing out of order", out);
            }
            prev = c;
        }
        if s.entries.is_empty() && s.more {
            return self.abort_walk(ctl, now, true, "an empty listing page", out);
        }
        a.pages += 1;
        if a.pages > MAX_WALK_PAGES {
            let stuck = !a.changed;
            return self.abort_walk(ctl, now, stuck, "too many listing pages", out);
        }
        a.cursor = prev;
        a.rest = s.more.then_some(s.rest_digest);
        a.want.extend(
            s.entries
                .iter()
                .filter(|e| outranks(e, ctl.book.get(s.ca_id, e.addr)))
                .map(|e| e.addr),
        );
        self.advance_walk(ctl, now, out);
    }

    /// Drain the page before checking whether the remaining listing matches.
    fn advance_walk(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let Some(a) = ctl.sync.active.as_mut() else {
            return;
        };
        a.req_id = fresh_req_id();
        a.retries = 0;
        let snap = &ctl.book_snap;
        if a.want.is_empty()
            && (snap.digest_for(&a.ca) == a.target
                || a.rest
                    .is_none_or(|rest| snap.suffix_digest_for(&a.ca, &a.cursor) == rest))
        {
            self.finish_walk(ctl, now, out);
        } else {
            self.send_request(ctl, now, out);
        }
    }

    /// Handles `BookCerts`, accepted only as the answer to the walk's
    /// in-flight `BookGet`. Verify the whole response before merging anything.
    pub(crate) fn on_book_certs(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        body: &[u8],
        out: &mut dyn Transmit,
    ) {
        let Ok(m) = BookCerts::decode(body) else {
            ctl.stats.rx_invalid += 1;
            return;
        };
        let Some(peer) = ctl.hostmap.get(hid).map(|h| h.vpn_addrs[0]) else {
            return;
        };
        self.note_now(ctl, now);
        let Some(a) = &ctl.sync.active else { return };
        if !a.accepts(peer, m.req_id, m.ca_id) || a.want.is_empty() {
            return;
        }
        if m.certs.len() > a.requested().len() {
            return self.abort_walk(ctl, now, true, "too many certificates", out);
        }

        let pool = self.pki.state.ca_pool();
        let ca_fp = a.ca.fingerprint_bytes();
        let mut verified = Vec::new();
        for (i, der) in m.certs.iter().enumerate() {
            if der.is_empty() {
                continue;
            }
            let expected = a.want[i];
            match Certificate::unmarshal(der).and_then(|c| verify_for_book(pool, c)) {
                Ok(v) if v.ca().fingerprint_bytes() == ca_fp && v.addr() == expected => {
                    verified.push(v);
                    continue;
                }
                Ok(v) => {
                    tracing::debug!(%peer, %expected, actual = %v.addr(), "unexpected book certificate")
                }
                Err(e) => tracing::debug!(%peer, reason = %e, "a book sync answer is invalid"),
            }
            ctl.stats.rx_invalid += 1;
            return self.abort_walk(ctl, now, true, "an invalid certificate", out);
        }
        // A merge can close sessions, which marks the walk gone for the
        // next tick. Only this control step can advance or replace it.
        let outcomes = self.merge_batch(ctl, now, verified, out);
        let a = ctl.sync.active.as_mut().expect("active walk under control");
        a.changed |= outcomes.iter().any(|(_, o)| o.changed());
        a.want.drain(..m.certs.len());
        self.advance_walk(ctl, now, out);
    }

    // ---- responder ---------------------------------------------------------

    /// List and Get share the same admission budget. Charge before
    /// decoding and never send a large reply on an unconfirmed path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn answer_book(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        kind: Inner,
        body: &[u8],
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        if !ctl
            .shared_of_mut(hid)
            .is_some_and(|sh| sh.book_allowed(now.mono))
        {
            ctl.stats.replies_limited += 1;
            return;
        }
        enum Query {
            List(Cursor),
            Get(Vec<IpAddr>),
        }
        let decoded = match kind {
            Inner::BookList => {
                BookList::decode(body).map(|r| (r.req_id, r.ca_id, Query::List(r.after)))
            }
            Inner::BookGet => {
                BookGet::decode(body).map(|r| (r.req_id, r.ca_id, Query::Get(r.addrs)))
            }
            _ => unreachable!("book request"),
        };
        let Ok((id, ca_id, query)) = decoded else {
            ctl.stats.rx_invalid += 1;
            return;
        };
        let Some(ca) = ctl.advert.ca(ca_id) else {
            return;
        };
        let Some(path) = ctl.snap_of(hid) else { return };
        if !path.gates.confirmed {
            ctl.stats.replies_limited += 1;
            return;
        }
        let snap = &ctl.book_snap;
        let mut b = Vec::with_capacity(MAX_BOOK_BODY);
        let reply = match query {
            Query::List(after) => {
                let page = snap.page_for(&ca.ca, &after, MAX_BOOK_BODY);
                BookSummary::encode_page(&mut b, id, ca_id, &page);
                Inner::BookSummary
            }
            Query::Get(addrs) => {
                let ours = snap
                    .ca(ca_id)
                    .is_some_and(|c| Arc::ptr_eq(c, &ca.ca) || c.fingerprint_bytes() == ca.fp32);
                let ders = addrs.iter().map(|addr| {
                    if !ours {
                        return &[][..];
                    }
                    snap.get(ca_id, *addr).map_or(&[][..], |e| e.der())
                });
                encode_certs(&mut b, id, ca_id, ders);
                Inner::BookCerts
            }
        };
        self.send_to(ctl, now, hid, &path, None, Msg::new(reply, &b), buf, out);
    }

    // ---- admin -------------------------------------------------------------

    /// `clawbula book import`: admits each certificate or revocation in
    /// `ders` (all or none: an error names the first that fails) and merges
    /// them (one publish, evicting what they supersede). Peers learn of the
    /// change by sync: a passive keepalive carrying the new advert goes out
    /// at once to the connected configured lighthouses, or to every peer
    /// with a session if none is connected, and they walk us.
    ///
    /// A certificate (not a revocation) whose `notBefore` is more than
    /// [`MAX_CLOCK_SKEW`] past now is refused unless `force`: once imported
    /// it outranks the address's current certificate everywhere at once (the
    /// book is timeless), so the host would be unreachable until then. A
    /// revocation dated ahead is accepted: it takes effect at once.
    pub(crate) fn book_import(
        &self,
        ctl: &mut Control,
        now: Now,
        ders: &[Vec<u8>],
        force: bool,
        out: &mut impl Transmit,
    ) -> Result<ImportReport, String> {
        let out: &mut dyn Transmit = out;
        if ctl.retired {
            return Err("the node is shutting down".into());
        }
        if ders.is_empty() {
            return Err("no certificate to import".into());
        }
        let pki = self.pki.clone();
        let pool = pki.state.ca_pool();
        let mut verified = Vec::new();
        for (i, der) in ders.iter().enumerate() {
            let v = Certificate::unmarshal(der)
                .and_then(|c| verify_for_book(pool, c))
                .map_err(|e: CertError| format!("certificate {}: {e}", i + 1))?;
            let e = v.entry();
            if e.signed_ahead(now.unix_secs()) {
                if !e.is_revocation() && !force {
                    return Err(format!(
                        "certificate {}: notBefore {} is more than {MAX_CLOCK_SKEW}s past now ({}): imported, it would outrank the current certificate of {} everywhere and leave the host unreachable until then; check the signing clock, or pass --force",
                        i + 1,
                        e.meta().nb,
                        now.unix_secs(),
                        e.addr(),
                    ));
                }
                if e.is_revocation() {
                    tracing::warn!(addr = %e.addr(), name = %e.cert().name(), not_before = e.meta().nb, now = now.unix_secs(), "importing a revocation whose notBefore is more than 300s in the future: it takes effect at once and will block re-issuance for this address until then");
                }
            }
            verified.push(v);
        }
        let entries: Vec<ImportedParts> = verified
            .iter()
            .map(|v| {
                let e = v.entry();
                (
                    v.addr(),
                    e.cert().name().to_string(),
                    e.fingerprint().to_string(),
                    e.is_revocation(),
                )
            })
            .collect();
        self.note_now(ctl, now);
        let outcomes = self.merge_batch(ctl, now, verified, out);
        let evicted = outcomes.iter().filter(|(_, o)| o.evicts()).count() as u64;
        let notified = if outcomes.iter().any(|(_, o)| o.changed()) {
            self.announce_advert(ctl, now, out)
        } else {
            0
        };
        let report = ImportReport {
            entries: entries
                .into_iter()
                .zip(outcomes)
                .map(|(e, (_, o))| ImportedEntry {
                    addr: e.0,
                    name: e.1,
                    fingerprint: e.2,
                    revocation: e.3,
                    outcome: outcome_name(o),
                })
                .collect(),
            evicted,
        };
        tracing::info!(
            entries = report.entries.len(),
            notified,
            "imported address book entries"
        );
        Ok(report)
    }

    /// Sends a passive keepalive (`TestReply`: no candidates, our current
    /// `book_block`) to the connected configured lighthouses, or to every
    /// peer with a session if none is connected; returns how many went out.
    fn announce_advert(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) -> usize {
        let live =
            |ctl: &Control, id: &u32| ctl.hostmap.get(*id).is_some_and(|h| !h.expired(now.mono));
        let lhs: Vec<u32> = self
            .settings
            .relays
            .iter()
            .filter_map(|l| ctl.hostmap.by_vpn_addr(*l))
            .filter(|h| live(ctl, h))
            .collect();
        let targets: Vec<u32> = if lhs.is_empty() {
            ctl.hostmap
                .primaries()
                .into_iter()
                .filter(|h| live(ctl, h))
                .collect()
        } else {
            lhs
        };
        // `send_test` leaves the block out to a remote that has not
        // answered since we moved to it (anti-amplification); it learns of
        // the change from a later keepalive.
        let mut body = Vec::new();
        crate::codec::book::encode_test_reply(&mut body, &[], &self.book_block(ctl));
        let mut buf = vec![0u8; Msg::new(Inner::TestReply, &body).buf_len()];
        let mut sent = 0;
        for hid in targets {
            let Some(snap) = ctl.snap_of(hid) else {
                continue;
            };
            if self.send_test(ctl, now, hid, &snap, Inner::TestReply, None, &mut buf, out) {
                sent += 1;
            }
        }
        sent
    }

    /// `clawbula book status`.
    pub(crate) fn book_status(&self, ctl: &Control, now: Now) -> BookStatus {
        let (synced_cas, require, walk) = {
            let synced: Vec<CaId> = ctl
                .advert
                .cas
                .iter()
                .map(|c| c.id)
                .filter(|id| ctl.book_sync.is_synced(*id))
                .collect();
            let walk = ctl.sync.active.as_ref().map(|a| BookWalkStatus {
                peer: a.peer,
                ca_id: hex::encode(a.ca_id),
                pages: a.pages,
                pending: ctl.sync.pending.len(),
            });
            (synced, ctl.book_sync.require(), walk)
        };
        let pki = &self.pki;
        let pool = pki.state.ca_pool();
        let snap = ctl.book_snap.clone();
        let adv = ctl.advert.clone();
        let unix = unix_i64(now.unix_secs());
        let cas = adv
            .cas
            .iter()
            .map(|c| BookCaStatus {
                ca_id: hex::encode(c.id),
                name: c.ca.name().to_string(),
                fingerprint: hex::encode(c.fp32),
                synced: synced_cas.contains(&c.id),
                active: !c.ca.expired(now.unix_secs()),
                entries: snap.listing(c.id).len(),
                digest: hex::encode(snap.digest_for(&c.ca)),
            })
            .collect();
        let mut entries: Vec<BookEntryStatus> = snap
            .ca_ids()
            .flat_map(|id| snap.listing(id).iter().map(move |e| (id, e)))
            .map(|(id, e)| {
                let m = e.meta();
                let winner = snap.resolve(pool, e.addr()).is_some_and(|w| w.meta() == m);
                let status = if !winner {
                    "shadowed"
                } else if e.is_revocation() {
                    "revoked"
                } else if pool.is_blocklisted(e.fingerprint()) {
                    "blocklisted"
                } else if unix < m.nb {
                    "not_yet_valid"
                } else if !e.usable(now.unix_secs()) {
                    "expired"
                } else {
                    "usable"
                };
                BookEntryStatus {
                    addr: e.addr(),
                    name: e.cert().name().to_string(),
                    ca_id: hex::encode(id),
                    fingerprint: e.fingerprint().to_string(),
                    kind: if e.is_revocation() {
                        "revocation"
                    } else {
                        "cert"
                    },
                    not_before: m.nb,
                    not_after: m.na,
                    status,
                }
            })
            .collect();
        entries.sort_by(|a, b| (a.addr, &a.ca_id).cmp(&(b.addr, &b.ca_id)));
        BookStatus {
            path: ctl.book_store.path().map(|p| p.display().to_string()),
            require_sync: require,
            synced: ctl.synced_all,
            cas,
            entries,
            walk,
        }
    }

    /// Merges a batch of admitted entries: one publish if any changed,
    /// then the session work each outcome needs.
    pub(crate) fn merge_batch(
        &self,
        ctl: &mut Control,
        now: Now,
        certs: Vec<VerifiedBookCert>,
        out: &mut dyn Transmit,
    ) -> Vec<(IpAddr, MergeOutcome)> {
        let outcomes: Vec<(IpAddr, MergeOutcome)> = certs
            .into_iter()
            .map(|v| (v.addr(), ctl.book.merge(v)))
            .collect();
        if outcomes.iter().any(|(_, o)| o.changed()) {
            self.publish_book(ctl);
        }
        for (ip, o) in &outcomes {
            self.act_on_merge(ctl, now, *ip, *o, true, out);
        }
        outcomes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_maps_expire_and_evict_the_soonest_expiry() {
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let mut m = BoundedMap::new(3);
        m.insert(1u32, 'a', t0 + 30 * s, t0);
        m.insert(2, 'b', t0 + 10 * s, t0);
        m.insert(3, 'c', t0 + 20 * s, t0);
        assert_eq!(m.len(), 3);
        // Full: the entry expiring first (2) makes room.
        m.insert(4, 'd', t0 + 40 * s, t0);
        assert_eq!(m.len(), 3);
        assert_eq!(m.get(&2, t0), None);
        assert_eq!(m.get(&1, t0), Some(&'a'));
        // Replacing a present key evicts nothing.
        m.insert(1, 'A', t0 + 50 * s, t0);
        assert_eq!((m.len(), m.get(&3, t0)), (3, Some(&'c')));
        // Expired entries read as absent and are purged on the next insert.
        let later = t0 + 25 * s;
        assert_eq!(m.get(&3, later), None);
        m.insert(5, 'e', later + s, later);
        assert_eq!(m.len(), 3);
        assert_eq!(m.get(&1, later), Some(&'A'));
        m.retain(|k, _| *k != 1);
        m.remove(&4);
        assert_eq!(m.len(), 1);
    }
}
