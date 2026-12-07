//! Address book sync: a stateless responder and a hardened single requester
//! over the session messages of [`crate::codec::book`].
//!
//! # Advertising
//!
//! Every `TestRequest` we send carries a `book_block`: for each CA in the
//! pool, expired or not (at most [`MAX_BLOCK_CAS`], which is the pool's
//! [`MAX_CAS`]), its id and digest ([`Advert`], recomputed on every publish
//! of the book). Sync reads no clock: an expired CA's partition (its
//! revocations above all) is advertised and served like any other. A `TestReply` answering a request carries the block
//! after the observed candidates; a passive keepalive (`TestReply`) carries
//! `0x00 | book_block` on the first [`ADVERT_SENDS`] keepalives sent after
//! the advert changed ([`Session::advert_due`]; fewer once the peer
//! advertises matching digests), so a lost keepalive does not lose a change
//! in a mesh without lighthouses, and idle sessions go back to bare
//! keepalives. A session counts a send only once the packet went out.
//!
//! # Responder
//!
//! `BookList` and `BookGet` are answered from the published [`BookSnapshot`]
//! and the node's [`Advert`] without `control`, for any peer with a session,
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
//! Certificates (replies and unsolicited pushes alike) are verified
//! (Ed25519 and [`verify_for_book`]) outside `control`, gated by the
//! per-peer [`VERIFY_RATE`] bucket (one token per non-empty certificate,
//! charged after decoding the framing and before any signature check); a
//! batch merges under `control` and publishes the book once.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use super::send::Msg;
use super::session::Session;
use super::{Control, Node, Transmit, inc};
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
/// Per-peer rate of certificates verified (in `BookCerts` replies and
/// pushes; one token per non-empty certificate). Above what a walk paced at
/// [`BOOK_RATE`] fetches (a `BookCerts` carries about three certificates).
pub const VERIFY_RATE: Rate = Rate::new(256, 512);
/// Passive keepalives that carry a changed advert (fewer once the peer
/// advertises digests matching ours).
pub const ADVERT_SENDS: u64 = 3;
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

/// A published certificate's address, name, fingerprint, revocation
/// flag, CA and DER, captured before the merge consumes it.
type PublishedParts = (IpAddr, String, String, bool, CaId, Arc<[u8]>);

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
    /// Bumped on every publish; a session sends a changed advert in its
    /// next passive keepalive.
    pub generation: u64,
    pub cas: Vec<AdvertCa>,
}

impl Advert {
    fn of(generation: u64, pool: &CaPool, snap: &BookSnapshot) -> Advert {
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
        Advert { generation, cas }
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

/// Where the last page of a walk ended.
#[derive(Debug, Clone, Copy)]
struct PageEnd {
    /// The page's last entry (`None` for an empty page).
    last: Option<Cursor>,
    more: bool,
    rest: Digest,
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
    /// The listing position the current page was requested after.
    pub cursor: Cursor,
    /// Addresses to fetch from the current page, in listing order.
    pub want: VecDeque<IpAddr>,
    /// The addresses of the `BookGet` in flight (empty: a `BookList`).
    pub in_flight: Vec<IpAddr>,
    page: Option<PageEnd>,
    pub started: Instant,
    pub deadline: Instant,
    /// When the in-flight request is resent (`None`: nothing in flight, or
    /// a resend is held back by pacing).
    pub retry_at: Option<Instant>,
    /// When a request held back by pacing is sent.
    send_at: Option<Instant>,
    /// The current request (`req_id`) went out and its answer is still
    /// welcome (also while its resend waits on pacing).
    awaiting: bool,
    pub retries: u32,
    pub pages: u32,
    pub changed: bool,
    /// The peer's sessions are gone: abandon the walk on the next tick.
    gone: bool,
    pace: Bucket,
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
#[derive(Debug, Clone, Serialize)]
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

/// What `clawbula book publish` did with one certificate.
#[derive(Debug, Clone, Serialize)]
pub struct PublishedEntry {
    pub addr: IpAddr,
    pub name: String,
    pub fingerprint: String,
    pub revocation: bool,
    /// The merge outcome: `unchanged`, `shadowed`, `added`, `renewed`,
    /// `rekeyed` or `revoked`.
    pub outcome: &'static str,
}

/// The result of [`Node::book_publish`].
#[derive(Debug, Clone, Serialize)]
pub struct PublishReport {
    pub entries: Vec<PublishedEntry>,
    /// Entries of this batch whose merge evicts the sessions with their
    /// address (`rekeyed` or `revoked`).
    pub evicted: u64,
    /// Peers the certificates were pushed to.
    pub pushed_to: Vec<IpAddr>,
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
    /// Recomputes the advert from the published snapshot (under `control`,
    /// after every publish).
    pub(crate) fn refresh_advert(&self) {
        let generation = self.advert.load().generation.wrapping_add(1);
        let pki = self.pki.load();
        let snap = self.book.load();
        self.advert
            .store(Arc::new(Advert::of(generation, pki.state.ca_pool(), &snap)));
    }

    /// Our `book_block` at `now` and the advert generation it is of (one
    /// load of the advert, so the two agree).
    pub(crate) fn book_block(&self) -> (Vec<u8>, u64) {
        let adv = self.advert.load();
        (adv.block(), adv.generation)
    }

    /// The body of a passive keepalive `TestReply` on `hi`: `0x00 |
    /// book_block` while the advert is due on `hi`
    /// ([`Session::advert_due`]), with its generation, else empty. The
    /// caller records a send ([`Session::advert_sent`]) only once the
    /// packet went out.
    pub(crate) fn keepalive_body(&self, hi: &Session) -> (Vec<u8>, Option<u64>) {
        let adv = self.advert.load();
        if !hi.advert_due(adv.generation) {
            return (Vec::new(), None);
        }
        let mut b = vec![0u8];
        b.extend(adv.block());
        (b, Some(adv.generation))
    }

    /// The body of a `TestRequest`: our `book_block`, with its generation
    /// (record it with [`Session::advert_sent`] once sent).
    pub(crate) fn test_request_body(&self) -> (Vec<u8>, u64) {
        self.book_block()
    }

    /// Whether every trusted CA counts as synced (lock-free).
    pub fn book_synced(&self) -> bool {
        self.synced_all.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Mirrors `ctl.book_sync` into the lock-free flag.
    pub(crate) fn refresh_synced_flag(&self, ctl: &Control) {
        let pki = self.pki.load();
        let all = ctl.book_sync.all_synced(pki.state.ca_pool());
        self.synced_all
            .store(all, std::sync::atomic::Ordering::Release);
    }

    /// Whether `hi` is a session with a configured lighthouse whose
    /// certificate is not superseded or revoked in our book.
    fn standing_lighthouse(&self, hi: &Session) -> bool {
        let peer = hi.vpn_addrs[0];
        if !self.settings.load().relays.contains(&peer) {
            return false;
        }
        let pki = self.pki.load();
        let snap = self.book.load();
        super::book_io::superseded(snap.resolve(pki.state.ca_pool(), peer), hi).is_none()
    }

    /// Handles a `book_block` a peer advertised (in a `TestRequest` or
    /// `TestReply`): marks CAs synced on a configured lighthouse's word, and
    /// starts or queues walks for the CAs whose digests differ from ours.
    /// Takes `control` only if there is something to do.
    pub(crate) fn on_book_block(
        &self,
        now: Now,
        hi: &Session,
        block: &[(CaId, Digest)],
        out: &mut dyn Transmit,
    ) {
        let peer = hi.vpn_addrs[0];
        let adv = self.advert.load_full();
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
        if differ.is_empty() && !matched.is_empty() {
            // The peer holds what we advertise: no keepalive needs to
            // carry this advert again.
            hi.advert_heard(adv.generation);
        }
        let lh = self.standing_lighthouse(hi);
        if differ.is_empty() && (!lh || self.book_synced()) {
            return;
        }
        self.note_now(now);
        let mut ctl = self.control.lock();
        if lh {
            ctl.sync
                .lh_cas
                .insert(peer, block.iter().map(|(id, _)| *id).collect());
            for id in matched {
                self.mark_synced_locked(&mut ctl, id, now, out);
            }
            self.untrusted_by_lighthouses(&mut ctl, now, out);
        }
        for (id, d) in differ {
            self.sync_trigger(&mut ctl, now, peer, lh, id, d, out);
        }
    }

    /// Marks synced every trusted CA that every configured lighthouse
    /// advertised a `book_block` without (none of them trusts it).
    fn untrusted_by_lighthouses(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let lhs = self.settings.load().relays.clone();
        if lhs.is_empty() || !lhs.iter().all(|l| ctl.sync.lh_cas.contains_key(l)) {
            return;
        }
        let ids: Vec<CaId> = self
            .advert
            .load()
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
        let adv = self.advert.load_full();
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
        if self
            .hostmap
            .by_vpn_addr(peer)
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
            in_flight: Vec::new(),
            page: None,
            started: now.mono,
            deadline: now.mono + time,
            retry_at: None,
            send_at: None,
            awaiting: false,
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
            // A resend held back leaves `awaiting` set: a late answer to
            // the request already out is still taken.
            let t = now.mono + token_wait(&a.pace, now.mono, BOOK_RATE);
            a.send_at = Some(t);
            a.retry_at = None;
            self.wake_at(t);
            return;
        }
        a.send_at = None;
        a.awaiting = true;
        let mut body = Vec::with_capacity(160);
        let kind = if a.in_flight.is_empty() {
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
                addrs: a.in_flight.clone(),
            }
            .encode(&mut body);
            Inner::BookGet
        };
        let retry = now.mono + RETRY_AFTER;
        a.retry_at = Some(retry);
        let peer = a.peer;
        match self
            .hostmap
            .by_vpn_addr(peer)
            .filter(|h| !h.expired(now.mono))
        {
            Some(hi) => {
                let msg = Msg::new(kind, &body);
                let mut buf = vec![0u8; msg.buf_len()];
                self.send_to(now, &hi, &hi.path.load(), None, msg, &mut buf, out);
                self.wake_at(retry);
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
        let snap = self.book.load();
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
            && let Some(hi) = self.hostmap.by_vpn_addr(a.peer)
            && self.standing_lighthouse(&hi)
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
        let adv = self.advert.load_full();
        let relays = self.settings.load().relays.clone();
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
            let is_lh = self
                .hostmap
                .by_vpn_addr(peer)
                .is_some_and(|h| self.standing_lighthouse(&h));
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
            } else if a.send_at.is_some_and(|t| t <= now.mono) {
                self.send_request(ctl, now, out);
            } else if a.retry_at.is_some_and(|t| t <= now.mono) {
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

    /// The next instant [`Node::sync_tick`] has work.
    pub(crate) fn sync_deadline(&self, ctl: &Control) -> Option<Instant> {
        match &ctl.sync.active {
            Some(a) => [Some(a.deadline), a.send_at, a.retry_at]
                .into_iter()
                .flatten()
                .min(),
            None => {
                let now = (*self.last_now.lock())?;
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
    pub(crate) fn sync_peer_gone(&self, ctl: &mut Control, now: Now, peer: IpAddr) {
        ctl.sync.no_news.retain(|(p, _), _| *p != peer);
        ctl.sync.lh_cas.remove(&peer);
        ctl.sync.pending.retain(|p| p.0 != peer);
        if let Some(a) = ctl.sync.active.as_mut()
            && a.peer == peer
        {
            a.gone = true;
            self.wake_at(now.mono);
        }
    }

    // ---- requester: answers ----------------------------------------------

    /// Handles a `BookSummary`: queues the entries that outrank ours, then
    /// fetches them or moves on.
    pub(crate) fn on_book_summary(
        &self,
        now: Now,
        hi: &Session,
        body: &[u8],
        out: &mut dyn Transmit,
    ) {
        let Ok(s) = BookSummary::decode(body) else {
            inc(&self.stats.rx_invalid);
            return;
        };
        let peer = hi.vpn_addrs[0];
        self.note_now(now);
        let mut ctl = self.control.lock();
        let Some(a) = ctl.sync.active.as_mut() else {
            return;
        };
        if a.peer != peer
            || a.req_id != s.req_id
            || a.ca_id != s.ca_id
            || !a.in_flight.is_empty()
            || !a.awaiting
        {
            return;
        }
        let mut prev = a.cursor;
        for e in &s.entries {
            let c = e.cursor();
            if c >= prev {
                return self.abort_walk(&mut ctl, now, true, "a listing out of order", out);
            }
            prev = c;
        }
        if s.entries.is_empty() && s.more {
            return self.abort_walk(&mut ctl, now, true, "an empty listing page", out);
        }
        a.pages += 1;
        if a.pages > MAX_WALK_PAGES {
            let stuck = !a.changed;
            return self.abort_walk(&mut ctl, now, stuck, "too many listing pages", out);
        }
        let ca_id = a.ca_id;
        let want: Vec<IpAddr> = s
            .entries
            .iter()
            .filter(|e| outranks(e, ctl.book.get(ca_id, e.addr)))
            .map(|e| e.addr)
            .collect();
        let a = ctl.sync.active.as_mut().expect("checked");
        a.want.extend(want);
        a.page = Some(PageEnd {
            last: s.entries.last().map(|e| e.cursor()),
            more: s.more,
            rest: s.rest_digest,
        });
        a.retry_at = None;
        a.awaiting = false;
        a.retries = 0;
        self.advance_walk(&mut ctl, now, out);
    }

    /// Sends the next `BookGet` of the page, or (the page drained) stops or
    /// lists the next page.
    fn advance_walk(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let snap = self.book.load_full();
        let Some(a) = ctl.sync.active.as_mut() else {
            return;
        };
        a.req_id = fresh_req_id();
        if !a.want.is_empty() {
            a.in_flight = a.want.iter().take(MAX_GET).copied().collect();
            return self.send_request(ctl, now, out);
        }
        a.in_flight.clear();
        let Some(page) = a.page.take() else {
            return self.send_request(ctl, now, out);
        };
        let done = snap.digest_for(&a.ca) == a.target
            || !page.more
            || page
                .last
                .is_some_and(|c| snap.suffix_digest_for(&a.ca, &c) == page.rest);
        match page.last {
            Some(last) if !done => {
                a.cursor = last;
                self.send_request(ctl, now, out);
            }
            _ => self.finish_walk(ctl, now, out),
        }
    }

    /// Handles `BookCerts`: a push, or the answer to the walk's `BookGet`.
    /// Verification runs outside `control`.
    pub(crate) fn on_book_certs(
        &self,
        now: Now,
        hi: &Session,
        body: &[u8],
        out: &mut dyn Transmit,
    ) {
        let Ok(m) = BookCerts::decode(body) else {
            inc(&self.stats.rx_invalid);
            return;
        };
        // One token per certificate to verify, before any signature check.
        let n = m.certs.iter().filter(|d| !d.is_empty()).count();
        if !hi.verify_allowed(now.mono, n) {
            inc(&self.stats.replies_limited);
            return;
        }
        let peer = hi.vpn_addrs[0];
        let pki = self.pki.load_full();
        let pool = pki.state.ca_pool();
        if m.push {
            let mut ok = Vec::new();
            for der in m.certs.iter().filter(|d| !d.is_empty()) {
                match Certificate::unmarshal(der).and_then(|c| verify_for_book(pool, c)) {
                    Ok(v) if v.ca_id() == m.ca_id => ok.push(v),
                    Ok(_) => {
                        inc(&self.stats.rx_invalid);
                        tracing::debug!(%peer, "a pushed book entry names another CA");
                    }
                    Err(e) => {
                        inc(&self.stats.rx_invalid);
                        tracing::debug!(%peer, error = %e, "a pushed book entry is not admitted");
                    }
                }
            }
            if ok.is_empty() {
                return;
            }
            self.note_now(now);
            let mut ctl = self.control.lock();
            let n = ok.len();
            let outcomes = self.merge_batch(&mut ctl, now, ok, out);
            let changed = outcomes.iter().filter(|(_, o)| o.changed()).count();
            tracing::debug!(%peer, entries = n, changed, "merged pushed book entries");
            return;
        }
        let (batch, ca_fp) = {
            self.note_now(now);
            let mut ctl = self.control.lock();
            let Some(a) = ctl.sync.active.as_ref() else {
                return;
            };
            if a.peer != peer
                || a.req_id != m.req_id
                || a.ca_id != m.ca_id
                || a.in_flight.is_empty()
                || !a.awaiting
            {
                return;
            }
            if m.certs.len() > a.in_flight.len() {
                return self.abort_walk(&mut ctl, now, true, "too many certificates", out);
            }
            (a.in_flight.clone(), a.ca.fingerprint_bytes())
        };
        let mut verified = Vec::new();
        let mut bad: Option<String> = None;
        for (i, der) in m.certs.iter().enumerate() {
            if der.is_empty() {
                continue;
            }
            match Certificate::unmarshal(der).and_then(|c| verify_for_book(pool, c)) {
                Ok(v) if v.ca().fingerprint_bytes() == ca_fp && v.addr() == batch[i] => {
                    verified.push(v)
                }
                Ok(v) => {
                    bad = Some(format!(
                        "a certificate for {} where {} was asked",
                        v.addr(),
                        batch[i]
                    ));
                    break;
                }
                Err(e) => {
                    bad = Some(e.to_string());
                    break;
                }
            }
        }
        self.note_now(now);
        let mut ctl = self.control.lock();
        let same = ctl
            .sync
            .active
            .as_ref()
            .is_some_and(|a| a.peer == peer && a.req_id == m.req_id && a.ca_id == m.ca_id);
        if let Some(why) = bad {
            inc(&self.stats.rx_invalid);
            tracing::debug!(%peer, reason = %why, "a book sync answer is invalid");
            if same {
                self.abort_walk(&mut ctl, now, true, "an invalid certificate", out);
            }
            return;
        }
        let outcomes = self.merge_batch(&mut ctl, now, verified, out);
        let changed = outcomes.iter().any(|(_, o)| o.changed());
        if !same {
            return;
        }
        let a = ctl.sync.active.as_mut().expect("checked");
        a.changed |= changed;
        for _ in 0..m.certs.len() {
            a.want.pop_front();
        }
        a.retry_at = None;
        a.awaiting = false;
        a.retries = 0;
        self.advance_walk(&mut ctl, now, out);
    }

    // ---- responder ---------------------------------------------------------

    /// Answers a `BookList` from the published snapshot (no `control`).
    pub(crate) fn answer_book_list(
        &self,
        now: Now,
        hi: &Session,
        body: &[u8],
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        if !hi.book_allowed(now.mono) {
            inc(&self.stats.replies_limited);
            return;
        }
        let Ok(req) = BookList::decode(body) else {
            inc(&self.stats.rx_invalid);
            return;
        };
        let adv = self.advert.load();
        let Some(ca) = adv.ca(req.ca_id) else {
            return;
        };
        let snap = self.book.load();
        let page = snap.page_for(&ca.ca, &req.after, MAX_BOOK_BODY);
        let mut b = Vec::with_capacity(MAX_BOOK_BODY);
        BookSummary::encode_page(&mut b, req.req_id, req.ca_id, &page);
        let msg = Msg::new(Inner::BookSummary, &b);
        self.send_to(now, hi, &hi.path.load(), None, msg, buf, out);
    }

    /// Answers a `BookGet` from the published snapshot (no `control`): the
    /// longest prefix of the asked addresses that fits one message.
    pub(crate) fn answer_book_get(
        &self,
        now: Now,
        hi: &Session,
        body: &[u8],
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        if !hi.book_allowed(now.mono) {
            inc(&self.stats.replies_limited);
            return;
        }
        let Ok(req) = BookGet::decode(body) else {
            inc(&self.stats.rx_invalid);
            return;
        };
        let adv = self.advert.load();
        let Some(ca) = adv.ca(req.ca_id) else {
            return;
        };
        let snap = self.book.load();
        let ours = snap
            .ca(req.ca_id)
            .is_some_and(|c| Arc::ptr_eq(c, &ca.ca) || c.fingerprint_bytes() == ca.fp32);
        let ders = req.addrs.iter().map(|a| {
            if !ours {
                return &[][..];
            }
            snap.get(req.ca_id, *a).map_or(&[][..], |e| e.der())
        });
        let mut b = Vec::with_capacity(MAX_BOOK_BODY);
        encode_certs(&mut b, false, req.req_id, req.ca_id, ders);
        let msg = Msg::new(Inner::BookCerts, &b);
        self.send_to(now, hi, &hi.path.load(), None, msg, buf, out);
    }

    // ---- admin -------------------------------------------------------------

    /// `clawbula book publish`: admits each certificate or revocation in
    /// `ders` (all or none: an error names the first that fails), merges
    /// them (one publish, evicting what they supersede), and pushes them to
    /// the connected configured lighthouses, or to every peer with a session
    /// if none is connected.
    ///
    /// A certificate (not a revocation) whose `notBefore` is more than
    /// [`MAX_CLOCK_SKEW`] past now is refused unless `force`: once published
    /// it outranks the address's current certificate everywhere at once (the
    /// book is timeless), so the host would be unreachable until then. A
    /// revocation dated ahead is accepted: it takes effect at once.
    pub fn book_publish(
        &self,
        now: Now,
        ders: &[Vec<u8>],
        force: bool,
        out: &mut impl Transmit,
    ) -> Result<PublishReport, String> {
        if self.is_retired() {
            return Err("the node is shutting down".into());
        }
        if ders.is_empty() {
            return Err("no certificate to publish".into());
        }
        let pki = self.pki.load_full();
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
                        "certificate {}: notBefore {} is more than {MAX_CLOCK_SKEW}s past now ({}): published, it would outrank the current certificate of {} everywhere and leave the host unreachable until then; check the signing clock, or pass --force",
                        i + 1,
                        e.meta().nb,
                        now.unix_secs(),
                        e.addr(),
                    ));
                }
                if e.is_revocation() {
                    tracing::warn!(addr = %e.addr(), name = %e.cert().name(), not_before = e.meta().nb, now = now.unix_secs(), "publishing a revocation whose notBefore is more than 300s in the future: it takes effect at once and will block re-issuance for this address until then");
                }
            }
            verified.push(v);
        }
        let entries: Vec<PublishedParts> = verified
            .iter()
            .map(|v| {
                let e = v.entry();
                (
                    v.addr(),
                    e.cert().name().to_string(),
                    e.fingerprint().to_string(),
                    e.is_revocation(),
                    v.ca_id(),
                    e.der().into(),
                )
            })
            .collect();
        self.note_now(now);
        let outcomes = {
            let mut ctl = self.control.lock();
            self.merge_batch(&mut ctl, now, verified, out)
        };
        let evicted = outcomes.iter().filter(|(_, o)| o.evicts()).count() as u64;
        // Push, grouped by CA.
        let lhs: Vec<Arc<Session>> = self
            .settings
            .load()
            .relays
            .iter()
            .filter_map(|l| self.hostmap.by_vpn_addr(*l))
            .filter(|h| !h.expired(now.mono))
            .collect();
        let targets = if lhs.is_empty() {
            self.hostmap
                .primaries()
                .into_iter()
                .filter(|h| !h.expired(now.mono))
                .collect()
        } else {
            lhs
        };
        let mut groups: Vec<(CaId, Vec<Arc<[u8]>>)> = Vec::new();
        for e in &entries {
            match groups.iter_mut().find(|g| g.0 == e.4) {
                Some(g) => g.1.push(e.5.clone()),
                None => groups.push((e.4, vec![e.5.clone()])),
            }
        }
        let mut pushed_to = Vec::new();
        for hi in &targets {
            let snap = hi.path.load();
            let mut sent_any = false;
            for (ca_id, ders) in &groups {
                let mut rest: &[Arc<[u8]>] = ders;
                while !rest.is_empty() {
                    let mut b = Vec::with_capacity(MAX_BOOK_BODY);
                    let n = encode_certs(&mut b, true, 0, *ca_id, rest.iter().map(|d| &d[..]));
                    let msg = Msg::new(Inner::BookCerts, &b);
                    let mut buf = vec![0u8; msg.buf_len()];
                    if self.send_to(now, hi, &snap, None, msg, &mut buf, out) {
                        sent_any = true;
                    }
                    rest = &rest[n.max(1)..];
                }
            }
            if sent_any {
                pushed_to.push(hi.vpn_addrs[0]);
            }
        }
        let report = PublishReport {
            entries: entries
                .into_iter()
                .zip(outcomes)
                .map(|(e, (_, o))| PublishedEntry {
                    addr: e.0,
                    name: e.1,
                    fingerprint: e.2,
                    revocation: e.3,
                    outcome: outcome_name(o),
                })
                .collect(),
            evicted,
            pushed_to,
        };
        tracing::info!(
            entries = report.entries.len(),
            pushed = report.pushed_to.len(),
            "published address book entries"
        );
        Ok(report)
    }

    /// `clawbula book status`.
    pub fn book_status(&self, now: Now) -> BookStatus {
        let (synced_cas, require, walk) = {
            let ctl = self.control.lock();
            let synced: Vec<CaId> = self
                .advert
                .load()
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
        let pki = self.pki.load();
        let pool = pki.state.ca_pool();
        let snap = self.book.load();
        let adv = self.advert.load();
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
            path: self.book_path().map(|p| p.display().to_string()),
            require_sync: require,
            synced: self.book_synced(),
            cas,
            entries,
            walk,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_sync<R>(&self, f: impl FnOnce(&mut SyncState) -> R) -> R {
        f(&mut self.control.lock().sync)
    }
}

impl Node {
    /// Merges a batch of admitted entries under `control`: one publish if
    /// any changed, then the session work each outcome needs.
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
