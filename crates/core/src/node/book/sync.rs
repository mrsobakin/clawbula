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
//! All requester state lives in [`SyncState`] as a pure state machine driven
//! by [`SyncCtx`] and returning [`SyncOut`]: at most one walk ([`ActiveSync`])
//! with one request in flight, paced at [`BOOK_RATE`]. A walk lists the peer's
//! partition of one CA page by page from the top (`BookList`), fetches the
//! entries that outrank ours (`BookGet`, up to 8 at a time), and stops as soon
//! as our digest matches the advertised one, the rest of our listing matches
//! the rest of the peer's (`rest_digest`), or the listing ends. A page that is
//! not strictly descending below the cursor, a `BookCerts` with a bad count,
//! or a certificate that fails admission or names another address or CA aborts
//! the walk and backs the peer off exponentially ([`BACKOFF_MIN`] to
//! [`BACKOFF_MAX`]); so do the [`MAX_WALK_PAGES`] limit, a timeout and an
//! unanswered request, but only when the walk changed nothing (one that made
//! progress clears the backoff instead). A walk that changed nothing and still
//! disagrees records [`NO_NEWS_TTL`] of `no_news` for that peer, CA and
//! digest. Mismatches seen while a walk runs queue in `pending` (a configured
//! lighthouse preempts a walk against another peer); a queued walk against a
//! backed-off peer that is not a configured lighthouse is dropped, so
//! backed-off peers cannot hold the queue. The pacing bucket is kept per peer
//! across walks.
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

use super::BookState;
use super::io::BookSync;
use crate::book::{Book, BookSnapshot, CaId, Cursor, verify_for_book};
use crate::cert::{CaPool, Certificate, MAX_CAS};
use crate::codec::book::{
    BookCerts, BookGet, BookList, BookSummary, Digest, MAX_BLOCK_CAS, MAX_BOOK_BODY, MAX_GET,
    encode_block, encode_certs,
};
#[cfg(test)]
use crate::node::Node;
use crate::node::send::Msg;
use crate::node::session::Session;
use crate::node::{Control, Env, Transmit};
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
    pub(super) fn of(pool: &CaPool, snap: &BookSnapshot) -> Advert {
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

    pub(crate) fn requested(&self) -> impl ExactSizeIterator<Item = IpAddr> + '_ {
        self.want.iter().copied().take(MAX_GET)
    }
}

/// Read-only view of the node passed to [`SyncState`] transitions.
struct SyncCtx<'a, F> {
    advert: &'a Advert,
    book: &'a Book,
    snap: &'a BookSnapshot,
    gate: &'a BookSync,
    relays: &'a [IpAddr],
    /// `Some(is_standing_lh)` if `peer` has a live (unexpired) primary session.
    peer_session: F,
}

impl<F: Fn(IpAddr) -> Option<bool>> SyncCtx<'_, F> {
    fn session(&self, peer: IpAddr) -> Option<bool> {
        (self.peer_session)(peer)
    }
}

/// Side effects requested by one [`SyncState`] transition.
#[derive(Default)]
struct SyncOut {
    /// CAs whose walk against a standing lighthouse completed (or that no
    /// configured lighthouse trusts).
    synced: Vec<CaId>,
    /// At most one wire request to send on `peer`'s confirmed session.
    send: Option<(IpAddr, Inner, Vec<u8>)>,
}

/// The requester's state, in [`BookState`].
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
            .filter(|(until, _)| now < *until)
            .map(|(until, _)| *until)
    }

    fn no_news(&self, peer: IpAddr, ca: CaId, digest: &Digest, now: Instant) -> bool {
        self.no_news.get(&(peer, ca), now) == Some(digest)
    }

    pub fn inherit_no_news(
        &mut self,
        old: BoundedMap<(IpAddr, CaId), Digest>,
        trusted: &HashSet<CaId>,
    ) {
        self.no_news = old;
        self.no_news.retain(|(_, ca), _| trusted.contains(ca));
    }

    /// The next instant [`SyncState::tick`] has work.
    pub fn deadline(&self, last_now: Option<Instant>) -> Option<Instant> {
        match &self.active {
            Some(a) => {
                let (NextRequest::Send(t) | NextRequest::Retry(t)) = a.next;
                Some(a.deadline.min(t))
            }
            None => {
                let now = last_now?;
                self.pending
                    .iter()
                    .filter_map(|p| self.backoff.get(&p.0, now).map(|(t, _)| *t))
                    .min()
            }
        }
    }

    /// The peer `peer` has no session left: forget its `no_news` and
    /// lighthouse report, its pending walks, and abandon a walk against it.
    pub fn peer_gone(&mut self, peer: IpAddr) {
        self.no_news.retain(|(p, _), _| *p != peer);
        self.lh_cas.remove(&peer);
        self.pending.retain(|p| p.0 != peer);
        if let Some(a) = self.active.as_mut()
            && a.peer == peer
        {
            a.gone = true;
        }
    }

    /// Processes a `book_block` advertised by `peer` (`is_lh` if `peer` is a
    /// standing configured lighthouse).
    fn on_block<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        peer: IpAddr,
        is_lh: bool,
        block: &[(CaId, Digest)],
    ) -> SyncOut {
        let mut out = SyncOut::default();
        let mut differ = Vec::new();
        for (id, d) in block {
            if let Some(c) = ctx.advert.ca(*id) {
                if c.digest == *d {
                    if is_lh {
                        out.synced.push(*id);
                    }
                } else {
                    differ.push((*id, *d));
                }
            }
        }
        if is_lh {
            self.lh_cas
                .insert(peer, block.iter().map(|(id, _)| *id).collect());
            if !ctx.relays.is_empty() && ctx.relays.iter().all(|l| self.lh_cas.contains_key(l)) {
                for c in &ctx.advert.cas {
                    if ctx.relays.iter().all(|l| !self.lh_cas[l].contains(&c.id)) {
                        out.synced.push(c.id);
                    }
                }
            }
        }
        for (id, d) in differ {
            self.trigger(ctx, now, peer, is_lh, id, d, &mut out);
        }
        out
    }

    /// A peer advertised `target` for CA `ca_id`, which differs from ours:
    /// walk it now, preempt a walk against a non-lighthouse for a
    /// lighthouse, or queue it.
    #[allow(clippy::too_many_arguments)]
    fn trigger<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        peer: IpAddr,
        is_lh: bool,
        ca_id: CaId,
        target: Digest,
        out: &mut SyncOut,
    ) {
        let Some(ca) = ctx.advert.ca(ca_id) else {
            return;
        };
        if ca.digest == target {
            return;
        }
        if let Some(a) = self.active.as_mut()
            && a.peer == peer
            && a.ca_id == ca_id
        {
            a.target = target;
            return;
        }
        if self.no_news(peer, ca_id, &target, now) || self.backed_off(peer, now).is_some() {
            return;
        }
        match &self.active {
            None => {
                if !self.start_walk(ctx, now, peer, is_lh, ca, target, out) {
                    self.drain_pending(ctx, now, out);
                }
            }
            Some(a) if !a.is_lh && is_lh => {
                let old = self.active.take().expect("checked");
                self.keep_pace(now, &old);
                tracing::debug!(peer = %old.peer, lighthouse = %peer, "a lighthouse preempts the book sync walk");
                self.pending.retain(|p| (p.0, p.1) != (old.peer, old.ca_id));
                self.pending.push_front((old.peer, old.ca_id, old.target));
                self.pending.truncate(MAX_PENDING);
                if !self.start_walk(ctx, now, peer, is_lh, ca, target, out) {
                    self.drain_pending(ctx, now, out);
                }
            }
            Some(_) => {
                if let Some(e) = self
                    .pending
                    .iter_mut()
                    .find(|e| (e.0, e.1) == (peer, ca_id))
                {
                    e.2 = target;
                } else if self.pending.len() < MAX_PENDING {
                    self.pending.push_back((peer, ca_id, target));
                }
            }
        }
    }

    /// Starts a walk of `peer`'s partition of `ca`; false if the peer has no
    /// live session.
    #[allow(clippy::too_many_arguments)]
    fn start_walk<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        peer: IpAddr,
        is_lh: bool,
        ca: &AdvertCa,
        target: Digest,
        out: &mut SyncOut,
    ) -> bool {
        if ctx.session(peer).is_none() {
            return false;
        }
        let time = if ctx.gate.is_synced(ca.id) {
            MAX_WALK_TIME
        } else {
            MAX_WALK_TIME_COLD
        };
        tracing::debug!(%peer, ca_id = %hex::encode(ca.id), lighthouse = is_lh, "book sync walk started");
        self.active = Some(ActiveSync {
            peer,
            is_lh,
            ca_id: ca.id,
            ca: ca.ca.clone(),
            target,
            req_id: fresh_req_id(),
            cursor: Cursor::START,
            want: VecDeque::new(),
            rest: None,
            started: now,
            deadline: now + time,
            next: NextRequest::Send(now),
            retries: 0,
            pages: 0,
            changed: false,
            gone: false,
            pace: self
                .pace
                .get(&peer, now)
                .copied()
                .unwrap_or_else(|| Bucket::full(BOOK_RATE, now)),
        });
        self.prepare_request(ctx, now, out);
        true
    }

    /// Prepares the active walk's current wire request (paced at [`BOOK_RATE`]).
    fn prepare_request<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        out: &mut SyncOut,
    ) {
        let Some(a) = self.active.as_mut() else {
            return;
        };
        if !a.pace.check(now, BOOK_RATE) {
            a.next = NextRequest::Send(now + token_wait(&a.pace, now, BOOK_RATE));
            return;
        }
        a.next = NextRequest::Retry(now + RETRY_AFTER);
        let peer = a.peer;
        if ctx.session(peer).is_none() {
            self.abort_walk(ctx, now, false, "the peer has no session", out);
            return;
        }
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
        out.send = Some((peer, kind, body));
    }

    /// Abandons the active walk, backing its peer off if `backoff`, and
    /// starts the next pending one.
    fn abort_walk<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        backoff: bool,
        why: &'static str,
        out: &mut SyncOut,
    ) {
        let Some(a) = self.active.take() else {
            return;
        };
        self.walks_failed += 1;
        self.keep_pace(now, &a);
        if !backoff && a.changed {
            // It made progress: whatever cut it short, the peer answers.
            self.backoff.remove(&a.peer);
        }
        if backoff {
            let prev = self.backoff.get(&a.peer, now).map(|(_, d)| *d);
            let d = prev.map_or(BACKOFF_MIN, |d| (d * 2).min(BACKOFF_MAX));
            let until = now + d;
            self.backoff
                .insert(a.peer, (until, d), until + BACKOFF_MAX, now);
            crate::rate_limited!(INFO, now, a.peer, "book sync walk failed; backing off", peer = %a.peer, ca_id = %hex::encode(a.ca_id), reason = why, backoff = ?d);
        } else {
            tracing::debug!(peer = %a.peer, reason = why, "book sync walk abandoned");
        }
        self.drain_pending(ctx, now, out);
    }

    /// Ends the active walk normally (the listing ended or matched).
    fn finish_walk<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        out: &mut SyncOut,
    ) {
        let Some(a) = self.active.take() else {
            return;
        };
        self.walks_done += 1;
        self.keep_pace(now, &a);
        let mine = ctx.snap.digest_for(&a.ca);
        if a.changed {
            self.backoff.remove(&a.peer);
        } else if mine != a.target {
            self.no_news
                .insert((a.peer, a.ca_id), a.target, now + NO_NEWS_TTL, now);
        }
        tracing::debug!(peer = %a.peer, ca_id = %hex::encode(a.ca_id), pages = a.pages, changed = a.changed, matched = mine == a.target, took = ?(now - a.started), "book sync walk finished");
        if a.is_lh && ctx.session(a.peer) == Some(true) {
            out.synced.push(a.ca_id);
        }
        self.drain_pending(ctx, now, out);
    }

    /// Keeps the pacing bucket of the walk `a` ended for the peer's next walk.
    fn keep_pace(&mut self, now: Instant, a: &ActiveSync) {
        self.pace.insert(a.peer, a.pace, now + PACE_TTL, now);
    }

    /// Starts the first pending walk that may run: drops the ones now
    /// suppressed or without a session, and the ones against a backed-off
    /// peer that is not a configured lighthouse (a lighthouse's wait for
    /// its backoff to end).
    fn drain_pending<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        out: &mut SyncOut,
    ) {
        let mut i = 0;
        while self.active.is_none() && i < self.pending.len() {
            let (peer, ca_id, target) = self.pending[i];
            if self.backed_off(peer, now).is_some() {
                if ctx.relays.contains(&peer) {
                    i += 1;
                } else {
                    self.pending.remove(i);
                }
                continue;
            }
            self.pending.remove(i);
            let Some(ca) = ctx.advert.ca(ca_id) else {
                continue;
            };
            if ca.digest == target || self.no_news(peer, ca_id, &target, now) {
                continue;
            }
            let Some(is_lh) = ctx.session(peer) else {
                continue;
            };
            self.start_walk(ctx, now, peer, is_lh, ca, target, out);
        }
    }

    /// Timer work of the walk: deadlines, retries, paced sends, and pending
    /// walks whose backoff ended.
    fn tick<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
    ) -> SyncOut {
        let mut out = SyncOut::default();
        if let Some(a) = self.active.as_mut() {
            // A walk that made progress ends without a backoff.
            let stuck = !a.changed;
            if a.gone {
                self.abort_walk(ctx, now, false, "the peer's sessions closed", &mut out);
            } else if now >= a.deadline {
                self.abort_walk(ctx, now, stuck, "timed out", &mut out);
            } else if matches!(a.next, NextRequest::Send(t) if t <= now) {
                self.prepare_request(ctx, now, &mut out);
            } else if matches!(a.next, NextRequest::Retry(t) if t <= now) {
                if a.retries >= MAX_RETRIES {
                    self.abort_walk(ctx, now, stuck, "no answer", &mut out);
                } else {
                    a.retries += 1;
                    self.prepare_request(ctx, now, &mut out);
                }
            }
        }
        if self.active.is_none() {
            self.drain_pending(ctx, now, &mut out);
        }
        out
    }

    /// Handles a decoded `BookSummary`: validates order, queues entries that
    /// outrank ours, and advances the walk.
    fn on_summary<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        peer: IpAddr,
        s: &BookSummary,
    ) -> SyncOut {
        let mut out = SyncOut::default();
        let Some(a) = self.active.as_mut() else {
            return out;
        };
        if !a.accepts(peer, s.req_id, s.ca_id) || !a.want.is_empty() {
            return out;
        }
        let mut prev = a.cursor;
        for e in &s.entries {
            let c = e.cursor();
            if c >= prev {
                self.abort_walk(ctx, now, true, "a listing out of order", &mut out);
                return out;
            }
            prev = c;
        }
        if s.entries.is_empty() && s.more {
            self.abort_walk(ctx, now, true, "an empty listing page", &mut out);
            return out;
        }
        a.pages += 1;
        if a.pages > MAX_WALK_PAGES {
            let stuck = !a.changed;
            self.abort_walk(ctx, now, stuck, "too many listing pages", &mut out);
            return out;
        }
        a.cursor = prev;
        a.rest = s.more.then_some(s.rest_digest);
        a.want.extend(
            s.entries
                .iter()
                .filter(|e| outranks(e, ctx.book.get(s.ca_id, e.addr)))
                .map(|e| e.addr),
        );
        self.advance_walk(ctx, now, &mut out);
        out
    }

    /// Advances the active walk after merging `consumed` entries of `want`.
    fn after_certs<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        consumed: usize,
        changed: bool,
    ) -> SyncOut {
        let mut out = SyncOut::default();
        let a = self.active.as_mut().expect("active walk under control");
        a.changed |= changed;
        a.want.drain(..consumed);
        self.advance_walk(ctx, now, &mut out);
        out
    }

    /// Drain the page before checking whether the remaining listing matches.
    fn advance_walk<F: Fn(IpAddr) -> Option<bool>>(
        &mut self,
        ctx: &SyncCtx<'_, F>,
        now: Instant,
        out: &mut SyncOut,
    ) {
        let Some(a) = self.active.as_mut() else {
            return;
        };
        a.req_id = fresh_req_id();
        a.retries = 0;
        if a.want.is_empty()
            && (ctx.snap.digest_for(&a.ca) == a.target
                || a.rest
                    .is_none_or(|rest| ctx.snap.suffix_digest_for(&a.ca, &a.cursor) == rest))
        {
            self.finish_walk(ctx, now, out);
        } else {
            self.prepare_request(ctx, now, out);
        }
    }
}

fn fresh_req_id() -> u32 {
    let mut b = [0u8; 4];
    loop {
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

fn outranks(e: &crate::codec::book::SummaryEntry, local: Option<&crate::book::BookEntry>) -> bool {
    let Some(l) = local else {
        return true;
    };
    let m = l.meta();
    let fp8: [u8; 8] = m.fp32[..8].try_into().expect("8 bytes");
    (e.nb, e.keyless, e.fp8) > (m.nb, m.keyless, fp8)
}

#[cfg(test)]
impl Node {
    pub(crate) fn with_sync<R>(&mut self, f: impl FnOnce(&mut SyncState) -> R) -> R {
        f(&mut self.ctl.book.sync)
    }

    pub(crate) fn read_sync<R>(&self, f: impl FnOnce(&SyncState) -> R) -> R {
        f(&self.ctl.book.sync)
    }
}

impl Env {
    /// Our `book_block`: the body of a `TestRequest`, and the tail of every
    /// `TestReply`.
    pub(crate) fn book_block(&self, ctl: &Control) -> Vec<u8> {
        ctl.book.advert.block()
    }

    /// Mirrors `ctl.book.gate` into the flag.
    pub(crate) fn refresh_synced_flag(&self, ctl: &mut Control) {
        ctl.book.refresh_synced_flag(self.pki.state.ca_pool());
    }

    /// Whether `hi` is a session with a configured lighthouse whose
    /// certificate is not superseded or revoked in our book.
    fn standing_lighthouse(&self, snap: &BookSnapshot, hi: &Session) -> bool {
        let peer = hi.vpn_addrs[0];
        if !self.settings.relays.contains(&peer) {
            return false;
        }
        crate::node::book_io::superseded(snap.resolve(self.pki.state.ca_pool(), peer), hi).is_none()
    }

    /// Runs a pure [`SyncState`] step against `ctl`'s book and hostmap, then
    /// executes its [`SyncOut`] side effects.
    fn step_sync(
        &self,
        ctl: &mut Control,
        now: Now,
        out: &mut dyn Transmit,
        f: impl FnOnce(&mut SyncState, &SyncCtx<'_, &dyn Fn(IpAddr) -> Option<bool>>) -> SyncOut,
    ) {
        let step = {
            let Control { book, hostmap, .. } = &mut *ctl;
            let BookState {
                table,
                snap,
                advert,
                gate,
                sync,
                ..
            } = book;
            let peer_session = |peer: IpAddr| {
                hostmap
                    .session_by_vpn(peer)
                    .filter(|h| !h.expired(now.mono))
                    .map(|h| self.standing_lighthouse(snap, h))
            };
            let ctx = SyncCtx {
                advert,
                book: table,
                snap,
                gate,
                relays: &self.settings.relays,
                peer_session: &peer_session as &dyn Fn(IpAddr) -> Option<bool>,
            };
            f(sync, &ctx)
        };
        for ca_id in step.synced {
            self.mark_synced_locked(ctl, ca_id, now, out);
        }
        if let Some((peer, kind, body)) = step.send
            && let Some(hid) = ctl
                .hostmap
                .session_by_vpn(peer)
                .filter(|h| !h.expired(now.mono))
                .map(|h| h.local_index)
            && let Some(snap) = ctl.snap_of(hid)
            && snap.gates.confirmed
        {
            // Anti-amplification: nothing of ours beyond the unconfirmed bound
            // to a remote that has not answered since we moved to it (it may
            // be a victim's address); the retry asks again.
            let msg = Msg::new(kind, &body);
            let mut buf = vec![0u8; msg.buf_len()];
            self.send_to(ctl, now, hid, &snap, None, msg, &mut buf, out);
        }
    }

    /// Handles a `book_block` a peer advertised (in a `TestRequest` or
    /// `TestReply`): marks CAs synced on a configured lighthouse's word, and
    /// starts or queues walks for the CAs whose digests differ from ours.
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
        let any_differ = block
            .iter()
            .any(|(id, d)| ctl.book.advert.ca(*id).is_some_and(|c| c.digest != *d));
        let lh = self.standing_lighthouse(&ctl.book.snap, hi);
        if !any_differ && (!lh || ctl.book.synced_all) {
            return;
        }
        self.note_now(ctl, now);
        self.step_sync(ctl, now, out, |sync, ctx| {
            sync.on_block(ctx, now.mono, peer, lh, block)
        });
    }

    /// Timer work of the walk: deadlines, retries, paced sends, and pending
    /// walks whose backoff ended.
    pub(crate) fn sync_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        self.step_sync(ctl, now, out, |sync, ctx| sync.tick(ctx, now.mono));
    }

    /// The next instant [`Env::sync_tick`] has work.
    pub(crate) fn sync_deadline(&self, ctl: &Control) -> Option<Instant> {
        ctl.book.sync.deadline(ctl.last_now)
    }

    /// The peer `peer` has no session left.
    pub(crate) fn sync_peer_gone(&self, ctl: &mut Control, peer: IpAddr) {
        ctl.book.sync.peer_gone(peer);
    }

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
        self.step_sync(ctl, now, out, |sync, ctx| {
            sync.on_summary(ctx, now.mono, peer, &s)
        });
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
        let Some(a) = &ctl.book.sync.active else {
            return;
        };
        if !a.accepts(peer, m.req_id, m.ca_id) || a.want.is_empty() {
            return;
        }
        if m.certs.len() > a.requested().len() {
            self.step_sync(ctl, now, out, |sync, ctx| {
                let mut o = SyncOut::default();
                sync.abort_walk(ctx, now.mono, true, "too many certificates", &mut o);
                o
            });
            return;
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
            self.step_sync(ctl, now, out, |sync, ctx| {
                let mut o = SyncOut::default();
                sync.abort_walk(ctx, now.mono, true, "an invalid certificate", &mut o);
                o
            });
            return;
        }
        // A merge can close sessions, which marks the walk gone for the
        // next tick. Only this control step can advance or replace it.
        let outcomes = self.merge_batch(ctl, now, verified, out);
        let changed = outcomes.iter().any(|(_, o)| o.changed());
        self.step_sync(ctl, now, out, |sync, ctx| {
            sync.after_certs(ctx, now.mono, m.certs.len(), changed)
        });
    }

    // ---- responder ---------------------------------------------------------

    /// List and Get share the same admission budget. Charge before
    /// decoding and never send a large reply on an unconfirmed path.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn answer_book(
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
        let Some(ca) = ctl.book.advert.ca(ca_id) else {
            return;
        };
        let Some(path) = ctl.snap_of(hid) else { return };
        if !path.gates.confirmed {
            ctl.stats.replies_limited += 1;
            return;
        }
        let snap = &ctl.book.snap;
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

    #[test]
    fn sync_state_preempts_peer_for_lighthouse_and_tracks_deadlines() {
        let now = Now::system();
        let test_ca = crate::node::sim::Ca::new(now);
        let ca = test_ca.ca.cert.clone();
        let mut pool = CaPool::new();
        pool.add_ca(ca.clone(), now.unix_secs()).unwrap();
        let mut book = Book::new();
        let snap = book.snapshot();
        let advert = Advert::of(&pool, &snap);
        let ca_id = ca.ca_id();
        let lh: IpAddr = "10.0.0.1".parse().unwrap();
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let relays = [lh];
        let gate = BookSync::new(&Default::default(), &pool, true, now.mono);
        let ctx = SyncCtx {
            advert: &advert,
            book: &book,
            snap: &snap,
            gate: &gate,
            relays: &relays,
            peer_session: |p: IpAddr| Some(p == lh),
        };

        let mut sync = SyncState::default();
        let target: Digest = [7u8; 12];
        // A regular peer starts a walk.
        let o = sync.on_block(&ctx, now.mono, peer, false, &[(ca_id, target)]);
        assert_eq!(sync.active.as_ref().map(|a| a.peer), Some(peer));
        assert!(matches!(o.send, Some((p, Inner::BookList, _)) if p == peer));
        assert!(sync.deadline(Some(now.mono)).is_some());

        // A lighthouse preempts the regular peer and queues the displaced walk.
        let o = sync.on_block(&ctx, now.mono, lh, true, &[(ca_id, target)]);
        assert_eq!(sync.active.as_ref().map(|a| a.peer), Some(lh));
        assert_eq!(sync.pending.len(), 1);
        assert_eq!(sync.pending[0].0, peer);
        assert!(matches!(o.send, Some((p, Inner::BookList, _)) if p == lh));

        // Peer session closing marks the active walk gone and clears pending.
        sync.peer_gone(lh);
        let _ = sync.tick(&ctx, now.mono);
        assert_eq!(sync.walks_failed, 1);
        assert_eq!(sync.active.as_ref().map(|a| a.peer), Some(peer));
    }
}
