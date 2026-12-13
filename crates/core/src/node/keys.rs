//! One immutable directory per publication. Control and workers share
//! the same copy-on-write session and primary indexes. A handshake can
//! change just the pending set without copying either index. Publishing
//! all three together prevents a reader seeing a pending index disappear
//! before the session replacing it appears.
//!
//! A batch can outlive its snapshot. The cell lock protects live state;
//! the snapshot only selects a cell and the keys to try. Commit checks
//! retirement and the session ordinal even when an index has been reused.
//! A lookup that predates an install may miss it, just as a datagram can
//! overtake its handshake. Pending indexes are published before sending.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwap;

use super::cells::PeerCell;
use super::conn_state::OpenedHeader;
#[cfg(test)]
use super::conn_state::SessionKeys;
use super::halves::PendingKind;
use super::hostmap::Entry;
use super::shards::Sharded;
use super::{Control, Env};
use crate::book::BookSnapshot;
use crate::wire;

/// A batch loads this once. The indexes are immutable, the peer cells
/// they name have their own locks.
pub struct KeyTable {
    sessions: Sharded<u32, Entry>,
    primaries: Sharded<IpAddr, u32>,
    pending: Sharded<u32, PendingKind>,
    pub(crate) env: Arc<Env>,
    /// The latest published address book.
    pub book: Arc<BookSnapshot>,
    /// Every trusted CA counts as synced.
    pub synced: bool,
    /// The node was retired: drop everything.
    pub retired: bool,
}

/// A session packet a worker opened ([`KeyTable::classify_batch`]): the index
/// unmasked, the header unprotected and the plaintext at `HEADER_LEN` of
/// the buffer it holds. Consuming (neither `Clone` nor `Copy`) and opaque,
/// so a verdict is committed at most once and only with the buffer it
/// authenticated; the commit drops it unless its cell is live and still
/// holds the session that opened it.
pub(crate) struct Opened<'b> {
    /// The batch holds the table through dispatch, including control
    /// handoff. No per-datagram reference count is needed.
    pub(crate) cell: &'b PeerCell,
    pub(crate) local_index: u32,
    /// The ordinal of the session whose keys opened it
    /// ([`SessionKeys::epoch`]).
    pub(crate) session: u64,
    pub(crate) header: OpenedHeader,
    pub(crate) from: SocketAddr,
    pub(crate) buf: &'b mut [u8],
}

impl Opened<'_> {
    #[cfg(test)]
    pub(crate) fn local_index(&self) -> u32 {
        self.local_index
    }

    #[cfg(test)]
    pub(crate) fn session(&self) -> u64 {
        self.session
    }

    #[cfg(test)]
    pub(crate) fn header(&self) -> OpenedHeader {
        self.header
    }
}

impl std::fmt::Debug for Opened<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("local_index", &self.local_index)
            .field("counter", &self.header.counter)
            .finish_non_exhaustive()
    }
}

/// A datagram the node must classify itself (handshakes, pending indexes,
/// or a session the table does not have yet), as received.
pub(crate) struct Raw<'b> {
    pub(crate) from: SocketAddr,
    pub(crate) buf: &'b mut [u8],
    /// Its index was pending in the table (else it may only be a head).
    pub(crate) pending: bool,
    /// Passed the message 1 gate ([`KeyTable::admit`]).
    pub(crate) admitted: bool,
}

impl std::fmt::Debug for Raw<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Raw").field("len", &self.buf.len()).finish()
    }
}

/// A worker's verdict on one datagram ([`KeyTable::classify_batch`]).
#[derive(Debug)]
pub(crate) enum Classified<'b> {
    /// A session packet opened in place: commit it to its peer
    /// ([`super::datapath`]) or, failing that, to the node
    /// ([`Node::handle_opened`](super::Node::handle_opened)).
    Opened(Opened<'b>),
    /// For [`Node::handle_raw`](super::Node::handle_raw).
    Raw(Raw<'b>),
    /// A session packet that fails to authenticate: dropped
    /// (`rx_auth_failed`, as the node counts it).
    Forged(SocketAddr),
    /// A datagram no index or length could make anything of: dropped.
    Junk(SocketAddr),
}

impl KeyTable {
    fn snapshot(env: &Arc<Env>, ctl: &Control) -> Self {
        Self {
            sessions: ctl.hostmap.index.clone(),
            primaries: ctl.hostmap.hosts.clone(),
            pending: ctl.hs.by_index.kinds.clone(),
            env: env.clone(),
            book: ctl.book.snap.clone(),
            synced: ctl.book.synced_all,
            retired: ctl.retired,
        }
    }

    fn current(&self, env: &Arc<Env>, ctl: &Control) -> bool {
        self.sessions.shares_root(&ctl.hostmap.index)
            && self.primaries.shares_root(&ctl.hostmap.hosts)
            && self.pending.shares_root(&ctl.hs.by_index.kinds)
            && Arc::ptr_eq(&self.env, env)
            && Arc::ptr_eq(&self.book, &ctl.book.snap)
            && self.synced == ctl.book.synced_all
            && self.retired == ctl.retired
    }

    #[cfg(test)]
    pub(super) fn shares_indexes(&self, other: &Self) -> bool {
        self.sessions.shares_root(&other.sessions) && self.primaries.shares_root(&other.primaries)
    }

    #[inline]
    fn session(&self, local_index: u32) -> Option<&Entry> {
        self.sessions.get(&local_index).filter(|e| e.installed)
    }

    /// Whether this batch saw a pending handshake at `index`.
    pub(crate) fn is_pending(&self, index: u32) -> bool {
        self.pending.get(&index).is_some()
    }

    /// The keys of installed session `local_index`.
    #[cfg(test)]
    pub(crate) fn keys(&self, local_index: u32) -> Option<&Arc<SessionKeys>> {
        self.session(local_index).map(|v| &v.keys)
    }

    /// The cell of the peer whose primary session holds `vpn`.
    #[inline]
    pub(crate) fn peer(&self, vpn: IpAddr) -> Option<&PeerCell> {
        self.session(*self.primaries.get(&vpn)?).map(|e| &e.cell)
    }

    /// Classifies (and for session packets, opens) one datagram without
    /// touching any protocol state. Datagrams the node must see are left
    /// unmodified.
    #[cfg(test)]
    pub(crate) fn classify<'b>(&'b self, from: SocketAddr, buf: &'b mut [u8]) -> Classified<'b> {
        let idx = wire::unmasked_index(&self.env.index_key, buf);
        self.classify_unmasked(from, idx, buf)
    }

    /// `KeyTable::classify` of every datagram of a batch, in order: a
    /// first pass unmasks every index with one multi-block AES call
    /// ([`wire::IndexBatch`]), so the independent blocks pipeline. Appends
    /// one verdict per datagram to `verdicts`.
    pub(crate) fn classify_batch<'b>(
        &'b self,
        scratch: &mut wire::IndexBatch,
        datagrams: Vec<(SocketAddr, &'b mut [u8])>,
        verdicts: &mut Vec<Classified<'b>>,
    ) {
        scratch.clear();
        for (_, buf) in &datagrams {
            scratch.push(buf);
        }
        let mut idx = scratch.unmask(&self.env.index_key);
        for (from, buf) in datagrams {
            let i = idx.next().flatten();
            verdicts.push(self.classify_unmasked(from, i, buf));
        }
    }

    /// `KeyTable::classify` with the index already unmasked (`idx`).
    #[inline]
    fn classify_unmasked<'b>(
        &'b self,
        from: SocketAddr,
        idx: Option<u32>,
        buf: &'b mut [u8],
    ) -> Classified<'b> {
        if self.retired {
            return Classified::Junk(from);
        }
        let Some(raw) = wire::index(buf) else {
            return Classified::Junk(from);
        };
        #[cfg(test)]
        crate::wiretap::data_arrived(buf);
        if let Some(i) = idx
            && let Some(v) = self.session(i)
        {
            if !wire::put_index(buf, i) {
                return Classified::Junk(from);
            }
            return match v.keys.open(buf) {
                Ok(header) => Classified::Opened(Opened {
                    cell: &v.cell,
                    local_index: i,
                    session: v.keys.epoch(),
                    header,
                    from,
                    buf,
                }),
                // As the node would: a known index that fails to
                // authenticate is dropped (header protection may have been
                // partly removed, so it cannot be handed on).
                Err(_) => Classified::Forged(from),
            };
        }
        let pending = idx.is_some_and(|i| self.is_pending(i)) || self.is_pending(raw);
        if pending || wire::is_msg1_len(buf.len()) {
            return Classified::Raw(Raw {
                from,
                buf,
                pending,
                admitted: false,
            });
        }
        Classified::Junk(from)
    }

    /// The checks the node runs first on a datagram that can only be a
    /// head (direct, of message 1 length, and not pending in the table), in
    /// its order and without the control lock: not from an overlay address,
    /// allowed by `lighthouse.remote_allow_list`, and within the message 1
    /// rate limit (its leaf lock). `false`: dropped as the node would drop
    /// it (counted in `w`). `true`: for the node, which then spends no
    /// second rate-limit token on it. Pending datagrams always pass (the
    /// node's own checks of their kind apply).
    pub(crate) fn admit(
        &self,
        raw: &mut Raw<'_>,
        now: crate::time::Now,
        w: &mut super::datapath::Lane,
    ) -> bool {
        if raw.pending {
            return true;
        }
        let ip = raw.from.ip();
        if self.env.is_overlay_source(raw.from) {
            w.stats.rx_invalid += 1;
            return false;
        }
        if !self.env.remote_allow.allow(ip) {
            return false;
        }
        if self.env.msg1_gate.check(now.mono, ip).is_err() {
            w.stats.handshakes_rate_limited += 1;
            return false;
        }
        raw.admitted = true;
        true
    }
}

/// Compare with control's live indexes, including the cell actually
/// owned by each peer. Do not rely on the publisher's change detection.
#[cfg(test)]
pub(crate) fn differs_from_full(env: &Arc<Env>, ctl: &Control, table: &KeyTable) -> Option<String> {
    let hm = &ctl.hostmap;
    if table.sessions.len() != hm.index.len() || table.primaries.len() != hm.hosts.len() {
        return Some("directory size".into());
    }
    for (id, e) in hm.index.iter() {
        let Some(v) = table.sessions.get(id) else {
            return Some(format!("missing session {id}"));
        };
        if e.installed != v.installed
            || !Arc::ptr_eq(&e.keys, &v.keys)
            || !hm.cell(e.vpn).is_some_and(|c| PeerCell::same(c, &v.cell))
        {
            return Some(format!("session {id}: membership, keys or cell"));
        }
    }
    for (vpn, id) in hm.hosts.iter() {
        if table.primaries.get(vpn) != Some(id) || table.peer(*vpn).is_none() {
            return Some(format!("primary for {vpn}"));
        }
    }
    if table.pending.len() != ctl.hs.by_index.kinds.len()
        || table
            .pending
            .iter()
            .any(|(id, k)| ctl.hs.by_index.kind(*id) != Some(k))
    {
        return Some("pending indexes".into());
    }
    (!Arc::ptr_eq(env, &table.env)
        || !Arc::ptr_eq(&table.book, &ctl.book.snap)
        || table.synced != ctl.book.synced_all
        || table.retired != ctl.retired)
        .then(|| "environment, book, sync or retirement".into())
}

/// Only control writes this slot. Reload retains the slot so existing
/// workers follow the replacement node on their next batch.
pub(crate) struct Publisher(Arc<ArcSwap<KeyTable>>);

impl Publisher {
    pub fn new(env: &Arc<Env>, ctl: &Control) -> Publisher {
        Self(Arc::new(ArcSwap::from_pointee(KeyTable::snapshot(
            env, ctl,
        ))))
    }

    pub fn table(&self) -> Arc<ArcSwap<KeyTable>> {
        self.0.clone()
    }

    pub fn refresh(env: &Arc<Env>, ctl: &Control) {
        let Some(p) = &ctl.keys else { return };
        let old = p.0.load();
        if !old.current(env, ctl) {
            let next = KeyTable::snapshot(env, ctl);
            #[cfg(test)]
            check::published(env, ctl, &next);
            p.0.store(Arc::new(next));
        }
    }

    pub fn handover(self, env: &Arc<Env>, ctl: &Control) -> Publisher {
        self.0.store(Arc::new(KeyTable::snapshot(env, ctl)));
        self
    }
}

/// A test's check of every table published on its thread
/// ([`check::enable`]): the first that differs from one built whole.
#[cfg(test)]
pub(crate) mod check {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static FOUND: RefCell<Option<Option<String>>> = const { RefCell::new(None) };
    }

    /// Checks every table published from now on (`false`: none).
    pub(crate) fn enable(on: bool) {
        FOUND.with(|f| *f.borrow_mut() = on.then_some(None));
    }

    /// The first difference found since [`enable`], if any.
    pub(crate) fn found() -> Option<String> {
        FOUND.with(|f| f.borrow().clone().flatten())
    }

    pub(super) fn published(env: &Arc<Env>, ctl: &Control, t: &KeyTable) {
        FOUND.with(|f| {
            if let Some(found @ None) = f.borrow_mut().as_mut() {
                *found = differs_from_full(env, ctl, t);
            }
        });
    }
}
