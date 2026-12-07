//! Per-thread data-plane state: scratch buffers, the conntrack cache and a
//! generation-validated host lookup cache.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use super::hostmap::HostMap;
use super::relay::RelayCache;
use super::session::Session;
use super::{HEADROOM, MTU, Node, TAILROOM, Transmit};
use crate::firewall::ConntrackCache;
use crate::packet::MAX_REJECT_PACKET_SIZE;
use crate::packet::gso::Segmenter;
use crate::time::Now;

/// Entries kept per cache before it is emptied wholesale.
const MAX_CACHE_ENTRIES: usize = 4096;

/// A small multiplicative hasher for integer and address keys (the std
/// SipHash is needlessly slow for a per-packet lookup).
#[derive(Default, Clone, Copy)]
pub struct FxHasher(u64);

impl FxHasher {
    #[inline]
    fn add(&mut self, w: u64) {
        self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut b = [0u8; 8];
            b[..chunk.len()].copy_from_slice(chunk);
            self.add(u64::from_le_bytes(b));
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64)
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(i as u64)
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(i as u64)
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i)
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64)
    }
    #[inline]
    fn write_isize(&mut self, i: isize) {
        self.add(i as u64)
    }
}

type FxBuild = BuildHasherDefault<FxHasher>;

/// One generation-validated lookup table: entries are served without
/// touching the hostmap lock until the hostmap's generation moves.
pub(crate) struct GenCache<K> {
    generation: u64,
    map: HashMap<K, Arc<Session>, FxBuild>,
}

impl<K> Default for GenCache<K> {
    fn default() -> Self {
        GenCache {
            generation: 0,
            map: HashMap::default(),
        }
    }
}

impl<K: Hash + Eq + Copy> GenCache<K> {
    #[inline]
    fn sync(&mut self, hm: &HostMap) {
        let g = hm.generation();
        if g != self.generation {
            self.map.clear();
            self.generation = g;
        }
    }

    /// The cached entry for `k` if `valid` accepts it, else the result of
    /// `lookup` (cached when found).
    #[inline]
    pub fn get_or(
        &mut self,
        hm: &HostMap,
        k: K,
        valid: impl FnOnce(&Session) -> bool,
        lookup: impl FnOnce() -> Option<Arc<Session>>,
    ) -> Option<&Arc<Session>> {
        self.sync(hm);
        if !self.map.get(&k).is_some_and(|h| valid(h)) {
            let Some(hi) = lookup() else {
                self.map.remove(&k);
                return None;
            };
            if self.map.len() >= MAX_CACHE_ENTRIES {
                self.map.clear();
            }
            self.map.insert(k, hi);
        }
        self.map.get(&k)
    }
}

#[derive(Default)]
pub(crate) struct HostCache {
    by_index: GenCache<u32>,
    by_vpn: GenCache<IpAddr>,
}

impl HostCache {
    #[inline]
    pub fn by_index(&mut self, hm: &HostMap, idx: u32) -> Option<&Arc<Session>> {
        self.by_index.get_or(hm, idx, |_| true, || hm.by_index(idx))
    }

    /// Returns a session belonging to `vpn`'s peer; callers read the outbound
    /// session from its [`Snapshot::sending`](super::path::Snapshot::sending).
    #[inline]
    pub fn by_vpn(&mut self, hm: &HostMap, vpn: IpAddr) -> Option<&Arc<Session>> {
        self.by_vpn
            .get_or(hm, vpn, |_| true, || hm.by_vpn_addr(vpn))
    }
}

pub(crate) struct Bufs {
    /// Room for any packet the core builds itself, with room for a relay hop.
    pub scratch: Vec<u8>,
    pub reject: Vec<u8>,
    pub conntrack: Option<ConntrackCache>,
}

pub(crate) struct WorkerState {
    pub cache: HostCache,
    pub relays: RelayCache,
    pub bufs: Bufs,
}

/// Per-thread handle on a [`Node`] with the buffers and caches of one
/// data-plane thread. Create one per thread with [`Node::new_worker`]; not `Sync`.
pub struct Worker {
    node: Arc<Node>,
    st: WorkerState,
    /// The indexes of the batch being handled ([`Worker::handle_udp_batch`]).
    indexes: crate::wire::IndexBatch,
}

impl Worker {
    pub(crate) fn new(node: Arc<Node>) -> Worker {
        let timeout = node.conntrack_cache_timeout();
        Worker {
            st: WorkerState {
                cache: HostCache::default(),
                relays: RelayCache::default(),
                bufs: Bufs {
                    scratch: vec![0u8; MTU + HEADROOM + TAILROOM],
                    reject: vec![0u8; MAX_REJECT_PACKET_SIZE],
                    conntrack: (!timeout.is_zero()).then(|| ConntrackCache::new(timeout)),
                },
            },
            node,
            indexes: Default::default(),
        }
    }

    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// One IP packet read from the TUN, in `buf[off..off + len]` with at
    /// least [`HEADROOM`] bytes before `off` and [`TAILROOM`] after
    /// `off + len`. Encrypts in place and sends through `out`.
    #[inline]
    pub fn handle_tun(
        &mut self,
        now: Now,
        buf: &mut [u8],
        off: usize,
        len: usize,
        out: &mut impl Transmit,
    ) {
        let node = &self.node;
        if node.is_retired() {
            return;
        }
        node.handle_tun(&mut self.st, now, buf, off, len, out);
    }

    /// A TSO/USO superpacket from the TUN (see [`crate::packet::gso`]). Routing
    /// and the outbound firewall run once on its headers; each segment is
    /// then encrypted straight into a buffer from [`Transmit::udp_buffer`].
    /// Segments go out back to back and equal-sized, so a GSO-capable sink
    /// can send them in one `sendmsg`.
    #[inline]
    pub fn handle_tun_segments(&mut self, now: Now, segs: &Segmenter<'_>, out: &mut impl Transmit) {
        let node = &self.node;
        if node.is_retired() {
            return;
        }
        node.handle_tun_segments(&mut self.st, now, segs, out);
    }

    #[inline]
    #[cfg(test)]
    pub fn handle_udp(
        &mut self,
        now: Now,
        from: SocketAddr,
        buf: &mut [u8],
        out: &mut impl Transmit,
    ) {
        let node = &self.node;
        if node.is_retired() {
            return;
        }
        node.handle_udp(&mut self.st, now, from, None, buf, out);
    }

    /// Processes a batch of UDP datagrams visited deterministically by `each`.
    /// A first pass unmasks every index with one multi-block AES call
    /// ([`crate::wire::IndexBatch`]), so the independent blocks pipeline.
    #[inline]
    pub fn handle_udp_batch(
        &mut self,
        now: Now,
        out: &mut impl Transmit,
        mut each: impl FnMut(&mut dyn FnMut(SocketAddr, &mut [u8])),
    ) {
        let node = &self.node;
        if node.is_retired() {
            return;
        }
        let batch = &mut self.indexes;
        batch.clear();
        each(&mut |_, buf| batch.push(buf));
        let mut indexes = batch.unmask(&node.index_key);
        let st = &mut self.st;
        each(&mut |from, buf| node.handle_udp(st, now, from, indexes.next(), buf, out));
    }
}
