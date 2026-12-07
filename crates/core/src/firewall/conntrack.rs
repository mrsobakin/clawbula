//! Sharded connection tracking table and the per-thread conntrack cache.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::sync::OnceLock;
use std::time::Duration;

use parking_lot::Mutex;

use super::prefix::addr_bits;
use crate::packet::ParsedPacket;
use crate::time::Instant;

/// Must be a power of two.
pub(crate) const SHARDS: usize = 64;

/// Max live entries per shard (max load of 4096 buckets; 229,376 flows total,
/// ~42 MiB worst case).
pub(crate) const SHARD_CAP: usize = 3584;

/// Conntrack key: the peer id and a packet's addresses, ports, protocol and
/// fragment flag packed into integers, hashed once for the shard pick, the
/// shard map and the per-thread cache. The peer is part of the key so a flow
/// admitted for one peer never passes for another that shares its addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowKey {
    hash: u64,
    peer: u64,
    local: u128,
    remote: u128,
    /// local port | remote port << 16 | proto << 32 | fragment << 40 |
    /// local is v6 << 41 | remote is v6 << 42
    meta: u64,
}

impl Hash for FlowKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct KeyHasher(u64);

impl Hasher for KeyHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
    fn write(&mut self, bytes: &[u8]) {
        // Only FlowKey is hashed here, but stay correct for any input.
        for &b in bytes {
            self.0 = (self.0.rotate_left(8) ^ b as u64).wrapping_mul(0x100_0000_01b3);
        }
    }
}

pub(crate) type KeyBuild = BuildHasherDefault<KeyHasher>;

/// Process-wide random seed, so peers cannot aim 5-tuples at one bucket.
fn seed() -> &'static [u64; 4] {
    static SEED: OnceLock<[u64; 4]> = OnceLock::new();
    SEED.get_or_init(rand::random)
}

#[inline(always)]
fn mum(a: u64, b: u64) -> u64 {
    let r = (a as u128).wrapping_mul(b as u128);
    (r as u64) ^ ((r >> 64) as u64)
}

impl FlowKey {
    #[inline]
    pub fn new(p: &ParsedPacket, peer: u64) -> FlowKey {
        let (local, l6) = addr_bits(p.local_addr);
        let (remote, r6) = addr_bits(p.remote_addr);
        let meta = p.local_port as u64
            | (p.remote_port as u64) << 16
            | (p.protocol as u64) << 32
            | (p.fragment as u64) << 40
            | (l6 as u64) << 41
            | (r6 as u64) << 42;
        let s = seed();
        let h = mum(
            local as u64 ^ s[0],
            (local >> 64) as u64 ^ 0xa076_1d64_78bd_642f,
        ) ^ mum(
            remote as u64 ^ s[1],
            (remote >> 64) as u64 ^ 0xe703_7ed1_a0b4_28db,
        ) ^ meta.wrapping_mul(0x8ebc_6af0_9c88_c6e3)
            ^ mum(peer ^ s[2].rotate_left(32), 0x5899_65cc_7537_4cc3);
        let hash = mum(h ^ s[2], s[3] | 1);
        FlowKey {
            hash,
            peer,
            local,
            remote,
            meta,
        }
    }

    #[inline]
    fn shard(&self) -> usize {
        // hashbrown uses the low bits for buckets and the top 7 as tags.
        (self.hash >> 32) as usize & (SHARDS - 1)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Conn {
    pub expires: Instant,
}

pub(crate) struct Shard {
    pub map: HashMap<FlowKey, Conn, KeyBuild>,
    /// Lower bound on the earliest expiry in `map` (refreshes and removals do
    /// not advance it).
    oldest: Instant,
}

impl Shard {
    fn purge(&mut self, now: Instant) -> usize {
        if now < self.oldest {
            return 0;
        }
        let before = self.map.len();
        let mut oldest = Instant::from_nanos(u64::MAX);
        self.map.retain(|_, c| {
            let keep = c.expires > now;
            if keep {
                oldest = oldest.min(c.expires);
            }
            keep
        });
        self.oldest = oldest;
        before - self.map.len()
    }
}

/// One cache line per shard lock so shards don't false-share.
#[repr(align(64))]
struct PaddedShard(Mutex<Shard>);

pub(crate) struct Conntrack {
    shards: Box<[PaddedShard]>,
}

impl Conntrack {
    pub fn new() -> Conntrack {
        Conntrack {
            shards: (0..SHARDS)
                .map(|_| {
                    PaddedShard(Mutex::new(Shard {
                        map: HashMap::default(),
                        oldest: Instant::from_nanos(u64::MAX),
                    }))
                })
                .collect(),
        }
    }

    #[inline]
    pub fn shard(&self, key: &FlowKey) -> &Mutex<Shard> {
        &self.shards[key.shard()].0
    }

    /// Tracks `key`, purging expired entries if the shard is full. Returns
    /// `false` if [`SHARD_CAP`] live entries remain.
    pub fn insert(&self, now: Instant, key: FlowKey, conn: Conn) -> bool {
        let mut s = self.shard(&key).lock();
        if s.map.len() >= SHARD_CAP && !s.map.contains_key(&key) {
            s.purge(now);
            if s.map.len() >= SHARD_CAP {
                return false;
            }
        }
        s.oldest = s.oldest.min(conn.expires);
        s.map.insert(key, conn);
        true
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.0.lock().map.len()).sum()
    }

    #[cfg(test)]
    pub fn clear(&self) {
        for s in self.shards.iter() {
            s.0.lock().map.clear();
        }
    }

    /// Removes every entry of peer `peer` (a [`super::peer_id`]), locking one
    /// shard at a time. Returns how many were removed.
    pub fn remove_peer(&self, peer: u64) -> usize {
        let mut removed = 0;
        for s in self.shards.iter() {
            let mut s = s.0.lock();
            let before = s.map.len();
            s.map.retain(|k, _| k.peer != peer);
            removed += before - s.map.len();
        }
        removed
    }

    /// Removes entries expired at `now`, locking one shard at a time.
    pub fn purge_expired(&self, now: Instant) -> usize {
        let mut removed = 0;
        for s in self.shards.iter() {
            let mut s = s.0.lock();
            removed += s.purge(now);
            // Give memory back after a burst of short lived flows.
            let (len, cap) = (s.map.len(), s.map.capacity());
            if cap > 64 && len < cap / 8 {
                s.map.shrink_to(len * 2);
            }
        }
        removed
    }
}

/// Per-thread record of recently confirmed flows, letting `check` skip the
/// shard lock. It empties every `timeout`, which bounds how long a flow
/// passes after its entry expired or was reset. Build it with
/// [`super::conntrack_cache_timeout`]; with a zero timeout pass `None` instead.
#[derive(Debug)]
pub struct ConntrackCache {
    set: HashSet<FlowKey, KeyBuild>,
    timeout: Duration,
    next_reset: Option<Instant>,
}

impl ConntrackCache {
    pub fn new(timeout: Duration) -> ConntrackCache {
        ConntrackCache {
            set: HashSet::default(),
            timeout,
            next_reset: None,
        }
    }

    #[inline]
    pub(crate) fn tick(&mut self, now: Instant) {
        match self.next_reset {
            Some(t) if now < t => {}
            Some(_) => {
                if !self.set.is_empty() {
                    tracing::trace!(len = self.set.len(), "resetting conntrack cache");
                    self.set.clear();
                }
                self.next_reset = Some(now + self.timeout);
            }
            None => self.next_reset = Some(now + self.timeout),
        }
    }

    #[inline]
    pub(crate) fn contains(&self, key: &FlowKey) -> bool {
        self.set.contains(key)
    }

    #[inline]
    pub(crate) fn insert(&mut self, key: FlowKey) {
        self.set.insert(key);
    }

    pub fn clear(&mut self) {
        self.set.clear();
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}
