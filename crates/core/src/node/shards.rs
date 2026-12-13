//! Control owns the only mutable copy of each directory map. Publishing
//! shares its root. The first write after publication copies the array of
//! shard handles and only the affected shard. Readers keep their old view.

use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Arc;

use rustc_hash::FxHashMap;

/// Shards per map (not tuned).
pub(crate) const SHARDS: usize = 256;

/// Which shard a key belongs to, under a map's `key`.
pub(crate) trait ShardOf {
    fn shard_of(&self, key: u64) -> usize;
}

/// Local indexes are drawn at random: their low bits.
impl ShardOf for u32 {
    #[inline]
    fn shard_of(&self, _: u64) -> usize {
        (*self as usize) % SHARDS
    }
}

/// VPN addresses are not random: a keyed hash, so no address plan puts
/// every peer in one shard.
impl ShardOf for IpAddr {
    #[inline]
    fn shard_of(&self, key: u64) -> usize {
        let h = match self {
            IpAddr::V4(a) => u64::from(a.to_bits()),
            IpAddr::V6(a) => {
                let b = a.to_bits();
                (b as u64) ^ ((b >> 64) as u64).rotate_left(17)
            }
        };
        // A splitmix64 finalizer of the keyed address.
        let mut h = h ^ key;
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((h ^ (h >> 31)) as usize) % SHARDS
    }
}

type Shard<K, V> = Arc<FxHashMap<K, V>>;

#[derive(Clone)]
pub(super) struct Sharded<K, V> {
    key: u64,
    maps: Arc<[Shard<K, V>]>,
}

impl<K: Eq + Hash + ShardOf + Clone, V: Clone> Sharded<K, V> {
    pub(super) fn new(key: u64) -> Self {
        // All empty shards can share storage until their first write.
        let empty = Arc::new(FxHashMap::default());
        Self {
            key,
            maps: vec![empty; SHARDS].into(),
        }
    }

    pub(super) fn shares_root(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.maps, &other.maps)
    }

    #[inline]
    pub(super) fn get(&self, k: &K) -> Option<&V> {
        self.maps[k.shard_of(self.key)].get(k)
    }

    fn shard_mut(&mut self, k: &K) -> &mut FxHashMap<K, V> {
        let shard = &mut Arc::make_mut(&mut self.maps)[k.shard_of(self.key)];
        Arc::make_mut(shard)
    }

    pub(super) fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.shard_mut(k).get_mut(k)
    }

    pub(super) fn insert(&mut self, k: K, v: V) -> Option<V> {
        self.shard_mut(&k).insert(k, v)
    }

    pub(super) fn remove(&mut self, k: &K) -> Option<V> {
        self.shard_mut(k).remove(k)
    }

    pub(super) fn len(&self) -> usize {
        self.maps.iter().map(|m| m.len()).sum()
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.maps.iter().flat_map(|m| m.iter())
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &V> {
        self.maps.iter().flat_map(|m| m.values())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_readers_keep_their_values_and_share_unchanged_shards() {
        let mut m: Sharded<u32, u8> = Sharded::new(0);
        m.insert(5, 1);
        m.insert(6, 2);
        let old = m.clone();
        assert!(m.shares_root(&old));
        *m.get_mut(&5).unwrap() = 3;
        assert_eq!(old.get(&5), Some(&1));
        assert_eq!(m.get(&5), Some(&3));
        assert!(!m.shares_root(&old));
        assert!(Arc::ptr_eq(&m.maps[6], &old.maps[6]));
        assert_eq!(m.remove(&6), Some(2));
        assert_eq!(old.get(&6), Some(&2));
        m.insert(5, 4);
        assert_eq!(old.get(&5), Some(&1));
    }

    #[test]
    fn addresses_spread_under_a_key() {
        let shards = |key: u64| -> std::collections::HashSet<usize> {
            (0..1024u32)
                .map(|i| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)).shard_of(key))
                .collect()
        };
        assert!(shards(1).len() > SHARDS * 9 / 10);
        let a = IpAddr::from([10, 0, 0, 1]);
        assert!(
            (0..64u64)
                .map(|k| a.shard_of(k))
                .collect::<std::collections::HashSet<_>>()
                .len()
                > 1
        );
    }
}
