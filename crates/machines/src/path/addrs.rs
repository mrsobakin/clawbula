//! Sorted, deduplicated address set ([`Addrs`]) and address classification.

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use ipnet::IpNet;

use super::Class;
use super::discovery::addr_order;

/// Deduplicated address list kept sorted by [`addr_order`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Addrs(Vec<SocketAddr>);

impl Addrs {
    pub fn of(addrs: impl IntoIterator<Item = SocketAddr>) -> Addrs {
        let mut s = Addrs::default();
        for a in addrs {
            s.insert(a);
        }
        s
    }

    /// Wraps a list that is already sorted and deduplicated.
    pub(super) fn sorted(l: Vec<SocketAddr>) -> Addrs {
        Addrs(l)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn list(&self) -> &[SocketAddr] {
        &self.0
    }

    pub fn contains(&self, a: SocketAddr) -> bool {
        self.0.contains(&a)
    }

    pub fn insert(&mut self, a: SocketAddr) {
        if let Err(i) = self.0.binary_search_by(|b| addr_order(b, &a)) {
            self.0.insert(i, a);
        }
    }

    pub fn union(&mut self, o: &Addrs) {
        for &a in &o.0 {
            self.insert(a);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.0.iter().copied()
    }

    /// Retains up to `n` addresses with the highest `key` (breaking ties by
    /// set order) while preserving the set's order.
    pub fn best<K: Ord>(mut self, n: usize, key: impl Fn(SocketAddr) -> K) -> Addrs {
        if self.0.len() > n {
            let mut ranked = self.0.clone();
            ranked.sort_by_key(|a| core::cmp::Reverse(key(*a)));
            ranked.truncate(n);
            self.0.retain(|a| ranked.contains(a));
        }
        self
    }
}

impl core::fmt::Display for Addrs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[")?;
        for (i, a) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            a.fmt(f)?;
        }
        f.write_str("]")
    }
}

/// Returns whether `ip` is usable as a path candidate (excludes loopback,
/// link-local, multicast, broadcast, and unspecified addresses).
pub fn usable_candidate(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            !(a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified())
        }
        IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unicast_link_local()
                || a.is_multicast()
                || a.is_unspecified())
        }
    }
}

/// Returns whether `ip` can be a packet's source at all, so a path to it can
/// work (excludes unspecified, multicast, and broadcast addresses). Unlike
/// [`usable_candidate`], which filters the addresses we probe on a peer's
/// word, it admits loopback and link-local ones: a handshake or a packet
/// really came from there (a lighthouse on the same host, say).
pub fn possible_source(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => !(a.is_multicast() || a.is_broadcast() || a.is_unspecified()),
        IpAddr::V6(a) => !(a.is_multicast() || a.is_unspecified()),
    }
}

/// Returns whether `addr` is canonical IPv6 (IPv4-mapped addresses return false).
pub fn is_v6(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv6()
}

/// Classifies a direct peer address: `OnLink` if contained in `local_nets`,
/// `Private` if non-global (RFC 1918, CGNAT `100.64.0.0/10`, IPv6 ULA),
/// otherwise `Public`.
pub fn class_of(addr: SocketAddr, local_nets: &[IpNet]) -> Class {
    let ip = addr.ip().to_canonical();
    if local_nets.iter().any(|n| n.contains(&ip)) {
        Class::OnLink
    } else if !is_global(ip) {
        Class::Private
    } else {
        Class::Public
    }
}

/// Returns whether `ip` is globally routable (excludes RFC 1918, `100.64/10`, and ULA).
pub(crate) fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(a) => (a.segments()[0] & 0xfe00) != 0xfc00,
    }
}
