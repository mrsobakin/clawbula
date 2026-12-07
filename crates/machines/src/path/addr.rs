//! Plain-integer socket address representation ([`Addr`]) so verified code can
//! compare and order addresses without trusting `SocketAddr`.
//!
//! Verus verifies that [`order`] follows an injective integer `rank` (a strict
//! total order consistent with `==`). Plain-Rust conversions to and from
//! `SocketAddr` are tested below for round-tripping and agreement with
//! [`addr_order`](super::discovery::addr_order).

use core::cmp::Ordering;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use vstd::prelude::*;

use super::Remote;

verus! {

/// A path address ordered as `addr_order` orders it: IPv6 (`tier` 0), then
/// public IPv4 (1), then private IPv4 (2); then IP, port, IPv6 flow
/// information, and scope. A relay path is tier [`RELAY_TIER`], named by the
/// relay's IP (IPv4 as IPv4-mapped IPv6) with port, flow, and scope zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Structural)]
pub struct Addr {
    pub tier: u8,
    pub ip: u128,
    pub port: u16,
    pub flow: u32,
    pub scope: u32,
}

/// The tier of relay paths (after every direct tier).
pub const RELAY_TIER: u8 = 3;

impl Addr {
    pub open spec fn relayed(self) -> bool {
        self.tier == RELAY_TIER
    }

    /// Whether this names a relay path.
    pub fn is_relay(self) -> (r: bool)
        ensures
            r == self.relayed(),
    {
        self.tier == RELAY_TIER
    }
}

pub open spec fn p16() -> int {
    0x1_0000
}

pub open spec fn p32() -> int {
    0x1_0000_0000
}

pub open spec fn p128() -> int {
    u128::MAX as int + 1
}

/// An address's position in the order (opaque so table proofs see only an
/// integer).
#[verifier::opaque]
pub open spec fn rank(a: Addr) -> int {
    (((a.tier as int * p128() + a.ip as int) * p16() + a.port as int) * p32() + a.flow as int)
        * p32() + a.scope as int
}

pub proof fn rank_injective(a: Addr, b: Addr)
    ensures
        rank(a) == rank(b) ==> a == b,
{
    reveal(rank);
    if a.tier != b.tier {
    } else if a.ip != b.ip {
    } else if a.port != b.port {
    } else if a.flow != b.flow {
    } else if a.scope != b.scope {
    }
}

/// Compares field by field: exactly the order of `rank`.
pub fn order(a: &Addr, b: &Addr) -> (r: Ordering)
    ensures
        (r == Ordering::Less) == (rank(*a) < rank(*b)),
        (r == Ordering::Equal) == (rank(*a) == rank(*b)),
        (r == Ordering::Greater) == (rank(*a) > rank(*b)),
{
    proof {
        reveal(rank);
    }
    if a.tier != b.tier {
        if a.tier < b.tier {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    } else if a.ip != b.ip {
        if a.ip < b.ip {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    } else if a.port != b.port {
        if a.port < b.port {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    } else if a.flow != b.flow {
        if a.flow < b.flow {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    } else if a.scope != b.scope {
        if a.scope < b.scope {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    } else {
        Ordering::Equal
    }
}

pub fn same(a: &Addr, b: &Addr) -> (r: bool)
    ensures
        r == (*a == *b),
{
    proof {
        rank_injective(*a, *b);
    }
    matches!(order(a, b), Ordering::Equal)
}

} // verus!

impl Addr {
    pub fn of(a: SocketAddr) -> Addr {
        match a {
            SocketAddr::V6(s) => Addr {
                tier: 0,
                ip: u128::from(*s.ip()),
                port: s.port(),
                flow: s.flowinfo(),
                scope: s.scope_id(),
            },
            SocketAddr::V4(s) => Addr {
                tier: if s.ip().is_private() { 2 } else { 1 },
                ip: u128::from(u32::from(*s.ip())),
                port: s.port(),
                flow: 0,
                scope: 0,
            },
        }
    }

    /// The path through relay `ip`.
    pub fn relay(ip: IpAddr) -> Addr {
        let ip = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        Addr {
            tier: RELAY_TIER,
            ip: u128::from(ip),
            port: 0,
            flow: 0,
            scope: 0,
        }
    }

    /// The relay's IP of a relay path.
    pub fn relay_ip(self) -> IpAddr {
        Ipv6Addr::from(self.ip).to_canonical()
    }

    /// The [`Remote`] this address names.
    pub fn remote(self) -> Remote {
        if self.tier == RELAY_TIER {
            Remote::Relay(self.relay_ip())
        } else {
            Remote::Direct(self.socket())
        }
    }

    /// The path a [`Remote`] names, if any.
    pub fn of_remote(r: Remote) -> Option<Addr> {
        match r {
            Remote::None => None,
            Remote::Relay(ip) => Some(Addr::relay(ip)),
            Remote::Direct(a) => Some(Addr::of(a)),
        }
    }

    /// The socket address (for a relay path: the relay's IP, port 0).
    pub fn socket(self) -> SocketAddr {
        if self.tier == RELAY_TIER {
            SocketAddr::new(self.relay_ip(), 0)
        } else if self.tier == 0 {
            let ip = Ipv6Addr::from(self.ip);
            SocketAddr::V6(SocketAddrV6::new(ip, self.port, self.flow, self.scope))
        } else {
            let ip = Ipv4Addr::from(self.ip as u32);
            SocketAddr::V4(SocketAddrV4::new(ip, self.port))
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::super::discovery::addr_order;
    use super::*;

    /// Addresses on every tier, with colliding IPs, ports, flow information,
    /// and scopes, so every field decides some comparison.
    fn samples() -> Vec<SocketAddr> {
        let mut out = Vec::new();
        let v4 = [
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            [192, 168, 1, 7],
            [172, 16, 0, 1],
            [8, 8, 8, 8],
            [100, 64, 0, 1],
            [203, 0, 113, 5],
            [0, 0, 0, 0],
            [255, 255, 255, 255],
        ];
        for ip in v4 {
            for port in [0, 1, 4242, u16::MAX] {
                out.push(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port)));
            }
        }
        let v6: [u128; 5] = [0, 1, 0xfd00 << 112, 0x2001_0db8 << 96, u128::MAX];
        for ip in v6 {
            for port in [0, 4242, u16::MAX] {
                for (flow, scope) in [(0, 0), (1, 0), (0, 1), (u32::MAX, 7)] {
                    let ip = Ipv6Addr::from(ip);
                    out.push(SocketAddr::V6(SocketAddrV6::new(ip, port, flow, scope)));
                }
            }
        }
        // IPv4-mapped IPv6 stays IPv6.
        let mapped = Ipv4Addr::new(192, 168, 1, 7).to_ipv6_mapped();
        out.push(SocketAddr::V6(SocketAddrV6::new(mapped, 4242, 0, 0)));
        out
    }

    /// The verified IPv6 test is `addrs::is_v6` (IPv4-mapped counts as IPv4).
    #[test]
    fn is_v6_agrees() {
        let mut both = [0usize; 2];
        for a in samples() {
            let v6 = super::super::is_v6(a);
            assert_eq!(super::super::kernel::is_v6(Addr::of(a)), v6, "{a}");
            both[usize::from(v6)] += 1;
        }
        assert!(both.iter().all(|&n| n > 0), "{both:?}");
    }

    #[test]
    fn round_trips() {
        for a in samples() {
            assert_eq!(Addr::of(a).socket(), a, "{a}");
            assert_eq!(Addr::of(a).remote(), Remote::Direct(a), "{a}");
            assert!(!Addr::of(a).is_relay(), "{a}");
        }
    }

    /// Relay paths round trip through [`Remote`], sort after every direct
    /// address, and stay distinct per relay IP and family.
    #[test]
    fn relay_paths() {
        let ips: [IpAddr; 3] = [
            Ipv4Addr::new(192, 0, 2, 1).into(),
            Ipv4Addr::new(10, 0, 0, 1).into(),
            "2001:db8::1".parse().unwrap(),
        ];
        for ip in ips {
            let r = Addr::relay(ip);
            assert!(r.is_relay());
            assert_eq!(r.remote(), Remote::Relay(ip));
            assert_eq!(Addr::of_remote(Remote::Relay(ip)), Some(r));
            for a in samples() {
                assert_eq!(order(&Addr::of(a), &r), Ordering::Less, "{a} {ip}");
            }
            for other in ips {
                assert_eq!(Addr::relay(other) == r, other == ip);
            }
        }
        assert_eq!(Addr::of_remote(Remote::None), None);
    }

    /// An IPv4-mapped IPv6 address keeps its family, flow information, and
    /// scope through `Addr`, and stays distinct from the IPv4 address.
    #[test]
    fn ipv4_mapped_round_trips_as_ipv6() {
        let v4 = Ipv4Addr::new(192, 168, 1, 7);
        for (flow, scope) in [(0, 0), (5, 3), (u32::MAX, u32::MAX)] {
            let mapped = SocketAddr::V6(SocketAddrV6::new(v4.to_ipv6_mapped(), 4242, flow, scope));
            let a = Addr::of(mapped);
            assert_eq!(a.socket(), mapped, "{mapped}");
            assert_ne!(a, Addr::of(SocketAddr::V4(SocketAddrV4::new(v4, 4242))));
        }
    }

    /// The verified order is `addr_order`, and keys are injective.
    #[test]
    fn orders_as_addr_order() {
        let all = samples();
        let mut decided = [0usize; 3];
        for a in &all {
            for b in &all {
                let want = addr_order(a, b);
                assert_eq!(order(&Addr::of(*a), &Addr::of(*b)), want, "{a} {b}");
                assert_eq!(Addr::of(*a) == Addr::of(*b), a == b, "{a} {b}");
                decided[(want as i8 + 1) as usize] += 1;
            }
        }
        assert!(decided.iter().all(|&n| n > 0), "{decided:?}");
    }
}
