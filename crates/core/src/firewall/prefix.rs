//! A prefix compiled to integer mask-and-compare form, for the per-packet
//! address checks (`IpNet::contains` recomputes the network every call).
//! The matching is [`clawbula_machines::prefix`], verified to contain exactly
//! the addresses sharing the network's top `len` bits; this only converts.

use std::net::IpAddr;

use ipnet::IpNet;

#[inline(always)]
pub(crate) fn addr_bits(a: IpAddr) -> (u128, bool) {
    match a {
        IpAddr::V4(v) => (u32::from(v) as u128, false),
        IpAddr::V6(v) => (u128::from(v), true),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Prefix(clawbula_machines::prefix::Prefix);

impl Prefix {
    pub fn new(n: &IpNet) -> Prefix {
        use clawbula_machines::prefix::Prefix as P;
        Prefix(match n {
            IpNet::V4(n) => P::new_v4(n.addr().into(), n.prefix_len()),
            IpNet::V6(n) => P::new_v6(n.addr().into(), n.prefix_len()),
        })
    }

    pub fn host(a: IpAddr) -> Prefix {
        use clawbula_machines::prefix::Prefix as P;
        Prefix(match a {
            IpAddr::V4(a) => P::host_v4(a.into()),
            IpAddr::V6(a) => P::host_v6(a.into()),
        })
    }

    #[inline(always)]
    pub fn contains(&self, a: IpAddr) -> bool {
        match a {
            IpAddr::V4(a) => self.0.contains_v4(a.into()),
            IpAddr::V6(a) => self.0.contains_v6(a.into()),
        }
    }

    pub fn len(&self) -> u8 {
        self.0.prefix_len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_contains_matches_ipnet() {
        let cases = [
            "0.0.0.0/0",
            "10.1.2.3/8",
            "10.1.2.3/32",
            "1.2.3.4/24",
            "::/0",
            "fd00::1/7",
            "fd00::1/128",
            "::ffff:1.2.3.4/120",
        ];
        let addrs = [
            "10.9.9.9",
            "11.0.0.1",
            "10.1.2.3",
            "1.2.3.200",
            "1.2.4.1",
            "fd12::1",
            "fe00::1",
            "fd00::1",
            "::ffff:1.2.3.9",
            "1.2.3.9",
        ];
        for c in cases {
            let n: IpNet = c.parse().unwrap();
            let p = Prefix::new(&n);
            for a in addrs {
                let a: IpAddr = a.parse().unwrap();
                assert_eq!(p.contains(a), n.contains(&a), "{c} {a}");
            }
        }
        assert_eq!(
            Prefix::host("1.2.3.4".parse().unwrap()),
            Prefix::new(&"1.2.3.4/32".parse().unwrap())
        );
    }
}
