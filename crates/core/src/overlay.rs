//! The overlay address range: the union of all trusted CAs' `networks` and
//! `derivedV6` prefixes. Overlay addresses belong exclusively to
//! certificates that claim them, so this range is subtracted from every
//! unsafe route and unsafe network (e.g., an unsafe `0.0.0.0/0` means
//! everything outside the overlay). A derived IPv6 alias is the same host as
//! its IPv4 address ([`Aliases`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::cert::{DERIVED_V6_LEN, underive_v6};
use crate::firewall::prefix::Prefix;

/// How an unsafe route or unsafe network relates to the overlay range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// Outside the overlay range.
    Disjoint,
    /// Equal to or inside an overlay network: nothing is left once the overlay
    /// is subtracted. Ignored with a warning, or refused when signing.
    Inside,
    /// Strictly contains an overlay network and is not `0.0.0.0/0` or
    /// `::/0`: probably a mistake (`10.0.0.0/8` around `10.42.0.0/16`).
    Contains,
    /// `0.0.0.0/0` or `::/0`: everything except the overlay.
    Everything,
}

/// The pool's `derivedV6` prefixes, each with its CAs' IPv4 networks. The
/// pool admits no two CAs with overlapping IPv4 networks and different
/// prefixes, so an IPv4 address has at most one alias.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Aliases(Vec<([u8; DERIVED_V6_LEN], Vec<Ipv4Net>)>);

impl Aliases {
    pub const EMPTY: Aliases = Aliases(Vec::new());

    pub(crate) fn new(v: Vec<([u8; DERIVED_V6_LEN], Vec<Ipv4Net>)>) -> Aliases {
        Aliases(v)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The IPv6 alias of the IPv4 host address `v4`, if a CA with
    /// `derivedV6` covers it.
    pub fn alias(&self, v4: Ipv4Addr) -> Option<Ipv6Addr> {
        let (p, _) = self
            .0
            .iter()
            .find(|(_, nets)| nets.iter().any(|n| n.contains(&v4)))?;
        let mut a = [0u8; 16];
        a[..DERIVED_V6_LEN].copy_from_slice(p);
        a[DERIVED_V6_LEN..].copy_from_slice(&v4.octets());
        Some(Ipv6Addr::from(a))
    }

    /// The alias network of the IPv4 host network `v4`, host bits kept:
    /// `(prefix | v4) / (96 + len)`.
    pub fn alias_net(&self, v4: &IpNet) -> Option<Ipv6Net> {
        let IpNet::V4(n) = v4 else { return None };
        let a = self.alias(n.addr())?;
        Some(Ipv6Net::new(a, 96 + n.prefix_len()).expect("at most 128"))
    }

    /// Maps an alias back to its IPv4 address; other addresses are returned
    /// unchanged.
    #[inline]
    pub fn canonical(&self, addr: IpAddr) -> IpAddr {
        if let IpAddr::V6(a) = addr {
            for (p, nets) in &self.0 {
                if let Some(v4) = underive_v6(p, a)
                    && nets.iter().any(|n| n.contains(&v4))
                {
                    return IpAddr::V4(v4);
                }
            }
        }
        addr
    }

    /// The alias of every IPv4 address in `addrs`.
    pub fn aliases_of<'a>(
        &'a self,
        addrs: impl IntoIterator<Item = &'a IpAddr> + 'a,
    ) -> impl Iterator<Item = IpAddr> + 'a {
        addrs.into_iter().filter_map(|a| match a {
            IpAddr::V4(v4) => self.alias(*v4).map(IpAddr::V6),
            IpAddr::V6(_) => None,
        })
    }
}

/// The overlay range, compiled for the per-packet checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overlay {
    /// Truncated, sorted, without networks inside another one.
    networks: Vec<IpNet>,
    prefixes: Vec<Prefix>,
    aliases: Aliases,
}

impl Overlay {
    /// No overlay range: nothing is subtracted.
    pub const EMPTY: Overlay = Overlay {
        networks: Vec::new(),
        prefixes: Vec::new(),
        aliases: Aliases::EMPTY,
    };

    /// The union of `networks` (host bits are dropped).
    pub fn new(networks: impl IntoIterator<Item = IpNet>) -> Overlay {
        let mut all: Vec<IpNet> = networks.into_iter().map(|n| n.trunc()).collect();
        all.sort();
        all.dedup();
        let networks: Vec<IpNet> = all
            .iter()
            .filter(|n| !all.iter().any(|o| o != *n && o.contains(*n)))
            .copied()
            .collect();
        let prefixes = networks.iter().map(Prefix::new).collect();
        Overlay {
            networks,
            prefixes,
            aliases: Aliases::EMPTY,
        }
    }

    pub fn with_aliases(self, aliases: Aliases) -> Overlay {
        Overlay { aliases, ..self }
    }

    pub fn networks(&self) -> &[IpNet] {
        &self.networks
    }

    pub fn aliases(&self) -> &Aliases {
        &self.aliases
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    #[inline]
    pub fn contains(&self, addr: IpAddr) -> bool {
        self.prefixes.iter().any(|p| p.contains(addr))
    }

    pub fn relation(&self, net: &IpNet) -> Relation {
        if self.networks.iter().any(|o| o.contains(net)) {
            Relation::Inside
        } else if net.prefix_len() == 0 {
            Relation::Everything
        } else if self.networks.iter().any(|o| net.contains(o)) {
            Relation::Contains
        } else {
            Relation::Disjoint
        }
    }

    /// Returns overlay networks strictly contained in any prefix of `nets`,
    /// where a longest-prefix match over `nets` must still reject overlay IPs.
    pub(crate) fn inside_any(&self, nets: &[IpNet]) -> impl Iterator<Item = &IpNet> {
        self.networks.iter().filter(move |o| {
            nets.iter()
                .any(|n| n.prefix_len() < o.prefix_len() && n.contains(*o))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn union_and_relations() {
        let o = Overlay::new([
            net("10.42.0.5/16"),
            net("10.42.7.0/24"),
            net("fd42::1/64"),
            net("10.42.0.0/16"),
        ]);
        assert_eq!(o.networks(), &[net("10.42.0.0/16"), net("fd42::/64")]);
        assert!(o.contains("10.42.9.9".parse().unwrap()));
        assert!(o.contains("fd42::77".parse().unwrap()));
        assert!(!o.contains("10.43.0.1".parse().unwrap()));
        assert!(!o.contains("::ffff:10.42.0.1".parse().unwrap()));

        assert_eq!(o.relation(&net("10.42.0.0/16")), Relation::Inside);
        assert_eq!(o.relation(&net("10.42.5.0/24")), Relation::Inside);
        assert_eq!(o.relation(&net("10.0.0.0/8")), Relation::Contains);
        assert_eq!(o.relation(&net("fd00::/8")), Relation::Contains);
        assert_eq!(o.relation(&net("0.0.0.0/0")), Relation::Everything);
        assert_eq!(o.relation(&net("::/0")), Relation::Everything);
        assert_eq!(o.relation(&net("192.168.0.0/16")), Relation::Disjoint);
        assert_eq!(o.relation(&net("10.43.0.0/16")), Relation::Disjoint);

        let inside: Vec<_> = o
            .inside_any(&[net("0.0.0.0/0"), net("192.168.0.0/16")])
            .collect();
        assert_eq!(inside, [&net("10.42.0.0/16")]);
        assert_eq!(o.inside_any(&[net("10.42.0.0/16")]).count(), 0);

        // A /0 overlay covers every route of its family.
        let all = Overlay::new([net("0.0.0.0/0")]);
        assert_eq!(all.relation(&net("0.0.0.0/0")), Relation::Inside);
        assert_eq!(all.relation(&net("::/0")), Relation::Everything);
    }
}
