//! `tun.routes` / `tun.unsafe_routes` parsing, the longest-prefix route
//! table for unsafe routes and ECMP gateway selection.

use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::config::{TunRouteConfig, UnsafeRouteConfig};
use crate::overlay::{Overlay, Relation};
use crate::packet::ParsedPacket;

/// Sentinel for a gateway whose bucket has not been calculated.
const BUCKET_NOT_CALCULATED: i64 = -1;

/// One `via` entry of an unsafe route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gateway {
    addr: IpAddr,
    weight: u32,
    bucket_upper_bound: i64,
}

impl Gateway {
    pub fn new(addr: IpAddr, weight: u32) -> Gateway {
        Gateway {
            addr,
            weight,
            bucket_upper_bound: BUCKET_NOT_CALCULATED,
        }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    #[cfg(test)]
    pub fn bucket_upper_bound(&self) -> i64 {
        self.bucket_upper_bound
    }
}

impl fmt::Display for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{addr: {}, weight: {}}}", self.addr, self.weight)
    }
}

/// One entry of `tun.routes` or `tun.unsafe_routes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub cidr: IpNet,
    /// 0 means "use `tun.mtu`".
    pub mtu: u32,
    /// Unsafe routes only; 0 leaves the kernel default.
    pub metric: u32,
    /// Gateways inside the overlay; empty for `tun.routes`.
    pub via: Vec<Gateway>,
    pub install: bool,
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.cidr)?;
        if self.metric != 0 {
            write!(f, " metric: {}", self.metric)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RouteError(pub String);

fn err<T>(s: String) -> Result<T, RouteError> {
    Err(RouteError(s))
}

pub const MIN_MTU: u32 = 500;
/// Maximum route MTU: the kernel caps route MTUs at 65535 - 15 (device MTU at 65535).
pub const MAX_MTU: u32 = 65520;

pub fn check_mtu(mtu: u32) -> Result<(), RouteError> {
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return err(format!(
            "tun.mtu: must be {MIN_MTU} to {MAX_MTU}, got {mtu}"
        ));
    }
    Ok(())
}

fn nets_string(networks: &[IpNet]) -> String {
    let parts: Vec<String> = networks.iter().map(|n| n.to_string()).collect();
    parts.join(", ")
}

/// Builds `tun.routes`. Every route must lie inside one of our vpn
/// networks and carry an MTU of at least 500.
pub fn parse_routes(cfg: &[TunRouteConfig], networks: &[IpNet]) -> Result<Vec<Route>, RouteError> {
    let mut routes = Vec::with_capacity(cfg.len());
    for (i, r) in cfg.iter().enumerate() {
        if !(MIN_MTU..=MAX_MTU).contains(&r.mtu) {
            return err(format!(
                "tun.routes[{i}].mtu: must be {MIN_MTU} to {MAX_MTU}, got {}",
                r.mtu
            ));
        }
        let cidr = r.route;
        let found = networks
            .iter()
            .any(|net| net.contains(&cidr.addr()) && cidr.prefix_len() >= net.prefix_len());
        if !found {
            return err(format!(
                "tun.routes[{i}].route: {cidr} is not inside the vpn networks ({})",
                nets_string(networks)
            ));
        }
        routes.push(Route {
            cidr,
            mtu: r.mtu,
            metric: 0,
            via: Vec::new(),
            install: true,
        });
    }
    Ok(routes)
}

/// Builds `tun.unsafe_routes`. The overlay range is subtracted from every
/// route: one equal to or inside it is an error, one that strictly
/// contains it (other than `0.0.0.0/0` and `::/0`) warns.
pub fn parse_unsafe_routes(
    cfg: &[UnsafeRouteConfig],
    overlay: &Overlay,
) -> Result<Vec<Route>, RouteError> {
    let mut routes = Vec::with_capacity(cfg.len());
    for (i, r) in cfg.iter().enumerate() {
        if r.mtu != 0 && !(MIN_MTU..=MAX_MTU).contains(&r.mtu) {
            return err(format!(
                "tun.unsafe_routes[{i}].mtu: must be 0 or {MIN_MTU} to {MAX_MTU}, got {}",
                r.mtu
            ));
        }
        if r.metric > i32::MAX as u32 {
            return err(format!(
                "tun.unsafe_routes[{i}].metric: must be at most {}, got {}",
                i32::MAX,
                r.metric
            ));
        }
        let mut via = Vec::with_capacity(r.via.0.len());
        for (g, gw) in r.via.0.iter().enumerate() {
            if gw.weight < 1 || gw.weight > i32::MAX as u32 {
                return err(format!(
                    "tun.unsafe_routes[{i}].via[{g}].weight: must be between 1 and {}, got {}",
                    i32::MAX,
                    gw.weight
                ));
            }
            via.push(Gateway::new(gw.gateway, gw.weight));
        }
        let cidr = r.route;
        match overlay.relation(&cidr) {
            Relation::Inside => {
                return err(format!(
                    "tun.unsafe_routes[{i}].route: {cidr} is inside the overlay range ({}), \
                     which only peers' own addresses may use",
                    nets_string(overlay.networks())
                ));
            }
            Relation::Contains => tracing::warn!(
                route = %cidr,
                overlay = %nets_string(overlay.networks()),
                "tun.unsafe_routes[{i}] contains the overlay range, which is excluded from it"
            ),
            Relation::Disjoint | Relation::Everything => {}
        }
        routes.push(Route {
            cidr,
            mtu: r.mtu,
            metric: r.metric,
            via,
            install: r.install,
        });
    }
    let installed = |a: &str| {
        routes
            .iter()
            .any(|r| r.install && r.cidr == a.parse::<IpNet>().unwrap())
    };
    if installed("0.0.0.0/0") && !installed("::/0") {
        tracing::warn!(
            "tun.unsafe_routes has 0.0.0.0/0 without ::/0: internet IPv6 is not tunneled \
             (blocked where IPv6 policy routing is available)"
        );
    }
    Ok(routes)
}

fn divide_and_round(v: u64, d: u64) -> u64 {
    (v + d / 2) / d
}

/// Hash-threshold mapping, equivalent to the Linux kernel's. Afterwards every
/// gateway has a bucket upper bound in `0..=i32::MAX`.
pub fn calculate_buckets(gateways: &mut [Gateway]) {
    let total: u64 = gateways.iter().map(|g| g.weight as u64).sum();
    if total == 0 {
        return;
    }
    let mut loop_weight: u64 = 0;
    for g in gateways.iter_mut() {
        loop_weight += g.weight as u64;
        g.bucket_upper_bound = divide_and_round(loop_weight << 31, total) as i64 - 1;
    }
}

fn hash_packet(p: &ParsedPacket) -> i64 {
    let mut x: u32 = ((p.local_port as u32) << 16) | p.remote_port as u32;
    x ^= x >> 16;
    x = x.wrapping_mul(0x21f0aaad);
    x ^= x >> 15;
    x = x.wrapping_mul(0xd35a2d97);
    x ^= x >> 15;
    (x & 0x7FFF_FFFF) as i64
}

/// Picks the gateway for a flow. Returns `false` as the second value if the
/// buckets were not calculated, in which case the pick is pseudo random.
/// `gateways` must be non-empty.
pub fn balance_packet(p: &ParsedPacket, gateways: &[Gateway]) -> (IpAddr, bool) {
    let hash = hash_packet(p);
    for g in gateways {
        if hash <= g.bucket_upper_bound {
            return (g.addr, true);
        }
    }
    (gateways[hash as usize % gateways.len()].addr, false)
}

/// Longest prefix match table over the routes with gateways. Routes without
/// `via` are not routable inside the overlay. The overlay networks are
/// entries without gateways, so an overlay address never goes to an unsafe
/// route that contains it.
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    /// Sorted by descending prefix length.
    entries: Vec<(IpNet, Vec<Gateway>)>,
}

impl RouteTable {
    pub fn new(routes: &[Route], overlay: &Overlay) -> RouteTable {
        let mut entries: Vec<(IpNet, Vec<Gateway>)> = Vec::new();
        for r in routes {
            if r.via.is_empty() {
                continue;
            }
            let mut gws = r.via.clone();
            calculate_buckets(&mut gws);
            let key = r.cidr.trunc();
            // A later route for the same prefix replaces the earlier one.
            match entries.iter_mut().find(|(k, _)| *k == key) {
                Some(e) => e.1 = gws,
                None => entries.push((key, gws)),
            }
        }
        // Only needed where a route contains the overlay network.
        let with_via: Vec<IpNet> = entries.iter().map(|e| e.0).collect();
        for n in overlay.inside_any(&with_via) {
            entries.retain(|(k, _)| k != n);
            entries.push((*n, Vec::new()));
        }
        entries.sort_by_key(|(k, _)| std::cmp::Reverse(k.prefix_len()));
        RouteTable { entries }
    }

    /// Gateways for `addr`, longest prefix wins; empty if unroutable.
    #[inline]
    pub fn routes_for(&self, addr: IpAddr) -> &[Gateway] {
        for (net, gws) in &self.entries {
            if net.contains(&addr) {
                return gws;
            }
        }
        &[]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn tun(toml: &str) -> crate::config::TunConfig {
        Config::from_toml_str(toml)
            .unwrap_or_else(|e| panic!("{e}"))
            .tun
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn mtu_bounds() {
        assert!(check_mtu(500).is_ok() && check_mtu(65520).is_ok());
        assert_eq!(
            check_mtu(65521).unwrap_err().0,
            "tun.mtu: must be 500 to 65520, got 65521"
        );
        assert!(check_mtu(0).is_err());
        let n = vec![net("10.0.0.0/24")];
        let r = |mtu: u32| {
            parse_routes(
                &tun(&format!(
                    "[tun]\nroutes = [{{ mtu = {mtu}, route = \"10.0.0.0/24\" }}]\n"
                ))
                .routes,
                &n,
            )
        };
        assert!(r(65520).is_ok() && r(65521).is_err());
        let u = |mtu: u32| {
            parse_unsafe_routes(
                &tun(&format!(
                    "[tun]\nunsafe_routes = [{{ mtu = {mtu}, route = \"1.0.0.0/8\", via = \"10.0.0.1\" }}]\n"
                ))
                .unsafe_routes,
                &Overlay::EMPTY,
            )
        };
        assert!(u(0).is_ok() && u(65520).is_ok() && u(70000).is_err());
    }

    #[test]
    fn routes() {
        let n = vec![net("10.0.0.0/24")];
        let p =
            |t: &str, n: &[IpNet]| parse_routes(&tun(&format!("[tun]\nroutes = {t}\n")).routes, n);
        assert!(p("[]", &n).unwrap().is_empty());
        assert_eq!(
            p("[{ mtu = 499, route = \"10.0.0.0/24\" }]", &n)
                .unwrap_err()
                .0,
            "tun.routes[0].mtu: must be 500 to 65520, got 499"
        );
        assert_eq!(
            p("[{ mtu = 500, route = \"1.0.0.0/8\" }]", &n)
                .unwrap_err()
                .0,
            "tun.routes[0].route: 1.0.0.0/8 is not inside the vpn networks (10.0.0.0/24)"
        );
        assert_eq!(
            p("[{ mtu = 500, route = \"10.0.1.0/24\" }]", &n)
                .unwrap_err()
                .0,
            "tun.routes[0].route: 10.0.1.0/24 is not inside the vpn networks (10.0.0.0/24)"
        );
        assert_eq!(
            p(
                "[{ mtu = 500, route = \"192.0.0.0/24\" }]",
                &[net("10.0.0.0/24"), net("192.1.0.0/24")]
            )
            .unwrap_err()
            .0,
            "tun.routes[0].route: 192.0.0.0/24 is not inside the vpn networks (10.0.0.0/24, 192.1.0.0/24)"
        );
        assert!(Config::from_toml_str("[tun]\nroutes = [{ mtu = 500 }]\n").is_err());
        assert!(
            Config::from_toml_str("[tun]\nroutes = [{ mtu = 500, route = \"nope\" }]\n").is_err()
        );

        let routes = p(
            "[{ mtu = 9000, route = \"10.0.0.0/29\" }, { mtu = 8000, route = \"10.0.0.1/32\" }]",
            &n,
        )
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|r| r.install && r.via.is_empty()));
        assert_eq!(routes[0].mtu, 9000);
        assert_eq!(routes[0].cidr, net("10.0.0.0/29"));
        assert_eq!(routes[1].mtu, 8000);
        assert_eq!(routes[1].cidr, net("10.0.0.1/32"));
    }

    #[test]
    fn unsafe_routes() {
        let n = Overlay::new([net("10.0.0.0/24")]);
        let p = |t: &str| {
            parse_unsafe_routes(
                &tun(&format!("[tun]\nunsafe_routes = {t}\n")).unsafe_routes,
                &n,
            )
        };
        assert!(p("[]").unwrap().is_empty());
        assert_eq!(
            p("[{ via = \"127.0.0.1\", mtu = 499, route = \"1.0.0.0/8\" }]")
                .unwrap_err()
                .0,
            "tun.unsafe_routes[0].mtu: must be 0 or 500 to 65520, got 499"
        );
        assert_eq!(
            p("[{ via = \"10.0.0.1\", route = \"10.0.0.0/24\" }]")
                .unwrap_err()
                .0,
            "tun.unsafe_routes[0].route: 10.0.0.0/24 is inside the overlay range (10.0.0.0/24), \
             which only peers' own addresses may use"
        );
        assert!(p("[{ via = \"10.0.0.1\", route = \"10.0.0.128/25\" }]").is_err());
        let kept = p("[{ via = \"10.0.0.1\", route = \"10.0.0.0/8\" }, { via = \"10.0.0.1\", route = \"0.0.0.0/0\" }]").unwrap();
        assert_eq!(kept.len(), 2);
        assert_eq!(
            p("[{ via = [{ gateway = \"10.0.0.1\", weight = 0 }], route = \"1.0.0.0/8\" }]")
                .unwrap_err()
                .0,
            "tun.unsafe_routes[0].via[0].weight: must be between 1 and 2147483647, got 0"
        );
        assert_eq!(
            p("[{ via = \"127.0.0.1\", route = \"1.0.0.0/8\", metric = 2147483648 }]")
                .unwrap_err()
                .0,
            "tun.unsafe_routes[0].metric: must be at most 2147483647, got 2147483648"
        );
        assert!(Config::from_toml_str("[[tun.unsafe_routes]]\nroute = \"1.0.0.0/8\"\n").is_err());
        assert!(
            Config::from_toml_str("[[tun.unsafe_routes]]\nroute = \"1.0.0.0/8\"\nvia = 127\n")
                .is_err()
        );
        assert!(
            Config::from_toml_str(
                "[[tun.unsafe_routes]]\nroute = \"1.0.0.0/8\"\nvia = [{ weight = 1 }]\n"
            )
            .is_err()
        );

        let routes = p(r#"[
            { via = "127.0.0.1", mtu = 9000, route = "1.0.0.0/29", install = true },
            { via = "127.0.0.1", mtu = 8000, route = "1.0.0.1/32", install = false },
            { via = "127.0.0.1", route = "1.0.0.2/32", metric = 10 },
            { via = [{ gateway = "10.0.0.5" }, { gateway = "10.0.0.6", weight = 3 }], route = "1.0.1.0/24" },
        ]"#)
        .unwrap();
        assert_eq!(routes.len(), 4);
        assert_eq!(routes[0].mtu, 9000);
        assert!(routes[0].install);
        assert_eq!(routes[0].via, vec![Gateway::new(ip("127.0.0.1"), 1)]);
        assert_eq!(routes[1].mtu, 8000);
        assert!(!routes[1].install);
        assert_eq!(routes[2].mtu, 0);
        assert_eq!(routes[2].metric, 10);
        assert!(routes[2].install);
        assert_eq!(
            routes[3].via,
            vec![
                Gateway::new(ip("10.0.0.5"), 1),
                Gateway::new(ip("10.0.0.6"), 3)
            ]
        );
    }

    #[test]
    fn buckets() {
        let mut g = vec![
            Gateway::new(ip("1.0.0.1"), 10),
            Gateway::new(ip("1.0.0.2"), 5),
        ];
        calculate_buckets(&mut g);
        assert_eq!(g[0].bucket_upper_bound, 1431655764);
        assert_eq!(g[1].bucket_upper_bound, 2147483647);

        let mut g = vec![
            Gateway::new(ip("1.0.0.1"), 1),
            Gateway::new(ip("1.0.0.2"), 1),
            Gateway::new(ip("1.0.0.3"), 1),
        ];
        calculate_buckets(&mut g);
        assert_eq!(g[0].bucket_upper_bound, 715827882);
        assert_eq!(g[1].bucket_upper_bound, 1431655764);
        assert_eq!(g[2].bucket_upper_bound, 2147483647);
    }

    fn pkt(i: u16) -> ParsedPacket {
        ParsedPacket {
            local_addr: ip("192.168.1.1"),
            remote_addr: ip("10.0.0.1"),
            local_port: i,
            remote_port: 65535 - i,
            protocol: 6,
            ..Default::default()
        }
    }

    #[test]
    fn balanced_equally() {
        let mut g = vec![
            Gateway::new(ip("1.0.0.1"), 1),
            Gateway::new(ip("1.0.0.2"), 1),
            Gateway::new(ip("1.0.0.3"), 1),
        ];
        calculate_buckets(&mut g);
        let mut counts = [0i64; 3];
        for i in 0..65535u16 {
            let (a, ok) = balance_packet(&pkt(i), &g);
            assert!(ok);
            let idx = g.iter().position(|x| x.addr == a).unwrap();
            counts[idx] += 1;
        }
        for c in counts {
            assert!((c - 65535 / 3).abs() <= 100, "{counts:?}");
        }
    }

    #[test]
    fn balanced_by_priority() {
        let mut g = vec![
            Gateway::new(ip("1.0.0.1"), 10),
            Gateway::new(ip("1.0.0.2"), 5),
        ];
        calculate_buckets(&mut g);
        let mut counts = [0i64; 2];
        for i in 0..65535u16 {
            let (a, ok) = balance_packet(&pkt(i), &g);
            assert!(ok);
            counts[g.iter().position(|x| x.addr == a).unwrap()] += 1;
        }
        assert!(
            (counts[0] as f64 - 65535.0 * 2.0 / 3.0).abs() <= 100.0,
            "{counts:?}"
        );
        assert!(
            (counts[1] as f64 - 65535.0 / 3.0).abs() <= 100.0,
            "{counts:?}"
        );
    }

    #[test]
    fn balance_without_buckets_is_random() {
        let g = vec![
            Gateway::new(ip("1.0.0.1"), 10),
            Gateway::new(ip("1.0.0.2"), 5),
        ];
        let mut counts = [0i64; 2];
        for i in 0..65535u16 {
            let (a, ok) = balance_packet(&pkt(i), &g);
            assert!(!ok);
            counts[g.iter().position(|x| x.addr == a).unwrap()] += 1;
        }
        assert_eq!(counts[0] + counts[1], 65535);
        assert!(counts[0] > 0 && counts[1] > 0);
    }

    #[test]
    fn route_table_lpm() {
        let routes = vec![
            Route {
                cidr: net("1.0.0.0/8"),
                mtu: 0,
                metric: 0,
                via: vec![Gateway::new(ip("10.0.0.1"), 1)],
                install: true,
            },
            Route {
                cidr: net("1.2.0.0/16"),
                mtu: 0,
                metric: 0,
                via: vec![
                    Gateway::new(ip("10.0.0.2"), 1),
                    Gateway::new(ip("10.0.0.3"), 2),
                ],
                install: true,
            },
            Route {
                cidr: net("10.0.0.0/29"),
                mtu: 9000,
                metric: 0,
                via: vec![],
                install: true,
            },
        ];
        let t = RouteTable::new(&routes, &Overlay::EMPTY);
        assert_eq!(t.routes_for(ip("1.1.1.1")).len(), 1);
        assert_eq!(t.routes_for(ip("1.1.1.1"))[0].addr(), ip("10.0.0.1"));
        let multi = t.routes_for(ip("1.2.3.4"));
        assert_eq!(multi.len(), 2);
        assert_ne!(multi[0].bucket_upper_bound(), BUCKET_NOT_CALCULATED);
        assert!(t.routes_for(ip("10.0.0.1")).is_empty());
        assert!(t.routes_for(ip("2.0.0.1")).is_empty());
    }

    #[test]
    fn route_table_excludes_overlay() {
        let route = |cidr: &str| Route {
            cidr: net(cidr),
            mtu: 0,
            metric: 0,
            via: vec![Gateway::new(ip("10.42.0.1"), 1)],
            install: true,
        };
        let overlay = Overlay::new([net("10.42.0.0/16"), net("fd42::/64")]);
        let t = RouteTable::new(&[route("0.0.0.0/0"), route("::/0")], &overlay);
        assert_eq!(t.routes_for(ip("1.1.1.1"))[0].addr(), ip("10.42.0.1"));
        assert_eq!(t.routes_for(ip("2001:db8::1")).len(), 1);
        assert!(t.routes_for(ip("10.42.3.4")).is_empty());
        assert!(t.routes_for(ip("fd42::9")).is_empty());
        assert_eq!(t.routes_for(ip("10.43.0.1")).len(), 1);
        let t = RouteTable::new(&[route("192.168.0.0/16")], &overlay);
        assert_eq!(t.entries.len(), 1);
    }
}
