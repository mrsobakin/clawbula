//! Kernel route planning and reconciliation diffing.

use std::fmt;

use ipnet::IpNet;

use super::policy::family_of;
use crate::linux::netlink::{
    KernelRoute, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, RTN_UNICAST, RTN_UNREACHABLE, RTPROT_CLAWBULA,
    RouteEntry,
};

pub const DEFAULT_MTU: u32 = 1300;

/// Kernel-facing representation of a `tun.routes` or `tun.unsafe_routes` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub cidr: IpNet,
    /// Route MTU; 0 uses `tun.mtu`.
    pub mtu: u32,
    /// Route metric (unsafe routes only); 0 uses the kernel default.
    pub metric: u32,
    /// When false, the route is used only inside the overlay and not installed in the kernel.
    pub install: bool,
}

impl Route {
    pub fn new(cidr: IpNet, mtu: u32) -> Route {
        Route {
            cidr,
            mtu,
            metric: 0,
            install: true,
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoutePlan {
    pub default_mtu: u32,
    pub max_mtu: u32,
    pub routes: Vec<Route>,
}

impl RoutePlan {
    pub fn full_tunnel(&self) -> bool {
        self.routes
            .iter()
            .any(|r| r.install && r.cidr.prefix_len() == 0)
    }

    /// Resolves zero route MTUs to `default_mtu` and sets `max_mtu` to the
    /// maximum across `default_mtu` and all routes.
    pub fn new(default_mtu: u32, mut routes: Vec<Route>) -> RoutePlan {
        let mut max_mtu = default_mtu;
        for r in &mut routes {
            if r.mtu == 0 {
                r.mtu = default_mtu;
            }
            max_mtu = max_mtu.max(r.mtu);
        }
        RoutePlan {
            default_mtu,
            max_mtu,
            routes,
        }
    }

    /// Computes `advmss` (`mtu - 40`) when `mtu` differs from the device `max_mtu`,
    /// or 0 when they match.
    pub fn advmss(&self, mtu: u32) -> u32 {
        let mtu = if mtu == 0 { self.default_mtu } else { mtu };
        if mtu != self.max_mtu {
            mtu.saturating_sub(40)
        } else {
            0
        }
    }

    /// Connected route for a VPN network in `table`, using link scope so
    /// gateways inside the VPN resolve to our TUN device.
    pub fn network_route(&self, network: IpNet, oif: u32, table: u32) -> KernelRoute {
        KernelRoute {
            dst: network.trunc(),
            oif,
            mtu: self.default_mtu,
            advmss: self.advmss(0),
            scope: RT_SCOPE_LINK,
            prefsrc: Some(network.addr()),
            protocol: RTPROT_CLAWBULA,
            rtype: RTN_UNICAST,
            table,
            priority: 0,
        }
    }

    /// Kernel route for a `tun.routes` or `tun.unsafe_routes` entry.
    ///
    /// Uses `RT_SCOPE_UNIVERSE` (not `RT_SCOPE_LINK`) because IPv4 resolves
    /// nexthop gateways for device-less routes through the policy rules and
    /// only matches link-scope routes. A link-scope default route would capture
    /// unrelated VPN gateways at route-insertion time before throw routes exist.
    pub fn kernel_route(&self, r: &Route, oif: u32, table: u32) -> KernelRoute {
        KernelRoute {
            dst: r.cidr.trunc(),
            oif,
            mtu: r.mtu,
            advmss: self.advmss(r.mtu),
            scope: RT_SCOPE_UNIVERSE,
            prefsrc: None,
            protocol: RTPROT_CLAWBULA,
            rtype: 0,
            table,
            priority: r.metric,
        }
    }
}

/// Metric for the backup default route installed behind a full tunnel.
///
/// Lower priority than any configured metric (config caps metrics at `i32::MAX`),
/// keeping traffic inside the tunnel if the primary default route is deleted.
/// Removed automatically by the kernel when the TUN device closes.
pub(crate) const BACKUP_METRIC: u32 = u32::MAX - 1;
const _: () = assert!(BACKUP_METRIC > i32::MAX as u32);

/// Default kernel metric for IPv6 routes added without one (`IP6_RT_PRIO_USER`).
const IP6_DEFAULT_METRIC: u32 = 1024;

/// Kernel route identity key within a table: `(dst, metric)`. Replacing a route
/// with a different metric adds a second route; changing only MTU updates in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RouteKey {
    pub dst: IpNet,
    pub metric: u32,
}

impl RouteKey {
    fn new(dst: IpNet, metric: u32) -> RouteKey {
        let metric = match dst {
            IpNet::V6(_) if metric == 0 => IP6_DEFAULT_METRIC,
            _ => metric,
        };
        RouteKey {
            dst: dst.trunc(),
            metric,
        }
    }
}

/// Per-family routing table layout. Uses `table` unless IPv6 lacks
/// `IPV6_MULTIPLE_TABLES`, in which case IPv6 routes go into `RT_TABLE_MAIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    pub table: u32,
    pub v6_tables: bool,
}

impl Layout {
    pub fn has_table(&self, family: u8) -> bool {
        family == libc::AF_INET as u8 || self.v6_tables
    }

    pub fn table_for(&self, family: u8) -> u32 {
        if self.has_table(family) {
            self.table
        } else {
            crate::linux::netlink::RT_TABLE_MAIN
        }
    }
}

impl RoutePlan {
    /// Sorted unique installed default routes (`0.0.0.0/0`, `::/0`).
    pub fn full_tunnel_defaults(&self) -> Vec<IpNet> {
        let mut out: Vec<IpNet> = self
            .routes
            .iter()
            .filter(|r| r.install && r.cidr.prefix_len() == 0)
            .map(|r| r.cidr.trunc())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Builds the full desired kernel route set (VPN networks, installed routes,
    /// full-tunnel backup defaults, and the IPv6 closing route, see
    /// [`RoutePlan::closes_v6`]). Returns `(routes, skipped)` where
    /// `skipped` holds IPv6 unsafe routes omitted when IPv6 policy routing is
    /// unavailable (installing them in `main` would capture clawbula's own traffic).
    pub fn desired(
        &self,
        networks: &[IpNet],
        oif: u32,
        layout: Layout,
    ) -> (Vec<KernelRoute>, Vec<Route>) {
        let table = |n: &IpNet| layout.table_for(family_of(n));
        let usable = |n: &IpNet| {
            layout.has_table(family_of(n)) || networks.iter().any(|v| v.trunc().contains(n))
        };
        let mut out: Vec<KernelRoute> = networks
            .iter()
            .map(|n| self.network_route(*n, oif, table(n)))
            .collect();
        let mut skipped = Vec::new();
        for r in self.routes.iter().filter(|r| r.install) {
            if usable(&r.cidr) {
                out.push(self.kernel_route(r, oif, table(&r.cidr)));
            } else {
                skipped.push(r.clone());
            }
        }
        for d in self
            .full_tunnel_defaults()
            .into_iter()
            .filter(|d| usable(d))
        {
            if let Some(r) = self
                .routes
                .iter()
                .find(|r| r.install && r.cidr.trunc() == d)
            {
                out.push(KernelRoute {
                    priority: BACKUP_METRIC,
                    ..self.kernel_route(r, oif, table(&d))
                });
            }
        }
        if layout.v6_tables && self.closes_v6() {
            out.push(unreachable_v6(layout.table));
        }
        (dedup_routes(out), skipped)
    }

    /// An IPv4 full tunnel without an IPv6 default fails IPv6 closed
    /// (`unreachable ::/0` in our table) instead of leaking it past the
    /// tunnel. This holds even with IPv6 on the device (a derived alias):
    /// its own connected route is more specific, so overlay IPv6 still
    /// works while internet IPv6 gets `EHOSTUNREACH`. It also holds with
    /// IPv6 disabled on the device only, since an unreachable route is not
    /// tied to an interface. Throws keep more specific `main` routes (LANs,
    /// link-local).
    pub fn closes_v6(&self) -> bool {
        let defaults = self.full_tunnel_defaults();
        defaults.iter().any(|d| d.addr().is_ipv4()) && !defaults.iter().any(|d| d.addr().is_ipv6())
    }
}

/// The IPv6 closing route (see [`RoutePlan::closes_v6`]).
fn unreachable_v6(table: u32) -> KernelRoute {
    KernelRoute {
        dst: "::/0".parse().expect("valid"),
        oif: 0,
        mtu: 0,
        advmss: 0,
        scope: RT_SCOPE_UNIVERSE,
        prefsrc: None,
        protocol: RTPROT_CLAWBULA,
        rtype: RTN_UNREACHABLE,
        table,
        priority: 0,
    }
}

/// Deduplicates routes by `(table, dst, metric)`, keeping the later entry while
/// preserving `prefsrc` and the higher scope from an earlier VPN network route.
fn dedup_routes(routes: Vec<KernelRoute>) -> Vec<KernelRoute> {
    let mut out: Vec<KernelRoute> = Vec::with_capacity(routes.len());
    for r in routes {
        match out.iter_mut().find(|o| key_of(o) == key_of(&r)) {
            Some(o) => {
                let (prefsrc, scope) = (o.prefsrc, o.scope);
                *o = r;
                o.prefsrc = o.prefsrc.or(prefsrc);
                o.scope = o.scope.max(scope);
            }
            None => out.push(r),
        }
    }
    out
}

fn key_of(r: &KernelRoute) -> (u32, RouteKey) {
    (r.table, RouteKey::new(r.dst, r.priority))
}

fn entry_key(e: &RouteEntry) -> (u32, RouteKey) {
    (e.table, RouteKey::new(e.dst, e.priority))
}

/// Returns true if `e` is a clawbula-owned route in its family's table:
/// unicast via `oif`, or unreachable (IPv6 puts those on loopback).
fn is_ours(e: &RouteEntry, oif: u32, layout: Layout) -> bool {
    e.table == layout.table_for(family_of(&e.dst))
        && ((e.rtype == RTN_UNICAST && e.oif == oif) || e.rtype == RTN_UNREACHABLE)
        && e.protocol == RTPROT_CLAWBULA
}

/// Scope reported back by the kernel for `r` (IPv6 always reports `RT_SCOPE_UNIVERSE`).
fn shown_scope(r: &KernelRoute) -> u8 {
    match r.dst {
        IpNet::V4(_) => r.scope,
        IpNet::V6(_) => RT_SCOPE_UNIVERSE,
    }
}

/// Type the kernel reports for `r`.
fn shown_type(r: &KernelRoute) -> u8 {
    if r.rtype == 0 { RTN_UNICAST } else { r.rtype }
}

/// Returns desired routes missing from `dump` or differing in type, scope,
/// MTU, or advmss (a replace fixes those in place). Skipping unchanged routes
/// avoids unnecessary netlink notifications.
pub(crate) fn routes_to_add(
    want: &[KernelRoute],
    dump: &[RouteEntry],
    oif: u32,
    layout: Layout,
) -> Vec<KernelRoute> {
    want.iter()
        .filter(|w| {
            !dump.iter().any(|e| {
                is_ours(e, oif, layout)
                    && entry_key(e) == key_of(w)
                    && e.rtype == shown_type(w)
                    && e.scope == shown_scope(w)
                    && e.mtu == w.mtu
                    && e.advmss == w.advmss
            })
        })
        .cloned()
        .collect()
}

/// Returns clawbula-owned routes in `dump` whose `(table, dst, metric)` key is
/// no longer in `want`.
pub(crate) fn stale_routes(
    dump: &[RouteEntry],
    want: &[KernelRoute],
    oif: u32,
    layout: Layout,
) -> Vec<RouteEntry> {
    let keys: Vec<_> = want.iter().map(key_of).collect();
    dump.iter()
        .filter(|e| is_ours(e, oif, layout))
        .filter(|e| !keys.contains(&entry_key(e)))
        .copied()
        .collect()
}

/// Computes sorted throw routes for `family` from main-table routes in `dump`
/// (excluding `oif`). When `installed_too` is true, existing clawbula routes in
/// `dump` are also covered so neither old nor new routes shadow more specific
/// system routes during a reload.
pub(crate) fn wanted_throws(
    family: u8,
    dump: &[RouteEntry],
    want: &[KernelRoute],
    networks: &[IpNet],
    oif: u32,
    layout: Layout,
    installed_too: bool,
) -> Vec<IpNet> {
    if !layout.has_table(family) {
        return Vec::new();
    }
    let in_family = |n: &IpNet| family_of(n) == family;
    let main: Vec<IpNet> = dump
        .iter()
        .filter(|e| {
            in_family(&e.dst) && e.table == crate::linux::netlink::RT_TABLE_MAIN && e.oif != oif
        })
        .map(|e| e.dst.trunc())
        .collect();
    let mut ours: Vec<IpNet> = want
        .iter()
        .filter(|w| in_family(&w.dst) && w.table == layout.table)
        .map(|w| w.dst.trunc())
        .collect();
    if installed_too {
        ours.extend(
            dump.iter()
                .filter(|e| in_family(&e.dst) && is_ours(e, oif, layout))
                .map(|e| e.dst.trunc()),
        );
    }
    let nets: Vec<IpNet> = networks
        .iter()
        .filter(|n| in_family(n))
        .map(IpNet::trunc)
        .collect();
    let (keep, unsafe_routes): (Vec<IpNet>, Vec<IpNet>) = ours
        .into_iter()
        .partition(|c| nets.iter().any(|n| n.contains(c)));
    let keep: Vec<IpNet> = nets.into_iter().chain(keep).collect();
    super::policy::throws(&unsafe_routes, &keep, &main)
}

/// Returns a non-clawbula route in `dump` occupying `(table, dst, metric)`, if any.
pub(crate) fn foreign_at(
    dump: &[RouteEntry],
    table: u32,
    dst: IpNet,
    metric: u32,
) -> Option<&RouteEntry> {
    let key = (table, RouteKey::new(dst, metric));
    dump.iter()
        .find(|e| entry_key(e) == key && e.protocol != RTPROT_CLAWBULA)
}

pub(crate) fn dump_throws(family: u8, dump: &[RouteEntry], table: u32) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = dump
        .iter()
        .filter(|e| {
            family_of(&e.dst) == family
                && e.table == table
                && e.rtype == crate::linux::netlink::RTN_THROW
                && e.protocol == RTPROT_CLAWBULA
        })
        .map(|e| e.dst.trunc())
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(cidr: &str, mtu: u32) -> Route {
        Route::new(cidr.parse().unwrap(), mtu)
    }

    #[test]
    fn plan_resolves_mtus() {
        let p = RoutePlan::new(
            1300,
            vec![
                r("10.0.0.0/24", 0),
                r("10.0.1.0/24", 8800),
                r("10.0.2.0/24", 1400),
            ],
        );
        assert_eq!(p.default_mtu, 1300);
        assert_eq!(p.max_mtu, 8800);
        assert_eq!(p.routes[0].mtu, 1300);
        assert_eq!(p.routes[2].mtu, 1400);
        let p = RoutePlan::new(1300, vec![r("10.0.2.0/24", 1200)]);
        assert_eq!(p.max_mtu, 1300);
        let p = RoutePlan::new(1300, vec![]);
        assert_eq!(p.max_mtu, 1300);
    }

    #[test]
    fn advmss() {
        let mut p = RoutePlan::new(1000, vec![]);
        p.max_mtu = 1000;
        assert_eq!(p.advmss(0), 0);
        p.max_mtu = 8000;
        assert_eq!(p.advmss(0), 960);
        p.default_mtu = 8000;
        assert_eq!(p.advmss(0), 0);
        assert_eq!(p.advmss(1000), 960);
        assert_eq!(p.advmss(8000), 0);
    }

    #[test]
    fn network_and_kernel_routes() {
        let p = RoutePlan::new(1300, vec![r("10.0.1.0/24", 8800)]);
        let nr = p.network_route("10.0.0.5/16".parse().unwrap(), 4, 42420);
        assert_eq!(nr.dst, "10.0.0.0/16".parse::<IpNet>().unwrap());
        assert_eq!(nr.prefsrc, Some("10.0.0.5".parse().unwrap()));
        assert_eq!(
            (nr.mtu, nr.advmss, nr.priority, nr.table),
            (1300, 1260, 0, 42420)
        );
        let nr6 = p.network_route("fd00::5/64".parse().unwrap(), 4, 42420);
        assert_eq!(nr6.dst, "fd00::/64".parse::<IpNet>().unwrap());
        // Gateways resolve through the vpn networks, not the other routes.
        assert_eq!(nr.scope, RT_SCOPE_LINK);

        let kr = p.kernel_route(&p.routes[0], 4, 42420);
        assert_eq!(kr.table, 42420);
        assert_eq!(kr.scope, RT_SCOPE_UNIVERSE);
        assert_eq!((kr.mtu, kr.advmss, kr.priority), (8800, 0, 0));
        let unsafe_route = Route {
            cidr: "192.168.0.7/24".parse().unwrap(),
            mtu: 1300,
            metric: 100,
            install: true,
        };
        let kr = p.kernel_route(&unsafe_route, 4, 42420);
        assert_eq!(kr.dst, "192.168.0.0/24".parse::<IpNet>().unwrap());
        assert_eq!((kr.mtu, kr.advmss, kr.priority), (1300, 1260, 100));
    }

    fn entry(dst: &str, rtype: u8, oif: u32, priority: u32) -> RouteEntry {
        RouteEntry {
            dst: dst.parse().unwrap(),
            table: 42420,
            rtype,
            oif,
            priority,
            protocol: RTPROT_CLAWBULA,
            scope: 0,
            mtu: 0,
            advmss: 0,
        }
    }

    /// The dump entry the kernel shows for `k`.
    fn shown(k: &KernelRoute) -> RouteEntry {
        let priority = match (k.dst, k.priority) {
            (IpNet::V6(_), 0) => 1024,
            (_, p) => p,
        };
        // IPv6 puts unreachable routes on loopback.
        let oif = if k.rtype == RTN_UNREACHABLE { 1 } else { k.oif };
        RouteEntry {
            dst: k.dst,
            table: k.table,
            rtype: shown_type(k),
            oif,
            priority,
            protocol: RTPROT_CLAWBULA,
            scope: shown_scope(k),
            mtu: k.mtu,
            advmss: k.advmss,
        }
    }

    const L: Layout = Layout {
        table: 42420,
        v6_tables: true,
    };

    fn nets() -> Vec<IpNet> {
        vec![
            "10.42.0.5/16".parse().unwrap(),
            "fd42::5/64".parse().unwrap(),
        ]
    }

    #[test]
    fn desired_routes_and_backups() {
        let mut v4 = r("0.0.0.0/0", 1400);
        v4.metric = 5;
        let mut hidden = r("::/0", 1300);
        hidden.install = false;
        let p = RoutePlan::new(1300, vec![v4, hidden.clone(), r("10.42.9.0/24", 0)]);
        assert!(p.full_tunnel());
        let (d, skipped) = p.desired(&nets(), 4, L);
        assert!(skipped.is_empty());
        assert!(d.iter().all(|k| k.protocol == RTPROT_CLAWBULA));
        let got: Vec<_> = d
            .iter()
            .map(|k| (k.dst.to_string(), k.priority, k.mtu, k.table))
            .collect();
        assert_eq!(
            got,
            vec![
                ("10.42.0.0/16".into(), 0, 1300, 42420),
                ("fd42::/64".into(), 0, 1300, 42420),
                ("0.0.0.0/0".into(), 5, 1400, 42420),
                ("10.42.9.0/24".into(), 0, 1300, 42420),
                // The backup: the worst metric but one, the real one's MTU.
                ("0.0.0.0/0".into(), BACKUP_METRIC, 1400, 42420),
                // No installed IPv6 default: IPv6 fails closed.
                ("::/0".into(), 0, 0, 42420),
            ]
        );
        assert!(
            RoutePlan::new(1300, vec![hidden])
                .desired(&[], 4, L)
                .0
                .is_empty()
        );

        // Without IPv6 policy routing: IPv6 inside the vpn networks goes to
        // main, IPv6 unsafe routes (and their backup) are left out.
        let p = RoutePlan::new(1300, vec![r("::/0", 0), r("fd42::/80", 0)]);
        let no6 = Layout {
            v6_tables: false,
            ..L
        };
        let (d, skipped) = p.desired(&nets(), 4, no6);
        let got: Vec<_> = d.iter().map(|k| (k.dst.to_string(), k.table)).collect();
        assert_eq!(
            got,
            vec![
                ("10.42.0.0/16".into(), 42420),
                ("fd42::/64".into(), 254),
                ("fd42::/80".into(), 254),
            ]
        );
        assert_eq!(skipped, vec![r("::/0", 1300)]);
    }

    #[test]
    fn desired_has_one_route_per_key() {
        // A tun.routes entry equal to a vpn network, and two equal unsafe
        // routes: the later wins, the network route keeps its source and
        // scope.
        let mut u1 = r("192.168.7.0/24", 1400);
        u1.metric = 9;
        let mut u2 = r("192.168.7.0/24", 1200);
        u2.metric = 9;
        let p = RoutePlan::new(1300, vec![r("10.42.0.0/16", 1360), u1, u2]);
        let (d, _) = p.desired(&nets()[..1], 4, L);
        let got: Vec<_> = d
            .iter()
            .map(|k| (k.dst.to_string(), k.mtu, k.prefsrc.is_some(), k.scope))
            .collect();
        assert_eq!(
            got,
            vec![
                ("10.42.0.0/16".into(), 1360, true, RT_SCOPE_LINK),
                ("192.168.7.0/24".into(), 1200, false, RT_SCOPE_UNIVERSE),
            ]
        );
        // Applied, the dump has one of each: nothing left to add.
        let dump: Vec<RouteEntry> = d.iter().map(shown).collect();
        assert!(routes_to_add(&d, &dump, 4, L).is_empty());
    }

    #[test]
    fn v4_full_tunnel_closes_v6() {
        const U: u8 = RTN_UNREACHABLE;
        let v6 = libc::AF_INET6 as u8;
        let v4: Vec<IpNet> = vec!["10.42.0.5/16".parse().unwrap()];
        let full = RoutePlan::new(1300, vec![r("0.0.0.0/0", 0)]);
        let (d, _) = full.desired(&v4, 4, L);
        let close: Vec<_> = d
            .iter()
            .filter(|k| k.rtype == U)
            .map(|k| (k.dst.to_string(), k.table, k.oif, k.protocol))
            .collect();
        assert_eq!(close, vec![("::/0".into(), 42420, 0, RTPROT_CLAWBULA)]);
        // Applied it is ours and in sync; gone from the plan, it is stale.
        let dump: Vec<RouteEntry> = d.iter().map(shown).collect();
        assert!(routes_to_add(&d, &dump, 4, L).is_empty());
        assert!(stale_routes(&dump, &d, 4, L).is_empty());
        let split = RoutePlan::new(1300, vec![r("192.168.0.0/16", 0)]);
        let (ds, _) = split.desired(&v4, 4, L);
        let stale: Vec<_> = stale_routes(&dump, &ds, 4, L)
            .iter()
            .map(|e| (e.dst.to_string(), e.rtype))
            .collect();
        assert!(stale.contains(&("::/0".into(), U)), "{stale:?}");
        // Our unicast ::/0 from an earlier plan is replaced in place.
        let unicast: Vec<RouteEntry> = dump
            .iter()
            .map(|e| match e.rtype {
                U => RouteEntry {
                    rtype: RTN_UNICAST,
                    oif: 4,
                    ..*e
                },
                _ => *e,
            })
            .collect();
        let redo: Vec<_> = routes_to_add(&d, &unicast, 4, L)
            .iter()
            .map(|k| k.rtype)
            .collect();
        assert_eq!(redo, vec![U]);
        // More specific main routes (link-local, LANs) are thrown past it.
        let mut with_main = dump.clone();
        with_main.push(RouteEntry {
            table: 254,
            ..entry("fe80::/64", RTN_UNICAST, 2, 0)
        });
        assert_eq!(
            wanted_throws(v6, &with_main, &d, &v4, 4, L, false),
            vec!["fe80::/64".parse::<IpNet>().unwrap()]
        );
        let open = |p: &RoutePlan, n: &[IpNet], l: Layout| {
            !p.desired(n, 4, l).0.iter().any(|k| k.rtype == U)
        };
        // Still closed with IPv6 on the device (a derived alias): the
        // alias's connected route is more specific than the closing one,
        // and its throw-free placement in our table keeps it reachable.
        let alias: Vec<IpNet> = vec![
            "10.42.0.5/16".parse().unwrap(),
            "fd42::a2a:5/112".parse().unwrap(),
        ];
        assert!(!open(&full, &alias, L));
        let (da, _) = full.desired(&alias, 4, L);
        let alias_route = da
            .iter()
            .find(|k| k.dst == "fd42::a2a:0/112".parse::<IpNet>().unwrap())
            .expect("the alias network route");
        assert_eq!((alias_route.rtype, alias_route.table), (RTN_UNICAST, 42420));
        assert!(!open(&full, &nets(), L));
        // Not closed: an IPv6 default, a split tunnel, no IPv6 policy
        // routing, a hidden default.
        let both = RoutePlan::new(1300, vec![r("0.0.0.0/0", 0), r("::/0", 0)]);
        assert!(open(&both, &v4, L));
        assert!(open(&both, &alias, L));
        assert!(open(&split, &v4, L));
        let no6 = Layout {
            v6_tables: false,
            ..L
        };
        assert!(open(&full, &v4, no6));
        let mut hidden = r("0.0.0.0/0", 0);
        hidden.install = false;
        assert!(open(&RoutePlan::new(1300, vec![hidden]), &v4, L));
    }

    #[test]
    fn add_stale_and_throws() {
        const T: u8 = crate::linux::netlink::RTN_THROW;
        let old = RoutePlan::new(
            1300,
            vec![
                r("10.0.1.0/24", 1300),
                r("10.0.2.0/24", 1300),
                r("0.0.0.0/0", 1300),
                r("::/0", 1300),
            ],
        );
        let (want_old, _) = old.desired(&nets(), 4, L);
        // The kernel's view of `old`, plus a throw, someone else's route in
        // our table, a route in another table and the main table.
        let mut dump: Vec<RouteEntry> = want_old.iter().map(shown).collect();
        dump.push(entry("192.168.1.0/24", T, 0, 0));
        dump.push(entry("172.16.0.0/12", RTN_UNICAST, 9, 0));
        // Someone else's route and throw in our table, through our device.
        let foreign = |e: RouteEntry| RouteEntry { protocol: 3, ..e };
        dump.push(foreign(entry("10.0.2.0/24", RTN_UNICAST, 4, 9)));
        dump.push(foreign(entry("10.9.0.0/16", T, 0, 0)));
        dump.push(RouteEntry {
            table: 254,
            ..entry("10.0.9.0/24", RTN_UNICAST, 4, 0)
        });
        for main in ["0.0.0.0/0", "192.168.1.0/24", "10.0.1.128/25", "fe80::/64"] {
            dump.push(RouteEntry {
                table: 254,
                ..entry(main, RTN_UNICAST, 2, 0)
            });
        }
        // In order: nothing to add, nothing stale.
        assert!(routes_to_add(&want_old, &dump, 4, L).is_empty());
        assert!(stale_routes(&dump, &want_old, 4, L).is_empty());
        // Routes of ours with another scope (an `ip route change`, say) are
        // replaced: here the default and its backup.
        let mut rescoped = dump.clone();
        for e in rescoped
            .iter_mut()
            .filter(|e| e.dst.to_string() == "0.0.0.0/0")
        {
            e.scope = RT_SCOPE_LINK;
        }
        let redo: Vec<_> = routes_to_add(&want_old, &rescoped, 4, L)
            .iter()
            .map(|k| k.dst.to_string())
            .collect();
        assert_eq!(redo, vec!["0.0.0.0/0", "0.0.0.0/0"]);
        let v4 = libc::AF_INET as u8;
        let v6 = libc::AF_INET6 as u8;
        assert_eq!(
            wanted_throws(v4, &dump, &want_old, &nets(), 4, L, false),
            vec![
                "10.0.1.128/25".parse::<IpNet>().unwrap(),
                "192.168.1.0/24".parse().unwrap()
            ]
        );
        assert_eq!(
            wanted_throws(v6, &dump, &want_old, &nets(), 4, L, false),
            vec!["fe80::/64".parse::<IpNet>().unwrap()]
        );
        assert_eq!(
            dump_throws(v4, &dump, 42420),
            vec!["192.168.1.0/24".parse::<IpNet>().unwrap()]
        );

        // New MTUs and a new metric are to add (the device MTU grows to
        // 1400, so the vpn network routes get an advmss); a route went
        // away, and with ::/0 its backup (IPv6 is now closed instead); the
        // old metric's route is stale.
        let mut metric = r("10.0.1.0/24", 1300);
        metric.metric = 7;
        let new = RoutePlan::new(1300, vec![metric, r("0.0.0.0/0", 1400)]);
        let (want_new, _) = new.desired(&nets(), 4, L);
        let add: Vec<_> = routes_to_add(&want_new, &dump, 4, L)
            .iter()
            .map(|k| (k.dst.to_string(), k.priority, k.mtu))
            .collect();
        assert_eq!(
            add,
            vec![
                ("10.42.0.0/16".into(), 0, 1300),
                ("fd42::/64".into(), 0, 1300),
                ("10.0.1.0/24".into(), 7, 1300),
                ("0.0.0.0/0".into(), 0, 1400),
                ("0.0.0.0/0".into(), BACKUP_METRIC, 1400),
                ("::/0".into(), 0, 0),
            ]
        );
        let stale: Vec<_> = stale_routes(&dump, &want_new, 4, L)
            .iter()
            .map(|e| (e.dst.to_string(), e.priority))
            .collect();
        assert_eq!(
            stale,
            vec![
                ("10.0.1.0/24".into(), 0),
                ("10.0.2.0/24".into(), 0),
                // The unicast ::/0 is replaced in place by the closing one.
                ("::/0".into(), BACKUP_METRIC),
            ]
        );
        // The closing ::/0 of the new plan needs the IPv6 throw itself.
        let fe80 = vec!["fe80::/64".parse::<IpNet>().unwrap()];
        for installed_too in [false, true] {
            assert_eq!(
                wanted_throws(v6, &dump, &want_new, &nets(), 4, L, installed_too),
                fe80
            );
        }
        // A split plan needs no IPv6 throw, but the old ::/0 is still
        // installed: with installed_too the throw stays until it is gone.
        let (want_split, _) =
            RoutePlan::new(1300, vec![r("10.0.1.0/24", 0)]).desired(&nets(), 4, L);
        assert!(wanted_throws(v6, &dump, &want_split, &nets(), 4, L, false).is_empty());
        assert_eq!(
            wanted_throws(v6, &dump, &want_split, &nets(), 4, L, true),
            fe80
        );
        // Someone else's route at a place we want is found as such; ours
        // at that place are not.
        let f = foreign_at(&dump, 42420, "10.0.2.0/24".parse().unwrap(), 9).unwrap();
        assert_eq!(f.protocol, 3);
        assert!(foreign_at(&dump, 42420, "10.0.2.0/24".parse().unwrap(), 0).is_none());
        assert!(foreign_at(&dump, 42420, "10.9.0.0/16".parse().unwrap(), 0).is_some());
        // Explicit metric 1024 on IPv6 is the same kernel route as none.
        let mut v6r = r("::/0", 1300);
        v6r.metric = 1024;
        let same = RoutePlan::new(
            1300,
            vec![
                r("10.0.1.0/24", 0),
                r("10.0.2.0/24", 0),
                r("0.0.0.0/0", 0),
                v6r,
            ],
        );
        let (want_same, _) = same.desired(&nets(), 4, L);
        assert!(stale_routes(&dump, &want_same, 4, L).is_empty());
        // Nothing wanted: every route of ours goes; the throw, the foreign
        // and the main table routes stay.
        assert_eq!(stale_routes(&dump, &[], 4, L).len(), want_old.len());
        // A split tunnel turning into a full one: the throws the full
        // tunnel needs come from the new plan before its routes are in.
        let split = RoutePlan::new(1300, vec![r("10.0.1.0/24", 0)]);
        let (want_split, _) = split.desired(&nets(), 4, L);
        let split_dump: Vec<RouteEntry> = want_split
            .iter()
            .map(shown)
            .chain(dump.iter().filter(|e| e.table == 254).copied())
            .collect();
        let full = RoutePlan::new(1300, vec![r("10.0.1.0/24", 0), r("0.0.0.0/0", 0)]);
        let (want_full, _) = full.desired(&nets(), 4, L);
        assert_eq!(
            wanted_throws(v4, &split_dump, &want_full, &nets(), 4, L, true),
            vec![
                "10.0.1.128/25".parse::<IpNet>().unwrap(),
                "192.168.1.0/24".parse().unwrap()
            ]
        );
    }

    #[test]
    fn display() {
        let mut x = r("10.0.0.0/24", 0);
        assert_eq!(x.to_string(), "10.0.0.0/24");
        x.metric = 7;
        assert_eq!(x.to_string(), "10.0.0.0/24 metric: 7");
    }
}
