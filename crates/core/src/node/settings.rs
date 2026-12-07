//! Node settings derived from [`Config`]: driver configuration ([`TunSettings`],
//! [`ListenSettings`]) and runtime data/control knobs ([`RuntimeSettings`],
//! [`HandshakeConfig`]).

use std::borrow::Cow;
use std::net::IpAddr;
use std::time::Duration;

use ipnet::{IpNet, Ipv6Net};

use super::routes::{Route, RouteError, check_mtu, parse_routes, parse_unsafe_routes};
use crate::config::Config;
use crate::obfs::Junk;
use crate::overlay::{Aliases, Overlay};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunSettings {
    /// Run without a TUN device (lighthouse/relay only).
    pub disabled: bool,
    /// Device name; `None` lets the kernel pick one.
    pub name: Option<String>,
    pub mtu: u32,
    pub tx_queue_len: u32,
    /// Certificate VPN networks assigned to the device.
    pub networks: Vec<IpNet>,
    /// Our derived IPv6 alias, also assigned unless `tun.ipv6` is false
    /// (best effort: skipped where the OS has IPv6 disabled).
    pub alias: Option<Ipv6Net>,
    /// In-overlay routes with custom MTUs (`tun.routes`).
    pub routes: Vec<Route>,
    /// External routes forwarded through overlay gateways (`tun.unsafe_routes`).
    pub unsafe_routes: Vec<Route>,
    /// Worker thread count and number of TUN queues.
    pub routines: usize,
    /// Routing table ID where the driver installs routes.
    pub route_table: u32,
    /// Priority of the first of the two policy routing rules.
    pub rule_priority: u32,
}

impl TunSettings {
    /// Builds TUN settings from `cfg`, validating `tun.routes` against `networks`
    /// (and `alias`) and excluding `overlay` from `tun.unsafe_routes`.
    pub fn from_config(
        cfg: &Config,
        networks: &[IpNet],
        alias: Option<Ipv6Net>,
        overlay: &Overlay,
    ) -> Result<TunSettings, RouteError> {
        let t = &cfg.tun;
        check_mtu(t.mtu)?;
        let alias = effective_alias(cfg, alias);
        let s = TunSettings {
            disabled: t.disabled,
            name: t.dev.clone().filter(|n| !n.is_empty()),
            mtu: t.mtu,
            tx_queue_len: t.tx_queue,
            networks: networks.to_vec(),
            alias,
            routes: parse_routes(&t.routes, &addresses(networks, alias))?,
            unsafe_routes: parse_unsafe_routes(&t.unsafe_routes, overlay)?,
            routines: cfg.routines,
            route_table: t.route_table,
            rule_priority: t.rule_priority,
        };
        s.check_ipv6_mtu()?;
        Ok(s)
    }

    /// Rejects IPv6 MTUs below 1280 upfront so reloads fail cleanly before
    /// Linux disables IPv6 on the TUN device and leaks traffic via main.
    fn check_ipv6_mtu(&self) -> Result<(), RouteError> {
        let routes = self.all_routes();
        let v6_networks = self.addresses().iter().any(|n| n.addr().is_ipv6());
        let v6_routes: Vec<&Route> = routes.iter().filter(|r| r.cidr.addr().is_ipv6()).collect();
        if self.disabled || (!v6_networks && v6_routes.is_empty()) {
            return Ok(());
        }
        let device = routes.iter().map(|r| r.mtu).fold(self.mtu, u32::max);
        if device < IPV6_MIN_MTU || (v6_networks && self.mtu < IPV6_MIN_MTU) {
            return Err(RouteError(format!(
                "tun.mtu: must be at least {IPV6_MIN_MTU} with IPv6 on the tun device, got {}",
                self.mtu
            )));
        }
        let effective = |r: &Route| if r.mtu == 0 { self.mtu } else { r.mtu };
        if let Some(r) = v6_routes.iter().find(|r| effective(r) < IPV6_MIN_MTU) {
            return Err(RouteError(format!(
                "{}: the mtu of an IPv6 route must be at least {IPV6_MIN_MTU}, got {}",
                r.cidr,
                effective(r)
            )));
        }
        Ok(())
    }

    /// The addresses for the device: the certificate networks, then the
    /// alias.
    pub fn addresses(&self) -> Vec<IpNet> {
        addresses(&self.networks, self.alias)
    }

    /// In the order they are programmed.
    pub fn all_routes(&self) -> Vec<Route> {
        let mut v = self.routes.clone();
        v.extend(self.unsafe_routes.iter().cloned());
        v
    }
}

/// IPv6 needs an MTU of at least this on the device.
const IPV6_MIN_MTU: u32 = 1280;

/// Our derived alias as the node uses it: left out with `tun.ipv6 = false`,
/// and (with a warning) when `tun.mtu` is below the IPv6 minimum, so an
/// IPv4 host still starts when its CA adds `derivedV6`. A disabled TUN has
/// no MTU to respect.
fn effective_alias(cfg: &Config, alias: Option<Ipv6Net>) -> Option<Ipv6Net> {
    let t = &cfg.tun;
    let alias = alias.filter(|_| t.ipv6)?;
    if !t.disabled && t.mtu < IPV6_MIN_MTU {
        tracing::warn!(
            alias = %alias,
            mtu = t.mtu,
            "tun.mtu is below the IPv6 minimum of {IPV6_MIN_MTU}: leaving out the derived IPv6 alias (raise tun.mtu, or set tun.ipv6 = false to silence this)"
        );
        return None;
    }
    Some(alias)
}

fn addresses(networks: &[IpNet], alias: Option<Ipv6Net>) -> Vec<IpNet> {
    networks
        .iter()
        .copied()
        .chain(alias.map(IpNet::V6))
        .collect()
}

/// `cfg` with derived aliases in host address positions
/// (`static_host_map` keys, `lighthouse.hosts`, `tun.unsafe_routes` gateways)
/// mapped to their IPv4 addresses. Peers are known by their certificate's
/// address, so a config written with aliases (or kept from before a CA
/// added `derivedV6`) would otherwise name hosts nobody has. A
/// `static_host_map` alias and IPv4 key for one host merge.
pub(crate) fn canonical_config<'a>(cfg: &'a Config, aliases: &Aliases) -> Cow<'a, Config> {
    if aliases.is_empty() {
        return Cow::Borrowed(cfg);
    }
    let canon = |what: &str, a: IpAddr| {
        let c = aliases.canonical(a);
        if c != a {
            tracing::info!(addr = %a, canonical = %c, "{what} names a derived IPv6 alias, using its IPv4 address");
        }
        c
    };
    let mut out = cfg.clone();
    out.static_host_map.clear();
    for (vpn, addrs) in &cfg.static_host_map {
        out.static_host_map
            .entry(canon("static_host_map", *vpn))
            .or_default()
            .extend(addrs.iter().cloned());
    }
    let mut hosts: Vec<IpAddr> = Vec::with_capacity(cfg.lighthouse.hosts.len());
    for h in &cfg.lighthouse.hosts {
        let h = canon("lighthouse.hosts", *h);
        if !hosts.contains(&h) {
            hosts.push(h);
        }
    }
    out.lighthouse.hosts = hosts;
    for r in &mut out.tun.unsafe_routes {
        for g in &mut r.via.0 {
            g.gateway = canon("tun.unsafe_routes via", g.gateway);
        }
    }
    Cow::Owned(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenSettings {
    pub host: IpAddr,
    /// 0 picks an ephemeral port (report it back with `Node::set_listen_port`).
    pub port: u16,
    /// At least 1.
    pub batch: usize,
    /// 0 leaves the system default.
    pub read_buffer: usize,
    /// 0 leaves the system default.
    pub write_buffer: usize,
    pub so_mark: u32,
    pub udp_offloads: bool,
    /// Also the number of sockets to bind (`SO_REUSEPORT` when more than one).
    pub routines: usize,
}

impl ListenSettings {
    pub fn from_config(cfg: &Config) -> ListenSettings {
        let l = &cfg.listen;
        ListenSettings {
            host: l.host.to_canonical(),
            port: l.port,
            batch: l.batch.max(1),
            read_buffer: l.read_buffer,
            write_buffer: l.write_buffer,
            so_mark: l.so_mark,
            udp_offloads: l.udp_offloads,
            routines: cfg.routines,
        }
    }
}

/// Linear backoff step between handshake retries (attempt `n` waits `n * HANDSHAKE_TRY_INTERVAL`).
pub const HANDSHAKE_TRY_INTERVAL: Duration = Duration::from_millis(100);
/// Default retry count; gives a 5.7 s total handshake timeout with `tunnel::MIN_ROUND`.
pub const HANDSHAKE_RETRIES: u8 = 10;

// Ensure a handshake attempt expires before the earliest passive keepalive.
const _: () = assert!(
    super::tunnel::Timing::new(HANDSHAKE_TRY_INTERVAL, HANDSHAKE_RETRIES)
        .timeout()
        .as_millis()
        < super::tunnel::KEEPALIVE_EARLIEST.as_millis()
);
/// Maximum relayed packets per second allowed per peer when acting as a relay.
pub const RELAY_MAX_PPS: u64 = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeConfig {
    pub try_interval: Duration,
    pub retries: u8,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        HandshakeConfig {
            try_interval: HANDSHAKE_TRY_INTERVAL,
            retries: HANDSHAKE_RETRIES,
        }
    }
}

impl HandshakeConfig {
    pub fn timeout(&self) -> Duration {
        super::tunnel::Timing::new(self.try_interval, self.retries).timeout()
    }
}

/// Hot-reloaded settings read on the data path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSettings {
    pub drop_local_broadcast: bool,
    pub drop_multicast: bool,
    /// Lighthouses forward for peers and do not run path-promotion probes.
    pub am_lighthouse: bool,
    /// Answer certificate requests (`lighthouse.am_lighthouse || listen.public`).
    pub public: bool,
    /// Configured lighthouses used as relays (empty on a lighthouse itself).
    pub relays: Vec<IpAddr>,
    pub junk: Junk,
    /// Minimum spacing between time-based rekey attempts (longer than handshake
    /// timeout so a failed attempt finishes first).
    pub rekey_retry: Duration,
}

/// Test-only overrides of fixed settings, changed while a node runs.
#[cfg(test)]
#[derive(Debug)]
pub struct Tweaks {
    /// Runs no path rounds of its own, as a hub.
    pub no_rounds: std::sync::atomic::AtomicBool,
    /// Overrides who leads path promotion: 0 computed, 1 follows, 2 leads.
    pub leads: std::sync::atomic::AtomicU8,
    /// Per-peer relay packet rate limit (lowered from [`RELAY_MAX_PPS`]).
    pub relay_pps: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl Default for Tweaks {
    fn default() -> Tweaks {
        Tweaks {
            no_rounds: Default::default(),
            leads: Default::default(),
            relay_pps: std::sync::atomic::AtomicU64::new(RELAY_MAX_PPS),
        }
    }
}

#[cfg(test)]
impl Tweaks {
    pub fn set_no_rounds(&self, on: bool) {
        self.no_rounds
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn set_leads(&self, leads: bool) {
        self.leads
            .store(1 + u8::from(leads), std::sync::atomic::Ordering::Relaxed);
    }

    pub fn set_relay_pps(&self, pps: u64) {
        self.relay_pps
            .store(pps, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn leads(&self) -> Option<bool> {
        match self.leads.load(std::sync::atomic::Ordering::Relaxed) {
            0 => None,
            n => Some(n == 2),
        }
    }
}

impl RuntimeSettings {
    pub fn from_config(cfg: &Config) -> RuntimeSettings {
        let am_lighthouse = cfg.lighthouse.am_lighthouse;
        RuntimeSettings {
            drop_local_broadcast: cfg.tun.drop_local_broadcast,
            drop_multicast: cfg.tun.drop_multicast,
            am_lighthouse,
            public: cfg.lighthouse.am_lighthouse || cfg.listen.public,
            relays: if am_lighthouse {
                Vec::new()
            } else {
                cfg.lighthouse.hosts.clone()
            },
            junk: Junk {
                count: cfg.obfuscation.junk_count,
                size: (
                    cfg.obfuscation.junk_size[0] as usize,
                    cfg.obfuscation.junk_size[1] as usize,
                ),
            },
            // Exceed the handshake timeout so the previous attempt has finished.
            rekey_retry: HandshakeConfig::default().timeout() + Duration::from_secs(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(toml: &str) -> Config {
        Config::from_toml_str(toml).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn handshake_timeout() {
        let h = HandshakeConfig::default();
        assert_eq!(h.timeout(), Duration::from_millis(5700));
        let h = HandshakeConfig {
            try_interval: Duration::from_millis(100),
            retries: 4,
        };
        assert_eq!(h.timeout(), Duration::from_millis(250 + 250 + 300 + 400));
    }

    #[test]
    fn tun_and_listen() {
        let c = cfg(r#"
routines = 2

[tun]
dev = "clawbula1"
mtu = 1400
tx_queue = 100
unsafe_routes = [{ route = "192.168.5.0/24", via = "10.0.0.9", mtu = 1200, metric = 5 }]

[listen]
host = "::"
port = 31443
read_buffer = 1048576
"#);
        let nets = vec!["10.0.0.1/24".parse().unwrap()];
        let t = TunSettings::from_config(&c, &nets, None, &Overlay::new(nets.clone())).unwrap();
        assert_eq!(t.name.as_deref(), Some("clawbula1"));
        assert_eq!(t.mtu, 1400);
        assert_eq!(t.tx_queue_len, 100);
        assert_eq!(t.routines, 2);
        assert_eq!(t.unsafe_routes.len(), 1);
        assert_eq!(t.all_routes().len(), 1);
        assert!(!t.disabled);
        let l = ListenSettings::from_config(&c);
        assert_eq!(l.host, "::".parse::<IpAddr>().unwrap());
        assert_eq!(l.port, 31443);
        assert_eq!(l.batch, 64);
        assert_eq!(l.read_buffer, 1048576);
        assert_eq!(l.routines, 2);
        let d = TunSettings::from_config(&cfg(""), &nets, None, &Overlay::EMPTY).unwrap();
        assert_eq!(d.name, None);
        assert_eq!(d.mtu, 1300);
        assert_eq!(d.tx_queue_len, 500);
        let v6 = vec![
            "10.0.0.1/24".parse().unwrap(),
            "fd00::1/64".parse().unwrap(),
        ];
        let t = |toml: &str, n: &[IpNet]| {
            TunSettings::from_config(&cfg(toml), n, None, &Overlay::new(n.to_vec()))
        };
        assert!(t("[tun]\nmtu = 1280", &v6).is_ok());
        let e = t("[tun]\nmtu = 1200", &v6).unwrap_err().0;
        assert_eq!(
            e,
            "tun.mtu: must be at least 1280 with IPv6 on the tun device, got 1200"
        );
        assert!(t("[tun]\nmtu = 1200", &nets).is_ok(), "IPv4 only");
        let route6 = "[[tun.unsafe_routes]]\nroute = \"::/0\"\nvia = \"10.0.0.9\"\n";
        let e = t(&format!("[tun]\nmtu = 1200\n{route6}"), &nets)
            .unwrap_err()
            .0;
        assert!(e.contains("at least 1280"), "{e}");
        assert!(t(&format!("[tun]\nmtu = 1200\n{route6}mtu = 1400\n"), &nets).is_ok());
        let e = t(&format!("{route6}mtu = 1000\n"), &v6).unwrap_err().0;
        assert_eq!(
            e,
            "::/0: the mtu of an IPv6 route must be at least 1280, got 1000"
        );
        let e = t(
            "[tun]\nroutes = [{ mtu = 1000, route = \"fd00::/80\" }]",
            &v6,
        )
        .unwrap_err()
        .0;
        assert!(e.contains("fd00::/80"), "{e}");
        let l = ListenSettings::from_config(&cfg("[listen]\nhost = \"::ffff:1.2.3.4\""));
        assert_eq!(l.host, "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn tun_alias() {
        let nets: Vec<IpNet> = vec!["10.0.0.1/24".parse().unwrap()];
        let alias: Ipv6Net = "fd42::a00:1/120".parse().unwrap();
        let t = |toml: &str| {
            TunSettings::from_config(&cfg(toml), &nets, Some(alias), &Overlay::new(nets.clone()))
        };
        let s = t("").unwrap();
        assert_eq!(s.alias, Some(alias));
        assert_eq!(s.addresses(), vec![nets[0], IpNet::V6(alias)]);
        let in_alias = "routes = [{ mtu = 1400, route = \"fd42::a00:80/121\" }]";
        assert!(t(&format!("[tun]\n{in_alias}")).is_ok());
        // Below the IPv6 MTU the alias is left out (with a warning) rather
        // than failing startup.
        let low = t("[tun]\nmtu = 1200").unwrap();
        assert_eq!(low.alias, None);
        assert_eq!(low.addresses(), nets);
        assert!(t(&format!("[tun]\nmtu = 1200\n{in_alias}")).is_err());
        assert_eq!(t("[tun]\nmtu = 1280").unwrap().alias, Some(alias));
        // A disabled TUN keeps it: no device MTU applies.
        let disabled = t("[tun]\nmtu = 1200\ndisabled = true").unwrap();
        assert_eq!(disabled.alias, Some(alias));
        let off = t("[tun]\nmtu = 1200\nipv6 = false").unwrap();
        assert_eq!(off.alias, None);
        assert_eq!(off.addresses(), nets);
        // Opted out, the alias network is no longer ours to route.
        assert!(t(&format!("[tun]\nipv6 = false\n{in_alias}")).is_err());
    }

    #[test]
    fn config_aliases_are_canonical() {
        let mut prefix = [0u8; 12];
        prefix[..4].copy_from_slice(&[0xfd, 0x42, 0, 1]);
        let aliases = Aliases::new(vec![(prefix, vec!["10.0.0.0/16".parse().unwrap()])]);
        let c = cfg(concat!(
            "[static_host_map]\n",
            "\"fd42:1::a00:1\" = [\"1.1.1.1:1\"]\n",
            "\"10.0.0.1\" = [\"2.2.2.2:2\"]\n",
            "\"fd42:1::a00:2\" = [\"3.3.3.3:3\"]\n",
            "\"fd42:1::a01:0:1\" = [\"4.4.4.4:4\"]\n",
            "[lighthouse]\nhosts = [\"fd42:1::a00:1\", \"10.0.0.1\", \"fd42:1::a00:2\"]\n",
            "[[tun.unsafe_routes]]\nroute = \"192.168.0.0/24\"\nvia = \"fd42:1::a00:3\"\n",
            "[[tun.unsafe_routes]]\nroute = \"192.168.1.0/24\"\n",
            "via = [{ gateway = \"fd42:1::a00:4\", weight = 2 }, { gateway = \"10.0.0.5\" }]\n",
        ));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let out = canonical_config(&c, &aliases);
        let keys: Vec<IpAddr> = out.static_host_map.keys().copied().collect();
        // An address outside the prefix's IPv4 networks stays as it is.
        assert_eq!(
            keys,
            [ip("10.0.0.1"), ip("10.0.0.2"), ip("fd42:1::a01:0:1")]
        );
        let mut merged = out.static_host_map[&ip("10.0.0.1")].clone();
        merged.sort();
        assert_eq!(merged, ["1.1.1.1:1", "2.2.2.2:2"]);
        assert_eq!(out.lighthouse.hosts, [ip("10.0.0.1"), ip("10.0.0.2")]);
        let gws: Vec<Vec<(IpAddr, u32)>> = out
            .tun
            .unsafe_routes
            .iter()
            .map(|r| r.via.0.iter().map(|g| (g.gateway, g.weight)).collect())
            .collect();
        assert_eq!(
            gws,
            [
                vec![(ip("10.0.0.3"), 1)],
                vec![(ip("10.0.0.4"), 2), (ip("10.0.0.5"), 1)]
            ]
        );
        // Without aliases nothing changes (nor is copied).
        assert!(matches!(
            canonical_config(&c, &Aliases::EMPTY),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn runtime_and_conn_manager() {
        let r = RuntimeSettings::from_config(&cfg(
            "[lighthouse]\nhosts = [\"10.0.0.1\"]\n[static_host_map]\n\"10.0.0.1\" = [\"1.1.1.1:1\"]\n",
        ));
        assert!(!r.am_lighthouse && r.relays == ["10.0.0.1".parse::<IpAddr>().unwrap()]);
        let r = RuntimeSettings::from_config(&cfg("[lighthouse]\nam_lighthouse = true\n"));
        assert!(
            r.am_lighthouse && r.relays.is_empty(),
            "lighthouses use no relays"
        );
        let r = RuntimeSettings::from_config(&cfg(
            "[obfuscation]\njunk_count = 3\njunk_size = [10, 20]\n",
        ));
        assert_eq!((r.junk.count, r.junk.size), (3, (10, 20)));
        assert!(Config::from_toml_str("[obfuscation]\njunk_size = [20, 10]\n").is_err());
        assert!(Config::from_toml_str("[obfuscation]\njunk_count = 100\n").is_err());
    }
}
