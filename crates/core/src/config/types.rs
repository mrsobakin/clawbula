//! The config structs. Every struct lists its defaults in its `Default`
//! impl; `#[serde(default)]` makes missing keys take them.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Worker thread pairs (TUN queue reader + UDP socket reader).
    pub routines: usize,
    pub pki: PkiConfig,
    pub psk: PskConfig,
    /// vpn address -> underlay `host:port` list (host may be a DNS name).
    pub static_host_map: BTreeMap<IpAddr, Vec<String>>,
    pub static_map: StaticMapConfig,
    pub lighthouse: LighthouseConfig,
    pub listen: ListenConfig,
    pub dns: DnsConfig,
    pub tun: TunConfig,
    pub obfuscation: ObfuscationConfig,
    pub firewall: FirewallConfig,
    /// Per-peer isolation rules evaluated in order; the first rule matching
    /// the peer's certificate applies (`node/isolation.rs`).
    pub isolation: Vec<IsolationRule>,
    pub logging: LoggingConfig,
    pub control: ControlConfig,
    pub book: BookConfig,
    pub android: AndroidConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            routines: 1,
            pki: PkiConfig::default(),
            psk: PskConfig::default(),
            static_host_map: BTreeMap::new(),
            static_map: StaticMapConfig::default(),
            lighthouse: LighthouseConfig::default(),
            listen: ListenConfig::default(),
            dns: DnsConfig::default(),
            tun: TunConfig::default(),
            obfuscation: ObfuscationConfig::default(),
            firewall: FirewallConfig::default(),
            isolation: Vec::new(),
            logging: LoggingConfig::default(),
            control: ControlConfig::default(),
            book: BookConfig::default(),
            android: AndroidConfig::default(),
        }
    }
}

pub use clawbula_machines::isolation::Level;

/// An `[[isolation]]` rule: peers it matches get `level`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationRule {
    /// A certificate name or `"any"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The peer must have all of these groups (or `["any"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub level: Level,
}

/// `[pki]`. `ca`, `cert` and `key` are file paths or inline PEM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PkiConfig {
    pub ca: String,
    pub cert: String,
    pub key: String,
    /// Certificate fingerprints refused by this node.
    pub blocklist: Vec<String>,
    /// Close tunnels whose peer certificate stopped verifying.
    pub disconnect_invalid: bool,
}

impl Default for PkiConfig {
    fn default() -> Self {
        PkiConfig {
            ca: String::new(),
            cert: String::new(),
            key: String::new(),
            blocklist: Vec::new(),
            disconnect_invalid: true,
        }
    }
}

/// Network pre-shared keys for the handshake (`Noise_IKpsk0`), inline in
/// `keys` or read by the driver from `key_files`, not both; at most two.
/// Handshakes start with the first key and fall back to the second. A node
/// needs at least one ([`crate::pki::PkiError::NoPsk`]).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PskConfig {
    /// Standard base64 of 32 random bytes each (`clawbula-cert psk`).
    pub keys: Vec<String>,
    /// Files holding one base64 key each.
    pub key_files: Vec<String>,
}

impl fmt::Debug for PskConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PskConfig")
            .field("keys", &format_args!("<{} redacted>", self.keys.len()))
            .field("key_files", &self.key_files)
            .finish()
    }
}

impl PskConfig {
    /// Copy with inline keys replaced by `"<redacted>"`, for printing.
    pub fn redacted(&self) -> PskConfig {
        PskConfig {
            keys: vec!["<redacted>".to_string(); self.keys.len()],
            key_files: self.key_files.clone(),
        }
    }
}

/// Address families a `static_host_map` DNS lookup keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolveNetwork {
    /// Both families.
    Ip,
    #[default]
    Ip4,
    Ip6,
}

impl ResolveNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            ResolveNetwork::Ip => "ip",
            ResolveNetwork::Ip4 => "ip4",
            ResolveNetwork::Ip6 => "ip6",
        }
    }

    pub fn keeps(self, a: IpAddr) -> bool {
        match self {
            ResolveNetwork::Ip => true,
            ResolveNetwork::Ip4 => a.is_ipv4(),
            ResolveNetwork::Ip6 => a.is_ipv6(),
        }
    }
}

/// `[static_map]`: how `static_host_map` DNS names are resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StaticMapConfig {
    #[serde(with = "humantime_serde")]
    pub cadence: Duration,
    pub network: ResolveNetwork,
    #[serde(with = "humantime_serde")]
    pub lookup_timeout: Duration,
}

impl Default for StaticMapConfig {
    fn default() -> Self {
        StaticMapConfig {
            cadence: Duration::from_secs(30),
            network: ResolveNetwork::Ip4,
            lookup_timeout: Duration::from_millis(250),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LighthouseConfig {
    pub am_lighthouse: bool,
    /// Time between our address updates to the lighthouses; 0 disables them.
    #[serde(with = "humantime_serde")]
    pub interval: Duration,
    /// vpn addresses of the lighthouses; each needs a `static_host_map` entry.
    pub hosts: Vec<IpAddr>,
    /// Extra `host:port` addresses to report; port 0 means our listen port.
    pub advertise_addrs: Vec<String>,
    /// Underlay CIDR -> allowed, for remotes of any host.
    #[serde(deserialize_with = "cidr_map")]
    pub remote_allow_list: BTreeMap<IpNet, bool>,
    pub local_allow_list: LocalAllowListConfig,
}

impl Default for LighthouseConfig {
    fn default() -> Self {
        LighthouseConfig {
            am_lighthouse: false,
            interval: Duration::from_secs(10),
            hosts: Vec::new(),
            advertise_addrs: Vec::new(),
            remote_allow_list: BTreeMap::new(),
            local_allow_list: LocalAllowListConfig::default(),
        }
    }
}

/// `[lighthouse.local_allow_list]`: which local addresses we advertise.
/// CIDR keys map to allowed/denied like `remote_allow_list`; `interfaces`
/// maps interface name regexes (full match) to allowed/denied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LocalAllowListConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interfaces: BTreeMap<String, bool>,
    #[serde(flatten)]
    pub networks: BTreeMap<IpNet, bool>,
}

impl<'de> Deserialize<'de> for LocalAllowListConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LocalAllowListConfig;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(
                    "a table of CIDR = true/false entries and an optional `interfaces` table",
                )
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
                let mut out = LocalAllowListConfig::default();
                while let Some(k) = m.next_key::<String>()? {
                    if k == "interfaces" {
                        out.interfaces = m.next_value()?;
                    } else {
                        out.networks.insert(parse_cidr_key(&k)?, m.next_value()?);
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

fn parse_cidr_key<E: de::Error>(k: &str) -> Result<IpNet, E> {
    k.parse().map_err(|_| {
        E::custom(format!(
            "invalid CIDR key `{k}`, expected an address/prefix like \"10.0.0.0/8\""
        ))
    })
}

struct CidrMapVisitor<V>(std::marker::PhantomData<V>);

impl<'de, V: Deserialize<'de>> Visitor<'de> for CidrMapVisitor<V> {
    type Value = BTreeMap<IpNet, V>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a table keyed by CIDR")
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        while let Some(k) = m.next_key::<String>()? {
            out.insert(parse_cidr_key(&k)?, m.next_value()?);
        }
        Ok(out)
    }
}

/// A table keyed by CIDR strings, with the offending key in errors.
fn cidr_map<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
    d: D,
) -> Result<BTreeMap<IpNet, V>, D::Error> {
    d.deserialize_map(CidrMapVisitor(std::marker::PhantomData))
}

/// `[listen]`: the underlay UDP sockets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListenConfig {
    /// Bind address; `::` listens dual-stack.
    pub host: IpAddr,
    /// 0 picks an ephemeral port.
    pub port: u16,
    /// Datagrams per `recvmmsg`/`sendmmsg` (at least 1).
    pub batch: usize,
    /// `SO_RCVBUF`; 0 keeps the system default.
    pub read_buffer: usize,
    /// `SO_SNDBUF`; 0 keeps the system default.
    pub write_buffer: usize,
    /// `SO_MARK` for outgoing packets, matched by our policy rules so our
    /// own traffic always uses the underlay (Linux). Never 0.
    pub so_mark: u32,
    /// UDP GSO/GRO, on by default (probed, off where the kernel lacks it).
    pub udp_offloads: bool,
    /// Answer direct underlay certificate requests (`handshake::cert_request`)
    /// so static peers without our static key can discover our certificate.
    /// When false, the node remains silent to non-handshake packets (like
    /// WireGuard). Lighthouses always answer.
    pub public: bool,
}

impl Default for ListenConfig {
    fn default() -> Self {
        ListenConfig {
            host: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
            batch: 64,
            read_buffer: 0,
            write_buffer: 0,
            so_mark: DEFAULT_SO_MARK,
            udp_offloads: true,
            public: false,
        }
    }
}

/// `[dns]`: the overlay DNS server (see `clawbula_core::dns`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub enabled: bool,
    /// UDP and TCP bind address; a bare IP means port 53. `None` binds to
    /// the node's first overlay address, port 53.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "dns_listen"
    )]
    pub listen: Option<SocketAddr>,
    /// The zone names are served under (`laptop.roam` answers as
    /// `laptop.roam.<suffix>`). Empty answers bare certificate names.
    pub suffix: String,
    /// TTL of every record, and the negative-caching TTL in the SOA.
    #[serde(with = "humantime_serde")]
    pub ttl: Duration,
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            enabled: false,
            listen: None,
            suffix: String::new(),
            ttl: Duration::from_secs(60),
        }
    }
}

pub const DNS_PORT: u16 = 53;

/// `dns.listen`: `"ip"`, `"ip:port"` or `"[ip6]:port"`.
fn dns_listen<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SocketAddr>, D::Error> {
    let s = String::deserialize(d)?;
    let s = s.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, DNS_PORT)));
    }
    s.parse::<SocketAddr>()
        .map(Some)
        .map_err(|_| de::Error::custom(format!("invalid address {s:?}: expected ip or ip:port")))
}

/// `[tun]`: the overlay device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunConfig {
    /// Run without a device (lighthouses).
    pub disabled: bool,
    /// Device name; unset lets the kernel pick.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dev: Option<String>,
    pub mtu: u32,
    pub tx_queue: u32,
    pub drop_local_broadcast: bool,
    pub drop_multicast: bool,
    /// TSO/USO and checksum offload on the device.
    pub use_offloads: bool,
    /// Assign the derived IPv6 alias (our CA's `derivedV6`) to the device.
    pub ipv6: bool,
    /// MTU overrides for ranges inside the vpn networks.
    pub routes: Vec<TunRouteConfig>,
    /// Routes to networks outside the overlay through overlay gateways.
    pub unsafe_routes: Vec<UnsafeRouteConfig>,
    /// The routing table everything clawbula installs goes into (Linux).
    pub route_table: u32,
    /// Priority of the policy rules: `fwmark <listen.so_mark> lookup main`
    /// at this one, `not fwmark <listen.so_mark> lookup <route_table>` at
    /// the next (Linux).
    pub rule_priority: u32,
}

/// Default `tun.route_table` (after clawbula's usual port 4242, as
/// wg-quick's 51820 is its port).
pub const DEFAULT_ROUTE_TABLE: u32 = 42420;
/// Default `listen.so_mark`: our own UDP always carries it, so it bypasses
/// our routes.
pub const DEFAULT_SO_MARK: u32 = 42420;
/// Default `tun.rule_priority`: just before the system's `lookup main`
/// rule (32766), after the policy rules others usually add.
pub const DEFAULT_RULE_PRIORITY: u32 = 32420;

impl Default for TunConfig {
    fn default() -> Self {
        TunConfig {
            disabled: false,
            dev: None,
            mtu: 1300,
            tx_queue: 500,
            drop_local_broadcast: false,
            drop_multicast: false,
            use_offloads: false,
            ipv6: true,
            routes: Vec::new(),
            unsafe_routes: Vec::new(),
            route_table: DEFAULT_ROUTE_TABLE,
            rule_priority: DEFAULT_RULE_PRIORITY,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunRouteConfig {
    pub route: IpNet,
    pub mtu: u32,
}

fn default_true() -> bool {
    true
}

/// One `[[tun.unsafe_routes]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsafeRouteConfig {
    pub route: IpNet,
    pub via: Via,
    /// 0 uses `tun.mtu`.
    #[serde(default)]
    pub mtu: u32,
    /// 0 leaves the kernel default.
    #[serde(default)]
    pub metric: u32,
    #[serde(default = "default_true")]
    pub install: bool,
}

/// `via` of an unsafe route: one gateway address, or a list of
/// `{ gateway, weight }` tables for weighted ECMP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via(pub Vec<GatewayConfig>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    pub gateway: IpAddr,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

impl Serialize for Via {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0.as_slice() {
            [g] if g.weight == 1 => g.gateway.serialize(s),
            gws => gws.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Via {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Via, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Via;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a gateway address or a list of { gateway, weight } tables")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Via, E> {
                let gateway = v
                    .parse()
                    .map_err(|_| E::custom(format!("invalid gateway address `{v}`")))?;
                Ok(Via(vec![GatewayConfig { gateway, weight: 1 }]))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Via, A::Error> {
                let mut gws = Vec::new();
                while let Some(g) = seq.next_element::<GatewayConfig>()? {
                    gws.push(g);
                }
                if gws.is_empty() {
                    return Err(de::Error::custom("via needs at least one gateway"));
                }
                Ok(Via(gws))
            }
        }
        d.deserialize_any(V)
    }
}

/// `[obfuscation]`: optional traffic shaping on top of the wire format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObfuscationConfig {
    /// Number of random junk datagrams sent before each handshake message 1
    /// and before the first packet of a likely new NAT flow (0 disables).
    pub junk_count: u32,
    /// `[min, max]` byte length range for junk datagrams.
    pub junk_size: [u16; 2],
    /// Mask the 4-byte session index on outgoing packets so packets in a flow
    /// share no plaintext bytes. Receivers always accept both forms.
    pub mask_index: bool,
    /// `[min, max]` zero-padding bytes appended to encrypted IP packets
    /// (`[0, 0]` disables).
    pub pad_data: [u16; 2],
}

impl Default for ObfuscationConfig {
    fn default() -> Self {
        ObfuscationConfig {
            junk_count: 0,
            junk_size: [40, 300],
            mask_index: true,
            pad_data: [0, 0],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: LogLevel,
    pub format: LogFormat,
    pub disable_timestamp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Trace => "trace",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// `[control]`: the Unix socket `clawbula status` reads the node's status
/// from (Linux; the Android app asks the library directly).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlConfig {
    /// The socket path. `None`: `/run/clawbula/<tun device>.sock`
    /// (`clawbula.sock` with `tun.disabled`); empty: no socket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
}

/// The directory of the default book file (systemd's `StateDirectory`).
pub const BOOK_STATE_DIR: &str = "/var/lib/clawbula";

/// `[book]`: the address book's persistence and initial sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BookConfig {
    /// The book file. `None`: `/var/lib/clawbula/<tun device>.book`
    /// (`clawbula.book` with `tun.disabled`), or RAM only with a warning if
    /// that is not writable; empty: RAM only; a path: that file (an error
    /// if not writable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// A read-only file of entries merged at startup (a binary book file or
    /// a PEM bundle), for nodes without storage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    /// Hold handshakes with peers other than configured lighthouses until
    /// every trusted CA is synced (or `sync_timeout` passes).
    pub require_sync: bool,
    /// How long after startup a trusted CA counts as synced anyway.
    #[serde(with = "humantime_serde")]
    pub sync_timeout: Duration,
}

impl Default for BookConfig {
    fn default() -> Self {
        BookConfig {
            path: None,
            seed: None,
            require_sync: false,
            sync_timeout: Duration::from_secs(10),
        }
    }
}

/// Where the book is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BookLocation {
    /// The default file: fall back to RAM only if it is not writable.
    Default(PathBuf),
    /// A configured file: an error if it is not writable.
    Explicit(PathBuf),
    /// RAM only.
    Disabled,
}

impl BookConfig {
    /// Where the book of the node with TUN device `tun` (`None` with
    /// `tun.disabled`) is kept.
    pub fn location(&self, tun: Option<&str>) -> BookLocation {
        match self.path.as_deref() {
            Some("") => BookLocation::Disabled,
            Some(p) => BookLocation::Explicit(PathBuf::from(p)),
            None => BookLocation::Default(
                Path::new(BOOK_STATE_DIR).join(format!("{}.book", tun.unwrap_or("clawbula"))),
            ),
        }
    }
}

/// `[android]`: settings only the Android app reads (other drivers ignore
/// them). Split tunneling per app: with `included_apps` only those
/// packages use the VPN, with `excluded_apps` every app but those does.
/// At most one of the two may be set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AndroidConfig {
    /// Package names (`org.mozilla.firefox`).
    pub included_apps: Vec<String>,
    pub excluded_apps: Vec<String>,
    /// The DNS servers of the VPN interface. Android has no per-zone DNS:
    /// with any set, apps using the VPN resolve every name through them.
    pub dns: Vec<IpAddr>,
    /// Suffixes Android tries for names without a dot.
    pub search_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    pub outbound_action: FirewallAction,
    pub inbound_action: FirewallAction,
    pub conntrack: ConntrackConfig,
    pub outbound: Vec<FirewallRuleConfig>,
    pub inbound: Vec<FirewallRuleConfig>,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        FirewallConfig {
            outbound_action: FirewallAction::Drop,
            inbound_action: FirewallAction::Drop,
            conntrack: ConntrackConfig::default(),
            outbound: Vec::new(),
            inbound: Vec::new(),
        }
    }
}

/// What to do with a packet no rule allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    #[default]
    Drop,
    /// TCP RST, ICMP unreachable for everything else.
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConntrackConfig {
    #[serde(with = "humantime_serde")]
    pub tcp_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub udp_timeout: Duration,
    #[serde(with = "humantime_serde")]
    pub default_timeout: Duration,
    /// Lifetime of the per-thread conntrack caches; unset means 1s with
    /// more than one routine and no cache otherwise, 0 disables them.
    #[serde(with = "humantime_serde", skip_serializing_if = "Option::is_none")]
    pub routine_cache_timeout: Option<Duration>,
}

impl Default for ConntrackConfig {
    fn default() -> Self {
        ConntrackConfig {
            tcp_timeout: Duration::from_secs(12 * 60),
            udp_timeout: Duration::from_secs(3 * 60),
            default_timeout: Duration::from_secs(10 * 60),
            routine_cache_timeout: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProto {
    Any,
    Tcp,
    Udp,
    Icmp,
}

/// One `[[firewall.inbound]]` or `[[firewall.outbound]]` rule. A packet
/// matches when proto and port match, and the selectors that are set match
/// the peer (`ca_sha`, `host`, `groups`, `cidr`) and the local address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleConfig {
    pub proto: FirewallProto,
    /// Required unless `proto = "icmp"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<PortRange>,
    /// A certificate name or `"any"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The peer must have all of these groups (or `["any"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Remote address range, or `"any"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<CidrMatch>,
    /// Local address range, or `"any"`; defaults to our vpn networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cidr: Option<CidrMatch>,
    /// The issuing CA's fingerprint (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_sha: Option<String>,
}

impl FirewallRuleConfig {
    pub fn new(proto: FirewallProto, port: Option<PortRange>) -> FirewallRuleConfig {
        FirewallRuleConfig {
            proto,
            port,
            host: None,
            groups: Vec::new(),
            cidr: None,
            local_cidr: None,
            ca_sha: None,
        }
    }
}

/// A firewall rule port: a number in 1-65535, `"start-end"`, `"any"`, or
/// `"fragment"` (non-first fragments, which carry no port).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortRange {
    Any,
    Fragment,
    Range { start: u16, end: u16 },
}

impl PortRange {
    pub fn single(p: u16) -> PortRange {
        PortRange::Range { start: p, end: p }
    }
}

impl FromStr for PortRange {
    type Err = String;
    fn from_str(s: &str) -> Result<PortRange, String> {
        match s {
            "any" => return Ok(PortRange::Any),
            "fragment" => return Ok(PortRange::Fragment),
            _ => {}
        }
        let num = |t: &str| {
            let t = t.trim();
            t.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| t.parse::<u16>().ok())
                .flatten()
                .filter(|&p| p > 0)
                .ok_or_else(|| {
                    format!("invalid port `{s}`: expected a number in 1-65535, `start-end`, `any` or `fragment`")
                })
        };
        match s.split_once('-') {
            None => Ok(PortRange::single(num(s)?)),
            Some((a, b)) => {
                let (start, end) = (num(a)?, num(b)?);
                if end < start {
                    return Err(format!("invalid port range `{s}`: end is lower than start"));
                }
                Ok(PortRange::Range { start, end })
            }
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortRange::Any => f.write_str("any"),
            PortRange::Fragment => f.write_str("fragment"),
            PortRange::Range { start, end } if start == end => write!(f, "{start}"),
            PortRange::Range { start, end } => write!(f, "{start}-{end}"),
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            PortRange::Range { start, end } if start == end => s.serialize_u16(*start),
            other => s.collect_str(other),
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<PortRange, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = PortRange;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a port number, \"start-end\", \"any\" or \"fragment\"")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<PortRange, E> {
                u16::try_from(v)
                    .ok()
                    .filter(|&p| p > 0)
                    .map(PortRange::single)
                    .ok_or_else(|| {
                        E::custom(format!(
                            "port {v} out of range 1-65535 (use \"any\" for all ports)"
                        ))
                    })
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<PortRange, E> {
                self.visit_i64(i64::try_from(v).unwrap_or(-1))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<PortRange, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_any(V)
    }
}

/// A firewall rule address match: a prefix or `"any"` (both families).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrMatch {
    Any,
    Net(IpNet),
}

impl FromStr for CidrMatch {
    type Err = String;
    fn from_str(s: &str) -> Result<CidrMatch, String> {
        if s == "any" {
            return Ok(CidrMatch::Any);
        }
        s.parse::<IpNet>().map(CidrMatch::Net).map_err(|_| {
            format!("invalid CIDR `{s}`: expected an address/prefix like 10.0.0.0/8, or `any`")
        })
    }
}

impl fmt::Display for CidrMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CidrMatch::Any => f.write_str("any"),
            CidrMatch::Net(n) => write!(f, "{n}"),
        }
    }
}

impl Serialize for CidrMatch {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CidrMatch {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<CidrMatch, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(de::Error::custom)
    }
}
