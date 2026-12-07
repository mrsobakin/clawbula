//! The stateful overlay firewall. A node builds it once from `firewall.*`
//! config; [`Firewall::check`] takes `&self` and runs on every data-plane
//! thread. Expired conntrack entries are never honoured, so
//! [`Firewall::purge_expired`] only bounds memory.

mod config;
mod conntrack;
pub(crate) mod prefix;
mod rules;

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use ipnet::{IpNet, Ipv6Net};
use sha2::{Digest, Sha256};

pub use config::{RuleSink, add_rules};
pub use conntrack::ConntrackCache;

use crate::config::{FirewallAction, FirewallConfig};
use crate::overlay::{Aliases, Overlay, Relation};
use crate::packet::{
    IP_PROTOCOL_ICMP, IP_PROTOCOL_ICMPV6, IP_PROTOCOL_TCP, IP_PROTOCOL_UDP, ParsedPacket,
};
use crate::time::Instant;
use config::fmt_list;
use conntrack::{Conn, Conntrack, FlowKey};
use prefix::Prefix;
use rules::{FirewallTable, LocalCidrDefaults, RuleTarget};

pub const PROTO_ANY: u8 = 0;
pub const PORT_ANY: i32 = 0;
/// Matches non-first fragments, which carry no ports.
pub const PORT_FRAGMENT: i32 = -1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DropReason {
    /// A vpn address of the peer outside our vpn networks.
    #[error("remote address is not within a network that we handle")]
    PeerRejected,
    #[error("remote address is not in remote certificate networks")]
    InvalidRemoteIp,
    #[error("local address is not in list of handled local addresses")]
    InvalidLocalIp,
    #[error("no matching rule in firewall table")]
    NoMatchingRule,
}

#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    #[error("{0}")]
    Config(String),
    #[error("unknown protocol {0}")]
    UnknownProtocol(u8),
    #[error("start port was lower than end port")]
    InvalidPortRange,
    #[error("{0}")]
    InvalidCidr(String),
}

/// How an address in a peer's certificate relates to us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkType {
    Vpn,
    VpnPeer,
    Unsafe,
    /// Another member's overlay address: never accepted from this peer, even
    /// inside one of its unsafe networks.
    Overlay,
}

/// The remote addresses a peer may use, derived from its certificate once
/// when the tunnel comes up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerNetworks(PeerNets);

#[derive(Debug, Clone, PartialEq, Eq)]
enum PeerNets {
    /// The remote address must equal this one or its derived IPv6 alias.
    Single(IpAddr, Option<IpAddr>),
    /// Longest prefix match, sorted by descending prefix length.
    Table(Vec<(Prefix, NetworkType)>),
}

impl PeerNetworks {
    /// Unsafe networks inside the overlay range are ignored, and the overlay
    /// range is cut out of the ones containing it (see [`crate::overlay`]).
    /// A derived IPv6 alias counts as its IPv4 address.
    pub fn new(
        my_vpn_networks: &[IpNet],
        overlay: &Overlay,
        peer_networks: &[IpNet],
        peer_unsafe_networks: &[IpNet],
    ) -> PeerNetworks {
        let in_mine = |a: IpAddr| my_vpn_networks.iter().any(|n| n.contains(&a));
        let unsafe_nets: Vec<IpNet> = peer_unsafe_networks
            .iter()
            .filter(|n| overlay.relation(n) != Relation::Inside)
            .copied()
            .collect();
        let aliases = overlay.aliases();
        let alias = |a: IpAddr| aliases.aliases_of([&a]).next();
        if let [only] = peer_networks
            && unsafe_nets.is_empty()
            && in_mine(only.addr())
        {
            return PeerNetworks(PeerNets::Single(only.addr(), alias(only.addr())));
        }

        let mut t: Vec<(Prefix, NetworkType)> = Vec::new();
        // A prefix inserted twice takes the later type: host entries come last.
        let mut insert = |n: Prefix, ty: NetworkType| match t.iter_mut().find(|(e, _)| *e == n) {
            Some(e) => e.1 = ty,
            None => t.push((n, ty)),
        };
        for n in overlay.inside_any(&unsafe_nets) {
            insert(Prefix::new(n), NetworkType::Overlay);
        }
        for n in &unsafe_nets {
            insert(Prefix::new(n), NetworkType::Unsafe);
        }
        for n in peer_networks {
            let a = n.addr();
            let ty = if in_mine(a) {
                NetworkType::Vpn
            } else {
                NetworkType::VpnPeer
            };
            insert(Prefix::host(a), ty);
            if let Some(v6) = alias(a) {
                insert(Prefix::host(v6), ty);
            }
        }
        t.sort_by_key(|e| std::cmp::Reverse(e.0.len()));
        PeerNetworks(PeerNets::Table(t))
    }

    pub fn lookup(&self, addr: IpAddr) -> Option<NetworkType> {
        match &self.0 {
            PeerNets::Single(a, alias) => {
                (*a == addr || *alias == Some(addr)).then_some(NetworkType::Vpn)
            }
            PeerNets::Table(t) => t.iter().find(|(n, _)| n.contains(addr)).map(|e| e.1),
        }
    }

    #[cfg(test)]
    pub fn is_single(&self) -> bool {
        matches!(self.0, PeerNets::Single(..))
    }

    #[inline]
    fn check_remote(&self, addr: IpAddr) -> Result<(), DropReason> {
        match &self.0 {
            PeerNets::Single(a, alias) if *a == addr || *alias == Some(addr) => Ok(()),
            PeerNets::Single(..) => Err(DropReason::InvalidRemoteIp),
            PeerNets::Table(_) => match self.lookup(addr) {
                None | Some(NetworkType::Overlay) => Err(DropReason::InvalidRemoteIp),
                Some(NetworkType::VpnPeer) => Err(DropReason::PeerRejected),
                Some(NetworkType::Vpn | NetworkType::Unsafe) => Ok(()),
            },
        }
    }
}

/// Conntrack identity of a peer: first 8 bytes of SHA-256 over its public key.
/// Rekeys and renewed certificates with the same key keep their flows.
pub fn peer_id(public_key: &[u8]) -> u64 {
    let d = Sha256::digest(public_key);
    u64::from_be_bytes(d[..8].try_into().expect("8 bytes"))
}

/// A packet's addresses with derived aliases mapped to IPv4, for CIDR rules.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Canon {
    pub remote: IpAddr,
    pub local: IpAddr,
}

/// What [`Firewall::check`] needs to know about the peer, borrowed from the
/// tunnel state.
#[derive(Debug, Clone, Copy)]
pub struct PeerInfo<'a> {
    /// Part of the conntrack key, so flows never cross peers.
    pub id: u64,
    pub networks: &'a PeerNetworks,
    pub name: &'a str,
    pub groups: &'a [String],
    /// Hex fingerprint of the issuing CA, matched by `ca_sha`.
    pub issuer: &'a str,
    /// Only used in log fields.
    pub vpn_addrs: &'a [IpAddr],
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    pub incoming: bool,
    pub proto: u8,
    /// Inclusive; [`PORT_ANY`] and [`PORT_FRAGMENT`] are special.
    pub start_port: i32,
    pub end_port: i32,
    pub groups: Vec<String>,
    pub host: String,
    pub cidr: String,
    pub local_cidr: String,
    pub ca_sha: String,
}

pub struct Firewall {
    conntrack: Conntrack,
    in_rules: FirewallTable,
    out_rules: FirewallTable,

    inbound_send_reject: bool,
    outbound_send_reject: bool,

    tcp_timeout: Duration,
    udp_timeout: Duration,
    default_timeout: Duration,

    /// Local addresses we accept, longest prefix first. Overlay networks
    /// inside our unsafe networks are rejected: an exit never relays into
    /// the overlay.
    routable_networks: Vec<(Prefix, bool)>,
    /// Our vpn networks and their derived aliases.
    assigned_networks: Vec<IpNet>,
    unsafe_networks: Vec<IpNet>,
    /// CIDR rules for an IPv4 address also match its derived alias.
    aliases: Aliases,

    /// Every rule as a string; the rule hashes are computed over it.
    rules: String,
}

impl fmt::Debug for Firewall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Firewall")
            .field("rule_hashes", &self.rule_hashes())
            .field("inbound_send_reject", &self.inbound_send_reject)
            .field("outbound_send_reject", &self.outbound_send_reject)
            .finish_non_exhaustive()
    }
}

impl Firewall {
    /// An empty firewall: every packet is dropped until rules are added. The
    /// overlay range is subtracted from `my_unsafe_networks`. `my_alias` is
    /// our derived alias as the TUN uses it (`None` with `tun.ipv6 = false`
    /// or a `tun.mtu` too small for IPv6): only then is it a local address.
    pub fn new(
        tcp_timeout: Duration,
        udp_timeout: Duration,
        default_timeout: Duration,
        my_vpn_networks: &[IpNet],
        my_alias: Option<Ipv6Net>,
        my_unsafe_networks: &[IpNet],
        overlay: &Overlay,
    ) -> Firewall {
        let unsafe_nets: Vec<IpNet> = my_unsafe_networks
            .iter()
            .filter(|n| overlay.relation(n) != Relation::Inside)
            .copied()
            .collect();
        let mut routable_networks: Vec<(Prefix, bool)> = overlay
            .inside_any(&unsafe_nets)
            .map(|n| (Prefix::new(n), false))
            .collect();
        routable_networks.extend(unsafe_nets.iter().map(|n| (Prefix::new(n), true)));
        let aliases = overlay.aliases();
        let assigned: Vec<IpNet> = my_vpn_networks
            .iter()
            .copied()
            .chain(my_alias.map(IpNet::V6))
            .collect();
        routable_networks.extend(assigned.iter().map(|n| (Prefix::host(n.addr()), true)));
        routable_networks.sort_by_key(|e| std::cmp::Reverse(e.0.len()));
        Firewall {
            conntrack: Conntrack::new(),
            in_rules: FirewallTable::default(),
            out_rules: FirewallTable::default(),
            inbound_send_reject: false,
            outbound_send_reject: false,
            tcp_timeout,
            udp_timeout,
            default_timeout,
            routable_networks,
            assigned_networks: assigned,
            unsafe_networks: my_unsafe_networks.to_vec(),
            aliases: aliases.clone(),
            rules: String::new(),
        }
    }

    pub fn from_config(
        cfg: &FirewallConfig,
        my_vpn_networks: &[IpNet],
        my_alias: Option<Ipv6Net>,
        my_unsafe_networks: &[IpNet],
        overlay: &Overlay,
    ) -> Result<Firewall, FirewallError> {
        let ct = &cfg.conntrack;
        let mut fw = Firewall::new(
            ct.tcp_timeout,
            ct.udp_timeout,
            ct.default_timeout,
            my_vpn_networks,
            my_alias,
            my_unsafe_networks,
            overlay,
        );
        fw.inbound_send_reject = cfg.inbound_action == FirewallAction::Reject;
        fw.outbound_send_reject = cfg.outbound_action == FirewallAction::Reject;

        add_rules(false, &cfg.outbound, &mut fw)?;
        add_rules(true, &cfg.inbound, &mut fw)?;
        Ok(fw)
    }

    pub fn add_rule(&mut self, r: &Rule) -> Result<(), FirewallError> {
        let (mut start, mut end) = (r.start_port, r.end_port);
        let incoming = r.incoming;
        let table = if incoming {
            &mut self.in_rules
        } else {
            &mut self.out_rules
        };
        let fp = match r.proto {
            IP_PROTOCOL_TCP => &mut table.tcp,
            IP_PROTOCOL_UDP => &mut table.udp,
            IP_PROTOCOL_ICMP | IP_PROTOCOL_ICMPV6 => {
                if start != PORT_ANY {
                    tracing::warn!(
                        start_port = start,
                        "ignoring port specification for ICMP firewall rule"
                    );
                }
                start = PORT_ANY;
                end = PORT_ANY;
                &mut table.icmp
            }
            PROTO_ANY => &mut table.any_proto,
            p => return Err(FirewallError::UnknownProtocol(p)),
        };

        // One line per rule; the rule hashes are computed over these lines.
        let groups = fmt_list(&r.groups);
        self.rules.push_str(&format!(
            "incoming: {incoming}, proto: {}, start_port: {start}, end_port: {end}, groups: {groups}, host: {}, cidr: {}, local_cidr: {}, ca_sha: {}\n",
            r.proto, r.host, r.cidr, r.local_cidr, r.ca_sha
        ));
        tracing::trace!(
            direction = if incoming { "incoming" } else { "outgoing" },
            proto = r.proto,
            start_port = start,
            end_port = end,
            groups = %groups,
            host = %r.host,
            cidr = %r.cidr,
            local_cidr = %r.local_cidr,
            ca_sha = %r.ca_sha,
            "firewall rule added"
        );

        let defaults = LocalCidrDefaults {
            any: self.unsafe_networks.is_empty(),
            assigned: &self.assigned_networks,
        };
        let target = RuleTarget {
            groups: &r.groups,
            host: &r.host,
            cidr: &r.cidr,
            local_cidr: &r.local_cidr,
            ca_sha: &r.ca_sha,
        };
        fp.add_rule(start, end, &target, &defaults)
    }

    /// Checks whether `packet` is permitted (`Ok(())`) or must be dropped.
    /// `incoming` is true for packets received from `peer`.
    pub fn check(
        &self,
        now: Instant,
        packet: &ParsedPacket,
        incoming: bool,
        peer: &PeerInfo<'_>,
        cache: Option<&mut ConntrackCache>,
    ) -> Result<(), DropReason> {
        // Before conntrack, so a peer cannot use another peer's addresses.
        peer.networks.check_remote(packet.remote_addr)?;

        if !self
            .routable_networks
            .iter()
            .find(|(n, _)| n.contains(packet.local_addr))
            .is_some_and(|e| e.1)
        {
            return Err(DropReason::InvalidLocalIp);
        }

        let key = FlowKey::new(packet, peer.id);
        if self.in_conns(now, &key, packet.protocol, cache) {
            return Ok(());
        }

        let table = if incoming {
            &self.in_rules
        } else {
            &self.out_rules
        };
        let canon = Canon {
            remote: self.aliases.canonical(packet.remote_addr),
            local: self.aliases.canonical(packet.local_addr),
        };
        if !table.matches(packet, &canon, incoming, peer) {
            return Err(DropReason::NoMatchingRule);
        }

        // Track accepted flows: conntrack is cheaper than rules. If the table
        // is full, pass the packet untracked rather than dropping—otherwise a
        // flooding peer could block new flows for everyone.
        if !self.add_conn(now, key, packet.protocol) {
            tracing::trace!(?key, "conntrack full, flow not tracked");
        }
        Ok(())
    }

    #[inline]
    fn timeout_for(&self, proto: u8) -> Duration {
        match proto {
            IP_PROTOCOL_TCP => self.tcp_timeout,
            IP_PROTOCOL_UDP => self.udp_timeout,
            _ => self.default_timeout,
        }
    }

    fn in_conns(
        &self,
        now: Instant,
        key: &FlowKey,
        proto: u8,
        cache: Option<&mut ConntrackCache>,
    ) -> bool {
        let cache = match cache {
            Some(c) => {
                c.tick(now);
                if c.contains(key) {
                    return true;
                }
                Some(c)
            }
            None => None,
        };

        {
            let mut shard = self.conntrack.shard(key).lock();
            let Some(c) = shard.map.get_mut(key) else {
                return false;
            };
            if c.expires <= now {
                shard.map.remove(key);
                return false;
            }
            c.expires = now + self.timeout_for(proto);
        }

        if let Some(c) = cache {
            c.insert(*key);
        }
        true
    }

    fn add_conn(&self, now: Instant, key: FlowKey, proto: u8) -> bool {
        let conn = Conn {
            expires: now + self.timeout_for(proto),
        };
        self.conntrack.insert(now, key, conn)
    }

    /// Drops expired entries and returns how many; call about once a second
    /// from the timer tick.
    pub fn purge_expired(&self, now: Instant) -> usize {
        self.conntrack.purge_expired(now)
    }

    /// Forgets every tracked connection of the peer with conntrack id `peer`
    /// ([`peer_id`]): its sessions were evicted, so its flows must be
    /// established again. Returns how many entries were removed.
    pub fn flush_peer(&self, peer: u64) -> usize {
        self.conntrack.remove_peer(peer)
    }

    #[cfg(test)]
    pub fn conntrack_len(&self) -> usize {
        self.conntrack.len()
    }

    #[cfg(test)]
    pub fn reset_conntrack(&self) {
        self.conntrack.clear();
    }

    /// Dropped inbound packets get a reject packet back (see
    /// [`crate::packet::create_reject_packet`]).
    pub fn inbound_send_reject(&self) -> bool {
        self.inbound_send_reject
    }

    /// Dropped outbound packets get a reject packet written back to the tun.
    pub fn outbound_send_reject(&self) -> bool {
        self.outbound_send_reject
    }

    #[cfg(test)]
    pub fn tcp_timeout(&self) -> Duration {
        self.tcp_timeout
    }

    #[cfg(test)]
    pub fn udp_timeout(&self) -> Duration {
        self.udp_timeout
    }

    #[cfg(test)]
    pub fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    #[cfg(test)]
    pub fn unsafe_networks(&self) -> &[IpNet] {
        &self.unsafe_networks
    }

    pub fn rule_hash(&self) -> String {
        hex::encode(Sha256::digest(self.rules.as_bytes()))
    }

    pub fn rule_hash_fnv(&self) -> u32 {
        let mut h: u32 = 0x811c_9dc5;
        for b in self.rules.bytes() {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }

    pub fn rule_hashes(&self) -> String {
        format!("SHA:{},FNV:{}", self.rule_hash(), self.rule_hash_fnv())
    }
}

impl RuleSink for Firewall {
    fn add_rule(&mut self, rule: &Rule) -> Result<(), FirewallError> {
        Firewall::add_rule(self, rule)
    }
}

/// Period of a per-thread [`ConntrackCache`]: `routine_cache_timeout` if set,
/// else 1s with several routines and 0 (no cache) with one.
pub fn conntrack_cache_timeout(cfg: &FirewallConfig, routines: usize) -> Duration {
    match cfg.conntrack.routine_cache_timeout {
        Some(t) => t,
        None if routines > 1 => Duration::from_secs(1),
        None => Duration::ZERO,
    }
}
