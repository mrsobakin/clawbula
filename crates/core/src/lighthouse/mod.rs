//! Lighthouse configuration, keepalive scheduling, and local candidate
//! collection.
//!
//! Each node maintains a tunnel to its configured lighthouses
//! (`lighthouse.hosts`, each requiring a `static_host_map` entry). Lighthouses
//! forward traffic and handshakes between peers (`node/relay.rs`) without
//! keeping extra per-host state. Periodic test requests (`lighthouse.interval`)
//! keep NAT mappings alive and let lighthouses echo back this node's reflexive
//! underlay address as a candidate.
//!
//! [`Lighthouse`] also holds the static host map (and DNS resolution state),
//! `advertise_addrs`, allow lists, and local interface addresses.

pub mod allow_list;
pub mod remote_list;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;

pub use allow_list::{AllowList, AllowListError, LocalAllowList, RemoteAllowList};
pub use remote_list::{RemoteList, ResolveNetwork};

pub use remote_list::{HostPortError, InvalidHostPort};
use remote_list::{HostnameResults, parse_host_port};

use crate::config::Config;
use crate::overlay::Aliases;
use crate::pki::PkiState;
use crate::time::Now;

use crate::time::Instant;

/// The keepalives' interval is scaled by a random factor in `1 ± this`,
/// so they have no fixed rhythm.
pub const KEEPALIVE_JITTER: f64 = 0.2;

/// What the lighthouse side needs from the node, implemented by
/// `node/lh_io.rs`.
pub trait LighthouseIo {
    /// A test request to the lighthouse `vpn_addr`: over the tunnel, or
    /// with a handshake when there is none.
    fn send_test_to_vpn_addr(&mut self, vpn_addr: IpAddr);
}

/// Lighthouse configuration error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LighthouseError {
    #[error("lighthouse.am_lighthouse enabled on node but no port number is set in config")]
    AmLighthouseNoPort,
    #[error(
        "Unable to parse lighthouse.advertise_addrs entry (addr: {addr}, entry: {entry}): {reason}"
    )]
    AdvertiseAddr {
        addr: String,
        entry: usize,
        reason: HostPortError,
    },
    #[error("Invalid lighthouse.remote_allow_list: {0}")]
    RemoteAllowList(AllowListError),
    #[error("Invalid lighthouse.local_allow_list: {0}")]
    LocalAllowList(AllowListError),
    #[error(
        "Static host address could not be parsed (vpn address {vpn_addr}, entry {entry}): {reason}"
    )]
    StaticHostAddr {
        vpn_addr: IpAddr,
        entry: usize,
        reason: InvalidHostPort,
    },
    #[error("lighthouse {0} does not have a static_host_map entry")]
    NoStaticEntry(IpAddr),
}

/// The first of `addrs` contained in `prefixes`, trying prefixes in order.
#[cfg(test)]
pub fn find_network_union(prefixes: &[IpNet], addrs: &[IpAddr]) -> Option<IpAddr> {
    prefixes
        .iter()
        .find_map(|p| addrs.iter().find(|a| p.contains(*a)).copied())
}

/// What the lighthouse lets its [`RemoteList`]s offer as underlay addresses.
struct Filter {
    remote_allow: Arc<RemoteAllowList>,
    vpn_networks: Vec<IpNet>,
    /// So an address is judged by what the TUN routes: our alias network
    /// is ours as much as our IPv4 network.
    aliases: Aliases,
}

impl Filter {
    /// Whether `a`, or the IPv4 address of `a` as a derived alias, is in our
    /// networks: then it routes into the TUN, and is never an underlay
    /// address (a peer must not get us to send `[prefix | victim]:port`).
    fn in_vpn_networks(&self, a: IpAddr) -> bool {
        let a = self.aliases.canonical(a.to_canonical());
        self.vpn_networks.iter().any(|n| n.contains(&a))
    }

    /// Whether `to` may be used as an underlay address.
    fn should_add(&self, vpn_addrs: &[IpAddr], to: IpAddr) -> bool {
        let allow = self.remote_allow.allow(to);
        tracing::trace!(?vpn_addrs, udp_addr = %to, allow, "remote allow list: address");
        allow && !self.in_vpn_networks(to)
    }
}

/// A `lighthouse.advertise_addrs` entry. Port 0 means our listen port.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AdvertiseHost {
    Ip(IpAddr),
    /// A DNS name; resolved by the driver like static hosts.
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AdvertiseAddr {
    host: AdvertiseHost,
    port: u16,
}

pub struct Lighthouse {
    am_lighthouse: bool,
    vpn_networks: Vec<IpNet>,
    filter: Filter,

    /// Vpn addr -> remote list index, for static hosts and hosts a reload's
    /// old node had tunnels with. Several addrs of one host share the list.
    addr_map: HashMap<IpAddr, u32>,
    /// The remote lists by index.
    lists: HashMap<u32, RemoteList>,
    next_list: u32,
    local_allow_list: LocalAllowList,
    static_list: HashSet<IpAddr>,
    lighthouses: Vec<IpAddr>,
    advertise_addrs: Vec<AdvertiseAddr>,
    advertise_resolved: HashMap<String, IpAddr>,

    static_map_cadence: Duration,
    static_map_network: ResolveNetwork,
    static_map_lookup_timeout: Duration,

    interval: Duration,
    listen_port: u16,
    local_addrs: Vec<(Option<String>, IpAddr)>,
    /// Where each lighthouse last saw us.
    reflexive: BTreeMap<IpAddr, SocketAddr>,
    /// When the next keepalives to the lighthouses are due.
    next_keepalive: Option<Instant>,
}

impl std::fmt::Debug for Lighthouse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lighthouse")
            .field("am_lighthouse", &self.am_lighthouse)
            .field("lighthouses", &self.lighthouses)
            .field("static_list", &self.static_list)
            .field("reflexive", &self.reflexive)
            .finish_non_exhaustive()
    }
}

impl Lighthouse {
    /// Unless we are a lighthouse or the interval is zero, the first
    /// keepalives are due at `now`.
    pub fn from_config(
        cfg: &Config,
        pki: &PkiState,
        now: Now,
    ) -> Result<Lighthouse, LighthouseError> {
        Self::from_parts(cfg, pki.vpn_networks(), pki.overlay().aliases(), now)
    }

    #[cfg(test)]
    pub(crate) fn from_networks(
        cfg: &Config,
        vpn_networks: &[IpNet],
        now: Now,
    ) -> Result<Lighthouse, LighthouseError> {
        Self::from_parts(cfg, vpn_networks, &Aliases::EMPTY, now)
    }

    pub(crate) fn from_parts(
        cfg: &Config,
        vpn_networks: &[IpNet],
        aliases: &Aliases,
        now: Now,
    ) -> Result<Lighthouse, LighthouseError> {
        let am_lighthouse = cfg.lighthouse.am_lighthouse;
        let listen_port = cfg.listen.port;
        if am_lighthouse && listen_port == 0 {
            return Err(LighthouseError::AmLighthouseNoPort);
        }
        let filter = Filter {
            remote_allow: Arc::new(RemoteAllowList::default()),
            vpn_networks: vpn_networks.to_vec(),
            aliases: aliases.clone(),
        };
        let mut lh = Lighthouse {
            am_lighthouse,
            vpn_networks: vpn_networks.to_vec(),
            filter,
            addr_map: HashMap::new(),
            lists: HashMap::new(),
            next_list: 0,
            local_allow_list: LocalAllowList::default(),
            static_list: HashSet::new(),
            lighthouses: Vec::new(),
            advertise_addrs: Vec::new(),
            advertise_resolved: HashMap::new(),
            static_map_cadence: Duration::from_secs(30),
            static_map_network: ResolveNetwork::Ip4,
            static_map_lookup_timeout: Duration::from_millis(250),
            interval: cfg.lighthouse.interval,
            listen_port,
            local_addrs: Vec::new(),
            reflexive: BTreeMap::new(),
            next_keepalive: None,
        };
        lh.configure(cfg)?;
        if interval_too_long(am_lighthouse, cfg.lighthouse.interval) {
            tracing::warn!(
                interval = %crate::logging::Dur(cfg.lighthouse.interval),
                "lighthouse.interval is above 25 s: common NATs forget the mapping to the lighthouses in between, and what peers send us through them stops getting through"
            );
        } else if interval_past_dead_peer(am_lighthouse, cfg.lighthouse.interval) {
            tracing::warn!(
                interval = %crate::logging::Dur(cfg.lighthouse.interval),
                "lighthouse.interval, jittered, may exceed the dead peer timeout (20 s): after a network change a tunnel may rehandshake before the lighthouse tells us where we are now"
            );
        }
        // Lighthouses listing each other keep tunnels to them too, so their
        // books sync directly.
        if !lh.lighthouses.is_empty() && !lh.interval.is_zero() {
            lh.next_keepalive = Some(now.mono);
        }
        Ok(lh)
    }

    /// Applies the config sections the lighthouse owns.
    fn configure(&mut self, c: &Config) -> Result<(), LighthouseError> {
        let lh = &c.lighthouse;

        let mut adv = Vec::with_capacity(lh.advertise_addrs.len());
        for (i, raw_addr) in lh.advertise_addrs.iter().enumerate() {
            let (host, port) =
                parse_host_port(raw_addr).map_err(|reason| LighthouseError::AdvertiseAddr {
                    addr: raw_addr.clone(),
                    entry: i + 1,
                    reason,
                })?;
            let host = match host.parse::<IpAddr>() {
                Ok(a) => {
                    let a = a.to_canonical();
                    if self.filter.in_vpn_networks(a) {
                        tracing::warn!(
                            addr = raw_addr.as_str(),
                            entry = i + 1,
                            "ignoring a lighthouse.advertise_addrs entry inside the overlay network range"
                        );
                        continue;
                    }
                    AdvertiseHost::Ip(a)
                }
                Err(_) => AdvertiseHost::Name(host.to_string()),
            };
            adv.push(AdvertiseAddr { host, port });
        }
        self.advertise_addrs = adv;

        let ral = RemoteAllowList::from_config(&lh.remote_allow_list)
            .map_err(LighthouseError::RemoteAllowList)?;
        self.filter.remote_allow = Arc::new(ral);

        self.local_allow_list =
            LocalAllowList::from_config(&lh.local_allow_list, "lighthouse.local_allow_list")
                .map_err(LighthouseError::LocalAllowList)?;

        let mut static_list = HashSet::new();
        self.load_static_map(c, &mut static_list)?;
        self.static_list = static_list;

        self.lighthouses = self.parse_lighthouses(c)?;
        Ok(())
    }

    fn parse_lighthouses(&self, c: &Config) -> Result<Vec<IpAddr>, LighthouseError> {
        let out = c.lighthouse.hosts.clone();
        for &addr in &out {
            if !self.filter.in_vpn_networks(addr) {
                tracing::warn!(
                    vpn_addr = %addr,
                    networks = %crate::logging::List(&self.vpn_networks),
                    "lighthouse is not within our networks: discovery works, but traffic to it will not"
                );
            }
        }
        if !self.am_lighthouse && out.is_empty() {
            tracing::warn!(
                "no lighthouse.hosts: tunnels can only be started to static_host_map entries"
            );
        }
        if let Some(missing) = out.iter().find(|a| !self.static_list.contains(a)) {
            return Err(LighthouseError::NoStaticEntry(*missing));
        }
        Ok(out)
    }

    fn load_static_map(
        &mut self,
        c: &Config,
        static_list: &mut HashSet<IpAddr>,
    ) -> Result<(), LighthouseError> {
        self.static_map_cadence = c.static_map.cadence;
        self.static_map_network = c.static_map.network;
        self.static_map_lookup_timeout = c.static_map.lookup_timeout;

        for (i, (&vpn_addr, remote_addrs)) in c.static_host_map.iter().enumerate() {
            if !self.filter.in_vpn_networks(vpn_addr) {
                tracing::warn!(
                    vpn_addr = %vpn_addr,
                    networks = %crate::logging::List(&self.vpn_networks),
                    entry = i + 1,
                    "static_host_map entry is not within our networks: traffic to it will not work"
                );
            }
            let hr = HostnameResults::new(remote_addrs).map_err(|reason| {
                LighthouseError::StaticHostAddr {
                    vpn_addr,
                    entry: i + 1,
                    reason,
                }
            })?;
            let id = self.remote_list_for(&[vpn_addr]);
            if let Some(l) = self.lists.get_mut(&id) {
                l.hr = Some(hr);
            }
            static_list.insert(vpn_addr);
        }
        Ok(())
    }

    /// The remote list shared by `all_addrs`, created if missing. A list
    /// found through a secondary address is also mapped under the primary.
    fn remote_list_for(&mut self, all_addrs: &[IpAddr]) -> u32 {
        for (i, addr) in all_addrs.iter().enumerate() {
            if let Some(&am) = self.addr_map.get(addr) {
                if i != 0 {
                    self.addr_map.insert(all_addrs[0], am);
                }
                return am;
            }
        }
        let id = self.next_list;
        self.next_list = self.next_list.wrapping_add(1);
        self.lists.insert(id, RemoteList::new(all_addrs));
        for addr in all_addrs {
            self.addr_map.insert(*addr, id);
        }
        id
    }

    /// The list of the host with `vpn_addrs`, if it is a static or
    /// inherited host.
    fn list_of(&self, vpn_addrs: &[IpAddr]) -> Option<&RemoteList> {
        vpn_addrs
            .iter()
            .find_map(|a| self.addr_map.get(a))
            .and_then(|id| self.lists.get(id))
    }

    /// The underlay addresses known for the host with `vpn_addrs` before
    /// any handshake: its static (allow-listed) and inherited ones.
    pub fn remote_addrs(&self, vpn_addrs: &[IpAddr]) -> Vec<SocketAddr> {
        self.list_of(vpn_addrs).map_or_else(Vec::new, |l| {
            l.copy_addrs(|vpns, to| self.filter.should_add(vpns, to))
        })
    }

    /// The host's full vpn address list as its remote list knows it (else
    /// `vpn_addrs`).
    pub fn remote_vpn_addrs(&self, vpn_addrs: &[IpAddr]) -> Vec<IpAddr> {
        self.list_of(vpn_addrs)
            .map_or_else(|| vpn_addrs.to_vec(), |l| l.vpn_addrs())
    }

    /// Records the full vpn address list a handshake revealed for its host.
    pub fn refresh_remote(&mut self, vpn_addrs: &[IpAddr]) {
        let id = vpn_addrs.iter().find_map(|a| self.addr_map.get(a)).copied();
        if let Some(l) = id.and_then(|id| self.lists.get_mut(&id)) {
            l.refresh_from_handshake(vpn_addrs);
        }
    }

    pub fn am_lighthouse(&self) -> bool {
        self.am_lighthouse
    }

    pub fn lighthouses(&self) -> &[IpAddr] {
        &self.lighthouses
    }

    pub fn is_lighthouse_addr(&self, vpn: IpAddr) -> bool {
        self.lighthouses.contains(&vpn)
    }

    pub fn is_any_lighthouse_addr(&self, vpns: &[IpAddr]) -> bool {
        vpns.iter().any(|v| self.lighthouses.contains(v))
    }

    pub fn is_static_host(&self, vpn: IpAddr) -> bool {
        self.static_list.contains(&vpn)
    }

    pub fn remote_allow_list(&self) -> Arc<RemoteAllowList> {
        self.filter.remote_allow.clone()
    }

    pub fn local_allow_list(&self) -> &LocalAllowList {
        &self.local_allow_list
    }

    #[cfg(test)]
    pub fn update_interval(&self) -> Duration {
        self.interval
    }

    /// The `lighthouse.advertise_addrs` currently usable (resolved, with the
    /// listen port filled in).
    pub fn advertise_addrs(&self) -> Vec<SocketAddr> {
        self.advertise_addrs
            .iter()
            .filter_map(|a| {
                let ip = match &a.host {
                    AdvertiseHost::Ip(ip) => *ip,
                    AdvertiseHost::Name(n) => *self.advertise_resolved.get(n)?,
                };
                let port = if a.port == 0 {
                    self.listen_port
                } else {
                    a.port
                };
                Some(SocketAddr::new(ip, port))
            })
            .collect()
    }

    /// Where a reload's old node reached the host with `vpn_addrs`, for
    /// the new node's first handshake with it.
    pub fn inherit_remote(&mut self, vpn_addrs: &[IpAddr], addr: SocketAddr) {
        if self.filter.should_add(vpn_addrs, addr.ip()) {
            let id = self.remote_list_for(vpn_addrs);
            if let Some(l) = self.lists.get_mut(&id) {
                l.inherit(addr);
            }
        }
    }

    /// The host with `vpns` has no tunnel left: forget what a reload
    /// inherited of it (a static host's list stays).
    pub fn delete_vpn_addrs(&mut self, vpns: &[IpAddr]) {
        if vpns.iter().any(|a| self.static_list.contains(a)) {
            return;
        }
        for a in vpns {
            self.addr_map.remove(a);
        }
        let used: HashSet<u32> = self.addr_map.values().copied().collect();
        self.lists.retain(|id, _| used.contains(id));
    }

    /// The known addresses of `vpn`, if it is a static or inherited host.
    pub fn query(&self, vpn: IpAddr) -> Option<Vec<SocketAddr>> {
        self.addr_map.get(&vpn)?;
        Some(self.remote_addrs(&[vpn]))
    }

    /// Interface addresses, without interface names.
    pub fn set_local_addrs(&mut self, addrs: Vec<IpAddr>) {
        self.local_addrs = addrs.into_iter().map(|a| (None, a)).collect();
    }

    /// Like [`Lighthouse::set_local_addrs`], with names for the `interfaces:`
    /// rules of `lighthouse.local_allow_list`.
    pub fn set_local_interfaces(&mut self, interfaces: Vec<(String, Vec<IpAddr>)>) {
        self.local_addrs = interfaces
            .into_iter()
            .flat_map(|(name, addrs)| addrs.into_iter().map(move |a| (Some(name.clone()), a)))
            .collect();
    }

    #[cfg(test)]
    pub(crate) fn local_addrs(&self) -> Vec<IpAddr> {
        self.local_addrs.iter().map(|(_, a)| *a).collect()
    }

    /// The real bound port (`listen.port` may be 0).
    pub fn set_listen_port(&mut self, port: u16) {
        self.listen_port = port;
    }

    /// DNS names the driver must resolve, each with its re-resolve cadence:
    /// `static_host_map` names and `lighthouse.advertise_addrs` names. Results
    /// are filtered by `static_map.network` when they are set.
    pub fn hostnames_to_resolve(&self) -> Vec<(String, Duration)> {
        let mut names: Vec<String> = Vec::new();
        for vpn in &self.static_list {
            if let Some(inner) = self.addr_map.get(vpn).and_then(|id| self.lists.get(id))
                && let Some(hr) = &inner.hr
            {
                names.extend(hr.dns_names().map(str::to_string));
            }
        }
        for a in &self.advertise_addrs {
            if let AdvertiseHost::Name(n) = &a.host {
                names.push(n.clone());
            }
        }
        names.sort_unstable();
        names.dedup();
        names
            .into_iter()
            .map(|n| (n, self.static_map_cadence))
            .collect()
    }

    pub fn static_map_lookup_timeout(&self) -> Duration {
        self.static_map_lookup_timeout
    }

    pub fn static_map_network(&self) -> ResolveNetwork {
        self.static_map_network
    }

    /// A DNS result for `name`. An empty `addrs` (failed lookup) drops the
    /// name's addresses until the next successful lookup.
    pub fn set_resolved(&mut self, name: &str, addrs: Vec<IpAddr>) {
        for vpn in &self.static_list {
            if let Some(inner) = self.addr_map.get(vpn).and_then(|id| self.lists.get_mut(id))
                && let Some(hr) = inner.hr.as_mut()
            {
                hr.set_resolved(name, &addrs, self.static_map_network);
            }
        }
        if self
            .advertise_addrs
            .iter()
            .any(|a| a.host == AdvertiseHost::Name(name.to_string()))
        {
            // Only the first address of the lookup is advertised.
            match addrs.first().map(|a| a.to_canonical()) {
                Some(a) if self.filter.in_vpn_networks(a) => {
                    tracing::warn!(
                        addr = name,
                        "ignoring a lighthouse.advertise_addrs entry inside the overlay network range"
                    );
                    self.advertise_resolved.remove(name);
                }
                Some(a) => {
                    self.advertise_resolved.insert(name.to_string(), a);
                }
                None => {
                    tracing::warn!(
                        addr = name,
                        "lighthouse.advertise_addrs entry did not resolve, not advertising it"
                    );
                    self.advertise_resolved.remove(name);
                }
            }
        }
    }

    // ---- keepalives and our addresses -----------------------------------

    pub fn poll_timeout(&self) -> Option<Instant> {
        self.next_keepalive
    }

    pub fn handle_timeout(&mut self, now: Now, io: &mut impl LighthouseIo) {
        if self.next_keepalive.is_some_and(|t| now.mono >= t) {
            self.keepalive(now, io);
        }
    }

    /// Sends a test request to every configured lighthouse and schedules the
    /// next keepalive after a jittered interval.
    pub fn keepalive(&mut self, now: Now, io: &mut impl LighthouseIo) {
        if self.next_keepalive.is_none() {
            return;
        }
        for &lh in &self.lighthouses {
            io.send_test_to_vpn_addr(lh);
        }
        self.next_keepalive =
            Some(now.mono + crate::random::jitter(self.interval, KEEPALIVE_JITTER));
    }

    /// Clears stale reflexive addresses after a network change and triggers
    /// immediate lighthouse keepalives.
    pub fn network_change(&mut self, now: Now, io: &mut impl LighthouseIo) {
        self.reflexive.clear();
        self.keepalive(now, io);
    }

    /// Records the reflexive underlay address `seen` reported by lighthouse
    /// `lh`; returns true if `own_candidates()` changed.
    pub fn seen(&mut self, lh: IpAddr, seen: SocketAddr) -> bool {
        if !self.lighthouses.contains(&lh) || self.filter.in_vpn_networks(seen.ip()) {
            return false;
        }
        let seen = SocketAddr::new(seen.ip().to_canonical(), seen.port());
        let before = self.own_candidates();
        self.reflexive.insert(lh, seen);
        self.own_candidates() != before
    }

    /// Returns up to [`MAX_CANDIDATES`](crate::node::path::MAX_CANDIDATES)
    /// underlay candidates in priority order: `advertise_addrs`, reflexive
    /// addresses reported by lighthouses, then allowed local interface
    /// addresses on the listen port.
    pub fn own_candidates(&self) -> Vec<SocketAddr> {
        let mut out = self.advertise_addrs();
        out.extend(self.reflexive.values());
        for (name, a) in &self.local_addrs {
            let a = a.to_canonical();
            if is_loopback_or_link_local(a) {
                continue;
            }
            if let Some(n) = name
                && self.local_allow_list.interface_rule(n) == Some(false)
            {
                continue;
            }
            let allow = self.local_allow_list.allow(a);
            tracing::trace!(local_addr = %a, allowed = allow, "local allow list: address");
            if !allow || self.filter.in_vpn_networks(a) {
                continue;
            }
            out.push(SocketAddr::new(a, self.listen_port));
        }
        let mut seen = HashSet::new();
        out.retain(|a| seen.insert(*a));
        out.truncate(crate::node::path::MAX_CANDIDATES);
        out
    }
}

/// Whether `interval` lets common NATs forget the mapping to the
/// lighthouses between keepalives.
pub(crate) fn interval_too_long(am_lighthouse: bool, interval: Duration) -> bool {
    !am_lighthouse && interval > crate::node::punch::IDLE_PUNCH_AFTER
}

/// Returns true if `interval`, once jittered, could exceed the dead-peer
/// timeout (which violates the timer ordering assumed by recovery).
pub(crate) fn interval_past_dead_peer(am_lighthouse: bool, interval: Duration) -> bool {
    !am_lighthouse
        && interval.mul_f64(1.0 + KEEPALIVE_JITTER) >= crate::node::tunnel::DEAD_PEER_TIMEOUT
}

/// Local addresses that are never advertised.
fn is_loopback_or_link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}
