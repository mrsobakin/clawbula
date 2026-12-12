//! In-memory network simulator for node tests (underlay, NATs, fake clock, and fake TUNs).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;

use super::datapath::{self, Lane, Reach, TunIn};
use super::released;
use super::{HEADROOM, KeyTable, Node, TAILROOM, Transmit};
use crate::cert::Certificate;
use crate::cert::test_helpers::{TestCa, new_test_ca_derived, try_new_test_cert};
use crate::config::{self, Config};
use crate::packet::set_transport_checksum;
use crate::pki::PkiMaterial;
use crate::time::{Instant, Now};

#[derive(Debug, Clone)]
pub struct Datagram {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub data: Vec<u8>,
}

/// Collects one node's outbound UDP and TUN traffic.
#[derive(Default)]
pub struct Sink {
    pub udp: Vec<(SocketAddr, Vec<u8>)>,
    pub tun: Vec<Vec<u8>>,
    /// When set, [`Transmit::udp_buffer`] lends this buffer (zero-copy send path).
    pub lend: Option<Vec<u8>>,
    pub lent: usize,
    pub keys: Vec<super::SortKey>,
    /// Socket generation returned by [`Transmit::epoch`]; bumped by [`Sim::network_changed`].
    pub epoch: u64,
}

impl Transmit for Sink {
    fn send_udp(&mut self, dst: SocketAddr, data: &[u8]) {
        self.udp.push((dst, data.to_vec()));
    }
    fn write_tun(&mut self, packet: &[u8]) {
        self.tun.push(packet.to_vec());
    }
    fn write_tun_ordered(&mut self, packet: &[u8], key: super::SortKey) {
        self.keys.push(key);
        self.tun.push(packet.to_vec());
    }
    fn udp_buffer(&mut self) -> Option<&mut [u8]> {
        self.lend.as_deref_mut()
    }
    fn commit_udp_buffer(&mut self, dst: SocketAddr, start: usize, len: usize) {
        let b = self.lend.as_ref().expect("commit without a lent buffer");
        self.udp.push((dst, b[start..start + len].to_vec()));
        self.lent += 1;
    }
    fn epoch(&self) -> u64 {
        self.epoch
    }
}

pub struct Ca {
    pub ca: TestCa,
    pub not_before: u64,
    pub not_after: u64,
}

impl Ca {
    pub fn new(now: Now) -> Ca {
        Ca::with_derived(now, None)
    }

    /// [`Ca::new`] with a `derivedV6` prefix (outside its `fd00::/8`).
    pub fn with_derived(now: Now, derived_v6: Option<&str>) -> Ca {
        let s = now.unix_secs();
        let networks: Vec<IpNet> = ["10.0.0.0/8", "172.1.1.0/24", "fd00::/8"]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect();
        let unsafe_networks: Vec<IpNet> = ["0.0.0.0/0", "::/0"]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect();
        Ca {
            ca: new_test_ca_derived(
                s - 3600,
                s + 365 * 86400,
                &networks,
                &unsafe_networks,
                &[],
                derived_v6.map(|p| p.parse().unwrap()),
            ),
            not_before: s - 60,
            not_after: s + 30 * 86400,
        }
    }

    pub fn host(
        &self,
        name: &str,
        networks: &[&str],
        unsafe_networks: &[&str],
        groups: &[&str],
    ) -> (PkiMaterial, Certificate) {
        self.host_valid(name, networks, unsafe_networks, groups, self.not_after)
    }

    /// [`Ca::host`] with its own `not_before` (to order certificates for one
    /// address in the book: a later `not_before` outranks).
    pub fn host_nb(
        &self,
        name: &str,
        networks: &[&str],
        not_before: u64,
    ) -> (PkiMaterial, Certificate) {
        let nets: Vec<IpNet> = networks.iter().map(|n| n.parse().unwrap()).collect();
        let h = try_new_test_cert(&self.ca, name, not_before, self.not_after, &nets, &[], &[])
            .expect("signing test cert");
        (
            PkiMaterial {
                cert_pem: h.cert.marshal_pem(),
                key_pem: h.private_key_pem,
                ca_pem: self.ca.cert.marshal_pem(),
                psk_files: Vec::new(),
            },
            h.cert,
        )
    }

    /// Re-signs the certificate in `material` with the same key and fields but a new `not_after`,
    /// and a `not_before` one second later (a renewal outranks the certificate it renews).
    pub fn reissue(&self, material: &PkiMaterial, not_after: u64) -> PkiMaterial {
        let (cert, _) = crate::cert::unmarshal_certificate_from_pem(&material.cert_pem).unwrap();
        let tbs = crate::cert::TbsCertificate {
            name: cert.name().to_string(),
            networks: cert.networks().to_vec(),
            unsafe_networks: cert.unsafe_networks().to_vec(),
            groups: cert.groups().to_vec(),
            is_ca: false,
            not_before: cert.not_before() + 1,
            not_after,
            public_key: cert.public_key().to_vec(),
            derived_v6: None,
        };
        let cert = tbs.sign(Some(&self.ca.cert), &self.ca.private_key).unwrap();
        PkiMaterial {
            cert_pem: cert.marshal_pem(),
            key_pem: material.key_pem.clone(),
            ca_pem: material.ca_pem.clone(),
            psk_files: material.psk_files.clone(),
        }
    }

    pub fn host_valid(
        &self,
        name: &str,
        networks: &[&str],
        unsafe_networks: &[&str],
        groups: &[&str],
        not_after: u64,
    ) -> (PkiMaterial, Certificate) {
        self.try_host_valid(name, networks, unsafe_networks, groups, not_after)
            .expect("signing test cert")
    }

    /// [`Ca::host`] that returns signing errors (e.g. an oversized cert).
    pub fn try_host(
        &self,
        name: &str,
        networks: &[&str],
        unsafe_networks: &[&str],
        groups: &[&str],
    ) -> Result<(PkiMaterial, Certificate), crate::cert::CertError> {
        self.try_host_valid(name, networks, unsafe_networks, groups, self.not_after)
    }

    fn try_host_valid(
        &self,
        name: &str,
        networks: &[&str],
        unsafe_networks: &[&str],
        groups: &[&str],
        not_after: u64,
    ) -> Result<(PkiMaterial, Certificate), crate::cert::CertError> {
        let nets: Vec<IpNet> = networks.iter().map(|n| n.parse().unwrap()).collect();
        let unsafe_nets: Vec<IpNet> = unsafe_networks.iter().map(|n| n.parse().unwrap()).collect();
        let h = try_new_test_cert(
            &self.ca,
            name,
            self.not_before,
            not_after,
            &nets,
            &unsafe_nets,
            groups,
        )?;
        Ok((
            PkiMaterial {
                cert_pem: h.cert.marshal_pem(),
                key_pem: h.private_key_pem,
                ca_pem: self.ca.cert.marshal_pem(),
                psk_files: Vec::new(),
            },
            h.cert,
        ))
    }
}

pub struct SimNode {
    pub name: String,
    pub node: Node,
    /// Current underlay address; mutate to simulate roaming or NAT rebinding.
    pub addr: SocketAddr,
    /// Additional interface addresses ([`Sim::add_alias`]).
    pub aliases: Vec<SocketAddr>,
    alias_prefixes: Vec<u8>,
    pub out: Sink,
    pub vpn: IpAddr,
    pub material: PkiMaterial,
    pub cfg: Config,
    pub tun_rx: Vec<Vec<u8>>,
}

impl SimNode {
    fn interfaces(&self) -> Vec<super::LocalInterface> {
        let mut nets = vec![IpNet::from(self.addr.ip())];
        for (a, p) in self.aliases.iter().zip(&self.alias_prefixes) {
            nets.push(IpNet::new(a.ip(), *p).unwrap());
        }
        vec![super::LocalInterface::new("sim0", nets)]
    }
}

impl SimNode {
    pub fn take_tun(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.tun_rx)
    }
}

pub type DropFn = Box<dyn FnMut(&Datagram) -> bool>;
/// A drop rule that also sees one node's live state.
pub type DropNodeFn = Box<dyn FnMut(&Node, &Datagram) -> bool>;

/// Simulated NAT router in front of one node.
///
/// Default mode is endpoint-independent (cone) NAT with address-restricted filtering:
/// inbound datagrams pass only if the node sent to that remote within `timeout`.
/// Symmetric mode ([`Sim::set_symmetric`]) allocates a separate public port per destination
/// and filters by source. Loose mode ([`Sim::set_loose`]) allocates per destination
/// like symmetric NAT, but accepts inbound traffic from any source while the mapping is open.
pub struct Nat {
    pub node: usize,
    pub public: SocketAddr,
    pub timeout: Duration,
    /// Remote address -> last outbound send time.
    open: HashMap<SocketAddr, Instant>,
    symmetric: bool,
    /// Symmetric mode: remote address -> mapped public port.
    ports: HashMap<SocketAddr, u16>,
    loose: bool,
}

impl Nat {
    fn admits(&self, now: Instant, from: SocketAddr) -> bool {
        self.open
            .get(&from)
            .is_some_and(|t| now.saturating_duration_since(*t) < self.timeout)
    }

    fn receives(&self, now: Instant, from: SocketAddr, dst: SocketAddr) -> bool {
        if !self.symmetric {
            return self.public == dst;
        }
        if self.loose {
            return dst.ip() == self.public.ip()
                && self
                    .ports
                    .iter()
                    .any(|(to, p)| *p == dst.port() && self.admits(now, *to));
        }
        dst.ip() == self.public.ip()
            && self.ports.get(&from) == Some(&dst.port())
            && self.admits(now, from)
    }

    fn forget(&mut self) {
        self.open.clear();
        self.ports.clear();
    }
}

/// A step run at a relay's seam ([`Sim::at_relay_seam`]).
pub type SeamStep = Box<dyn FnOnce(&mut Sim)>;

/// A driver's reach on a sim node ([`Reach`]): the node itself, with the
/// table its lane classifies against.
pub(crate) struct Direct<'n> {
    node: &'n mut Node,
    table: std::sync::Arc<KeyTable>,
    /// Where released work waits for a later event ([`Sim::hold_released`]).
    stash: Option<&'n mut Vec<released::Job>>,
    /// Where relayed packets wait for a later event ([`Sim::hold_relays`]).
    relays: Option<&'n mut Vec<datapath::HeldRelay>>,
}

impl<'n> Direct<'n> {
    pub(crate) fn new(node: &'n mut Node, table: std::sync::Arc<KeyTable>) -> Direct<'n> {
        // As a driver's control guard does at the end of each step.
        node.release_cells();
        Direct {
            node,
            table,
            stash: None,
            relays: None,
        }
    }

    /// [`Direct::new`], its released work left in `stash`.
    fn holding(
        node: &'n mut Node,
        table: std::sync::Arc<KeyTable>,
        stash: Option<&'n mut Vec<released::Job>>,
        relays: Option<&'n mut Vec<datapath::HeldRelay>>,
    ) -> Direct<'n> {
        Direct {
            stash,
            relays,
            ..Direct::new(node, table)
        }
    }
}

/// A control step on a sim node: its cells released at the end, and how
/// long it held the node recorded ([`take_holds`]).
pub(crate) struct Held<'a>(&'a mut Node, std::time::Instant);

thread_local! {
    static HOLDS: std::cell::RefCell<Vec<Duration>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// How long each control step of the driver held a node, since the last
/// call (a measurement's).
pub(crate) fn take_holds() -> Vec<Duration> {
    HOLDS.with(|h| std::mem::take(&mut *h.borrow_mut()))
}

impl std::ops::Deref for Held<'_> {
    type Target = Node;
    fn deref(&self) -> &Node {
        self.0
    }
}

impl std::ops::DerefMut for Held<'_> {
    fn deref_mut(&mut self) -> &mut Node {
        self.0
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        super::released::witness::exit();
        self.0.release_cells();
        let t = self.1.elapsed();
        HOLDS.with(|h| h.borrow_mut().push(t));
    }
}

impl Reach for Direct<'_> {
    type Held<'a>
        = Held<'a>
    where
        Self: 'a;
    fn table(&self) -> std::sync::Arc<KeyTable> {
        self.table.clone()
    }
    fn hold(&mut self) -> Held<'_> {
        super::released::witness::enter();
        Held(self.node, std::time::Instant::now())
    }
    fn bump(held: &mut Held<'_>) {
        held.0.release_cells();
        // One hold ends, another starts.
        let t = std::mem::replace(&mut held.1, std::time::Instant::now()).elapsed();
        HOLDS.with(|h| h.borrow_mut().push(t));
    }
    fn wake(&self) {}
    fn hold_relays<'b>(
        &mut self,
        table: &std::sync::Arc<KeyTable>,
        relays: Vec<datapath::Relay<'b>>,
    ) -> Vec<datapath::Relay<'b>> {
        match &mut self.relays {
            Some(h) => {
                h.extend(
                    relays
                        .into_iter()
                        .map(|r| datapath::HeldRelay::new(table, r)),
                );
                Vec::new()
            }
            None => relays,
        }
    }
    fn defer(&mut self, mut jobs: Vec<released::Job>) -> Vec<released::Job> {
        match &mut self.stash {
            Some(s) => {
                s.append(&mut jobs);
                Vec::new()
            }
            None => jobs,
        }
    }
}

/// Held batches ([`Sim::seams`]): a datagram classified against the table
/// a node had published when it first arrived, and committed later, after
/// other steps ran. A table is immutable and classification depends on
/// nothing else, so classifying the datagram against that table now is
/// exactly classifying it then and committing it now.
#[derive(Default)]
pub struct Seams {
    /// Each node's tables of the last `held`, newest last, with when each
    /// was published.
    tables: HashMap<usize, VecDeque<(Instant, std::sync::Arc<KeyTable>)>>,
    /// Datagrams held since a time (by their bytes).
    held: HashMap<Vec<u8>, Instant>,
}

/// How long a [`Seams`] keeps a table.
const KEEP: std::time::Duration = std::time::Duration::from_secs(60);

impl Seams {
    /// `data` arrives next as a batch read at `since` (a late copy).
    pub fn hold(&mut self, data: Vec<u8>, since: Instant) {
        self.held.insert(data, since);
    }

    /// The table node `i` classifies `data` against at `now`: `current`,
    /// or for a held datagram the one current when it was read.
    fn pick(
        &mut self,
        i: usize,
        now: Instant,
        current: std::sync::Arc<KeyTable>,
        data: &[u8],
    ) -> std::sync::Arc<KeyTable> {
        let ring = self.tables.entry(i).or_default();
        if ring
            .back()
            .is_none_or(|(_, t)| !std::sync::Arc::ptr_eq(t, &current))
        {
            ring.push_back((now, current.clone()));
        }
        while ring.len() > 1 && ring[1].0 + KEEP < now {
            ring.pop_front();
        }
        let Some(since) = self.held.remove(data) else {
            return current;
        };
        ring.iter()
            .rev()
            .find(|(at, _)| *at <= since)
            .map_or(current, |(_, t)| t.clone())
    }
}

pub struct Sim {
    pub now: Now,
    start: Instant,
    pub nodes: Vec<SimNode>,
    pub queue: VecDeque<Datagram>,
    pub drop_fn: Option<DropFn>,
    /// A drop rule judged against node `.0`'s state.
    pub drop_node_fn: Option<(usize, DropNodeFn)>,
    pub delivered: usize,
    pub dropped: usize,
    pub nats: Vec<Nat>,
    pub nat_dropped: usize,
    next_underlay: u8,
    next_port: u16,
    asleep: Option<usize>,
    /// Nodes replaced by [`Sim::rebuild`], retired.
    pub retired: Vec<Node>,
    /// Classify node `.0`'s inbound datagrams against this table instead
    /// of its current one: a worker's stale snapshot.
    pub stale: Option<(usize, std::sync::Arc<KeyTable>)>,
    /// Classify held datagrams against the table of when they were read
    /// ([`Seams`]).
    pub seams: Option<Seams>,
    /// Leave each node's released public-key work ([`super::released`])
    /// for its next event (other events run between the release and the
    /// commit, as on other threads).
    pub hold_released: bool,
    /// The work so left, by node.
    stashed: HashMap<usize, Vec<released::Job>>,
    /// Leave each node's relayed packets between the sender's cell and the
    /// destination's for its next event (other events run between, as on
    /// other threads).
    pub hold_relays: bool,
    /// The packets so left, by node.
    held_relays: HashMap<usize, Vec<datapath::HeldRelay>>,
    /// Run once, at the next seam where a node holds relayed packets:
    /// between the sender's cell and the destination's (the packets go on
    /// right after).
    pub at_relay_seam: Option<SeamStep>,
    /// Datagrams classification dropped as junk.
    pub junked: usize,
    /// Datagrams classification opened before the node saw them.
    pub opened: usize,
    /// Data steps handed to the node (not local to their peer).
    pub handed: usize,
    /// Session packets handed to the node, by node.
    pub handed_in: HashMap<usize, usize>,
}

/// Default PSK (32 bytes of `0x5a`) added by [`node_cfg`] unless `extra` defines `[psk]`.
pub const SIM_PSK: &str = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=";
pub const SIM_PSK_TOML: &str = "[psk]\nkeys = [\"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=\"]\n";

pub const FW_ALLOW_ALL: &str = "[firewall]\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\n";

impl Sim {
    pub fn new() -> Sim {
        if let Ok(f) = std::env::var("RUST_LOG") {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(f)
                .with_test_writer()
                .without_time()
                .try_init();
        }
        let start = Instant::now();
        Sim {
            start,
            now: Now {
                mono: start,
                unix_nanos: 1_760_000_000_000_000_000,
            },
            nodes: Vec::new(),
            queue: VecDeque::new(),
            drop_fn: None,
            drop_node_fn: None,
            delivered: 0,
            dropped: 0,
            nats: Vec::new(),
            nat_dropped: 0,
            next_underlay: 1,
            next_port: 40_000,
            asleep: None,
            retired: Vec::new(),
            stale: None,
            seams: None,
            hold_released: false,
            stashed: HashMap::new(),
            hold_relays: false,
            held_relays: HashMap::new(),
            at_relay_seam: None,
            junked: 0,
            opened: 0,
            handed: 0,
            handed_in: HashMap::new(),
        }
    }

    pub fn alloc_addr(&mut self) -> SocketAddr {
        let a = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, self.next_underlay)),
            4242,
        );
        self.next_underlay += 1;
        a
    }

    pub fn add_node(&mut self, name: &str, cfg: &Config, material: PkiMaterial) -> usize {
        let addr = self.alloc_addr();
        self.add_node_at(name, cfg, material, addr)
    }

    pub fn add_node_at(
        &mut self,
        name: &str,
        cfg: &Config,
        material: PkiMaterial,
        addr: SocketAddr,
    ) -> usize {
        let cfg = cfg.clone();
        let mut node =
            Node::new(&cfg, &material, self.now).unwrap_or_else(|e| panic!("node {name}: {e}"));
        node.set_listen_port(addr.port());
        node.set_local_addrs(vec![addr.ip()]);
        let vpn = node.vpn_addrs()[0];
        self.nodes.push(SimNode {
            name: name.to_string(),
            node,
            addr,
            aliases: Vec::new(),
            alias_prefixes: Vec::new(),
            out: Sink::default(),
            vpn,
            material,
            cfg,
            tun_rx: Vec::new(),
        });
        self.nodes.len() - 1
    }

    /// Replaces node `i` with a fresh `Node` (same config, certs, and address).
    pub fn restart(&mut self, i: usize) {
        crate::wiretap::set_node(i);
        let n = &self.nodes[i];
        let mut node = Node::new(&n.cfg, &n.material, self.now).unwrap();
        node.set_listen_port(n.addr.port());
        node.set_local_interfaces(n.interfaces());
        let n = &mut self.nodes[i];
        n.node = node;
        n.out = Sink::default();
        n.tun_rx.clear();
        // A restart is a new process: no worker holds the old tables.
        if let Some(s) = &mut self.seams {
            s.tables.remove(&i);
        }
    }

    /// Simulates a config reload: builds the new node, inherits state, shuts down the old one, and ticks.
    pub fn rebuild(
        &mut self,
        i: usize,
        cfg: &Config,
        material: PkiMaterial,
    ) -> Result<(), super::NodeError> {
        let mut node = Node::new(cfg, &material, self.now)?;
        // As the driver does: retire the old node, then inherit from it.
        self.nodes[i].node.shutdown();
        node.inherit(&mut self.nodes[i].node, self.now);
        let n = &self.nodes[i];
        node.set_listen_port(n.addr.port());
        node.set_local_interfaces(n.interfaces());
        let n = &mut self.nodes[i];
        crate::wiretap::set_node(i);
        n.vpn = node.vpn_addrs()[0];
        let old = std::mem::replace(&mut n.node, node);
        assert!(
            !old.hostmap().any_held(),
            "retired cells held across the swap"
        );
        self.retired.push(old);
        let n = &mut self.nodes[i];
        n.cfg = cfg.clone();
        n.material = material;
        n.out = Sink::default();
        n.tun_rx.clear();
        self.tick();
        Ok(())
    }

    /// Places node `i` behind a NAT router with a new public address and filter `timeout`.
    pub fn add_nat(&mut self, i: usize, timeout: Duration) -> SocketAddr {
        let public = self.alloc_addr();
        self.add_nat_at(i, public, timeout);
        public
    }

    /// Places node `i` behind a NAT router mapped to `public`.
    pub fn add_nat_at(&mut self, i: usize, public: SocketAddr, timeout: Duration) {
        self.nats.push(Nat {
            node: i,
            public,
            timeout,
            open: HashMap::new(),
            symmetric: false,
            ports: HashMap::new(),
            loose: false,
        });
    }

    pub fn set_symmetric(&mut self, i: usize) {
        let nat = self.nats.iter_mut().find(|n| n.node == i).expect("a NAT");
        nat.symmetric = true;
        nat.forget();
    }

    /// Sets node `i`'s NAT to loose mode (per-destination port mapping, unfiltered inbound).
    pub fn set_loose(&mut self, i: usize) {
        self.set_symmetric(i);
        let nat = self.nats.iter_mut().find(|n| n.node == i).expect("a NAT");
        nat.loose = true;
    }

    /// Assigns node `i`'s NAT a new public address and clears all mappings.
    pub fn move_nat(&mut self, i: usize) -> SocketAddr {
        let public = self.alloc_addr();
        let nat = self
            .nats
            .iter_mut()
            .find(|n| n.node == i)
            .expect("node behind a NAT");
        nat.public = public;
        nat.forget();
        public
    }

    /// Rebinds node `i`'s NAT to a new port on the same public IP and clears all mappings.
    pub fn rebind_nat(&mut self, i: usize) -> SocketAddr {
        let old = self.public_addr(i);
        let mut port = old.port();
        let public = loop {
            port = port.wrapping_add(1000).max(1024);
            let a = SocketAddr::new(old.ip(), port);
            if !self.nats.iter().any(|n| n.public == a) {
                break a;
            }
        };
        let nat = self
            .nats
            .iter_mut()
            .find(|n| n.node == i)
            .expect("node behind a NAT");
        nat.public = public;
        nat.forget();
        public
    }

    /// Bumps node `i`'s socket epoch and calls [`Node::rebind`].
    pub fn network_changed(&mut self, i: usize) {
        self.nodes[i].out.epoch += 1;
        self.with_node(i, |node, now, out| node.rebind(now, out));
    }

    /// Moves a non-NATed node `i` to a new main address and notifies it via [`Sim::network_changed`].
    pub fn move_addr(&mut self, i: usize) -> SocketAddr {
        assert!(!self.nats.iter().any(|n| n.node == i), "node behind a NAT");
        let addr = self.alloc_addr();
        let n = &mut self.nodes[i];
        n.addr = addr;
        n.node.set_local_interfaces(n.interfaces());
        self.network_changed(i);
        addr
    }

    /// Moves node `i` to a new network (new main address, `aliases`, and fresh NAT if behind one).
    /// If `tell` is true, updates interfaces and calls [`Sim::network_changed`].
    pub fn change_network(
        &mut self,
        i: usize,
        aliases: &[(SocketAddr, u8)],
        tell: bool,
    ) -> SocketAddr {
        let addr = self.alloc_addr();
        let n = &mut self.nodes[i];
        n.addr = addr;
        n.aliases = aliases.iter().map(|a| a.0).collect();
        n.alias_prefixes = aliases.iter().map(|a| a.1).collect();
        let public = if self.nats.iter().any(|n| n.node == i) {
            self.move_nat(i)
        } else {
            addr
        };
        if tell {
            let n = &mut self.nodes[i];
            n.node.set_local_interfaces(n.interfaces());
            self.network_changed(i);
        }
        public
    }

    /// Moves node `i`'s NAT behind the same public IP as `other` (next port) and clears mappings.
    pub fn join_nat(&mut self, i: usize, other: usize) -> SocketAddr {
        let theirs = self.public_addr(other);
        let public = SocketAddr::new(theirs.ip(), theirs.port() + 1);
        let nat = self
            .nats
            .iter_mut()
            .find(|n| n.node == i)
            .expect("node behind a NAT");
        nat.public = public;
        nat.forget();
        public
    }

    pub fn admits(&self, i: usize, from: SocketAddr) -> bool {
        self.nats
            .iter()
            .find(|n| n.node == i)
            .is_none_or(|n| n.admits(self.now.mono, from))
    }

    pub fn public_addr(&self, i: usize) -> SocketAddr {
        self.nats
            .iter()
            .find(|n| n.node == i)
            .map_or(self.nodes[i].addr, |n| n.public)
    }

    pub fn index_of(&self, vpn: IpAddr) -> usize {
        self.nodes
            .iter()
            .position(|n| n.vpn == vpn)
            .expect("node with vpn")
    }

    /// Adds an alias interface at `addr` with `prefix` bits (32 = not on-link).
    pub fn add_alias(&mut self, i: usize, addr: SocketAddr, prefix: u8) {
        let n = &mut self.nodes[i];
        n.aliases.push(addr);
        n.alias_prefixes.push(prefix);
        n.node.set_local_interfaces(n.interfaces());
    }

    /// Removes alias `addr` from node `i` and notifies it via [`Sim::network_changed`].
    pub fn remove_alias(&mut self, i: usize, addr: SocketAddr) {
        let n = &mut self.nodes[i];
        let k = n.aliases.iter().position(|a| *a == addr).expect("an alias");
        n.aliases.remove(k);
        n.alias_prefixes.remove(k);
        n.node.set_local_interfaces(n.interfaces());
        self.network_changed(i);
    }

    /// Uses the alias matching the destination's IPv4 /24 if any, otherwise the main address.
    fn source_for(n: &SimNode, dst: SocketAddr) -> SocketAddr {
        let same_net = |a: &SocketAddr| match (a.ip(), dst.ip()) {
            (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
            _ => false,
        };
        if same_net(&n.addr) {
            return n.addr;
        }
        n.aliases.iter().copied().find(same_net).unwrap_or(n.addr)
    }

    fn flush(&mut self, i: usize) {
        // Work its steps left for the released lock, as its driver (or its
        // timer, woken for a command's) runs it.
        self.finish_released(i);
        let n = &mut self.nodes[i];
        let mut nat = self.nats.iter_mut().find(|n| n.node == i);
        for (dst, data) in std::mem::take(&mut n.out.udp) {
            let mut src = Self::source_for(n, dst);
            // Only the main address is behind the NAT; LAN aliases bypass it.
            if src == n.addr
                && let Some(nat) = nat.as_mut()
            {
                let now = self.now.mono;
                if nat.symmetric {
                    let port = match nat.ports.get(&dst) {
                        Some(&p) if nat.admits(now, dst) => p,
                        _ => {
                            self.next_port += 1;
                            nat.ports.insert(dst, self.next_port);
                            self.next_port
                        }
                    };
                    src = SocketAddr::new(nat.public.ip(), port);
                } else {
                    src = nat.public;
                }
                nat.open.insert(dst, now);
            }
            self.queue.push_back(Datagram { src, dst, data });
        }
        n.tun_rx.append(&mut n.out.tun);
    }

    pub fn deliver_one(&mut self) -> bool {
        let Some(d) = self.queue.pop_front() else {
            return false;
        };
        if let Some(f) = self.drop_fn.as_mut()
            && f(&d)
        {
            self.dropped += 1;
            return true;
        }
        if let Some((i, f)) = self.drop_node_fn.as_mut()
            && f(&self.nodes[*i].node, &d)
        {
            self.dropped += 1;
            return true;
        }
        let now = self.now.mono;
        let i = if let Some(nat) = self.nats.iter().find(|n| n.receives(now, d.src, d.dst)) {
            if !nat.loose && !nat.admits(now, d.src) {
                self.nat_dropped += 1;
                return true;
            }
            nat.node
        } else {
            // A node's main address is unreachable from outside its NAT.
            let behind_nat = |i: usize| self.nats.iter().any(|n| n.node == i);
            let reachable = |i: usize| {
                let n = &self.nodes[i];
                (n.addr == d.dst && !behind_nat(i)) || n.aliases.contains(&d.dst)
            };
            let Some(i) = (0..self.nodes.len()).find(|&i| reachable(i)) else {
                self.dropped += 1;
                return true;
            };
            i
        };
        if self.asleep == Some(i) {
            self.dropped += 1;
            return true;
        }
        let mut data = d.data;
        self.receive(i, d.src, &mut data);
        self.delivered += 1;
        self.flush(i);
        true
    }

    /// Runs node `i`'s released public-key work ([`super::released`]) as
    /// its driver does after a control step: with no lock held, then each
    /// result committed under one.
    pub fn finish_released(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        let jobs = n.node.take_released();
        if self.hold_released {
            self.stashed.entry(i).or_default().extend(jobs);
            return;
        }
        self.commit_released(i, jobs);
    }

    /// Takes node `i`'s released work left for a later event (a test that
    /// orders the commits itself).
    pub(crate) fn take_stash(&mut self, i: usize) -> Vec<released::Job> {
        self.stashed.remove(&i).unwrap_or_default()
    }

    /// Leaves `jobs` for node `i`'s next event.
    pub(crate) fn put_stash(&mut self, i: usize, jobs: Vec<released::Job>) {
        self.stashed.entry(i).or_default().extend(jobs);
    }

    /// Runs and commits node `i`'s released work left for a later event.
    pub fn run_stashed(&mut self, i: usize) {
        let relays = self.held_relays.remove(&i).unwrap_or_default();
        let jobs = self.stashed.remove(&i).unwrap_or_default();
        if jobs.is_empty() && relays.is_empty() {
            return;
        }
        let now = self.now;
        // As a driver's control guard does at the end of each step (a
        // test's step on the node may have held cells).
        self.nodes[i].node.release_cells();
        for mut h in relays {
            crate::wiretap::set_node(i);
            let mut lane = Lane::detached(h.table());
            datapath::forward_held(&mut h, &mut lane, now, &mut self.nodes[i].out);
            self.lane_done(i, lane);
        }
        self.commit_released(i, jobs);
        self.flush(i);
    }

    fn commit_released(&mut self, i: usize, jobs: Vec<released::Job>) {
        if jobs.is_empty() {
            return;
        }
        let now = self.now;
        let n = &mut self.nodes[i];
        crate::wiretap::set_node(i);
        let table = n.node.key_table().load_full();
        // What the commits plan in turn waits again, if work is held.
        let stash = self
            .hold_released
            .then(|| self.stashed.entry(i).or_default());
        let mut reach = Direct::holding(&mut n.node, table, stash, None);
        let done: Vec<_> = jobs.into_iter().map(released::Job::run).collect();
        let next = {
            let mut g = reach.hold();
            for d in done {
                g.commit_released(now, d, &mut n.out);
            }
            g.handle_queued(now, &mut n.out);
            g.take_released()
        };
        datapath::run_released(&mut reach, now, next, &mut n.out);
    }

    /// Hands node `i` one datagram from `src` as its driver would
    /// ([`datapath::udp`]), leaving what it emits in its sink.
    pub fn receive(&mut self, i: usize, src: SocketAddr, data: &mut [u8]) {
        self.run_stashed(i);
        let now = self.now;
        let n = &mut self.nodes[i];
        let _span = tracing::debug_span!("node", n = %n.name, t = %crate::logging::Dur(self.now.mono - self.start)).entered();
        crate::wiretap::set_node(i);
        let table = match &self.stale {
            Some((j, t)) if *j == i => t.clone(),
            _ => n.node.key_table().load_full(),
        };
        let table = match &mut self.seams {
            Some(s) => s.pick(i, now.mono, table, data),
            None => table,
        };
        let mut lane = Lane::detached(&table);
        let stash = self
            .hold_released
            .then(|| self.stashed.entry(i).or_default());
        let relays = self
            .hold_relays
            .then(|| self.held_relays.entry(i).or_default());
        let reach = Direct::holding(&mut n.node, table, stash, relays);
        datapath::udp(reach, &mut lane, now, vec![(src, data)], &mut n.out);
        self.lane_done(i, lane);
        if self.held_relays.get(&i).is_some_and(|h| !h.is_empty())
            && let Some(f) = self.at_relay_seam.take()
        {
            f(self);
            self.run_stashed(i);
        }
    }

    /// Suspends node `i` for `total` (skips timers and drops inbound traffic while advancing the clock).
    pub fn sleep(&mut self, i: usize, total: Duration, step: Duration) {
        self.asleep = Some(i);
        self.advance(total, step);
        self.asleep = None;
    }

    pub fn run(&mut self) {
        let mut budget = 100_000;
        while self.deliver_one() {
            budget -= 1;
            assert!(budget > 0, "simulation did not settle");
        }
    }

    pub fn tick(&mut self) {
        for i in 0..self.nodes.len() {
            if self.asleep == Some(i) {
                continue;
            }
            self.run_stashed(i);
            let n = &mut self.nodes[i];
            if n.node.poll_timeout().is_some_and(|t| t <= self.now.mono) {
                let _span = tracing::debug_span!("node", n = %n.name, t = %crate::logging::Dur(self.now.mono - self.start)).entered();
                crate::wiretap::set_node(i);
                // As the driver's timer does: a hold per chunk of due work
                // (a deaf socket left for the test to see, as a driver acts
                // on it).
                loop {
                    let t = n.node.timer_step(self.now, &mut n.out);
                    n.node.release_cells();
                    n.node.ctl.deaf |= t.deaf;
                    if !t.more {
                        break;
                    }
                }
                n.node.save_book(self.now.mono, false);
                self.flush(i);
            }
            // As a driver's timer does: every later packet step then checks
            // that it reports any deadline it brings earlier.
            self.nodes[i].node.arm_timeout();
        }
        self.run();
    }

    /// Runs node `i`'s due timers and queues what it sent, delivering
    /// nothing (step with [`Sim::deliver_one`]).
    pub fn fire(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        if n.node.poll_timeout().is_some_and(|t| t <= self.now.mono) {
            crate::wiretap::set_node(i);
            n.node.handle_timeout(self.now, &mut n.out);
        }
        self.flush(i);
    }

    pub fn advance(&mut self, total: Duration, step: Duration) {
        let mut left = total;
        while !left.is_zero() {
            let d = left.min(step);
            self.now = self.now.advance(d);
            left -= d;
            self.tick();
        }
    }

    pub fn send_tun(&mut self, i: usize, packet: &[u8]) {
        self.run_stashed(i);
        // Leave trailing room for short-packet padding, matching driver buffers.
        let room = crate::obfs::DataPad::MAX;
        let mut buf = vec![0u8; HEADROOM + packet.len() + room + TAILROOM];
        buf[HEADROOM..HEADROOM + packet.len()].copy_from_slice(packet);
        let now = self.now;
        let n = &mut self.nodes[i];
        let _span = tracing::debug_span!("node", n = %n.name, t = %crate::logging::Dur(self.now.mono - self.start)).entered();
        crate::wiretap::set_node(i);
        let table = n.node.key_table().load_full();
        let mut lane = Lane::detached(&table);
        let reads = [TunIn::Packet {
            buf: &mut buf,
            len: packet.len(),
        }];
        let stash = self
            .hold_released
            .then(|| self.stashed.entry(i).or_default());
        let relays = self
            .hold_relays
            .then(|| self.held_relays.entry(i).or_default());
        let reach = Direct::holding(&mut n.node, table, stash, relays);
        datapath::tun(reach, &mut lane, now, reads, &mut n.out);
        self.lane_done(i, lane);
        self.flush(i);
        self.run();
    }

    pub fn send_tun_segments(
        &mut self,
        i: usize,
        packet: &[u8],
        sp: crate::packet::gso::Superpacket,
    ) {
        crate::packet::gso::Segmenter::new(packet, sp).expect("valid superpacket");
        self.run_stashed(i);
        let now = self.now;
        let n = &mut self.nodes[i];
        crate::wiretap::set_node(i);
        let table = n.node.key_table().load_full();
        let mut lane = Lane::detached(&table);
        let reads = [TunIn::Super { packet, sp }];
        let stash = self
            .hold_released
            .then(|| self.stashed.entry(i).or_default());
        let relays = self
            .hold_relays
            .then(|| self.held_relays.entry(i).or_default());
        let reach = Direct::holding(&mut n.node, table, stash, relays);
        datapath::tun(reach, &mut lane, now, reads, &mut n.out);
        self.lane_done(i, lane);
        self.flush(i);
        self.run();
    }

    /// What a driver does after a data step: the timer, woken for the
    /// hints the step posted, applies them; the lane's counters go to the
    /// node, and its witnesses to the sim.
    fn lane_done(&mut self, i: usize, lane: Lane) {
        let n = &mut self.nodes[i];
        n.node
            .apply_posted_hints(self.now, &mut n.out, &mut super::TimerBudget::chunk());
        n.node.add_stats(&lane.stats);
        self.junked += lane.seen.junked;
        self.opened += lane.seen.opened;
        self.handed += lane.seen.handed + lane.seen.tun_handed;
        *self.handed_in.entry(i).or_default() += lane.seen.handed;
    }

    pub fn with_node<R>(&mut self, i: usize, f: impl FnOnce(&mut Node, Now, &mut Sink) -> R) -> R {
        let now = self.now;
        let n = &mut self.nodes[i];
        let span = tracing::debug_span!("node", n = %n.name, t = %crate::logging::Dur(self.now.mono - self.start)).entered();
        crate::wiretap::set_node(i);
        let r = f(&mut n.node, now, &mut n.out);
        drop(span);
        self.flush(i);
        self.run();
        r
    }

    pub fn node(&self, i: usize) -> &Node {
        &self.nodes[i].node
    }

    pub fn node_mut(&mut self, i: usize) -> &mut Node {
        &mut self.nodes[i].node
    }

    pub fn tunnel(&self, a: usize, b: usize) -> bool {
        let vpn = self.nodes[b].vpn;
        self.nodes[a].node.hostmap().by_vpn_addr(vpn).is_some()
    }

    /// Whether `a` leads its tunnel to `b`, as its path machine has it.
    /// Panics while `a` has no tunnel to `b` (before its first handshake,
    /// and from a restart, reload, or death to the next).
    pub fn leads(&self, a: usize, b: usize) -> bool {
        let n = &self.nodes[a].node;
        let hi = n
            .hostmap()
            .by_vpn_addr(self.nodes[b].vpn)
            .expect("a tunnel");
        n.env.with_path(&n.ctl, hi, |m| m.leads()).expect("a path")
    }

    /// The networks of node `i`'s interfaces as the simulator hands them to
    /// it: the ground truth of its on-link classification, tunnel or none.
    pub fn local_nets(&self, i: usize) -> Vec<IpNet> {
        let ifs = self.nodes[i].interfaces();
        ifs.into_iter().flat_map(|i| i.nets).collect()
    }

    /// The installed sessions `a` holds with `b` (primary first, as
    /// [`super::hostmap::HostMap::host_list`]), each by the identifier both
    /// ends observe it under.
    pub fn sessions(&self, a: usize, b: usize) -> Vec<crate::wiretap::SessionId> {
        let t = self.nodes[a].node.hostmap();
        t.host_list(self.nodes[b].vpn)
            .into_iter()
            .filter(|id| t.contains(*id))
            .filter_map(|id| t.get(id))
            .map(|h| h.cs.keys().sent_on(h.remote_index))
            .collect()
    }

    /// The primary session of `a`'s tunnel to `b`, as [`Sim::sessions`]
    /// identifies it.
    pub fn primary(&self, a: usize, b: usize) -> Option<crate::wiretap::SessionId> {
        let h = self.nodes[a].node.hostmap();
        let h = h.session_by_vpn(self.nodes[b].vpn)?;
        Some(h.cs.keys().sent_on(h.remote_index))
    }

    pub fn ping_pong(&mut self, a: usize, b: usize, sport: u16, dport: u16) -> bool {
        let pa = udp_packet(self.nodes[a].vpn, self.nodes[b].vpn, sport, dport, b"ping");
        let pb = udp_packet(self.nodes[b].vpn, self.nodes[a].vpn, dport, sport, b"pong");
        self.nodes[a].tun_rx.clear();
        self.nodes[b].tun_rx.clear();
        self.send_tun(a, &pa);
        let got_b = self.nodes[b].tun_rx.contains(&pa);
        self.send_tun(b, &pb);
        let got_a = self.nodes[a].tun_rx.contains(&pb);
        got_a && got_b
    }
}

impl Default for Sim {
    fn default() -> Self {
        Sim::new()
    }
}

pub fn udp_packet(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) else {
        return udp6_packet(src, dst, sport, dport, payload);
    };
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&s.octets());
    p[16..20].copy_from_slice(&d.octets());
    let sum = crate::packet::checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    set_transport_checksum(&mut p);
    p
}

pub fn udp6_packet(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V6(s), IpAddr::V6(d)) = (src, dst) else {
        panic!("mixed address families");
    };
    let mut p = vec![0u8; 40 + 8 + payload.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&s.octets());
    p[24..40].copy_from_slice(&d.octets());
    p[40..42].copy_from_slice(&sport.to_be_bytes());
    p[42..44].copy_from_slice(&dport.to_be_bytes());
    p[44..46].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[48..].copy_from_slice(payload);
    set_transport_checksum(&mut p);
    p
}

pub fn tcp_syn(src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> Vec<u8> {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) else {
        panic!("v4 only");
    };
    let total = 20 + 20;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&s.octets());
    p[16..20].copy_from_slice(&d.octets());
    let sum = crate::packet::checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..28].copy_from_slice(&1000u32.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x02;
    set_transport_checksum(&mut p);
    p
}

/// Merges `extra` TOML onto `base` (`extra` values win; table arrays append).
pub fn merged(base: &Config, extra: &str) -> Config {
    let mut t = config::parse_table(&base.to_toml_string()).unwrap();
    config::merge_tables(
        &mut t,
        config::parse_table(extra).unwrap_or_else(|e| panic!("extra config: {e}")),
    );
    Config::from_table(t).unwrap_or_else(|e| panic!("merged config: {e}"))
}

/// Builds a test node config with `static_hosts`, `lighthouses`, and `extra` TOML merged on top.
///
/// Defaults: `listen.public = true` when `lighthouses` is empty, allow-all firewall unless
/// `extra` sets `[firewall]`, and [`SIM_PSK`] unless `extra` sets `[psk]`.
pub fn node_cfg(
    static_hosts: &[(IpAddr, SocketAddr)],
    lighthouses: &[IpAddr],
    extra: &str,
) -> Config {
    let extra_t = config::parse_table(extra).unwrap_or_else(|e| panic!("extra config: {e}"));
    let mut y = String::new();
    let hosts: Vec<String> = lighthouses.iter().map(|lh| format!("\"{lh}\"")).collect();
    y.push_str(&format!(
        "[lighthouse]\nhosts = [{}]\ninterval = \"10s\"\n",
        hosts.join(", ")
    ));
    y.push_str("[listen]\nport = 4242\n");
    if lighthouses.is_empty() {
        y.push_str("public = true\n");
    }
    y.push_str("[static_host_map]\n");
    let mut by_vpn: Vec<(IpAddr, Vec<String>)> = Vec::new();
    for (vpn, addr) in static_hosts {
        match by_vpn.iter_mut().find(|(v, _)| v == vpn) {
            Some((_, l)) => l.push(format!("\"{addr}\"")),
            None => by_vpn.push((*vpn, vec![format!("\"{addr}\"")])),
        }
    }
    for (vpn, addrs) in by_vpn {
        y.push_str(&format!("\"{vpn}\" = [{}]\n", addrs.join(", ")));
    }
    if !extra_t.contains_key("firewall") {
        y.push_str(FW_ALLOW_ALL);
    }
    if !extra_t.contains_key("psk") {
        y.push_str(SIM_PSK_TOML);
    }
    let mut t = config::parse_table(&y).unwrap();
    config::merge_tables(&mut t, extra_t);
    Config::from_table(t).unwrap_or_else(|e| panic!("node config: {e}"))
}
