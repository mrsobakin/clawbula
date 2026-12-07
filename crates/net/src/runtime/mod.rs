//! Runtime driver: owns the TUN device, UDP sockets, and OS worker threads
//! (per-routine TUN and UDP readers, plus timer, aux, netlink watcher, and
//! route-reconciliation threads).
//!
//! Config reloads build a complete replacement [`Node`]; if construction fails
//! or a restart-only setting changed, the running node stays untouched.
//! Otherwise the old node is retired, the new node initiates handshakes with
//! its peers, and worker threads switch to the new [`Plane`] when `generation`
//! advances. The TUN device stays open and routes are reconciled in place; on
//! route error the new node still runs while the route thread retries.

mod dns;
mod dnstap;
mod resolve;
mod status;
mod summary;

pub use dnstap::{ADDRS as DNS_TAP_ADDRS, DnsTap};
pub use status::{Status, StatusSource};

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use clawbula_core::book::store::{self as book_store, OpenError};
use clawbula_core::config::{BookLocation, Config};
use clawbula_core::logging::List;
use clawbula_core::node::{
    HEADROOM, ListenSettings, LocalInterface, Node, NodeError, SortKey, TAILROOM, Transmit,
    TunSettings, Worker,
};
use clawbula_core::packet::create_icmp_echo_response;
use clawbula_core::packet::gso::Segmenter;
use clawbula_core::pki::PkiMaterial;
use clawbula_core::time::Now;
use ipnet::IpNet;
use parking_lot::{Condvar, Mutex, RwLock};
use tracing::{debug, error, info, warn};

use crate::linux::is_closed;
use crate::linux::localaddrs::{self, AddrWatcher};
use crate::linux::tun::coalesce::{Coalescer, MAX_SEGMENTS};
use crate::linux::tun::{self, Policy, RouteWatcher, Tun, TunConfig, TunError, TunQueue, TunRead};
use crate::linux::udp::{self, SendBatch, SocketOptions, UdpError, UdpSettings, UdpSocket};

/// Fallback local-address refresh interval while the netlink watcher is active.
const LOCAL_ADDR_REFRESH: Duration = Duration::from_secs(60);

/// Local-address polling interval when netlink address notifications are
/// unavailable (e.g. Android apps restricted from binding rtnetlink).
const LOCAL_ADDR_POLL: Duration = Duration::from_secs(1);

/// Debounce delay after a netlink change event so bursts are read once.
const LOCAL_ADDR_SETTLE: Duration = Duration::from_millis(100);

/// Minimum lookup timeout for pre-route startup DNS resolution. Full-tunnel
/// routes would capture DNS queries before the tunnel is up.
const STARTUP_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Initial route-reconcile retry backoff; doubles on failure up to
/// [`ROUTE_RETRY_MAX`] and resets on reload.
const ROUTE_RETRY: Duration = Duration::from_secs(5);
const ROUTE_RETRY_MAX: Duration = Duration::from_secs(300);
/// Minimum interval between route checks when synced, avoiding repeated table
/// dumps under churn.
const ROUTE_CHECK_MIN: Duration = Duration::from_millis(500);

/// Segment threshold at which an offload TUN reader flushes its UDP send batch
/// (roughly one full-size superpacket).
const FLUSH_SEGMENTS: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Node(#[from] NodeError),
    #[error("Failed to get a tun/tap device: {0}")]
    Tun(#[from] TunError),
    #[error("Failed to open udp listener: {0}")]
    Udp(#[from] UdpError),
    #[error("Failed to open the address book: {0}")]
    Book(#[from] OpenError),
    #[error("{op}: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: io::Error,
    },
}

/// Errors from [`Instance::reload`]. All variants except [`ReloadError::Routes`]
/// leave the previous config running unchanged.
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    #[error(transparent)]
    Node(#[from] NodeError),
    /// Settings that can only be applied at startup.
    #[error(
        "{} changed; a restart is required for this config to take effect",
        .0.join(", ")
    )]
    RestartRequired(Vec<&'static str>),
    #[error("Failed to open the new udp listener: {0}")]
    Udp(#[from] UdpError),
    #[error("Failed to read the address book seed: {0}")]
    Book(#[from] OpenError),
    #[error("{op}: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: io::Error,
    },
    /// The new node is running, but reconciling kernel routes or addresses
    /// failed; the route watcher retries in the background.
    #[error("the new config runs, but its routes are not all installed (retrying): {0}")]
    Routes(#[source] TunError),
}

impl ReloadError {
    /// True if the new config is active despite the error.
    pub fn applied(&self) -> bool {
        matches!(self, ReloadError::Routes(_))
    }

    /// True if the config is valid but requires restarting the instance.
    pub fn restart_required(&self) -> bool {
        matches!(self, ReloadError::RestartRequired(_))
    }
}

#[derive(Debug)]
pub enum TunSource {
    /// Create and configure a Linux TUN device from `[tun]`.
    Create,
    /// Adopt a host-configured fd (e.g. Android `VpnService`).
    Fd(OwnedFd),
}

/// Callback invoked with each UDP socket fd before traffic is sent (e.g.
/// Android `VpnService.protect`). Returning `false` rejects the socket.
pub type Protect = Box<dyn FnMut(RawFd) -> bool + Send>;

pub struct StartOptions {
    pub tun: TunSource,
    pub protect: Option<Protect>,
    /// Monitor local addresses via netlink; disable when the embedder supplies
    /// interfaces via [`Instance::set_local_interfaces`].
    pub watch_local_addrs: bool,
    /// Intercept UDP DNS queries to [`DNS_TAP_ADDRS`] on the TUN device via
    /// [`DnsTap`] instead of binding DNS sockets.
    pub dns_tap: bool,
    /// The directory of the default book file when `book.path` is unset,
    /// instead of `/var/lib/clawbula` (e.g. the Android app's files
    /// directory). An unwritable one still falls back to RAM only.
    pub book_dir: Option<PathBuf>,
}

impl Default for StartOptions {
    fn default() -> Self {
        StartOptions {
            tun: TunSource::Create,
            protect: None,
            watch_local_addrs: true,
            dns_tap: false,
            book_dir: None,
        }
    }
}

#[derive(Default)]
struct Wake {
    flag: Mutex<bool>,
    cv: Condvar,
}

impl Wake {
    fn wake(&self) {
        *self.flag.lock() = true;
        self.cv.notify_all();
    }

    fn wait(&self, deadline: Option<Instant>, stop: &AtomicBool) {
        let mut f = self.flag.lock();
        while !*f && !stop.load(Ordering::Acquire) {
            match deadline {
                Some(d) => {
                    if self.cv.wait_until(&mut f, d).timed_out() {
                        break;
                    }
                }
                None => self.cv.wait(&mut f),
            }
        }
        *f = false;
    }
}

/// Active node and per-routine UDP sockets, swapped atomically on reload or
/// socket replacement.
struct Plane {
    node: Arc<Node>,
    socks: Vec<Arc<UdpSocket>>,
}

/// Thread-local snapshot of the active [`Plane`] and its `generation`, passed
/// to the node as [`Transmit::epoch`].
struct View {
    generation: u64,
    plane: Arc<Plane>,
}

impl View {
    fn new(sh: &Shared) -> View {
        // Read `plane` and `generation` under the same lock held by `Shared::replace`.
        let plane = sh.plane.read();
        View {
            generation: sh.generation.load(Ordering::Acquire),
            plane: plane.clone(),
        }
    }

    fn refresh(&mut self, sh: &Shared) -> bool {
        if sh.generation.load(Ordering::Acquire) == self.generation {
            return false;
        }
        *self = View::new(sh);
        true
    }
}

type Interfaces = Vec<LocalInterface>;

struct Shared {
    plane: RwLock<Arc<Plane>>,
    /// Incremented on every plane swap or network change ([`Shared::replace`]).
    generation: AtomicU64,
    tun: Option<Arc<Tun>>,
    queues: Vec<Arc<TunQueue>>,
    stop: AtomicBool,
    timer: Arc<Wake>,
    aux: Wake,
    batch: usize,
    slot_size: usize,
    watch_local_addrs: bool,
    addr_watcher: Option<AddrWatcher>,
    route_watcher: Option<RouteWatcher>,
    routes_reloaded: AtomicBool,
    local_addrs_changed: AtomicBool,
    /// Cached local interfaces applied to newly created nodes during reload.
    local_ifs: Mutex<Option<Interfaces>>,
    dns_tap: Option<Arc<DnsTap>>,
    protect: Mutex<Option<Protect>>,
    /// Serializes plane and socket swaps.
    swap: Mutex<()>,
}

impl Shared {
    fn plane(&self) -> Arc<Plane> {
        self.plane.read().clone()
    }

    fn node(&self) -> Arc<Node> {
        self.plane.read().node.clone()
    }

    fn own_tun(&self) -> Option<&str> {
        self.tun.as_deref().map(Tun::name)
    }

    fn set_local_interfaces(&self, ifs: Interfaces) {
        let mut saved = self.local_ifs.lock();
        self.node().set_local_interfaces(ifs.clone());
        *saved = Some(ifs);
    }

    /// Swaps `plane` (if `Some`) and bumps `generation`. Every socket swap or
    /// network change goes through here so [`Tx`] reports a new epoch and each
    /// tunnel prefixes its first datagram with obfuscation junk.
    fn replace(&self, plane: Option<Plane>) {
        let mut p = self.plane.write();
        if let Some(new) = plane {
            *p = Arc::new(new);
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Handles a network change or socket replacement (`new`), bumping the
    /// generation and running [`Node::rebind`]. Callers passing `Some` must
    /// hold `self.swap`.
    fn new_flows(&self, new: Option<(Vec<Arc<UdpSocket>>, u16)>) {
        match new {
            Some((socks, port)) => {
                let old = self.plane();
                old.node.set_listen_port(port);
                self.replace(Some(Plane {
                    node: old.node.clone(),
                    socks,
                }));
                // Wake UDP readers so they switch to the new sockets.
                for s in &old.socks {
                    s.shutdown();
                }
            }
            None => self.replace(None),
        }
        let view = View::new(self);
        let mut tx = AuxTx::new(self);
        view.plane
            .node
            .rebind(Now::system(), &mut tx.tx(self, &view));
        tx.flush(&view);
    }
}

pub struct Instance {
    sh: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    dns: Arc<dns::DnsService>,
    /// Start timestamp in Unix milliseconds.
    started: u64,
    /// Active config; lock also serializes [`Instance::reload`].
    cfg: Mutex<Config>,
}

fn kernel_routes(t: &TunSettings) -> Vec<tun::Route> {
    t.all_routes()
        .into_iter()
        .map(|r| tun::Route {
            cidr: r.cidr,
            mtu: r.mtu,
            metric: r.metric,
            install: r.install,
        })
        .collect()
}

fn tun_config(t: &TunSettings, cfg: &Config) -> TunConfig {
    TunConfig {
        name: t.name.clone(),
        mtu: t.mtu,
        tx_queue_len: t.tx_queue_len,
        networks: t.networks.clone(),
        alias: t.alias.map(IpNet::V6),
        routes: kernel_routes(t),
        policy: Policy {
            table: t.route_table,
            mark: cfg.listen.so_mark,
            priority: t.rule_priority,
        },
        multi_queue: t.routines > 1,
        offloads: cfg.tun.use_offloads,
    }
}

struct Side<'a> {
    cfg: &'a Config,
    tun: &'a TunSettings,
    listen: &'a ListenSettings,
}

fn listen_moved(old: &ListenSettings, new: &ListenSettings) -> bool {
    old.host != new.host || old.port != new.port
}

/// Returns config keys that changed and cannot be hot-reloaded.
fn restart_required(old: &Side<'_>, new: &Side<'_>, own_tun: bool) -> Vec<&'static str> {
    let mut v = Vec::new();
    let mut check = |changed: bool, what: &'static str| {
        if changed {
            v.push(what);
        }
    };
    check(old.cfg.routines != new.cfg.routines, "routines");
    check(old.tun.disabled != new.tun.disabled, "tun.disabled");
    if own_tun && !new.tun.disabled {
        check(old.tun.name != new.tun.name, "tun.dev");
        check(old.tun.tx_queue_len != new.tun.tx_queue_len, "tun.tx_queue");
        check(
            old.cfg.tun.use_offloads != new.cfg.tun.use_offloads,
            "tun.use_offloads",
        );
        check(
            old.tun.addresses() != new.tun.addresses(),
            "the certificate networks (tun addresses)",
        );
        check(
            old.tun.route_table != new.tun.route_table,
            "tun.route_table",
        );
        check(
            old.tun.rule_priority != new.tun.rule_priority,
            "tun.rule_priority",
        );
        check(old.listen.so_mark != new.listen.so_mark, "listen.so_mark");
    }
    check(old.listen.batch != new.listen.batch, "listen.batch");
    check(
        old.listen.udp_offloads != new.listen.udp_offloads,
        "listen.udp_offloads",
    );
    check(
        old.cfg.logging.format != new.cfg.logging.format,
        "logging.format",
    );
    check(
        old.cfg.logging.disable_timestamp != new.cfg.logging.disable_timestamp,
        "logging.disable_timestamp",
    );
    check(old.cfg.control != new.cfg.control, "control.socket");
    // `book.require_sync`, `book.sync_timeout` and `book.seed` (merged
    // again) apply on reload; the file stays the one opened at startup.
    check(old.cfg.book.path != new.cfg.book.path, "book.path");
    v
}

/// Where the book is kept: `book.path`, or the default file named after the
/// TUN device (`tun`, `None` without one) in `dir` if given.
fn book_location(cfg: &Config, tun: Option<&str>, dir: Option<&Path>) -> BookLocation {
    match (cfg.book.location(tun), dir) {
        (BookLocation::Default(p), Some(dir)) => match p.file_name() {
            Some(name) => BookLocation::Default(dir.join(name)),
            None => BookLocation::Default(p),
        },
        (loc, _) => loc,
    }
}

/// Reads `book.seed`, if set, against `node`'s CA pool (a reload merges it
/// into the inherited book).
fn read_seed(cfg: &Config, node: &Node, now: Now) -> Result<Option<book_store::Opened>, OpenError> {
    let Some(seed) = cfg.book.seed.as_deref() else {
        return Ok(None);
    };
    let pki = node.pki();
    book_store::open(
        &BookLocation::Disabled,
        Some(Path::new(seed)),
        pki.ca_pool(),
        now.unix_secs(),
    )
    .map(Some)
}

fn open_sockets_for(sh: &Shared, plane: &Plane) -> Result<(Vec<Arc<UdpSocket>>, u16), UdpError> {
    let routed = sh.tun.as_ref().is_some_and(|t| !t.is_adopted());
    let ls = plane.node.listen_settings();
    open_sockets(&ls, plane.socks.len(), routed, &sh.protect)
}

fn open_sockets(
    ls: &ListenSettings,
    routines: usize,
    routed: bool,
    protect: &Mutex<Option<Protect>>,
) -> Result<(Vec<Arc<UdpSocket>>, u16), UdpError> {
    let socks: Vec<Arc<UdpSocket>> = udp::bind_listeners(&UdpSettings::from_listen(ls), routines)?
        .into_iter()
        .map(Arc::new)
        .collect();
    let so = SocketOptions::from_listen(ls, routed);
    for s in &socks {
        s.apply_options(&so);
    }
    if let Some(protect) = protect.lock().as_mut() {
        for s in &socks {
            if !protect(s.as_raw_fd()) {
                return Err(UdpError::Protect(s.as_raw_fd()));
            }
        }
    }
    let port = socks[0].local_addr().map_err(UdpError::LocalAddr)?.port();
    Ok((socks, port))
}

impl Instance {
    pub fn start(
        cfg: &Config,
        material: &PkiMaterial,
        mut opts: StartOptions,
    ) -> Result<Instance, StartError> {
        let node = Arc::new(Node::new(cfg, material, Now::system())?);
        let ts = node.tun_settings();
        let ls = node.listen_settings();
        let routines = ts.routines.max(1);

        let tun = if ts.disabled {
            debug!("tun.disabled is set, running without a tun device");
            None
        } else {
            let tc = tun_config(&ts, cfg);
            let t = match std::mem::replace(&mut opts.tun, TunSource::Create) {
                TunSource::Create => {
                    let t = Tun::open(&tc)?;
                    t.activate()?;
                    t
                }
                TunSource::Fd(fd) => Tun::from_fd(fd, &tc)?,
            };
            Some(Arc::new(t))
        };
        let queues = match &tun {
            Some(t) => t.queues(routines)?,
            None => Vec::new(),
        };

        {
            let now = Now::system();
            let loc = book_location(cfg, tun.as_deref().map(Tun::name), opts.book_dir.as_deref());
            let seed = cfg.book.seed.as_deref().map(Path::new);
            let pki = node.pki();
            let opened = book_store::open(&loc, seed, pki.ca_pool(), now.unix_secs())?;
            match &opened.path {
                Some(p) => {
                    debug!(path = %p.display(), entries = opened.book.len(), "address book opened")
                }
                None => debug!(
                    entries = opened.book.len(),
                    "address book kept in memory only"
                ),
            }
            node.attach_book(opened, now);
        }

        let routed = tun.as_ref().is_some_and(|t| !t.is_adopted());
        let protect = Mutex::new(opts.protect);
        let (socks, port) = open_sockets(&ls, routines, routed, &protect)?;
        node.set_listen_port(port);
        let mut local_ifs = None;
        if opts.watch_local_addrs {
            match localaddrs::local_interfaces(tun.as_deref().map(Tun::name)) {
                Ok(ifs) => {
                    node.set_local_interfaces(ifs.clone());
                    local_ifs = Some(ifs);
                }
                Err(e) => warn!(error = %e, "failed to list the local addresses"),
            }
        }

        let timer = Arc::new(Wake::default());
        let w = timer.clone();
        node.set_timer_waker(Box::new(move || w.wake()));

        let addr_watcher = if opts.watch_local_addrs {
            match AddrWatcher::new() {
                Ok(w) => Some(w),
                Err(e) => {
                    info!(error = %e, "no netlink address notifications, polling the local addresses instead");
                    None
                }
            }
        } else {
            None
        };

        let route_watcher = if routed {
            match RouteWatcher::new(ts.route_table, tun.as_ref().map_or(0, |t| t.index())) {
                Ok(w) => Some(w),
                Err(e) => {
                    warn!(error = %e, "no netlink route notifications, throw routes will not follow the main table and lost routes are not put back");
                    None
                }
            }
        } else {
            None
        };

        let dns = Arc::new(dns::DnsService::new(&node, &cfg.dns));
        let dns_tap = match queues.first().filter(|_| opts.dns_tap) {
            Some(q) => {
                let q = q.clone();
                let write = move |pkt: &[u8]| {
                    if let Err(e) = q.write(pkt)
                        && !is_closed(&e)
                    {
                        debug!(error = %e, "failed to write a dns answer to the tun device");
                    }
                };
                Some(dns.tap(ts.mtu as usize, Box::new(write)))
            }
            None => None,
        };

        let slot_size = udp::MTU.max(ts.mtu as usize + HEADROOM + TAILROOM);
        let sh = Arc::new(Shared {
            plane: RwLock::new(Arc::new(Plane {
                node: node.clone(),
                socks,
            })),
            generation: AtomicU64::new(0),
            tun,
            queues,
            stop: AtomicBool::new(false),
            timer,
            aux: Wake::default(),
            batch: ls.batch.clamp(1, udp::MAX_WRITE_BATCH),
            slot_size,
            watch_local_addrs: opts.watch_local_addrs,
            addr_watcher,
            route_watcher,
            routes_reloaded: AtomicBool::new(false),
            local_addrs_changed: AtomicBool::new(false),
            local_ifs: Mutex::new(local_ifs),
            dns_tap,
            protect,
            swap: Mutex::new(()),
        });

        // Resolve hostnames before installing routes so full-tunnel rules do
        // not capture DNS queries before tunnels are up.
        let mut names = Names::new();
        if let Some(t) = sh.tun.as_ref().filter(|_| routed) {
            let plane = sh.plane();
            names.resolve_due(&plane.node, STARTUP_LOOKUP_TIMEOUT, |name, addrs| {
                plane.node.set_resolved(name, addrs);
            });
            t.install_routes()?;
        }

        let mut inst = Instance {
            sh: sh.clone(),
            threads: Vec::new(),
            dns,
            started: Now::system().unix_nanos / 1_000_000,
            cfg: Mutex::new(cfg.clone()),
        };
        let spawn = |inst: &mut Instance,
                     name: String,
                     f: Box<dyn FnOnce() + Send>|
         -> Result<(), StartError> {
            let h = std::thread::Builder::new()
                .name(name)
                .spawn(f)
                .map_err(|source| StartError::Io {
                    op: "spawn thread",
                    source,
                })?;
            inst.threads.push(h);
            Ok(())
        };
        for i in 0..routines {
            let s = sh.clone();
            spawn(
                &mut inst,
                format!("udp-rx-{i}"),
                Box::new(move || udp_reader(s, i)),
            )?;
        }
        for i in 0..sh.queues.len() {
            let s = sh.clone();
            spawn(
                &mut inst,
                format!("tun-rx-{i}"),
                Box::new(move || tun_reader(s, i)),
            )?;
        }
        let s = sh.clone();
        spawn(&mut inst, "timer".into(), Box::new(move || timer_loop(s)))?;
        let s = sh.clone();
        spawn(
            &mut inst,
            "aux".into(),
            Box::new(move || aux_loop(s, names)),
        )?;
        if routed {
            let s = sh.clone();
            spawn(
                &mut inst,
                "route-watch".into(),
                Box::new(move || route_watch_loop(s)),
            )?;
        }
        if sh.addr_watcher.is_some() {
            let s = sh.clone();
            spawn(
                &mut inst,
                "addr-watch".into(),
                Box::new(move || addr_watch_loop(s)),
            )?;
        }

        let s = summary::Summary::new(cfg, &node, &ts);
        info!(
            name = %s.name,
            vpn = %s.vpn,
            port,
            tun = %sh.tun.as_ref().map_or("disabled", |t| t.name()),
            role = %s.role,
            lighthouses = %s.lighthouses,
            static_hosts = s.static_hosts,
            routes = %s.routes,
            network_id = %s.network_id,
            version = %env!("CARGO_PKG_VERSION"),
            "started"
        );
        // Start DNS last because its default listen address lives on the TUN.
        inst.dns.apply();
        Ok(inst)
    }

    pub fn node(&self) -> Arc<Node> {
        self.sh.node()
    }

    /// TUN device name, or `"disabled"` if running without a TUN device.
    pub fn tun_name(&self) -> &str {
        self.sh.tun.as_ref().map_or("disabled", |t| t.name())
    }

    /// Active UDP socket fds (e.g. for Android `VpnService.protect`).
    pub fn udp_fds(&self) -> Vec<RawFd> {
        self.sh
            .plane()
            .socks
            .iter()
            .map(|s| s.as_raw_fd())
            .collect()
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sh.plane().socks[0].local_addr()
    }

    /// Handle for non-overlay DNS queries when [`StartOptions::dns_tap`] is enabled.
    pub fn dns_tap(&self) -> Option<Arc<DnsTap>> {
        self.sh.dns_tap.clone()
    }

    /// Returns a reload-aware handle for reading [`Status`] from another thread.
    pub fn status_source(&self) -> StatusSource {
        StatusSource {
            sh: self.sh.clone(),
            dns: self.dns.clone(),
            started: self.started,
        }
    }

    /// Applies a new config and freshly read PKI material by building a new
    /// [`Node`]. On error nothing changes, except for [`ReloadError::Routes`]
    /// where the new node is active and route reconciliation retries.
    pub fn reload(&self, cfg: &Config, material: &PkiMaterial) -> Result<(), ReloadError> {
        let mut cur = self.cfg.lock();
        let _swap = self.sh.swap.lock();
        let old = self.sh.plane();
        let old_node = old.node.clone();
        let now = Now::system();
        let node = Arc::new(Node::new(cfg, material, now)?);
        let (old_ts, new_ts) = (old.node.tun_settings(), node.tun_settings());
        let (old_ls, new_ls) = (old.node.listen_settings(), node.listen_settings());
        let own_tun = self.sh.tun.as_ref().is_some_and(|t| !t.is_adopted());
        let restart = restart_required(
            &Side {
                cfg: &cur,
                tun: &old_ts,
                listen: &old_ls,
            },
            &Side {
                cfg,
                tun: &new_ts,
                listen: &new_ls,
            },
            own_tun,
        );
        if !restart.is_empty() {
            return Err(ReloadError::RestartRequired(restart));
        }
        let seed = read_seed(cfg, &node, now)?;

        // Bind new sockets before retiring old ones so a bind failure leaves
        // the running instance untouched.
        let moved = listen_moved(&old_ls, &new_ls);
        let (socks, port) = if moved {
            open_sockets(&new_ls, old.socks.len(), own_tun, &self.sh.protect)?
        } else {
            let so = SocketOptions::from_listen(&new_ls, own_tun);
            if so != SocketOptions::from_listen(&old_ls, own_tun) {
                for s in &old.socks {
                    s.apply_options(&so);
                }
            }
            let port = old.socks[0]
                .local_addr()
                .map_err(|source| ReloadError::Io {
                    op: "get udp listen address",
                    source,
                })?;
            (old.socks.clone(), port.port())
        };
        node.set_listen_port(port);
        let w = self.sh.timer.clone();
        node.set_timer_waker(Box::new(move || w.wake()));

        // Retire the old node before inheriting state and swapping the plane so
        // late packets cannot add keys, replay entries, or timestamps after inherit.
        let tunnels = old.node.shutdown();
        node.inherit(&old_node, Now::system());
        if let Some(seed) = seed {
            node.attach_book(seed, Now::system());
        }

        {
            let ifs = self.sh.local_ifs.lock();
            if let Some(ifs) = ifs.as_ref() {
                node.set_local_interfaces(ifs.clone());
            }
            self.sh.replace(Some(Plane {
                node: node.clone(),
                socks,
            }));
        }
        if moved {
            // Wake UDP readers so they switch to the new sockets.
            for s in &old.socks {
                s.shutdown();
            }
            info!(port, "listening on the new udp address");
        }
        drop(old);

        // Reconcile routes and MTU even if unchanged to repair kernel drift.
        let routes = match &self.sh.tun {
            Some(tun) => tun.reload(new_ts.mtu, kernel_routes(&new_ts)),
            None => Ok(()),
        };
        if let Err(e) = &routes {
            error!(error = %e, "failed to reprogram the tun routes, retrying");
        }
        // Reset route-thread retry backoff and trigger an immediate check.
        self.sh.routes_reloaded.store(true, Ordering::Release);
        if let Some(w) = &self.sh.route_watcher {
            w.kick();
        }
        // Update DNS after the plane swap so its default address tracks the new node.
        self.dns.replace(&node, &cfg.dns);
        self.sh.timer.wake();
        self.sh.aux.wake();
        let changed = summary::changed(&cur, cfg, &old_node, &node);
        let s = summary::Summary::new(cfg, &node, &new_ts);
        info!(
            changed = %List(&changed),
            tunnels,
            name = %s.name,
            vpn = %s.vpn,
            port,
            role = %s.role,
            lighthouses = %s.lighthouses,
            static_hosts = s.static_hosts,
            routes = %s.routes,
            network_id = %s.network_id,
            "config reloaded"
        );
        *cur = cfg.clone();
        routes.map_err(ReloadError::Routes)
    }

    /// Replaces local interfaces (for embedders with `watch_local_addrs = false`)
    /// without default-exclusion filtering, ready for the next [`Instance::rebind`]
    /// or [`Instance::new_sockets`].
    pub fn set_local_interfaces(&self, ifs: Vec<(String, Vec<IpNet>)>) {
        self.sh.set_local_interfaces(
            ifs.into_iter()
                .map(|(name, nets)| LocalInterface::new(name, nets))
                .collect(),
        );
    }

    /// Re-reads local interfaces immediately ahead of a rebind.
    pub fn refresh_local_addrs(&self) {
        match localaddrs::local_interfaces(self.sh.own_tun()) {
            Ok(ifs) => self.sh.set_local_interfaces(ifs),
            Err(e) => warn!(error = %e, "failed to list the local addresses"),
        }
    }

    /// Signals a network change while keeping existing UDP sockets: bumps the
    /// generation epoch and calls [`clawbula_core::node::Node::rebind`].
    pub fn rebind(&self) {
        self.sh.new_flows(None);
    }

    /// Reopens UDP sockets for the same node after a network change (needed on
    /// hosts like Android where sockets stay bound to their original network),
    /// calling [`Protect`] on each new socket before swapping and rebinding.
    /// Fixed ports require `SO_REUSEPORT`. On failure, keeps the existing
    /// sockets and falls back to a rebind.
    pub fn new_sockets(&self) -> Result<(), UdpError> {
        let _swap = self.sh.swap.lock();
        match open_sockets_for(&self.sh, &self.sh.plane()) {
            Ok(new) => {
                info!(port = new.1, "network changed: new udp sockets");
                self.sh.new_flows(Some(new));
                Ok(())
            }
            Err(e) => {
                warn!(error = %e, "network changed, but no new udp sockets");
                self.sh.new_flows(None);
                Err(e)
            }
        }
    }

    /// True if shutdown was requested or a data thread exited on a fatal error.
    pub fn is_stopped(&self) -> bool {
        self.sh.stop.load(Ordering::Acquire)
    }

    /// Shuts down the instance: retires the node, joins all threads, and
    /// removes installed routes.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if self.threads.is_empty() {
            // Also cleans up routes if startup failed after install_routes
            // before spawning threads.
            if let Some(t) = &self.sh.tun {
                t.remove_routes();
            }
            return;
        }
        debug!("shutting down");
        self.dns.stop();
        let plane = self.sh.plane();
        plane.node.shutdown();
        self.sh.stop.store(true, Ordering::Release);
        self.sh.timer.wake();
        self.sh.aux.wake();
        if let Some(w) = &self.sh.addr_watcher {
            w.shutdown();
        }
        if let Some(w) = &self.sh.route_watcher {
            w.shutdown();
        }
        if let Some(t) = &self.sh.tun {
            t.shutdown();
        }
        for s in &plane.socks {
            s.shutdown();
        }
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
        // The last unwritten change of the book, with every thread stopped.
        if let Some(Err(e)) = self.sh.plane().node.flush_book() {
            warn!(error = %e, "failed to write the address book at shutdown");
        }
        if let Some(t) = &self.sh.tun {
            t.remove_routes();
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---- transmit ---------------------------------------------------------

/// Per-thread [`Transmit`]: batches UDP sends for `sendmmsg`/GSO and writes
/// TUN packets directly or into `gro` when pointing inside the receive buffer.
/// With TUN disabled, ICMP echo requests are answered locally via `echo`.
struct Tx<'a> {
    sock: &'a UdpSocket,
    epoch: u64,
    batch: &'a mut SendBatch,
    tun: Option<&'a TunQueue>,
    disabled_tun: bool,
    echo: Option<&'a mut Vec<Vec<u8>>>,
    gro: Option<Gro<'a>>,
}

/// TUN write coalescer paired with the `[base, base + len)` receive-buffer
/// range that staged offsets reference.
struct Gro<'a> {
    co: &'a mut Coalescer,
    base: usize,
    len: usize,
}

impl<'a> Tx<'a> {
    fn new(
        sock: &'a UdpSocket,
        epoch: u64,
        batch: &'a mut SendBatch,
        tun: Option<&'a TunQueue>,
    ) -> Tx<'a> {
        Tx {
            sock,
            epoch,
            batch,
            tun,
            disabled_tun: false,
            echo: None,
            gro: None,
        }
    }
}

fn flush(sock: &UdpSocket, batch: &mut SendBatch) {
    if batch.is_empty() {
        return;
    }
    if let Err(e) = sock.send_batch(batch)
        && !is_closed(&e)
    {
        clawbula_core::rate_limited!(INFO, clawbula_core::time::Instant::now(), "", "failed to send udp packets", error = %e);
    }
}

impl Transmit for Tx<'_> {
    #[inline]
    fn send_udp(&mut self, dst: SocketAddr, data: &[u8]) {
        if data.len() > self.batch.slot_size() {
            if let Err(e) = self.sock.send_to(data, dst) {
                clawbula_core::rate_limited!(INFO, clawbula_core::time::Instant::now(), dst.ip(), "failed to send udp packets", to = %dst, error = %e);
            }
            return;
        }
        if self.batch.is_full() {
            flush(self.sock, self.batch);
        }
        self.batch.push(dst, data);
    }

    #[inline]
    fn udp_buffer(&mut self) -> Option<&mut [u8]> {
        if self.batch.is_full() {
            flush(self.sock, self.batch);
        }
        self.batch.next_slot()
    }

    #[inline]
    fn commit_udp_buffer(&mut self, dst: SocketAddr, start: usize, len: usize) {
        self.batch.commit(dst, start, len);
    }

    #[inline]
    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn flush(&mut self) {
        flush(self.sock, self.batch);
    }

    #[inline]
    fn write_tun_ordered(&mut self, packet: &[u8], key: SortKey) {
        self.tun_out(packet, Some(key));
    }

    #[inline]
    fn write_tun(&mut self, packet: &[u8]) {
        self.tun_out(packet, None);
    }
}

impl Tx<'_> {
    #[inline]
    fn tun_out(&mut self, packet: &[u8], key: Option<SortKey>) {
        if let Some(g) = self.gro.as_mut() {
            let p = packet.as_ptr() as usize;
            if p >= g.base && p + packet.len() <= g.base + g.len {
                g.co.commit(p - g.base, packet.len(), key);
                return;
            }
        }
        if let Some(q) = self.tun {
            if let Err(e) = q.write(packet)
                && !is_closed(&e)
            {
                clawbula_core::rate_limited!(ERROR, clawbula_core::time::Instant::now(), "", "failed to write to the tun device", error = %e);
            }
            return;
        }
        if !self.disabled_tun {
            return;
        }
        let mut out = vec![0u8; packet.len()];
        match create_icmp_echo_response(packet, &mut out) {
            Some(n) => {
                out.truncate(n);
                tracing::trace!("disabled tun answered an ICMP echo request");
                if let Some(q) = self.echo.as_mut()
                    && q.len() < 64
                {
                    q.push(out);
                }
            }
            None => {
                tracing::trace!("disabled tun dropped a packet that is not an ICMP echo request")
            }
        }
    }
}

/// Small-batch [`Tx`] on socket 0 for control-path callers (timer, rebind).
struct AuxTx {
    batch: SendBatch,
}

impl AuxTx {
    fn new(sh: &Shared) -> AuxTx {
        AuxTx {
            batch: SendBatch::new(16, sh.slot_size),
        }
    }

    fn tx<'a>(&'a mut self, sh: &'a Shared, view: &'a View) -> Tx<'a> {
        Tx::new(
            &view.plane.socks[0],
            view.generation,
            &mut self.batch,
            sh.queues.first().map(|q| &**q),
        )
    }

    fn flush(&mut self, view: &View) {
        flush(&view.plane.socks[0], &mut self.batch);
    }
}

// ---- threads ----------------------------------------------------------

fn fatal(sh: &Shared, what: &str, e: &io::Error) {
    error!(error = %e, "{what}");
    sh.stop.store(true, Ordering::Release);
}

fn tun_reader(sh: Arc<Shared>, i: usize) {
    let q = &*sh.queues[i];
    let mut view = View::new(&sh);
    let mut worker: Worker = view.plane.node.new_worker();
    let mut sock = view.plane.socks[i % view.plane.socks.len()].clone();
    // Size offload batches for at least two superpackets so a superpacket's
    // segments always flush together in a single GSO send.
    let slots = if q.capabilities().tso {
        sh.batch.max(2 * MAX_SEGMENTS)
    } else {
        sh.batch
    };
    // Size slots for one encrypted TUN packet to keep the batch cache-resident;
    // oversized control messages fall back to `send_to`.
    let slot_size = sh
        .tun
        .as_ref()
        .map_or(sh.slot_size, |t| {
            (t.max_mtu() as usize + HEADROOM + TAILROOM).next_multiple_of(64)
        })
        .min(sh.slot_size);
    let mut batch = SendBatch::new(slots, slot_size);
    let max = tun::MAX_PACKET;
    let mut buf = vec![0u8; HEADROOM + max + TAILROOM];
    let mut burst = 0usize;
    let mut now = Now::system();
    let dns_tap = sh.dns_tap.clone();
    loop {
        if view.refresh(&sh) {
            flush(&sock, &mut batch);
            burst = 0;
            worker = view.plane.node.new_worker();
            sock = view.plane.socks[i % view.plane.socks.len()].clone();
        }
        match q.try_recv(&mut buf[HEADROOM..HEADROOM + max]) {
            Ok(Some(TunRead::Packet(0))) => {}
            Ok(Some(TunRead::Packet(n))) => {
                if burst.is_multiple_of(16) {
                    now = Now::system();
                }
                burst += 1;
                if let Some(tap) = &dns_tap
                    && tap.take(&buf[HEADROOM..HEADROOM + n], now)
                {
                    continue;
                }
                let mut tx = Tx::new(&sock, view.generation, &mut batch, Some(q));
                worker.handle_tun(now, &mut buf, HEADROOM, n, &mut tx);
                if batch.is_full() || burst >= sh.batch {
                    flush(&sock, &mut batch);
                    burst = 0;
                }
            }
            Ok(Some(TunRead::Super(n, sp))) => {
                if burst.is_multiple_of(16) {
                    now = Now::system();
                }
                burst += 1;
                match Segmenter::new(&buf[HEADROOM..HEADROOM + n], sp) {
                    Ok(segs) => {
                        if batch.capacity() - batch.len() < segs.count() {
                            flush(&sock, &mut batch);
                        }
                        let mut tx = Tx::new(&sock, view.generation, &mut batch, Some(q));
                        worker.handle_tun_segments(now, &segs, &mut tx);
                    }
                    Err(e) => {
                        clawbula_core::rate_limited!(DEBUG, clawbula_core::time::Instant::now(), "", "dropping bad tun superpackets", error = %e)
                    }
                }
                // Flush after ~1 superpacket so multiple 64 KiB GSO sends in
                // one sendmmsg do not overrun the peer's default receive buffer.
                if batch.len() >= FLUSH_SEGMENTS || burst >= sh.batch {
                    flush(&sock, &mut batch);
                    burst = 0;
                }
            }
            Ok(None) => {
                flush(&sock, &mut batch);
                burst = 0;
                if let Err(e) = q.wait_readable() {
                    if !is_closed(&e) {
                        fatal(&sh, "Error while waiting for outbound packets", &e);
                    }
                    return;
                }
            }
            Err(e) => {
                if !is_closed(&e) {
                    fatal(&sh, "Error while reading outbound packet, closing", &e);
                }
                return;
            }
        }
    }
}

fn udp_reader(sh: Arc<Shared>, i: usize) {
    let mut view = View::new(&sh);
    let mut worker: Worker = view.plane.node.new_worker();
    let mut sock = view.plane.socks[i].clone();
    let q = (!sh.queues.is_empty()).then(|| &*sh.queues[i % sh.queues.len()]);
    let disabled_tun = sh.tun.is_none();
    let caps = q.map(|q| q.capabilities()).unwrap_or_default();
    let mut coalescer = caps.tso.then(|| Coalescer::new(caps.tso, caps.uso));
    let mut rb = sock.new_recv_batch();
    let mut batch = SendBatch::new(sh.batch, sh.slot_size);
    let mut echo: Vec<Vec<u8>> = Vec::new();
    let mut echo_buf = vec![0u8; HEADROOM + udp::MTU + TAILROOM];
    loop {
        match sock.recv_batch(&mut rb) {
            Ok(_) => {}
            Err(e) if is_closed(&e) => {
                // Socket shutdown either signals instance stop or a socket swap.
                if sh.stop.load(Ordering::Acquire) || !view.refresh(&sh) {
                    return;
                }
                worker = view.plane.node.new_worker();
                if !Arc::ptr_eq(&sock, &view.plane.socks[i]) {
                    sock = view.plane.socks[i].clone();
                    rb = sock.new_recv_batch();
                }
                continue;
            }
            Err(e) => {
                if sh.stop.load(Ordering::Acquire) {
                    return;
                }
                clawbula_core::rate_limited!(ERROR, clawbula_core::time::Instant::now(), "", "udp receive failed, retrying", error = %e);
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        }
        let mut new_sock = false;
        if view.refresh(&sh) {
            worker = view.plane.node.new_worker();
            if !Arc::ptr_eq(&sock, &view.plane.socks[i]) {
                sock = view.plane.socks[i].clone();
                new_sock = true;
            }
        }
        let now = Now::system();
        {
            let rbuf = rb.buffer();
            let (base, len) = (rbuf.as_ptr() as usize, rbuf.len());
            let mut tx = Tx {
                sock: &sock,
                epoch: view.generation,
                batch: &mut batch,
                tun: q,
                disabled_tun,
                echo: Some(&mut echo),
                gro: coalescer.as_mut().map(|co| Gro { co, base, len }),
            };
            worker.handle_udp_batch(now, &mut tx, |f| rb.for_each_mut(f));
        }
        // Flush coalesced plaintext slices before the next recvmmsg overwrites `rb`.
        if let (Some(co), Some(q)) = (coalescer.as_mut(), q)
            && !co.is_empty()
            && let Err(e) = co.flush(rb.buffer(), q)
            && !is_closed(&e)
        {
            clawbula_core::rate_limited!(ERROR, clawbula_core::time::Instant::now(), "", "failed to write to the tun device", error = %e);
        }
        for p in echo.drain(..) {
            if p.len() > udp::MTU {
                continue;
            }
            echo_buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
            let mut tx = Tx::new(&sock, view.generation, &mut batch, None);
            worker.handle_tun(now, &mut echo_buf, HEADROOM, p.len(), &mut tx);
        }
        flush(&sock, &mut batch);
        if new_sock {
            rb = sock.new_recv_batch();
        }
    }
}

fn timer_loop(sh: Arc<Shared>) {
    let mut view = View::new(&sh);
    let mut tx = AuxTx::new(&sh);
    while !sh.stop.load(Ordering::Acquire) {
        view.refresh(&sh);
        let deadline = view.plane.node.poll_timeout().map(|d| d.to_std());
        if deadline.is_none_or(|d| d > Instant::now()) {
            sh.timer.wait(deadline, &sh.stop);
            continue;
        }
        let node = &view.plane.node;
        node.handle_timeout(Now::system(), &mut tx.tx(&sh, &view));
        tx.flush(&view);
        if node.take_deaf() {
            new_sockets(&sh);
        }
    }
}

/// Replaces UDP sockets on a new ephemeral port when the node detects a deaf
/// port ([`Node::take_deaf`]). Skipped if `listen.port` is fixed or a reload
/// is already holding `sh.swap`.
fn new_sockets(sh: &Shared) -> bool {
    let Some(_swap) = sh.swap.try_lock() else {
        return false;
    };
    let old = sh.plane();
    if old.node.listen_settings().port != 0 {
        return false;
    }
    let new = match open_sockets_for(sh, &old) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "nothing is heard on the udp port, and no new sockets");
            return false;
        }
    };
    info!(
        port = new.1,
        "nothing is heard on the udp port: listening on a new one"
    );
    sh.new_flows(Some(new));
    true
}

fn addr_watch_loop(sh: Arc<Shared>) {
    let Some(w) = &sh.addr_watcher else {
        return;
    };
    loop {
        match w.wait() {
            Ok(()) => {
                sh.local_addrs_changed.store(true, Ordering::Release);
                sh.aux.wake();
            }
            Err(e) if is_closed(&e) => return,
            Err(e) => {
                clawbula_core::rate_limited!(WARN, clawbula_core::time::Instant::now(), "", "failed to read netlink address notifications", error = %e);
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        if sh.stop.load(Ordering::Acquire) {
            return;
        }
    }
}

/// Schedules kernel route reconciliation with rate-limiting and exponential
/// backoff. Reload kicks run immediately and reset backoff; netlink change
/// events are throttled to [`ROUTE_CHECK_MIN`] (synced) or [`ROUTE_RETRY`]
/// (pending) without resetting backoff, preventing churn from defeating retry
/// backoff.
struct RetrySchedule {
    backoff: Duration,
    next: Option<Instant>,
    last_check: Option<Instant>,
    deferred: bool,
}

impl RetrySchedule {
    fn new() -> RetrySchedule {
        RetrySchedule {
            backoff: ROUTE_RETRY,
            next: None,
            last_check: None,
            deferred: false,
        }
    }

    fn timeout(&mut self, now: Instant, pending: bool) -> Option<Duration> {
        if pending {
            self.next.get_or_insert(now + self.backoff);
        } else if !self.deferred {
            self.next = None;
        }
        self.next.map(|at| at.saturating_duration_since(now))
    }

    fn due(&mut self, now: Instant, pending: bool, wake: tun::Wake) -> bool {
        match wake {
            tun::Wake::Kick => {
                self.backoff = ROUTE_RETRY;
                true
            }
            tun::Wake::Change => {
                let gap = if pending {
                    ROUTE_RETRY
                } else {
                    ROUTE_CHECK_MIN
                };
                match self.last_check {
                    Some(last) if now < last + gap => {
                        let at = last + gap;
                        self.next = Some(self.next.map_or(at, |n| n.min(at)));
                        self.deferred = true;
                        false
                    }
                    _ => true,
                }
            }
            tun::Wake::Timeout => self.next.is_some_and(|at| now >= at),
        }
    }

    fn checked(&mut self, now: Instant, ok: bool) -> Option<Duration> {
        self.last_check = Some(now);
        self.deferred = false;
        if ok {
            self.backoff = ROUTE_RETRY;
            self.next = None;
            return None;
        }
        let wait = self.backoff;
        self.backoff = (self.backoff * 2).min(ROUTE_RETRY_MAX);
        self.next = Some(now + wait);
        Some(wait)
    }
}

/// Reconciles kernel routing on a dedicated thread so blocking DNS lookups on
/// the aux thread cannot stall route repair.
fn route_watch_loop(sh: Arc<Shared>) {
    let Some(tun) = &sh.tun else {
        return;
    };
    let mut sched = RetrySchedule::new();
    while !sh.stop.load(Ordering::Acquire) {
        let timeout = sched.timeout(Instant::now(), tun.routes_pending());
        let wake = match &sh.route_watcher {
            Some(w) => match w.wait(timeout) {
                Ok(c) => c,
                Err(e) if is_closed(&e) => return,
                Err(e) => {
                    // Treat netlink read errors as a change so reconcile catches up.
                    clawbula_core::rate_limited!(WARN, clawbula_core::time::Instant::now(), "", "failed to read netlink route notifications", error = %e);
                    std::thread::sleep(Duration::from_secs(1));
                    tun::Wake::Change
                }
            },
            None => {
                // Cap sleep duration so shutdown stays responsive without netlink.
                std::thread::sleep(
                    timeout
                        .unwrap_or(ROUTE_RETRY)
                        .min(Duration::from_millis(500)),
                );
                tun::Wake::Timeout
            }
        };
        if sh.stop.load(Ordering::Acquire) {
            return;
        }
        let wake = if sh.routes_reloaded.swap(false, Ordering::AcqRel) {
            tun::Wake::Kick
        } else {
            wake
        };
        if wake != tun::Wake::Timeout {
            // Debounce bursts of route events (e.g. interface up) before reconciling.
            std::thread::sleep(LOCAL_ADDR_SETTLE);
            if let Some(w) = &sh.route_watcher {
                let _ = w.drain();
            }
        }
        let was_pending = tun.routes_pending();
        if !sched.due(Instant::now(), was_pending, wake) {
            continue;
        }
        let r = tun.reconcile();
        match sched.checked(Instant::now(), r.is_ok()) {
            None if was_pending => info!("tun routes installed"),
            None => {}
            Some(wait) => {
                let e = r.unwrap_err();
                clawbula_core::rate_limited!(WARN, clawbula_core::time::Instant::now(), "", "the kernel refuses part of the tun routing, retrying", error = %e, retry_in = ?wait);
            }
        }
    }
}

/// Tracks periodic DNS resolution for `static_host_map` and `advertise_addrs`
/// and caches last-known addresses to seed a reloaded node immediately.
struct Names {
    resolver: resolve::Resolver,
    next: HashMap<String, Instant>,
    last: HashMap<String, Vec<IpAddr>>,
}

impl Names {
    fn new() -> Names {
        Names {
            resolver: resolve::Resolver::new(),
            next: HashMap::new(),
            last: HashMap::new(),
        }
    }

    fn new_node(&mut self, node: &Node, mut set: impl FnMut(&str, Vec<IpAddr>)) {
        self.next.clear();
        for (name, _) in node.hostnames_to_resolve() {
            if let Some(addrs) = self.last.get(&name) {
                set(&name, addrs.clone());
            }
        }
    }

    fn resolve_due(
        &mut self,
        node: &Node,
        min_timeout: Duration,
        mut set: impl FnMut(&str, Vec<IpAddr>),
    ) {
        let names = node.hostnames_to_resolve();
        self.next.retain(|n, _| names.iter().any(|(m, _)| m == n));
        self.last.retain(|n, _| names.iter().any(|(m, _)| m == n));
        if names.is_empty() {
            return;
        }
        let timeout = node
            .static_map_lookup_timeout()
            .max(min_timeout)
            .max(Duration::from_millis(1));
        let network = node.static_map_network();
        for (name, cadence) in names {
            if self.next.get(&name).is_some_and(|t| *t > Instant::now()) {
                continue;
            }
            match self.resolver.resolve(&name, network, timeout) {
                resolve::Lookup::Done(Ok(addrs)) => {
                    debug!(hostname = %name, addrs = %List(&addrs), "resolved");
                    self.last.insert(name.clone(), addrs.clone());
                    set(&name, addrs);
                }
                resolve::Lookup::Done(Err(e)) => {
                    clawbula_core::rate_limited!(WARN, clawbula_core::time::Instant::now(), name.as_str(), "DNS lookup failed, keeping the old addresses", hostname = %name, error = %e)
                }
                resolve::Lookup::InFlight => {
                    clawbula_core::rate_limited!(WARN, clawbula_core::time::Instant::now(), name.as_str(), "previous DNS lookup still running, keeping the old addresses", hostname = %name)
                }
                resolve::Lookup::Busy => {
                    clawbula_core::rate_limited!(
                        WARN,
                        clawbula_core::time::Instant::now(),
                        name.as_str(),
                        "too many DNS lookups still running, keeping the old addresses",
                        hostname = %name,
                        max = resolve::MAX_LOOKUP_THREADS
                    )
                }
            }
            self.next
                .insert(name, Instant::now() + cadence.max(Duration::from_secs(1)));
        }
    }

    fn next_wake(&self) -> Option<Instant> {
        self.next.values().copied().min()
    }
}

fn aux_loop(sh: Arc<Shared>, mut names: Names) {
    let mut view = View::new(&sh);
    let mut last_ifs: Option<Interfaces> = None;
    let refresh = if sh.addr_watcher.is_some() {
        LOCAL_ADDR_REFRESH
    } else {
        LOCAL_ADDR_POLL
    };
    // First read establishes the baseline; subsequent changes trigger rebind.
    let mut next_ifs = Instant::now();
    while !sh.stop.load(Ordering::Acquire) {
        let renewed = view.refresh(&sh);
        let plane = view.plane.clone();
        let node = &plane.node;
        if renewed {
            names.new_node(node, |name, addrs| node.set_resolved(name, addrs));
        }
        let now = Instant::now();
        if sh.local_addrs_changed.swap(false, Ordering::AcqRel) {
            next_ifs = next_ifs.min(now + LOCAL_ADDR_SETTLE);
        }
        if sh.watch_local_addrs && now >= next_ifs {
            next_ifs = now + refresh;
            match localaddrs::local_interfaces(sh.own_tun()) {
                Ok(ifs) => {
                    if last_ifs.as_ref() != Some(&ifs) {
                        let changed = last_ifs.is_some();
                        sh.set_local_interfaces(ifs.clone());
                        if changed {
                            info!(addrs = %summary::local_addrs(&ifs), "network changed");
                            sh.new_flows(None);
                        }
                        last_ifs = Some(ifs);
                    }
                }
                Err(e) => debug!(error = %e, "failed to list the local addresses"),
            }
        }

        names.resolve_due(node, Duration::ZERO, |name, addrs| {
            node.set_resolved(name, addrs)
        });

        let mut wake = names.next_wake();
        if sh.watch_local_addrs {
            wake = Some(wake.map_or(next_ifs, |w| w.min(next_ifs)));
        }
        sh.aux.wait(wake, &sh.stop);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clawbula_core::cert::test_helpers::{new_test_ca, new_test_cert};
    use clawbula_core::overlay::Overlay;
    use std::path::PathBuf;

    fn cfg(toml: &str) -> Config {
        Config::from_toml_str(toml).unwrap_or_else(|e| panic!("{e}"))
    }

    fn side<'a>(c: &'a Config, t: &'a TunSettings, l: &'a ListenSettings) -> Side<'a> {
        Side {
            cfg: c,
            tun: t,
            listen: l,
        }
    }

    fn needs(a: &str, b: &str, own_tun: bool) -> Vec<&'static str> {
        let nets = ["10.1.0.5/16".parse().unwrap()];
        let (ca, cb) = (cfg(a), cfg(b));
        let (ta, tb) = (
            TunSettings::from_config(&ca, &nets, None, &Overlay::EMPTY).unwrap(),
            TunSettings::from_config(&cb, &nets, None, &Overlay::EMPTY).unwrap(),
        );
        let (la, lb) = (
            ListenSettings::from_config(&ca),
            ListenSettings::from_config(&cb),
        );
        restart_required(&side(&ca, &ta, &la), &side(&cb, &tb, &lb), own_tun)
    }

    #[test]
    fn settings_that_need_a_restart() {
        let none: Vec<&str> = Vec::new();
        for b in [
            "[tun]\nmtu = 1400\n",
            "[[tun.routes]]\nroute = \"10.1.200.0/24\"\nmtu = 1200\n",
            "[listen]\nport = 4243\n",
            "[dns]\nenabled = true\n",
            "[logging]\nlevel = \"debug\"\n",
            "[firewall]\ninbound_action = \"reject\"\n",
        ] {
            assert_eq!(needs("[listen]\nport = 4242\n", b, true), none, "{b}");
        }
        assert_eq!(needs("", "routines = 2\n", true), ["routines"]);
        assert_eq!(
            needs(
                "",
                "[tun]\ndev = \"x1\"\ntx_queue = 10\nuse_offloads = true\n",
                true
            ),
            ["tun.dev", "tun.tx_queue", "tun.use_offloads"]
        );
        assert_eq!(needs("", "[tun]\ndev = \"x1\"\n", false), none);
        assert_eq!(
            needs("", "[tun]\ndisabled = true\n", false),
            ["tun.disabled"]
        );
        assert_eq!(
            needs("", "[listen]\nbatch = 8\nudp_offloads = false\n", true),
            ["listen.batch", "listen.udp_offloads"]
        );
        assert_eq!(needs("", "[listen]\nso_mark = 7\n", false), none);
        assert_eq!(
            needs(
                "",
                "[tun]\nroute_table = 7\nrule_priority = 100\n[listen]\nso_mark = 7\n",
                true
            ),
            ["tun.route_table", "tun.rule_priority", "listen.so_mark"]
        );
        assert_eq!(
            needs("", "[logging]\nformat = \"json\"\n", true),
            ["logging.format"]
        );
        assert_eq!(
            needs("", "[book]\npath = \"/srv/x.book\"\n", false),
            ["book.path"]
        );
        assert_eq!(needs("", "[book]\npath = \"\"\n", false), ["book.path"]);
        assert_eq!(
            needs(
                "",
                "[book]\nrequire_sync = true\nsync_timeout = \"1m\"\nseed = \"/etc/s.pem\"\n",
                true
            ),
            none
        );
    }

    fn node_dir(tag: &str) -> (PathBuf, String) {
        let dir =
            std::env::temp_dir().join(format!("clawbula-runtime-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = Now::system().unix_secs();
        let ca = new_test_ca(now - 60, now + 3600, &[], &[], &[]);
        let host = new_test_cert(
            &ca,
            "host",
            now - 60,
            now + 1800,
            &["10.1.0.5/16".parse().unwrap()],
            &[],
            &[],
        );
        std::fs::write(dir.join("ca.crt"), ca.cert.marshal_pem()).unwrap();
        std::fs::write(dir.join("host.crt"), host.cert.marshal_pem()).unwrap();
        std::fs::write(dir.join("host.key"), &host.private_key_pem).unwrap();
        let peer = new_test_cert(
            &ca,
            "peer",
            now - 60,
            now + 1800,
            &["10.1.0.6/16".parse().unwrap()],
            &[],
            &[],
        );
        std::fs::write(dir.join("peer.crt"), peer.cert.marshal_pem()).unwrap();
        let d = dir.display();
        let toml = format!(
            "[pki]\nca = \"{d}/ca.crt\"\ncert = \"{d}/host.crt\"\nkey = \"{d}/host.key\"\n\
             [psk]\nkeys = [\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"]\n\
             [tun]\ndisabled = true\n\
             [listen]\nhost = \"127.0.0.1\"\nport = 0\n"
        );
        (dir, toml)
    }

    fn material(c: &Config) -> PkiMaterial {
        let read = |p: &str| std::fs::read(p).unwrap();
        PkiMaterial {
            cert_pem: read(&c.pki.cert),
            key_pem: read(&c.pki.key),
            ca_pem: read(&c.pki.ca),
            psk_files: Vec::new(),
        }
    }

    fn start(toml: &str) -> Instance {
        let c = cfg(toml);
        let m = material(&c);
        let opts = StartOptions {
            watch_local_addrs: false,
            ..StartOptions::default()
        };
        Instance::start(&c, &m, opts).unwrap()
    }

    fn reload(inst: &Instance, toml: &str) -> Result<(), ReloadError> {
        let c = cfg(toml);
        let m = material(&c);
        inst.reload(&c, &m)
    }

    fn start_with(toml: &str, opts: StartOptions) -> Result<Instance, StartError> {
        let c = cfg(toml);
        let m = material(&c);
        Instance::start(&c, &m, opts)
    }

    fn quiet() -> StartOptions {
        StartOptions {
            watch_local_addrs: false,
            ..StartOptions::default()
        }
    }

    fn book_entries(dir: &Path, file: &Path) -> usize {
        let now = Now::system().unix_secs();
        let mut pool = clawbula_core::cert::CaPool::new();
        let ca = std::fs::read(dir.join("ca.crt")).unwrap();
        let (c, _) = clawbula_core::cert::unmarshal_certificate_from_pem(&ca).unwrap();
        pool.add_ca(c, now).unwrap();
        book_store::load_from_file(file, &pool).unwrap().0.len()
    }

    #[test]
    fn the_book_file_follows_book_path() {
        let (dir, base) = node_dir("book");
        let d = dir.display();
        // An explicit file: written at the latest when the instance stops.
        let file = dir.join("node.book");
        let inst = start(&format!("{base}[book]\npath = \"{d}/node.book\"\n"));
        assert_eq!(inst.node().book_path().as_deref(), Some(file.as_path()));
        inst.stop();
        assert_eq!(book_entries(&dir, &file), 1, "our own certificate");
        // Loaded again at the next start.
        let inst = start(&format!("{base}[book]\npath = \"{d}/node.book\"\n"));
        assert_eq!(inst.node().book_snapshot().len(), 1);
        inst.stop();

        // Disabled: no file at all.
        let before = std::fs::read_dir(&dir).unwrap().count();
        let inst = start(&format!("{base}[book]\npath = \"\"\n"));
        assert_eq!(inst.node().book_path(), None);
        inst.stop();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), before);

        // The default file, in an embedder's directory (named after the
        // missing TUN device).
        let opts = StartOptions {
            book_dir: Some(dir.join("app")),
            ..quiet()
        };
        let inst = start_with(&base, opts).unwrap();
        let default = dir.join("app").join("clawbula.book");
        assert_eq!(inst.node().book_path().as_deref(), Some(default.as_path()));
        inst.stop();
        assert_eq!(book_entries(&dir, &default), 1);
        // An unwritable default falls back to RAM only.
        std::fs::write(dir.join("blocker"), b"x").unwrap();
        let opts = StartOptions {
            book_dir: Some(dir.join("blocker")),
            ..quiet()
        };
        let inst = start_with(&base, opts).unwrap();
        assert_eq!(inst.node().book_path(), None);
        inst.stop();
        // An unwritable explicit file is a startup error.
        let e = start_with(
            &format!("{base}[book]\npath = \"{d}/blocker/x.book\"\n"),
            quiet(),
        );
        assert!(matches!(e, Err(StartError::Book(_))), "{:?}", e.err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_book_seed_is_merged_at_start_and_reload() {
        let (dir, base) = node_dir("seed");
        let d = dir.display();
        let inst = start(&format!(
            "{base}[book]\npath = \"\"\nseed = \"{d}/peer.crt\"\n"
        ));
        assert_eq!(inst.node().book_snapshot().len(), 2);
        inst.stop();
        let e = start_with(
            &format!("{base}[book]\npath = \"\"\nseed = \"{d}/none.pem\"\n"),
            quiet(),
        );
        assert!(matches!(e, Err(StartError::Book(_))), "{:?}", e.err());

        // A reload carries the book over and merges the seed into it.
        let inst = start(&format!("{base}[book]\npath = \"\"\n"));
        assert_eq!(inst.node().book_snapshot().len(), 1);
        let e = reload(
            &inst,
            &format!("{base}[book]\npath = \"\"\nseed = \"{d}/none.pem\"\n"),
        );
        assert!(matches!(e, Err(ReloadError::Book(_))), "{e:?}");
        reload(
            &inst,
            &format!("{base}[book]\npath = \"\"\nseed = \"{d}/peer.crt\"\n"),
        )
        .unwrap();
        assert_eq!(inst.node().book_snapshot().len(), 2);
        reload(&inst, &format!("{base}[book]\npath = \"\"\n")).unwrap();
        assert_eq!(inst.node().book_snapshot().len(), 2, "inherited");
        let e = reload(&inst, &format!("{base}[book]\npath = \"{d}/moved.book\"\n"));
        assert!(e.as_ref().is_err_and(|e| e.restart_required()), "{e:?}");
        inst.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_retry_schedule() {
        use tun::Wake::{Change, Kick, Timeout};
        let t0 = Instant::now();
        let s = |ms: u64| t0 + Duration::from_millis(ms);
        let mut r = RetrySchedule::new();
        assert_eq!(r.timeout(t0, false), None);
        assert!(!r.due(s(0), false, Timeout));
        assert!(r.due(s(0), false, Change));
        assert_eq!(r.checked(s(0), true), None);
        assert!(!r.due(s(100), false, Change));
        assert_eq!(r.timeout(s(100), false), Some(Duration::from_millis(400)));
        assert!(!r.due(s(300), false, Timeout));
        assert!(r.due(s(500), false, Timeout));
        assert_eq!(r.checked(s(500), true), None);
        assert_eq!(r.timeout(s(500), false), None);

        let mut r = RetrySchedule::new();
        assert_eq!(r.timeout(t0, true), Some(ROUTE_RETRY));
        assert!(!r.due(s(4000), true, Timeout));
        assert!(r.due(s(5000), true, Timeout));
        assert_eq!(r.checked(s(5000), false), Some(Duration::from_secs(5)));
        assert_eq!(r.checked(s(10000), false), Some(Duration::from_secs(10)));
        assert_eq!(r.checked(s(20000), false), Some(Duration::from_secs(20)));
        for _ in 0..10 {
            r.checked(s(40000), false);
        }
        assert_eq!(r.checked(s(40000), false), Some(ROUTE_RETRY_MAX));
        assert_eq!(r.timeout(s(40000), true), Some(ROUTE_RETRY_MAX));

        assert!(!r.due(s(41000), true, Change));
        assert_eq!(r.timeout(s(41000), true), Some(Duration::from_secs(4)));
        assert!(r.due(s(45000), true, Timeout));
        assert_eq!(r.checked(s(45000), false), Some(ROUTE_RETRY_MAX));
        assert!(r.due(s(50000), true, Change));

        assert!(r.due(s(50100), true, Kick));
        assert_eq!(r.checked(s(50100), false), Some(ROUTE_RETRY));

        assert_eq!(r.checked(s(51000), true), None);
        assert_eq!(r.timeout(s(51000), false), None);
        assert_eq!(r.checked(s(60000), false), Some(ROUTE_RETRY));
    }

    #[test]
    fn reload_rebuilds_the_node_or_keeps_the_old_one() {
        let (dir, base) = node_dir("reload");
        let inst = start(&base);
        let first = inst.node();
        let addr = inst.local_addr().unwrap();

        let bad = format!("{base}[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\n");
        let e = reload(&inst, &bad).unwrap_err();
        assert!(matches!(e, ReloadError::Node(_)), "{e}");
        assert!(Arc::ptr_eq(&inst.node(), &first));
        let e = reload(&inst, &format!("routines = 2\n{base}")).unwrap_err();
        assert!(e.restart_required(), "{e}");
        assert!(e.to_string().contains("routines"), "{e}");
        assert!(Arc::ptr_eq(&inst.node(), &first));

        let fw =
            format!("{base}[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\nhost = \"any\"\n");
        reload(&inst, &fw).unwrap();
        let second = inst.node();
        assert!(!Arc::ptr_eq(&second, &first));
        assert_eq!(inst.local_addr().unwrap(), addr);
        assert!(!inst.is_stopped());

        let moved = fw.replace("host = \"127.0.0.1\"", "host = \"127.0.0.2\"");
        reload(&inst, &moved).unwrap();
        assert!(!Arc::ptr_eq(&inst.node(), &second));
        let ip: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        assert_eq!(inst.local_addr().unwrap().ip(), ip);
        assert_eq!(inst.udp_fds().len(), 1);

        assert!(!inst.is_stopped());
        inst.stop();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn epoch(inst: &Instance) -> u64 {
        let view = View::new(&inst.sh);
        AuxTx::new(&inst.sh).tx(&inst.sh, &view).epoch()
    }

    #[test]
    fn a_deaf_node_gets_new_sockets() {
        let (dir, base) = node_dir("deaf");
        let cfg = cfg(&base);
        let material = material(&cfg);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let opts = StartOptions {
            protect: Some(Box::new(move |fd| {
                s.lock().push(fd);
                true
            })),
            ..StartOptions::default()
        };
        let inst = Instance::start(&cfg, &material, opts).unwrap();
        let (node, addr) = (inst.node(), inst.local_addr().unwrap());
        assert_eq!(*seen.lock(), inst.udp_fds());

        let e = epoch(&inst);
        assert!(new_sockets(&inst.sh));
        assert!(Arc::ptr_eq(&inst.node(), &node));
        assert_ne!(inst.local_addr().unwrap().port(), addr.port());
        assert_eq!(seen.lock()[1..], inst.udp_fds());
        assert!(epoch(&inst) > e);

        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .unwrap()
            .port();
        let fixed = base.replace("port = 0", &format!("port = {port}"));
        reload(&inst, &fixed).unwrap();
        let e = epoch(&inst);
        assert!(!new_sockets(&inst.sh));
        assert_eq!(inst.local_addr().unwrap().port(), port);
        assert_eq!(epoch(&inst), e);
        inst.stop();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_network_change_gives_a_new_epoch() {
        let (dir, base) = node_dir("netchange");
        let inst = start(&base);
        let (node, fds) = (inst.node(), inst.udp_fds());
        let e = epoch(&inst);
        inst.rebind();
        assert!(epoch(&inst) > e);
        assert_eq!(inst.udp_fds(), fds);

        let e = epoch(&inst);
        inst.new_sockets().unwrap();
        assert!(epoch(&inst) > e);
        assert!(Arc::ptr_eq(&inst.node(), &node));
        assert_ne!(inst.udp_fds(), fds);
        let port = inst.local_addr().unwrap().port();
        inst.stop();

        let fixed = base.replace("port = 0", &format!("port = {port}"));
        let inst = start(&format!("routines = 2\n{fixed}"));
        let fds = inst.udp_fds();
        inst.new_sockets().unwrap();
        assert_eq!(inst.local_addr().unwrap().port(), port);
        assert_eq!(inst.udp_fds().len(), 2);
        assert_ne!(inst.udp_fds(), fds);
        inst.stop();

        if !cfg!(target_os = "android") {
            let inst = start(&fixed);
            let (fds, e) = (inst.udp_fds(), epoch(&inst));
            assert!(inst.new_sockets().is_err());
            assert_eq!(inst.udp_fds(), fds);
            assert!(epoch(&inst) > e);
            inst.stop();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
