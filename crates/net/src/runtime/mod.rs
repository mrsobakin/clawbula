//! Runtime driver: owns the TUN device, UDP sockets, and OS threads.
//!
//! # Threads
//!
//! The [`Node`] sits behind the core's [`ControlLock`], which also runs
//! the data path: symmetric data threads hand it what they read, one call
//! per batch, and write out what it emitted ([`workers`]). Every lock, and
//! the order of the steps under them, is the core's; what runs here is I/O,
//! always outside the locks (the core records into an [`outbox::Rec`] and
//! says when it holds none).
//!
//! - **udp-rx-N**, one per `SO_REUSEPORT` socket: receive a batch, hand it
//!   to [`ControlLock::udp`], then write to the TUN and send what it
//!   emitted.
//! - **tun-rx-N**, one per TUN queue: read a burst of packets and
//!   superpackets, hand it to [`ControlLock::tun`], and send.
//! - **timer**: sleeps until the node's next deadline (the core wakes it
//!   when a step brings it earlier or the data path leaves it work), runs
//!   [`ControlLock::timer`], sends afterwards.
//! - **book-writer** (only with a file): saves the latest snapshot outside
//!   control, coalescing changes while a write is in progress.
//! - **aux** (DNS for static hosts, local address checks), **route-watch**
//!   and **addr-watch** threads wait on their own sources and lock the node
//!   for commands like any other caller ([`Shared::call`]).
//!
//! Every thread blocks in a syscall or on a condition variable when idle;
//! nothing spins.
//!
//! Config reloads build a complete replacement [`Node`] on the caller's
//! thread (PKI, book seed, sockets), so the workers keep forwarding
//! meanwhile; the new node then takes the old one's place under the lock
//! (inheriting its book, replay table and peers). If construction fails or
//! a restart-only setting changed, the running node stays untouched. The
//! TUN device stays open and routes are reconciled in place; on route error
//! the new node still runs while the route thread retries.

mod dns;
mod dnstap;
mod outbox;
mod resolve;
mod status;
mod summary;
mod workers;

pub use dnstap::{ADDRS as DNS_TAP_ADDRS, DnsTap};
pub use status::{Status, StatusSource};

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use clawbula_core::book::store::{self as book_store, OpenError};
use clawbula_core::config::{BookLocation, Config};
use clawbula_core::dns::DnsSource;
use clawbula_core::lighthouse::ResolveNetwork;
use clawbula_core::logging::List;
use clawbula_core::node::{
    ControlLock, HEADROOM, ListenSettings, LocalInterface, Node, NodeError, TAILROOM, TunSettings,
};
use clawbula_core::pki::PkiMaterial;
use clawbula_core::time::Now;
use ipnet::IpNet;
use parking_lot::{Condvar, Mutex};
use tracing::{debug, error, info, warn};

use crate::linux::is_closed;
use crate::linux::localaddrs::{self, AddrWatcher};
use crate::linux::tun::{self, Policy, RouteWatcher, Tun, TunConfig, TunError, TunQueue};
use crate::linux::udp::{self, SocketOptions, UdpError, UdpSettings, UdpSocket};

use outbox::{Outbox, Rec};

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

/// Segment threshold at which a TUN worker flushes its UDP send batch while
/// reading superpackets (roughly one full-size superpacket).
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

/// Blocking wake-up for the timer and aux threads.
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

type Interfaces = Vec<LocalInterface>;

/// The UDP sockets (index `i` is udp worker `i`'s) and the flow epoch
/// ([`clawbula_core::node::Transmit::epoch`]): an immutable snapshot,
/// replaced as a whole on a socket swap or network change.
pub(crate) struct Plane {
    pub epoch: u64,
    pub socks: Vec<Arc<UdpSocket>>,
}

/// A thread's copy of the current [`Plane`].
pub(crate) struct View {
    plane: Arc<Plane>,
    /// The [`Shared::plane_gen`] it was loaded at.
    seen: u64,
    pub epoch: u64,
}

impl View {
    pub fn new(sh: &Shared) -> View {
        // The generation first: a plane stored after it is caught by the
        // next refresh.
        let seen = sh.plane_gen.load(Ordering::Acquire);
        let plane = sh.plane.load_full();
        View {
            epoch: plane.epoch,
            plane,
            seen,
        }
    }

    /// Reloads the plane if it was replaced; true if so.
    #[inline]
    pub fn refresh(&mut self, sh: &Shared) -> bool {
        if sh.plane_gen.load(Ordering::Acquire) == self.seen {
            return false;
        }
        *self = View::new(sh);
        true
    }

    pub fn sock(&self, i: usize) -> Arc<UdpSocket> {
        self.plane.socks[i % self.plane.socks.len()].clone()
    }
}

/// What every runtime thread shares: the node behind its lock, devices and
/// sockets.
///
/// Lock order: `swap` and `Instance::cfg` come before the node's lock and
/// are never taken while holding it.
pub(crate) struct Shared {
    node: ControlLock,
    /// The current sockets and flow epoch. Replaced only under `swap`.
    plane: ArcSwap<Plane>,
    /// Bumped (`Release`) after every store to `plane`: a cheap hint for
    /// workers to reload it ([`View::refresh`]); the epoch they use is the
    /// one inside the snapshot.
    plane_gen: AtomicU64,
    tun: Option<Arc<Tun>>,
    /// The TUN queues (index `i` is tun worker `i`'s).
    queues: Vec<Arc<TunQueue>>,
    stop: AtomicBool,
    timer: Arc<Wake>,
    aux: Wake,
    /// Bumped by every reload (a new node).
    node_gen: AtomicU64,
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
    /// Serializes plane swaps and reloads (taken before the node lock).
    swap: Mutex<()>,
}

impl Shared {
    pub(crate) fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    pub(crate) fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.timer.wake();
    }

    pub(crate) fn sockets(&self) -> Vec<Arc<UdpSocket>> {
        self.plane.load().socks.clone()
    }

    #[cfg(test)]
    fn epoch(&self) -> u64 {
        self.plane.load().epoch
    }

    fn own_tun(&self) -> Option<&str> {
        self.tun.as_deref().map(Tun::name)
    }

    /// Runs `f` on the node under the lock with a sink on socket 0, then
    /// writes and sends what it emitted; `None` once the instance stopped.
    pub(crate) fn call<R>(&self, f: impl FnOnce(&mut Node, &mut Rec<'_>) -> R) -> Option<R> {
        if self.stopped() {
            return None;
        }
        Some(self.command(f))
    }

    fn command<R>(&self, f: impl FnOnce(&mut Node, &mut Rec<'_>) -> R) -> R {
        let plane = self.plane.load_full();
        let (sock, q) = (&plane.socks[0], self.queues.first().map(|q| &**q));
        let mut out = Outbox::new(4, self.slot_size);
        let r = {
            let mut rec = out.rec(sock, q, plane.epoch, self.tun.is_none());
            f(&mut self.node.lock(), &mut rec)
        };
        // Commands are rare and may change anything: the timer re-arms.
        self.timer.wake();
        out.write_tun(q);
        out.send(sock);
        r
    }

    fn set_local_interfaces(&self, ifs: Interfaces) {
        let mut saved = self.local_ifs.lock();
        let v = ifs.clone();
        self.call(move |n, _| n.set_local_interfaces(v));
        *saved = Some(ifs);
    }

    /// Stores `plane`, then bumps the hint.
    fn store_plane(&self, plane: Plane) {
        self.plane.store(Arc::new(plane));
        self.plane_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// A network change, or new sockets (`new`): a new flow epoch, and the
    /// node told ([`Node::rebind`]). Callers passing `Some` hold `swap`.
    fn new_flows(&self, new: Option<(Vec<Arc<UdpSocket>>, u16)>) {
        let old = self.plane.load_full();
        let socks = match &new {
            Some((socks, port)) => {
                let port = *port;
                self.call(move |n, _| n.set_listen_port(port));
                socks.clone()
            }
            None => old.socks.clone(),
        };
        self.store_plane(Plane {
            epoch: old.epoch + 1,
            socks,
        });
        if new.is_some() {
            // Wake udp workers so they switch to the new sockets.
            for s in &old.socks {
                s.shutdown();
            }
        }
        let now = Now::system();
        self.call(|n, tx| n.rebind(now, tx));
    }
}

/// Names to resolve and how, as the node reports them.
struct NameQuery {
    names: Vec<(String, Duration)>,
    timeout: Duration,
    network: ResolveNetwork,
}

impl NameQuery {
    fn of(node: &Node) -> NameQuery {
        NameQuery {
            names: node.hostnames_to_resolve(),
            timeout: node.static_map_lookup_timeout(),
            network: node.static_map_network(),
        }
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

/// New sockets as many as the current ones, for listen settings `ls`
/// (opened without the node lock).
fn open_sockets_for(
    sh: &Shared,
    ls: &ListenSettings,
) -> Result<(Vec<Arc<UdpSocket>>, u16), UdpError> {
    let routed = sh.tun.as_ref().is_some_and(|t| !t.is_adopted());
    let n = sh.plane.load().socks.len();
    open_sockets(ls, n, routed, &sh.protect)
}

impl Instance {
    pub fn start(
        cfg: &Config,
        material: &PkiMaterial,
        mut opts: StartOptions,
    ) -> Result<Instance, StartError> {
        let mut node = Node::new(cfg, material, Now::system())?;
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

        let writer = node.book_writer();
        let lock = ControlLock::new(node);
        let node = lock.lock();
        let source = DnsSource::running(&lock);
        let dns = Arc::new(dns::DnsService::new(source, node.vpn_addrs(), &cfg.dns));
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

        drop(node);
        let slot_size = udp::MTU.max(ts.mtu as usize + HEADROOM + TAILROOM);
        let timer = Arc::new(Wake::default());
        let t = timer.clone();
        lock.set_timer_waker(move || t.wake());
        let sh = Arc::new(Shared {
            node: lock,
            plane: ArcSwap::from_pointee(Plane { epoch: 0, socks }),
            plane_gen: AtomicU64::new(0),
            tun,
            queues,
            stop: AtomicBool::new(false),
            timer,
            aux: Wake::default(),
            node_gen: AtomicU64::new(0),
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
            let q = sh.command(|n, _| NameQuery::of(n));
            let mut resolved = Vec::new();
            names.resolve_due(&q, STARTUP_LOOKUP_TIMEOUT, |name, addrs| {
                resolved.push((name.to_string(), addrs));
            });
            sh.command(|n, _| {
                for (name, addrs) in resolved {
                    n.set_resolved(&name, addrs);
                }
            });
            t.install_routes()?;
        }

        let summary = sh.command(|n, _| summary::Summary::new(cfg, n, &ts));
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
        if let Some(writer) = writer {
            let s = sh.clone();
            spawn(
                &mut inst,
                "book-writer".into(),
                Box::new(move || writer.run(&s.node)),
            )?;
        }
        for i in 0..routines {
            let s = sh.clone();
            spawn(
                &mut inst,
                format!("udp-rx-{i}"),
                Box::new(move || workers::udp_worker(s, i)),
            )?;
        }
        for i in 0..sh.queues.len() {
            let s = sh.clone();
            spawn(
                &mut inst,
                format!("tun-rx-{i}"),
                Box::new(move || workers::tun_worker(s, i)),
            )?;
        }
        let s = sh.clone();
        spawn(
            &mut inst,
            "timer".into(),
            Box::new(move || workers::timer_loop(s)),
        )?;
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

        let s = summary;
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
            routines,
            version = %env!("CARGO_PKG_VERSION"),
            "started"
        );
        // Start DNS last because its default listen address lives on the TUN.
        inst.dns.apply();
        Ok(inst)
    }

    /// Runs `f` on the active node under its lock and returns its result;
    /// `None` once the instance stopped.
    pub fn with_node<R>(&self, f: impl FnOnce(&Node) -> R) -> Option<R> {
        self.sh.call(move |n, _| f(n))
    }

    /// Counts reloads: a different value means a different node.
    pub fn node_generation(&self) -> u64 {
        self.sh.node_gen.load(Ordering::Acquire)
    }

    /// TUN device name, or `"disabled"` if running without a TUN device.
    pub fn tun_name(&self) -> &str {
        self.sh.tun.as_ref().map_or("disabled", |t| t.name())
    }

    /// Active UDP socket fds (e.g. for Android `VpnService.protect`).
    pub fn udp_fds(&self) -> Vec<RawFd> {
        self.sh.sockets().iter().map(|s| s.as_raw_fd()).collect()
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sh.sockets()[0].local_addr()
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
    /// [`Node`] on this thread (the workers keep forwarding meanwhile) and
    /// swapping it in under the node lock. On error nothing changes, except for
    /// [`ReloadError::Routes`] where the new node is active and route
    /// reconciliation retries.
    pub fn reload(&self, cfg: &Config, material: &PkiMaterial) -> Result<(), ReloadError> {
        let mut cur = self.cfg.lock();
        let _swap = self.sh.swap.lock();
        let now = Now::system();
        let mut node = Node::new(cfg, material, now)?;
        let (old_ts, old_ls) = self
            .sh
            .call(|n, _| (n.tun_settings(), n.listen_settings()))
            .ok_or(ReloadError::Io {
                op: "reach the node",
                source: io::Error::other("the instance stopped"),
            })?;
        let (new_ts, new_ls) = (node.tun_settings(), node.listen_settings());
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
        let old_socks = self.sh.sockets();
        let moved = listen_moved(&old_ls, &new_ls);
        let new_socks = if moved {
            Some(open_sockets(
                &new_ls,
                old_socks.len(),
                own_tun,
                &self.sh.protect,
            )?)
        } else {
            let so = SocketOptions::from_listen(&new_ls, own_tun);
            if so != SocketOptions::from_listen(&old_ls, own_tun) {
                for s in &old_socks {
                    s.apply_options(&so);
                }
            }
            None
        };
        let port = match &new_socks {
            Some((_, p)) => *p,
            None => old_socks[0]
                .local_addr()
                .map_err(|source| ReloadError::Io {
                    op: "get udp listen address",
                    source,
                })?
                .port(),
        };
        node.set_listen_port(port);
        if let Some(ifs) = self.sh.local_ifs.lock().as_ref() {
            node.set_local_interfaces(ifs.clone());
        }
        let s = summary::Summary::new(cfg, &node, &new_ts);
        let dns_source = DnsSource::running(&self.sh.node);
        let vpn_addrs = node.vpn_addrs();
        let (old_cfg, new_cfg) = (cur.clone(), cfg.clone());

        // Swap under the lock: retire the old node before inheriting state
        // so late packets cannot add keys, replay entries, or timestamps
        // after inherit.
        let swap = self.sh.call(move |old, _| {
            let tunnels = old.shutdown();
            let now = Now::system();
            node.inherit(old, now);
            if let Some(seed) = seed {
                node.attach_book(seed, now);
            }
            let changed = summary::changed(&old_cfg, &new_cfg, old, &node);
            (tunnels, changed, std::mem::replace(old, node))
        });
        let Some((tunnels, changed, old)) = swap else {
            return Err(ReloadError::Io {
                op: "reach the node",
                source: io::Error::other("the instance stopped"),
            });
        };
        // The retired node is dropped without the lock.
        drop(old);
        self.sh.node_gen.fetch_add(1, Ordering::AcqRel);
        self.sh.timer.wake();
        if let Some(socks) = new_socks {
            self.sh.new_flows(Some(socks));
        }
        if moved {
            info!(port, "listening on the new udp address");
        }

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
        // Update DNS after the swap so its default address tracks the new node.
        self.dns.replace(dns_source, vpn_addrs, &cfg.dns);
        self.sh.aux.wake();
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
    /// flow epoch and calls [`clawbula_core::node::Node::rebind`].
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
        let Some(ls) = self.sh.call(|n, _| n.listen_settings()) else {
            return Ok(());
        };
        match open_sockets_for(&self.sh, &ls) {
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
        self.sh.stopped()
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
        self.sh.command(|n, _| n.shutdown());
        self.sh.stop();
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
        for s in self.sh.sockets() {
            s.shutdown();
        }
        for h in self.threads.drain(..) {
            let _ = h.join();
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
        if sh.stopped() {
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

    fn new_node(&mut self, q: &NameQuery, mut set: impl FnMut(&str, Vec<IpAddr>)) {
        self.next.clear();
        for (name, _) in &q.names {
            if let Some(addrs) = self.last.get(name) {
                set(name, addrs.clone());
            }
        }
    }

    fn resolve_due(
        &mut self,
        q: &NameQuery,
        min_timeout: Duration,
        mut set: impl FnMut(&str, Vec<IpAddr>),
    ) {
        let names = q.names.clone();
        self.next.retain(|n, _| names.iter().any(|(m, _)| m == n));
        self.last.retain(|n, _| names.iter().any(|(m, _)| m == n));
        if names.is_empty() {
            return;
        }
        let timeout = q.timeout.max(min_timeout).max(Duration::from_millis(1));
        let network = q.network;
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
    let mut node_gen = sh.node_gen.load(Ordering::Acquire);
    let mut last_ifs: Option<Interfaces> = None;
    let refresh = if sh.addr_watcher.is_some() {
        LOCAL_ADDR_REFRESH
    } else {
        LOCAL_ADDR_POLL
    };
    // First read establishes the baseline; subsequent changes trigger rebind.
    let mut next_ifs = Instant::now();
    while !sh.stopped() {
        let Some(q) = sh.call(|n, _| NameQuery::of(n)) else {
            return;
        };
        let g = sh.node_gen.load(Ordering::Acquire);
        if g != node_gen {
            node_gen = g;
            let mut seeded = Vec::new();
            names.new_node(&q, |name, addrs| seeded.push((name.to_string(), addrs)));
            sh.call(move |n, _| {
                for (name, addrs) in seeded {
                    n.set_resolved(&name, addrs);
                }
            });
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

        let mut resolved = Vec::new();
        names.resolve_due(&q, Duration::ZERO, |name, addrs| {
            resolved.push((name.to_string(), addrs))
        });
        if !resolved.is_empty() {
            sh.call(move |n, _| {
                for (name, addrs) in resolved {
                    n.set_resolved(&name, addrs);
                }
            });
        }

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
        assert_eq!(
            inst.with_node(|n| n.book_path()).unwrap().as_deref(),
            Some(file.as_path())
        );
        inst.stop();
        assert_eq!(book_entries(&dir, &file), 1, "our own certificate");
        // Loaded again at the next start.
        let inst = start(&format!("{base}[book]\npath = \"{d}/node.book\"\n"));
        assert_eq!(inst.with_node(|n| n.book_snapshot().len()).unwrap(), 1);
        inst.stop();

        // Disabled: no file at all.
        let before = std::fs::read_dir(&dir).unwrap().count();
        let inst = start(&format!("{base}[book]\npath = \"\"\n"));
        assert_eq!(inst.with_node(|n| n.book_path()).unwrap(), None);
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
        assert_eq!(
            inst.with_node(|n| n.book_path()).unwrap().as_deref(),
            Some(default.as_path())
        );
        inst.stop();
        assert_eq!(book_entries(&dir, &default), 1);
        // An unwritable default falls back to RAM only.
        std::fs::write(dir.join("blocker"), b"x").unwrap();
        let opts = StartOptions {
            book_dir: Some(dir.join("blocker")),
            ..quiet()
        };
        let inst = start_with(&base, opts).unwrap();
        assert_eq!(inst.with_node(|n| n.book_path()).unwrap(), None);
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
        assert_eq!(inst.with_node(|n| n.book_snapshot().len()).unwrap(), 2);
        inst.stop();
        let e = start_with(
            &format!("{base}[book]\npath = \"\"\nseed = \"{d}/none.pem\"\n"),
            quiet(),
        );
        assert!(matches!(e, Err(StartError::Book(_))), "{:?}", e.err());

        // A reload carries the book over and merges the seed into it.
        let inst = start(&format!("{base}[book]\npath = \"\"\n"));
        assert_eq!(inst.with_node(|n| n.book_snapshot().len()).unwrap(), 1);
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
        assert_eq!(inst.with_node(|n| n.book_snapshot().len()).unwrap(), 2);
        reload(&inst, &format!("{base}[book]\npath = \"\"\n")).unwrap();
        assert_eq!(
            inst.with_node(|n| n.book_snapshot().len()).unwrap(),
            2,
            "inherited"
        );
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
        let first = inst.node_generation();
        let addr = inst.local_addr().unwrap();

        let bad = format!("{base}[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\n");
        let e = reload(&inst, &bad).unwrap_err();
        assert!(matches!(e, ReloadError::Node(_)), "{e}");
        assert_eq!(inst.node_generation(), first);
        let e = reload(&inst, &format!("routines = 2\n{base}")).unwrap_err();
        assert!(e.restart_required(), "{e}");
        assert!(e.to_string().contains("routines"), "{e}");
        assert_eq!(inst.node_generation(), first);

        let fw =
            format!("{base}[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\nhost = \"any\"\n");
        reload(&inst, &fw).unwrap();
        let second = inst.node_generation();
        assert_ne!(second, first);
        assert_eq!(inst.local_addr().unwrap(), addr);
        assert!(!inst.is_stopped());

        let moved = fw.replace("host = \"127.0.0.1\"", "host = \"127.0.0.2\"");
        reload(&inst, &moved).unwrap();
        assert_ne!(inst.node_generation(), second);
        let ip: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        assert_eq!(inst.local_addr().unwrap().ip(), ip);
        assert_eq!(inst.udp_fds().len(), 1);

        assert!(!inst.is_stopped());
        inst.stop();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn epoch(inst: &Instance) -> u64 {
        inst.sh.epoch()
    }

    /// Replaces a deaf node's sockets, as the timer does on `take_deaf`.
    fn new_sockets(sh: &Shared) -> bool {
        let before = sh.sockets();
        workers::new_sockets(sh);
        let after = sh.sockets();
        !before.iter().zip(&after).all(|(a, b)| Arc::ptr_eq(a, b))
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
        let (node, addr) = (inst.node_generation(), inst.local_addr().unwrap());
        assert_eq!(*seen.lock(), inst.udp_fds());

        let e = epoch(&inst);
        assert!(new_sockets(&inst.sh));
        assert_eq!(inst.node_generation(), node);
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
        let (node, fds) = (inst.node_generation(), inst.udp_fds());
        let e = epoch(&inst);
        inst.rebind();
        assert!(epoch(&inst) > e);
        assert_eq!(inst.udp_fds(), fds);

        let e = epoch(&inst);
        inst.new_sockets().unwrap();
        assert!(epoch(&inst) > e);
        assert_eq!(inst.node_generation(), node);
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
