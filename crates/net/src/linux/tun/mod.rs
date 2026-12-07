//! Linux/Android TUN device: creation, ioctl/rtnetlink configuration, and
//! per-queue blocking I/O.
//!
//! When `tun.use_offloads` is enabled, the device is opened with `IFF_VNET_HDR`
//! and `TUNSETOFFLOAD` (USO requires Linux 6.2+). Reads may return superpackets
//! ([`TunRead::Super`]) or packets with partial checksums completed here; writes
//! carry a `virtio_net_hdr` so [`coalesce::Coalescer`] can submit superpackets.
//! If the kernel refuses offloads, the device falls back to plain mode.
//!
//! Each queue fd is non-blocking and polled alongside a device-wide shutdown
//! eventfd. A queue supports one reader and concurrent writers, and
//! [`Tun::shutdown`] wakes all blocked readers.

pub mod coalesce;
mod policy;
mod routes;
pub mod vnet;

use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use parking_lot::Mutex;
use tracing::{debug, info, warn};

use crate::linux::netlink::{self, KernelRoute, Netlink, RTN_UNREACHABLE};
use crate::linux::sys::{self, IfReq, Shutdown, closed_error, cvt};
use vnet::VnetHdr;

pub use policy::{Policy, RouteWatcher, Wake};
pub use routes::{DEFAULT_MTU, Route};
use routes::{Layout, RoutePlan, stale_routes};

/// Default `tun.tx_queue`.
pub const DEFAULT_TX_QUEUE_LEN: u32 = 500;

/// Largest packet a TUN read can return; size read buffers to this.
pub const MAX_PACKET: usize = 65535;

#[derive(Debug, thiserror::Error)]
pub enum TunError {
    #[error("failed to open /dev/net/tun: {0}")]
    Open(#[source] io::Error),
    #[error("could not set tun device name: {name} because {source}")]
    Name {
        name: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to {op}: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("failed to add route {dst} (metric {metric}, table {table}): {source}")]
    Route {
        dst: IpNet,
        metric: u32,
        table: u32,
        #[source]
        source: io::Error,
    },
    #[error("failed to add tun address {addr}: {source}")]
    Address {
        addr: IpNet,
        #[source]
        source: io::Error,
    },
    #[error(
        "route {dst} (metric {metric}, table {table}) is someone else's (protocol {protocol}); not replacing it"
    )]
    Foreign {
        dst: IpNet,
        metric: u32,
        table: u32,
        protocol: u8,
    },
    #[error("{first} (and {more} more failures)")]
    Several { first: Box<TunError>, more: usize },
    #[error("failed to add policy rule {rule}: {source}")]
    Rule {
        rule: String,
        #[source]
        source: io::Error,
    },
}

fn io_err(op: &'static str) -> impl FnOnce(io::Error) -> TunError {
    move |source| TunError::Io { op, source }
}

/// TUN device configuration corresponding to `[tun]` config keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    /// `tun.dev`; `None` or empty lets the kernel choose a name.
    pub name: Option<String>,
    /// `tun.mtu` (default [`DEFAULT_MTU`]).
    pub mtu: u32,
    /// `tun.tx_queue` (default [`DEFAULT_TX_QUEUE_LEN`]).
    pub tx_queue_len: u32,
    /// Certificate VPN networks; each gets an address on the device and a
    /// connected route in the policy table.
    pub networks: Vec<IpNet>,
    /// The derived IPv6 alias, like `networks` but skipped with a warning
    /// where the OS has IPv6 disabled.
    pub alias: Option<IpNet>,
    /// `tun.routes` followed by `tun.unsafe_routes`.
    pub routes: Vec<Route>,
    /// `tun.route_table`, `listen.so_mark`, and `tun.rule_priority`.
    pub policy: Policy,
    /// `routines > 1`: open with `IFF_MULTI_QUEUE`.
    pub multi_queue: bool,
    /// `tun.use_offloads`: attempt TSO/USO and checksum offload, falling back
    /// to a plain device.
    pub offloads: bool,
}

impl TunConfig {
    pub fn new(networks: Vec<IpNet>) -> TunConfig {
        TunConfig {
            name: None,
            mtu: DEFAULT_MTU,
            tx_queue_len: DEFAULT_TX_QUEUE_LEN,
            networks,
            alias: None,
            routes: Vec::new(),
            policy: Policy::default(),
            multi_queue: false,
            offloads: false,
        }
    }
}

/// Offloads negotiated with the kernel: `tso` means `IFF_VNET_HDR` + TSO4/6
/// are active; `uso` means UDP (`GSO_UDP_L4`) superpackets are also supported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub tso: bool,
    pub uso: bool,
}

const OFFLOADS_TSO: libc::c_uint =
    sys::TUN_F_CSUM | sys::TUN_F_TSO4 | sys::TUN_F_TSO6 | sys::TUN_F_TSO_ECN;
const OFFLOADS_TSO_USO: libc::c_uint = OFFLOADS_TSO | sys::TUN_F_USO4 | sys::TUN_F_USO6;

fn caps_for(offloads: Option<libc::c_uint>) -> Capabilities {
    match offloads {
        None => Capabilities::default(),
        Some(f) => Capabilities {
            tso: true,
            uso: f & (sys::TUN_F_USO4 | sys::TUN_F_USO6) != 0,
        },
    }
}

/// Calls `TUNSETOFFLOAD` (takes the flag mask by value, not by pointer).
fn tun_set_offload(fd: RawFd, flags: libc::c_uint) -> io::Result<()> {
    cvt(unsafe { libc::ioctl(fd, sys::TUNSETOFFLOAD as _, flags as libc::c_ulong) }).map(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunRead {
    /// Single IP packet with complete checksums.
    Packet(usize),
    /// Superpacket (offload queues only).
    Super(usize, clawbula_core::packet::gso::Superpacket),
}

/// Single TUN queue fd. Supports one reader thread and concurrent writers.
#[derive(Debug)]
pub struct TunQueue {
    fd: OwnedFd,
    shutdown: Arc<Shutdown>,
    caps: Capabilities,
}

impl TunQueue {
    fn new(fd: OwnedFd, shutdown: Arc<Shutdown>, caps: Capabilities) -> io::Result<TunQueue> {
        sys::set_nonblocking(fd.as_raw_fd())?;
        Ok(TunQueue { fd, shutdown, caps })
    }

    fn vnet_hdr(&self) -> bool {
        self.caps.tso
    }

    /// Non-blocking read of one packet or superpacket into `buf` (should be
    /// [`MAX_PACKET`] bytes). Returns `Ok(None)` when nothing is ready; wait
    /// with [`TunQueue::wait_readable`]. On offload queues, packets with
    /// invalid `virtio_net_hdr` are dropped.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<TunRead>> {
        if !self.vnet_hdr() {
            return Ok(self.try_read(buf)?.map(TunRead::Packet));
        }
        loop {
            let mut hdr = [0u8; vnet::LEN];
            let mut iovs = [
                libc::iovec {
                    iov_base: hdr.as_mut_ptr().cast(),
                    iov_len: vnet::LEN,
                },
                libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                },
            ];
            let n = match self.io(|fd| unsafe { libc::readv(fd, iovs.as_mut_ptr(), 2) }, None)? {
                Some(n) => n,
                None => return Ok(None),
            };
            if n < vnet::LEN {
                tracing::trace!(
                    len = n,
                    "dropping a tun read shorter than its virtio header"
                );
                continue;
            }
            let n = n - vnet::LEN;
            match vnet::decode(&VnetHdr::decode(&hdr), &mut buf[..n]) {
                Ok(vnet::Decoded::Packet) => return Ok(Some(TunRead::Packet(n))),
                Ok(vnet::Decoded::Super(sp)) => return Ok(Some(TunRead::Super(n, sp))),
                Err(e) => {
                    tracing::trace!(error = %e, "dropping a tun packet with a bad virtio header")
                }
            }
        }
    }

    /// Executes `op` on the fd, retrying `EINTR` and either waiting on `wait`
    /// or returning `Ok(None)` on `EAGAIN`.
    #[inline]
    fn io(
        &self,
        mut op: impl FnMut(RawFd) -> isize,
        wait: Option<libc::c_short>,
    ) -> io::Result<Option<usize>> {
        let fd = self.fd.as_raw_fd();
        loop {
            if self.shutdown.is_set() {
                return Err(closed_error());
            }
            let n = op(fd);
            if n >= 0 {
                return Ok(Some(n as usize));
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => match wait {
                    Some(ev) => self.shutdown.wait(fd, ev)?,
                    None => return Ok(None),
                },
                Some(libc::EINTR) => {}
                Some(libc::EBADF) => return Err(closed_error()),
                _ => return Err(err),
            }
        }
    }

    /// Writes `iovs` via `writev`; on offload queues `iovs[0]` must be the
    /// `virtio_net_hdr`. Blocks until space is available.
    pub fn writev(&self, iovs: &[libc::iovec]) -> io::Result<usize> {
        self.io(
            |fd| unsafe { libc::writev(fd, iovs.as_ptr(), iovs.len() as _) },
            Some(libc::POLLOUT),
        )
        .map(|n| n.unwrap_or(0))
    }

    /// Blocks until a packet or superpacket arrives, or returns
    /// [`crate::linux::closed_error`] on shutdown.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<TunRead> {
        loop {
            if let Some(r) = self.try_recv(buf)? {
                return Ok(r);
            }
            self.wait_readable()?;
        }
    }

    fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.io(
            |fd| unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) },
            None,
        )
    }

    /// Blocks until the queue is readable or shut down ([`crate::linux::closed_error`]).
    pub fn wait_readable(&self) -> io::Result<()> {
        if self.shutdown.is_set() {
            return Err(closed_error());
        }
        self.shutdown.wait(self.fd.as_raw_fd(), libc::POLLIN)
    }

    /// Writes one IP packet with complete checksums, blocking if the queue is
    /// full. Safe for concurrent writers.
    pub fn write(&self, pkt: &[u8]) -> io::Result<usize> {
        if self.vnet_hdr() {
            let iovs = [
                libc::iovec {
                    iov_base: vnet::VALID.as_ptr().cast_mut().cast(),
                    iov_len: vnet::LEN,
                },
                libc::iovec {
                    iov_base: pkt.as_ptr().cast_mut().cast(),
                    iov_len: pkt.len(),
                },
            ];
            return self.writev(&iovs).map(|n| n.saturating_sub(vnet::LEN));
        }
        self.io(
            |fd| unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len()) },
            Some(libc::POLLOUT),
        )
        .map(|n| n.unwrap_or(0))
    }

    pub fn capabilities(&self) -> Capabilities {
        self.caps
    }
}

impl coalesce::GsoSink for TunQueue {
    fn writev(&self, iovs: &[libc::iovec]) -> io::Result<usize> {
        TunQueue::writev(self, iovs)
    }
}

impl AsRawFd for TunQueue {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl State {
    fn new(cfg: &TunConfig) -> State {
        State {
            plan: RoutePlan::new(cfg.mtu, cfg.routes.clone()),
            synced: false,
            soft_failure: false,
            v6_tables: None,
            ipv6_off: false,
            index: 0,
            activated: false,
            routed: false,
            rp_strict: Vec::new(),
            nl: None,
        }
    }
}

struct State {
    plan: RoutePlan,
    /// True when the last [`Tun::reconcile`] matched `plan` cleanly.
    synced: bool,
    /// True when the last reconcile only had soft failures (see [`Errors`]).
    soft_failure: bool,
    /// `None` until the IPv6 policy-routing probe succeeds.
    v6_tables: Option<bool>,
    /// The last attempt to add the alias failed because the OS has IPv6
    /// disabled: the alias is left out (IPv6 is still closed, see
    /// `RoutePlan::closes_v6`).
    ipv6_off: bool,
    index: u32,
    activated: bool,
    /// True between [`Tun::install_routes`] and [`Tun::remove_routes`].
    routed: bool,
    /// Underlay interfaces currently warned for strict `rp_filter=1`.
    rp_strict: Vec<String>,
    nl: Option<Netlink>,
}

/// Managed TUN device. Closing all queue fds (on drop of `Tun` and every
/// [`TunQueue`]) removes the device and its addresses/routes.
pub struct Tun {
    name: String,
    networks: Vec<IpNet>,
    alias: Option<IpNet>,
    tx_queue_len: u32,
    policy: Policy,
    adopted: bool,
    /// Negotiated `TUN_F_*` offload mask replayed onto extra multiqueue fds.
    offloads: Option<libc::c_uint>,
    shutdown: Arc<Shutdown>,
    queues: Mutex<Vec<Arc<TunQueue>>>,
    state: Mutex<State>,
    /// `AF_INET` datagram socket used for `SIOC*` interface ioctls.
    ctl: Option<OwnedFd>,
}

impl std::fmt::Debug for Tun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tun")
            .field("name", &self.name)
            .field("networks", &self.networks)
            .field("adopted", &self.adopted)
            .finish_non_exhaustive()
    }
}

/// Opens `/dev/net/tun`, creating the device node if missing (e.g. in containers).
fn open_tun_dev() -> io::Result<OwnedFd> {
    let open = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .map(OwnedFd::from)
    };
    match open() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        r => return r,
    }
    std::fs::create_dir_all("/dev/net")?;
    let path = CString::new("/dev/net/tun").unwrap();
    cvt(unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(10, 200)) })?;
    open()
}

fn tun_set_iff(fd: RawFd, name: &str, flags: libc::c_short) -> io::Result<String> {
    let mut req = IfReq::new(name);
    req.data.flags = flags;
    unsafe { sys::ioctl(fd, sys::TUNSETIFF, &mut req)? };
    Ok(req.name())
}

fn ctl_socket() -> io::Result<OwnedFd> {
    let fd = cvt(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Tun {
    /// Creates the TUN device with one queue (`IFF_TUN | IFF_NO_PI |
    /// IFF_TUN_EXCL`, plus `IFF_MULTI_QUEUE` if requested). Device link and
    /// address setup happens in [`Tun::activate`].
    pub fn open(cfg: &TunConfig) -> Result<Tun, TunError> {
        let name = cfg.name.clone().unwrap_or_default();
        let mut flags = sys::IFF_TUN | sys::IFF_NO_PI | sys::IFF_TUN_EXCL;
        if cfg.multi_queue {
            flags |= sys::IFF_MULTI_QUEUE;
        }
        // Try IFF_VNET_HDR with TSO+USO, then TSO only, before falling back to
        // a plain device.
        let mut opened = None;
        if cfg.offloads {
            let fd = open_tun_dev().map_err(TunError::Open)?;
            if let Ok(n) = tun_set_iff(fd.as_raw_fd(), &name, flags | sys::IFF_VNET_HDR) {
                let raw = fd.as_raw_fd();
                let accepted = tun_set_offload(raw, OFFLOADS_TSO_USO)
                    .map(|_| OFFLOADS_TSO_USO)
                    .or_else(|_| tun_set_offload(raw, OFFLOADS_TSO).map(|_| OFFLOADS_TSO));
                match accepted {
                    Ok(m) => opened = Some((fd, n, m)),
                    Err(e) => {
                        warn!(error = %e, "tun offloads (TSO) not available, running without them")
                    }
                }
            }
        }
        let (fd, name, offloads) = match opened {
            Some((fd, n, m)) => (fd, n, Some(m)),
            None => {
                let fd = open_tun_dev().map_err(TunError::Open)?;
                let n = tun_set_iff(fd.as_raw_fd(), &name, flags)
                    .map_err(|source| TunError::Name { name, source })?;
                (fd, n, None)
            }
        };
        let caps = caps_for(offloads);
        debug!(tso = caps.tso, uso = caps.uso, "tun offloads");
        let shutdown = Arc::new(Shutdown::new().map_err(io_err("create eventfd"))?);
        let q =
            TunQueue::new(fd, shutdown.clone(), caps).map_err(io_err("set tun fd nonblocking"))?;
        Ok(Tun {
            name,
            networks: cfg.networks.clone(),
            alias: cfg.alias,
            tx_queue_len: cfg.tx_queue_len,
            policy: cfg.policy,
            adopted: false,
            offloads,
            shutdown,
            queues: Mutex::new(vec![Arc::new(q)]),
            state: Mutex::new(State::new(cfg)),
            ctl: Some(ctl_socket().map_err(io_err("open ioctl socket"))?),
        })
    }

    /// Adopts a host-configured TUN fd (e.g. Android `VpnService`).
    /// [`Tun::activate`], [`Tun::install_routes`], [`Tun::reload`], and
    /// [`Tun::remove_routes`] make no syscalls; `cfg` is used only for
    /// bookkeeping. Adopted devices have a single queue.
    pub fn from_fd(fd: OwnedFd, cfg: &TunConfig) -> Result<Tun, TunError> {
        let shutdown = Arc::new(Shutdown::new().map_err(io_err("create eventfd"))?);
        let q = TunQueue::new(fd, shutdown.clone(), Capabilities::default())
            .map_err(io_err("set tun fd nonblocking"))?;
        Ok(Tun {
            name: "android".to_string(),
            networks: cfg.networks.clone(),
            alias: cfg.alias,
            tx_queue_len: cfg.tx_queue_len,
            policy: cfg.policy,
            adopted: true,
            offloads: None,
            shutdown,
            queues: Mutex::new(vec![Arc::new(q)]),
            state: Mutex::new(State::new(cfg)),
            ctl: None,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_adopted(&self) -> bool {
        self.adopted
    }

    /// Interface index (0 before [`Tun::activate`] and for adopted fds).
    pub fn index(&self) -> u32 {
        self.state.lock().index
    }

    /// Maximum of `tun.mtu` and all configured route MTUs.
    pub fn max_mtu(&self) -> u32 {
        self.state.lock().plan.max_mtu
    }

    /// Returns `n` queues, opening additional `IFF_MULTI_QUEUE` fds as needed.
    /// Adopted devices always return their single queue.
    pub fn queues(&self, n: usize) -> Result<Vec<Arc<TunQueue>>, TunError> {
        let mut queues = self.queues.lock();
        while !self.adopted && queues.len() < n {
            let fd = open_tun_dev().map_err(TunError::Open)?;
            let mut flags = sys::IFF_TUN | sys::IFF_NO_PI | sys::IFF_MULTI_QUEUE;
            if self.offloads.is_some() {
                flags |= sys::IFF_VNET_HDR;
            }
            tun_set_iff(fd.as_raw_fd(), &self.name, flags)
                .map_err(io_err("attach multiqueue tun fd"))?;
            if let Some(m) = self.offloads {
                tun_set_offload(fd.as_raw_fd(), m)
                    .map_err(io_err("enable offload on multiqueue tun fd"))?;
            }
            let q = TunQueue::new(fd, self.shutdown.clone(), caps_for(self.offloads))
                .map_err(io_err("set tun fd nonblocking"))?;
            queues.push(Arc::new(q));
        }
        Ok(queues.clone())
    }

    /// Wakes all threads blocked on queue I/O; they and subsequent calls return
    /// [`crate::linux::closed_error`]. Idempotent.
    pub fn shutdown(&self) {
        self.shutdown.trigger();
    }

    fn ioctl_ifreq(&self, req: libc::c_ulong, ifr: &mut IfReq) -> io::Result<()> {
        let ctl = self.ctl.as_ref().expect("ioctl on adopted tun").as_raw_fd();
        unsafe { sys::ioctl(ctl, req, ifr) }
    }

    /// Updates the device MTU if it differs. Non-fatal (routes carry their own
    /// MTU), so failures only log a rate-limited warning.
    fn set_mtu(&self, mtu: u32) {
        let mut cur = IfReq::new(&self.name);
        if self.ioctl_ifreq(sys::SIOCGIFMTU, &mut cur).is_ok()
            && unsafe { cur.data.value } == mtu as libc::c_int
        {
            return;
        }
        let mut ifr = IfReq::new(&self.name);
        ifr.data.value = mtu as libc::c_int;
        if let Err(e) = self.ioctl_ifreq(sys::SIOCSIFMTU, &mut ifr) {
            clawbula_core::rate_limited!(WARN, clawbula_core::time::Instant::now(), "", "failed to set the tun mtu", mtu, error = %e);
        }
    }

    /// Configures MTU, tx queue length, disables IPv6 link-local generation,
    /// syncs VPN addresses (without prefix routes), and brings the link up.
    /// Policy routes are installed later via [`Tun::install_routes`]. No-op on
    /// adopted fds.
    pub fn activate(&self) -> Result<(), TunError> {
        if self.adopted {
            return Ok(());
        }
        let mut st = self.state.lock();
        let st = &mut *st;
        let mut ifr = IfReq::new(&self.name);
        self.ioctl_ifreq(sys::SIOCGIFFLAGS, &mut ifr)
            .map_err(io_err("get tun device flags"))?;
        let mut flags = unsafe { ifr.data.flags };

        let cname = CString::new(self.name.as_str()).unwrap();
        let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if index == 0 {
            return Err(TunError::Io {
                op: "get tun device link",
                source: io::Error::last_os_error(),
            });
        }
        st.index = index;

        self.set_mtu(st.plan.max_mtu);

        let nl = Netlink::new().map_err(io_err("open netlink socket"))?;
        let nl = st.nl.insert(nl);
        // Use rtnetlink instead of SIOCSIFTXQLEN so this works with only
        // namespace-local CAP_NET_ADMIN.
        if let Err(e) = nl.set_txqlen(index, self.tx_queue_len) {
            warn!(error = %e, "failed to set the tun tx queue length");
        }
        if let Err(e) = nl.set_addr_gen_mode(index, netlink::IN6_ADDR_GEN_MODE_NONE) {
            warn!(error = %e, "failed to turn off link-local address generation on the tun device");
        }

        let mut errs = Errors::default();
        self.sync_addrs(nl, index, &mut st.ipv6_off, &mut errs);
        if errs.soft_only && !errs.is_empty() {
            // Address dump was interrupted 3 times; required addresses were
            // added and stale cleanup is deferred to a later reconcile.
            warn!(error = %errs.result().unwrap_err(), "could not check the tun addresses");
        } else {
            errs.result()?;
        }
        // Clear leftover rules and throw routes from a prior crashed run using
        // the same table and mark.
        policy::clear(nl, &self.policy);

        let mut up = IfReq::new(&self.name);
        flags |= sys::IFF_UP;
        up.data.flags = flags;
        self.ioctl_ifreq(sys::SIOCSIFFLAGS, &mut up)
            .map_err(io_err("bring the tun device up"))?;

        let mut run = IfReq::new(&self.name);
        run.data.flags = flags | sys::IFF_UP | sys::IFF_RUNNING;
        self.ioctl_ifreq(sys::SIOCSIFFLAGS, &mut run)
            .map_err(io_err("run tun device"))?;
        st.activated = true;
        Ok(())
    }

    /// Installs policy routing: populates the routing table (VPN routes,
    /// configured routes, backup defaults, throw routes) and adds policy rules
    /// only after the table succeeds so traffic switches atomically. Retries
    /// up to 3 times (100 ms apart) to handle link-up races, and rolls back on
    /// failure. Callers must resolve static/lighthouse hostnames before calling
    /// this when using a full tunnel. No-op on adopted fds or before activate.
    pub fn install_routes(&self) -> Result<(), TunError> {
        {
            let mut st = self.state.lock();
            if self.adopted || !st.activated || st.routed {
                return Ok(());
            }
            st.routed = true;
        }
        let mut res = Ok(());
        for attempt in 0..3 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(100));
            }
            let mut st = self.state.lock();
            res = self.reconcile_locked(&mut st, true);
            if res.is_ok() {
                break;
            }
            debug!(attempt, error = %res.as_ref().unwrap_err(), "installing the routes failed");
        }
        let p = &self.policy;
        let full_tunnel = {
            let mut st = self.state.lock();
            let st = &mut *st;
            if res.is_err() && st.soft_failure {
                warn!(error = %res.as_ref().unwrap_err(), "installed the routes, but could not check the tun addresses; retrying");
                res = Ok(());
            }
            if res.is_err() {
                policy::clear(st.nl.as_mut().unwrap(), p);
                st.routed = false;
                st.synced = false;
                return res;
            }
            st.plan.full_tunnel()
        };
        let throws = self.throws().len();
        debug!(
            table = p.table,
            mark = p.mark,
            priority = p.priority,
            throws,
            "routes and policy rules installed"
        );
        if full_tunnel {
            info!(
                table = p.table,
                local_routes_outside = throws,
                "full tunnel routing installed"
            );
        }
        Ok(())
    }

    /// Returns throw routes currently in our policy table from a fresh dump.
    pub fn throws(&self) -> Vec<IpNet> {
        let mut st = self.state.lock();
        let Some(nl) = st.nl.as_mut() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for family in policy::FAMILIES {
            if let Ok(dump) = dump_routes(nl, family) {
                out.extend(routes::dump_throws(family, &dump, self.policy.table));
            }
        }
        out.sort();
        out
    }

    /// The device addresses: the networks, then the alias unless the OS has
    /// IPv6 disabled.
    fn addrs(&self, ipv6_off: bool) -> Vec<IpNet> {
        let alias = self.alias.filter(|_| !ipv6_off);
        self.networks.iter().copied().chain(alias).collect()
    }

    /// Reconciles device addresses with [`Tun::addrs`] (adds missing ones
    /// without prefix routes, removes unlisted ones). No-op when already in
    /// sync so address watchers are not woken unnecessarily. Failing to add
    /// the alias because IPv6 is disabled sets `ipv6_off` and only warns;
    /// a later successful add clears it.
    fn sync_addrs(&self, nl: &mut Netlink, index: u32, ipv6_off: &mut bool, errs: &mut Errors) {
        // Retry up to 3 times if RTM_GETADDR is interrupted by concurrent changes.
        let mut listed = nl.addr_list(index);
        for _ in 0..2 {
            if !matches!(listed, Ok((_, true))) {
                break;
            }
            listed = nl.addr_list(index);
        }
        let (existing, interrupted) = match listed {
            Ok(l) => l,
            Err(e) => {
                errs.push(io_err("get tun address list")(e));
                return;
            }
        };
        if self.alias.is_some_and(|a| existing.contains(&a)) {
            *ipv6_off = false;
        }
        // The alias is retried on every pass so IPv6 coming back is picked up.
        for net in self.addrs(false).iter().filter(|n| !existing.contains(n)) {
            match nl.addr_replace(index, *net) {
                Ok(()) => {
                    debug!(addr = %net, "tun address added");
                    if Some(*net) == self.alias && std::mem::take(ipv6_off) {
                        info!(addr = %net, "IPv6 is enabled again, added the derived IPv6 alias");
                    }
                }
                Err(e) if Some(*net) == self.alias && ipv6_disabled(&e) => {
                    if !std::mem::replace(ipv6_off, true) {
                        warn!(addr = %net, error = %e, "IPv6 is disabled, leaving out the derived IPv6 alias");
                    }
                }
                Err(source) => errs.push_in(
                    policy::family_of(net),
                    TunError::Address { addr: *net, source },
                ),
            }
        }
        if interrupted {
            // Skip deletions on a partial dump; treat as soft so startup only warns.
            errs.push_soft(io_err("get tun address list")(io::Error::other(
                "the dump was interrupted three times",
            )));
            return;
        }
        let want = self.addrs(*ipv6_off);
        for addr in existing.iter().filter(|a| !want.contains(a)) {
            match nl.addr_del(index, *addr) {
                Ok(()) => {
                    info!(addr = %addr, "removed a tun address our certificate does not list")
                }
                Err(e) => {
                    debug!(addr = %addr, error = %e, "failed to remove a stale tun address");
                    errs.push_in(
                        policy::family_of(addr),
                        io_err("remove a stale tun address")(e),
                    );
                }
            }
        }
    }

    /// Applies reloaded `tun.mtu` and route lists via [`Tun::reconcile`].
    /// Before [`Tun::install_routes`] (or on adopted fds), only updates the
    /// stored plan. On error the plan stays pending for the route watcher to retry.
    pub fn reload(&self, mtu: u32, routes: Vec<Route>) -> Result<(), TunError> {
        let mut st = self.state.lock();
        let new = RoutePlan::new(mtu, routes);
        let old = std::mem::replace(&mut st.plan, new);
        if self.adopted || !st.routed {
            return Ok(());
        }
        if old.max_mtu != st.plan.max_mtu {
            info!(mtu = st.plan.max_mtu, old = old.max_mtu, "tun mtu changed");
        }
        if old.default_mtu != st.plan.default_mtu {
            info!(
                mtu = st.plan.default_mtu,
                old = old.default_mtu,
                "vpn network route mtu changed"
            );
        }
        self.reconcile_locked(&mut st, false)
    }

    /// True if the last [`Tun::reconcile`] did not complete cleanly.
    pub fn routes_pending(&self) -> bool {
        let st = self.state.lock();
        st.routed && !st.synced
    }

    /// Reconciles kernel state (device MTU, addresses, routing table, throws,
    /// and policy rules) against the current plan. No-op unless routed.
    pub fn reconcile(&self) -> Result<(), TunError> {
        let mut st = self.state.lock();
        if self.adopted || !st.routed {
            return Ok(());
        }
        self.reconcile_locked(&mut st, false)
    }

    /// Applies only diffs so an already-synced kernel emits no netlink events:
    ///
    /// 1. Device MTU and addresses.
    /// 2. Per family: add throw routes needed by either the plan or currently
    ///    installed routes (preventing transient LAN shadowing on split-to-full
    ///    transitions), then add or `NLM_F_REPLACE` missing/changed routes.
    /// 3. Missing policy rules (during `installing`, only if prior steps
    ///    succeeded; on later reconciles, always so traffic cannot bypass our
    ///    table).
    /// 4. Per family where all prior steps succeeded: delete stale routes, then
    ///    prune throw routes no longer needed by the plan or remaining routes.
    fn reconcile_locked(&self, st: &mut State, installing: bool) -> Result<(), TunError> {
        let mut errs = Errors::default();
        self.set_mtu(st.plan.max_mtu);
        let st = &mut *st;
        let nl = st.nl.as_mut().expect("activated tun has a netlink socket");
        let index = st.index;
        self.sync_addrs(nl, index, &mut st.ipv6_off, &mut errs);
        if st.v6_tables.is_none() {
            match policy::has_ipv6_tables(nl) {
                Ok(true) => st.v6_tables = Some(true),
                Ok(false) => {
                    warn!(
                        "no IPv6 policy routing in the kernel (IPV6_MULTIPLE_TABLES): IPv6 vpn routes go into main, IPv6 unsafe routes are not installed"
                    );
                    st.v6_tables = Some(false);
                }
                Err(e) => errs.push_in(
                    libc::AF_INET6 as u8,
                    io_err("check for IPv6 policy routing")(e),
                ),
            }
        }
        let layout = Layout {
            table: self.policy.table,
            // Assume IPv6 policy tables until the probe answers.
            v6_tables: st.v6_tables.unwrap_or(true),
        };
        let networks = self.addrs(st.ipv6_off);
        // The IPv6 closing route goes in even with IPv6 off on the device:
        // an unreachable route is not tied to it (see RoutePlan::closes_v6).
        let (want, skipped) = st.plan.desired(&networks, index, layout);
        if !skipped.is_empty() {
            clawbula_core::rate_limited!(ERROR, clawbula_core::time::Instant::now(), "", "IPv6 unsafe routes not installed: the kernel has no IPv6 policy routing (IPV6_MULTIPLE_TABLES)", routes = %clawbula_core::logging::List(&skipped));
        }
        let mut dumps = Vec::new();
        for family in policy::FAMILIES {
            let dump = match dump_routes(nl, family) {
                Ok(d) => d,
                Err(e) => {
                    errs.push_in(family, io_err("list the routes")(e));
                    continue;
                }
            };
            let fam_want: Vec<_> = want
                .iter()
                .filter(|w| policy::family_of(&w.dst) == family)
                .cloned()
                .collect();
            let mut have = routes::dump_throws(family, &dump, layout.table);
            let need =
                routes::wanted_throws(family, &dump, &fam_want, &networks, index, layout, true);
            sync_throws(
                nl,
                &self.policy,
                family,
                &dump,
                &need,
                &mut have,
                false,
                &mut errs,
            );
            for kr in routes::routes_to_add(&fam_want, &dump, index, layout) {
                if let Some(f) = routes::foreign_at(&dump, kr.table, kr.dst, kr.priority) {
                    foreign(family, f, &mut errs);
                    continue;
                }
                match nl.route_replace(&kr) {
                    Ok(()) => debug!(route = %kr.dst, metric = kr.priority, "route added"),
                    // Only a kernel without IPv6 refuses the closing route
                    // this way, and then no IPv6 can leak either.
                    Err(e) if kr.rtype == RTN_UNREACHABLE && ipv6_off_kernel_wide(&e) => {
                        debug!(route = %kr.dst, error = %e, "IPv6 is off in the kernel, skipped the IPv6 closing route");
                    }
                    Err(source) => {
                        debug!(route = %kr.dst, metric = kr.priority, error = %source, "failed to add a route");
                        errs.push_in(
                            family,
                            TunError::Route {
                                dst: kr.dst,
                                metric: kr.priority,
                                table: kr.table,
                                source,
                            },
                        );
                    }
                }
            }
            dumps.push((family, dump, fam_want, have));
        }
        if !installing || errs.soft_only {
            self.sync_rules(nl, layout, &want, &mut errs);
        }
        // Clean up each family independently so a failure in IPv6 does not
        // prevent pruning stale IPv4 routes/throws.
        for (family, mut dump, fam_want, mut have) in dumps {
            if !errs.family_ok(family) {
                continue;
            }
            for e in stale_routes(&dump, &fam_want, index, layout) {
                match nl.route_entry_del(&e) {
                    Ok(()) => debug!(route = %e.dst, metric = e.priority, "route removed"),
                    Err(err) if is_gone(&err) => {}
                    Err(err) => {
                        debug!(route = %e.dst, metric = e.priority, error = %err, "failed to remove a route");
                        errs.push_in(family, io_err("remove a route that went away")(err));
                        continue;
                    }
                }
                dump.retain(|d| *d != e);
            }
            // Recompute throws against remaining routes so undeleted routes
            // keep their throws and newly uncovered ones are added.
            let need =
                routes::wanted_throws(family, &dump, &fam_want, &networks, index, layout, true);
            sync_throws(
                nl,
                &self.policy,
                family,
                &dump,
                &need,
                &mut have,
                true,
                &mut errs,
            );
        }
        let v4_full = st
            .plan
            .full_tunnel_defaults()
            .iter()
            .any(|d| matches!(d, IpNet::V4(_)));
        let oifs = if v4_full {
            nl.default_route_ifs(libc::AF_INET as u8).ok()
        } else {
            Some(Vec::new())
        };
        if let Some(oifs) = oifs {
            self.check_rp_filter(st, v4_full, &oifs);
        }
        st.synced = errs.is_empty();
        st.soft_failure = !errs.is_empty() && errs.soft_only;
        errs.result()
    }

    /// Warns once per set change when an IPv4 full tunnel encounters strict
    /// `rp_filter=1` on any underlay default-route interface (see
    /// [`policy::strict_rp_filter`]).
    fn check_rp_filter(&self, st: &mut State, v4_full: bool, oifs: &[u32]) {
        let strict = if v4_full {
            policy::strict_rp_filter(&policy::rp_filter_candidates(oifs, &self.name))
        } else {
            Vec::new()
        };
        if strict == st.rp_strict {
            return;
        }
        if strict.is_empty() {
            info!("strict reverse path filtering is off again");
        } else {
            let sysctls: Vec<String> = strict
                .iter()
                .map(|i| format!("net.ipv4.conf.{i}.rp_filter=2"))
                .collect();
            warn!(
                interfaces = %clawbula_core::logging::List(&strict),
                fix = %sysctls.join(" "),
                "strict reverse path filtering (rp_filter=1) on the underlay: the kernel drops the replies to clawbula's UDP, which arrive unmarked and whose reverse route the full tunnel points into the tun; set rp_filter=2 (loose) on these interfaces (and net.ipv4.conf.all.rp_filter at most 2), or restore the mark with nftables conntrack rules (see the README)"
            );
        }
        st.rp_strict = strict;
    }

    /// Adds missing policy rules for routed families; rule errors are ignored
    /// for families that have no routes in our table.
    fn sync_rules(
        &self,
        nl: &mut Netlink,
        layout: Layout,
        want: &[KernelRoute],
        errs: &mut Errors,
    ) {
        for family in policy::FAMILIES {
            if !layout.has_table(family) {
                continue;
            }
            let needed = want
                .iter()
                .any(|w| policy::family_of(&w.dst) == family && w.table == layout.table);
            let present = match nl.rule_list(family) {
                Ok(r) => r.into_iter().filter(|r| r.family == family).collect(),
                Err(e) if needed => {
                    errs.push_in(family, io_err("list the policy rules")(e));
                    continue;
                }
                Err(_) => continue,
            };
            let present: Vec<netlink::KernelRule> = present;
            for rule in self.policy.rules(family) {
                if present.contains(&rule) {
                    continue;
                }
                match nl.rule_add(&rule) {
                    Ok(()) => debug!(?rule, "policy rule added"),
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(source) if needed => errs.push_in(
                        family,
                        TunError::Rule {
                            rule: format!("{rule:?}"),
                            source,
                        },
                    ),
                    Err(e) => debug!(?rule, error = %e, "failed to add a policy rule, not needed"),
                }
            }
        }
    }

    /// Removes our policy rules, routes, and throw routes on shutdown.
    /// Closing the TUN fds removes device routes automatically, but rules and
    /// throw routes persist without this cleanup.
    pub fn remove_routes(&self) {
        let mut st = self.state.lock();
        if self.adopted || !st.routed {
            return;
        }
        let st = &mut *st;
        let nl = st.nl.as_mut().unwrap();
        policy::clear(nl, &self.policy);
        st.routed = false;
        debug!(table = self.policy.table, "routes and policy rules removed");
        if st.plan.full_tunnel() {
            info!(table = self.policy.table, "full tunnel routing removed");
        }
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        self.shutdown.trigger();
    }
}

/// Errors adding an IPv6 route when the kernel has no IPv6 at all
/// (`ipv6.disable=1`), unlike [`ipv6_disabled`] which also covers IPv6
/// disabled on one device.
fn ipv6_off_kernel_wide(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::EPROTONOSUPPORT)
    )
}

/// Errors adding an IPv6 address when the OS has IPv6 disabled
/// (`disable_ipv6` gives `EACCES`, `ipv6.disable=1` gives no `AF_INET6`).
fn ipv6_disabled(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EACCES | libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::EPROTONOSUPPORT)
    )
}

/// Accumulated failures from one reconcile pass.
struct Errors {
    first: Option<TunError>,
    more: usize,
    /// Per family `[IPv4, IPv6]`: defers cleanup for a family that had errors.
    failed: [bool; 2],
    /// True while every recorded error is soft (e.g. interrupted address dump).
    soft_only: bool,
}

impl Default for Errors {
    fn default() -> Errors {
        Errors {
            first: None,
            more: 0,
            failed: [false; 2],
            soft_only: true,
        }
    }
}

fn family_index(family: u8) -> usize {
    usize::from(family == libc::AF_INET6 as u8)
}

impl Errors {
    fn push(&mut self, e: TunError) {
        self.failed = [true; 2];
        self.record(e, false);
    }

    fn push_in(&mut self, family: u8, e: TunError) {
        self.failed[family_index(family)] = true;
        self.record(e, false);
    }

    fn push_soft(&mut self, e: TunError) {
        self.failed = [true; 2];
        self.record(e, true);
    }

    fn record(&mut self, e: TunError, soft: bool) {
        self.soft_only &= soft;
        if self.first.is_none() {
            self.first = Some(e);
        } else {
            self.more += 1;
        }
    }

    fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    fn family_ok(&self, family: u8) -> bool {
        !self.failed[family_index(family)]
    }

    fn result(self) -> Result<(), TunError> {
        match self.first {
            None => Ok(()),
            Some(e) if self.more == 0 => Err(e),
            Some(e) => Err(TunError::Several {
                first: Box::new(e),
                more: self.more,
            }),
        }
    }
}

fn is_gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT))
}

/// Syncs throw routes for `family` toward `need` (`have` is the current kernel
/// set): adds missing throws and, when `remove` is true, deletes surplus ones.
/// Refuses to overwrite a foreign route at the same destination/metric.
#[allow(clippy::too_many_arguments)]
fn sync_throws(
    nl: &mut Netlink,
    p: &Policy,
    family: u8,
    dump: &[netlink::RouteEntry],
    need: &[IpNet],
    have: &mut Vec<IpNet>,
    remove: bool,
    errs: &mut Errors,
) {
    let missing: Vec<IpNet> = need.iter().filter(|t| !have.contains(t)).copied().collect();
    for t in &missing {
        if let Some(f) = routes::foreign_at(dump, p.table, *t, 0) {
            foreign(family, f, errs);
            continue;
        }
        match nl.route_replace(&p.throw_route(*t)) {
            Ok(()) => {
                info!(route = %t, "local route kept outside the tunnel");
                have.push(*t);
            }
            Err(e) => {
                debug!(route = %t, error = %e, "failed to add a throw route");
                errs.push_in(family, io_err("add a throw route")(e));
            }
        }
    }
    if !remove {
        return;
    }
    let mut kept = Vec::new();
    for t in have.drain(..) {
        if need.contains(&t) {
            kept.push(t);
            continue;
        }
        match nl.route_del(&p.throw_route(t)) {
            Ok(()) => info!(route = %t, "local route no longer kept outside the tunnel"),
            Err(e) if is_gone(&e) => {}
            Err(e) => {
                debug!(route = %t, error = %e, "failed to remove a throw route");
                errs.push_in(family, io_err("remove a throw route")(e));
                kept.push(t);
            }
        }
    }
    *have = kept;
}

fn foreign(family: u8, f: &netlink::RouteEntry, errs: &mut Errors) {
    clawbula_core::rate_limited!(ERROR, clawbula_core::time::Instant::now(), f.dst.to_string(), "a route of someone else's takes the place of one of ours in our table; not replacing it", route = %f.dst, metric = f.priority, table = f.table, protocol = f.protocol);
    errs.push_in(
        family,
        TunError::Foreign {
            dst: f.dst,
            metric: f.priority,
            table: f.table,
            protocol: f.protocol,
        },
    );
}

/// Dumps routes for `family` across all tables, retrying up to twice if
/// interrupted by concurrent changes. Filters by `family` because kernels
/// lacking a family fall back to `PF_UNSPEC` and return all families.
fn dump_routes(nl: &mut Netlink, family: u8) -> io::Result<Vec<netlink::RouteEntry>> {
    for _ in 0..3 {
        match nl.route_list(family) {
            Ok((_, true)) => continue,
            Ok((routes, false)) => {
                return Ok(routes
                    .into_iter()
                    .filter(|r| policy::family_of(&r.dst) == family)
                    .collect());
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other(
        "the route dump was interrupted three times",
    ))
}
