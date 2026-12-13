//! Underlay UDP sockets: setup, socket options, and batched I/O.
//!
//! `UdpSocket` is `Sync`: one reader thread blocks in [`UdpSocket::recv_batch`]
//! while writer threads send concurrently with per-thread [`RecvBatch`] /
//! [`SendBatch`] scratch buffers.

mod recv;
mod send;
pub mod sockaddr;

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::{debug, error, warn};

use clawbula_core::node::ListenSettings;

use crate::linux::sys::{self, closed_error, cvt};
pub use recv::{GRO_BUFFER_SIZE, MTU, RecvBatch, RecvEntry, RecvEntryMut, segment_len};
use send::GsoState;
pub use send::{MAX_GSO_BYTES, MAX_WRITE_BATCH, SendBatch};
pub use sockaddr::FamilyMismatch;

#[derive(Debug, thiserror::Error)]
pub enum UdpError {
    #[error("unable to open socket: {0}")]
    Socket(#[source] io::Error),
    #[error("unable to set SO_REUSEPORT: {0}")]
    ReusePort(#[source] io::Error),
    #[error("unable to bind to socket: {0}")]
    Bind(#[source] io::Error),
    #[error("failed to get listening port: {0}")]
    LocalAddr(#[source] io::Error),
    #[error("the host refused to protect udp socket fd {0}")]
    Protect(std::os::fd::RawFd),
}

/// Listener settings corresponding to `[listen]` config keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpSettings {
    /// `listen.host` and `listen.port`; port 0 selects an ephemeral port.
    pub listen: SocketAddr,
    /// Enable `SO_REUSEPORT`. Needed when `routines > 1` so all routines bind
    /// the same port, and on Android so replacement sockets after a network
    /// change can bind a fixed port while old sockets are still open.
    pub reuse_port: bool,
    /// `listen.batch`: number of `recvmmsg` slots.
    pub batch: usize,
    /// `listen.udp_offloads`: probe and enable UDP GSO on send and (when
    /// `batch > 1`) UDP GRO on receive.
    pub offloads: bool,
}

impl UdpSettings {
    pub fn from_listen(l: &ListenSettings) -> UdpSettings {
        UdpSettings {
            listen: SocketAddr::new(l.host, l.port),
            reuse_port: l.routines > 1 || cfg!(target_os = "android"),
            batch: l.batch.max(1),
            offloads: l.udp_offloads,
        }
    }
}

/// Socket options that can be updated on config reload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketOptions {
    /// `listen.read_buffer`; 0 keeps the system default.
    pub read_buffer: usize,
    /// `listen.write_buffer`; 0 keeps the system default.
    pub write_buffer: usize,
    /// `listen.so_mark`.
    pub so_mark: u32,
    /// True when policy routing rules depend on the mark (owned TUN device),
    /// making failure to set `SO_MARK` an error rather than a debug log.
    pub mark_required: bool,
}

impl SocketOptions {
    pub fn from_listen(l: &ListenSettings, mark_required: bool) -> SocketOptions {
        SocketOptions {
            read_buffer: l.read_buffer,
            write_buffer: l.write_buffer,
            so_mark: l.so_mark,
            mark_required,
        }
    }
}

/// Opens one listener per routine. When `listen.port` is 0, the ephemeral port
/// assigned to the first socket is reused for the remaining routines.
pub fn bind_listeners(settings: &UdpSettings, routines: usize) -> Result<Vec<UdpSocket>, UdpError> {
    let mut s = settings.clone();
    let mut out = Vec::with_capacity(routines.max(1));
    for _ in 0..routines.max(1) {
        debug!(addr = %s.listen, "binding the udp listener");
        let sock = UdpSocket::bind(&s)?;
        if s.listen.port() == 0 {
            s.listen
                .set_port(sock.local_addr().map_err(UdpError::LocalAddr)?.port());
        }
        out.push(sock);
    }
    Ok(out)
}

#[derive(Debug)]
pub struct UdpSocket {
    fd: OwnedFd,
    v4: bool,
    batch: usize,
    gro: bool,
    gso: GsoState,
    closed: AtomicBool,
}

impl UdpSocket {
    /// Opens and binds a socket (`AF_INET` for IPv4, dual-stack `AF_INET6` for
    /// IPv6 wildcard), then probes GSO/GRO if offloads are enabled.
    pub fn bind(settings: &UdpSettings) -> Result<UdpSocket, UdpError> {
        let listen = match settings.listen {
            SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
                None => settings.listen,
            },
            v4 => v4,
        };
        let v4 = listen.is_ipv4();
        let af = if v4 { libc::AF_INET } else { libc::AF_INET6 };
        let fd = cvt(unsafe {
            libc::socket(af, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::IPPROTO_UDP)
        })
        .map_err(UdpError::Socket)?;
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let raw = fd.as_raw_fd();
        if settings.reuse_port {
            sys::setsockopt_int(raw, libc::SOL_SOCKET, sys::SO_REUSEPORT, 1)
                .map_err(UdpError::ReusePort)?;
        }
        if !v4 && listen.ip().is_unspecified() {
            // Clear IPV6_V6ONLY for dual-stack regardless of net.ipv6.bindv6only.
            let _ = sys::setsockopt_int(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0);
        }
        let mut sa = sockaddr::RawSockaddr::default();
        let len = sockaddr::to_raw(listen, v4, &mut sa).expect("family matches the socket");
        cvt(unsafe { libc::bind(raw, (&sa as *const sockaddr::RawSockaddr).cast(), len) })
            .map_err(UdpError::Bind)?;

        let gso = if settings.offloads {
            probe_gso(raw)
        } else {
            GsoState::new(false, 63)
        };
        // Keep GRO off when batch == 1 (MTU-sized single-datagram buffers).
        let gro = settings.batch > 1 && settings.offloads && probe_gro(raw);
        Ok(UdpSocket {
            fd,
            v4,
            batch: settings.batch.max(1),
            gro,
            gso,
            closed: AtomicBool::new(false),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let mut sa = sockaddr::RawSockaddr::default();
        let mut len = size_of::<sockaddr::RawSockaddr>() as libc::socklen_t;
        cvt(unsafe {
            libc::getsockname(
                self.fd.as_raw_fd(),
                (&mut sa as *mut sockaddr::RawSockaddr).cast(),
                &mut len,
            )
        })?;
        // Preserve the socket's actual bound family without unmapping.
        let family = unsafe { sa.v4.sin_family } as i32;
        if family == libc::AF_INET6 && len as usize >= size_of::<libc::sockaddr_in6>() {
            let a = unsafe { sa.v6 };
            return Ok(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)),
                u16::from_be(a.sin6_port),
            ));
        }
        sockaddr::from_raw(&sa, len).ok_or_else(|| io::Error::other("unsupported socket family"))
    }

    /// Whether the socket is `AF_INET` (IPv6 destinations are unreachable).
    pub fn is_v4(&self) -> bool {
        self.v4
    }

    pub fn gro_enabled(&self) -> bool {
        self.gro
    }

    /// Whether GSO is currently enabled. Permanently disabled if the kernel
    /// rejects a GSO send with `EIO`.
    pub fn gso_enabled(&self) -> bool {
        self.gso.supported()
    }

    pub fn batch_size(&self) -> usize {
        self.batch
    }

    pub fn new_recv_batch(&self) -> RecvBatch {
        RecvBatch::new(self.batch, self.gro)
    }

    /// Blocks until at least one datagram arrives, filling up to batch
    /// capacity. Returns the number of entries (each GRO entry may contain
    /// multiple datagrams; see [`RecvBatch::packets`]). Returns
    /// [`crate::linux::closed_error`] after shutdown.
    pub fn recv_batch(&self, batch: &mut RecvBatch) -> io::Result<usize> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(closed_error());
            }
            match batch.recvmmsg(self.fd.as_raw_fd()) {
                Ok(n) => {
                    let first_len = batch.get(0).map_or(0, |e| e.payload.len());
                    if (n == 0 || first_len == 0) && self.closed.load(Ordering::Acquire) {
                        return Err(closed_error());
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(closed_error());
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Non-blocking [`UdpSocket::recv_batch`]: `Ok(None)` when nothing is
    /// queued (wait with a poll on the socket's fd).
    pub fn try_recv_batch(&self, batch: &mut RecvBatch) -> io::Result<Option<usize>> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(closed_error());
            }
            match batch.recvmmsg_flags(
                self.fd.as_raw_fd(),
                libc::MSG_DONTWAIT | libc::MSG_WAITFORONE,
            ) {
                Ok(0) => return Ok(None),
                Ok(n) => return Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(closed_error());
                    }
                    return Err(e);
                }
            }
        }
    }

    pub fn send_to(&self, buf: &[u8], dst: SocketAddr) -> io::Result<()> {
        let mut sa = sockaddr::RawSockaddr::default();
        let len = sockaddr::to_raw(dst, self.v4, &mut sa)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        sys::retry_eintr(|| {
            cvt(unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    buf.as_ptr().cast(),
                    buf.len(),
                    0,
                    (&sa as *const sockaddr::RawSockaddr).cast(),
                    len,
                )
            })
        })?;
        Ok(())
    }

    /// Sends and clears all packets in `batch` via `sendmmsg`, coalescing
    /// contiguous same-destination runs with GSO. Returns the number of packets
    /// sent; a lower count indicates undeliverable destinations.
    pub fn send_batch(&self, batch: &mut SendBatch) -> io::Result<usize> {
        let fd = self.fd.as_raw_fd();
        batch.flush(self.v4, &self.gso, &mut |m| send::sendmmsg(fd, m))
    }

    /// Sets `SO_RCVBUF` using `SO_RCVBUFFORCE` (bypasses `rmem_max` with
    /// `CAP_NET_ADMIN`), falling back to `SO_RCVBUF` on `EPERM`.
    pub fn set_recv_buffer(&self, n: usize) -> io::Result<()> {
        set_buffer(self.fd.as_raw_fd(), sys::SO_RCVBUFFORCE, libc::SO_RCVBUF, n)
    }

    pub fn set_send_buffer(&self, n: usize) -> io::Result<()> {
        set_buffer(self.fd.as_raw_fd(), sys::SO_SNDBUFFORCE, libc::SO_SNDBUF, n)
    }

    pub fn recv_buffer(&self) -> io::Result<usize> {
        sys::getsockopt_int(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF)
            .map(|v| v as usize)
    }

    pub fn send_buffer(&self) -> io::Result<usize> {
        sys::getsockopt_int(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF)
            .map(|v| v as usize)
    }

    pub fn set_so_mark(&self, mark: u32) -> io::Result<()> {
        sys::setsockopt_int(
            self.fd.as_raw_fd(),
            libc::SOL_SOCKET,
            sys::SO_MARK,
            mark as i32,
        )
    }

    pub fn so_mark(&self) -> io::Result<u32> {
        sys::getsockopt_int(self.fd.as_raw_fd(), libc::SOL_SOCKET, sys::SO_MARK).map(|v| v as u32)
    }

    pub fn apply_options(&self, o: &SocketOptions) {
        if o.read_buffer > 0 {
            match self.set_recv_buffer(o.read_buffer) {
                Ok(()) => match self.recv_buffer() {
                    Ok(s) => debug!(size = s, "listen.read_buffer set"),
                    Err(e) => warn!(error = %e, "failed to read back listen.read_buffer"),
                },
                Err(e) => warn!(error = %e, "failed to set listen.read_buffer"),
            }
        }
        if o.write_buffer > 0 {
            match self.set_send_buffer(o.write_buffer) {
                Ok(()) => match self.send_buffer() {
                    Ok(s) => debug!(size = s, "listen.write_buffer set"),
                    Err(e) => warn!(error = %e, "failed to read back listen.write_buffer"),
                },
                Err(e) => warn!(error = %e, "failed to set listen.write_buffer"),
            }
        }
        match self.set_so_mark(o.so_mark) {
            Ok(()) => match self.so_mark() {
                Ok(m) => debug!(mark = m, "listen.so_mark set"),
                Err(e) => warn!(error = %e, "failed to read back listen.so_mark"),
            },
            Err(e) if o.mark_required => error!(
                error = %e,
                "failed to set listen.so_mark: our own traffic may be caught by our routes"
            ),
            Err(e) => {
                debug!(error = %e, "failed to set listen.so_mark, not needed without a tun device of our own")
            }
        }
    }

    /// Wakes a reader blocked in [`UdpSocket::recv_batch`]; this and subsequent
    /// receives return [`crate::linux::closed_error`]. Idempotent.
    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        // shutdown(2) on an unconnected UDP socket returns ENOTCONN on Linux
        // while still waking blocked receivers.
        unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_RDWR) };
    }
}

impl AsRawFd for UdpSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn set_buffer(fd: RawFd, force: libc::c_int, plain: libc::c_int, n: usize) -> io::Result<()> {
    let n = n.min(i32::MAX as usize) as i32;
    match sys::setsockopt_int(fd, libc::SOL_SOCKET, force, n) {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            sys::setsockopt_int(fd, libc::SOL_SOCKET, plain, n)
        }
        r => r,
    }
}

fn kernel_release() -> Option<String> {
    let mut un: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut un) } != 0 {
        return None;
    }
    let rel = unsafe { std::ffi::CStr::from_ptr(un.release.as_ptr()) };
    Some(rel.to_string_lossy().into_owned())
}

fn probe_gso(fd: RawFd) -> GsoState {
    if let Err(e) = sys::setsockopt_int(fd, sys::SOL_UDP, sys::UDP_SEGMENT, 0) {
        debug!(error = %e, "udp GSO off: the kernel rejected the probe");
        return GsoState::new(false, 63);
    }
    let max = match kernel_release() {
        Some(rel) => send::gso_max_segments(&rel),
        None => {
            warn!("udp GSO: kernel version unknown, capping GSO at 63 segments");
            63
        }
    };
    debug!(max_segments = max, "udp GSO on");
    GsoState::new(true, max)
}

fn probe_gro(fd: RawFd) -> bool {
    let rel = kernel_release().unwrap_or_default();
    if !send::gro_allowed(&rel) {
        debug!(kernel = %rel, "udp GRO off: only used from Linux 5.12 on");
        return false;
    }
    match sys::setsockopt_int(fd, sys::SOL_UDP, sys::UDP_GRO, 1) {
        Ok(()) => {
            debug!("udp GRO on");
            true
        }
        Err(e) => {
            debug!(error = %e, "udp GRO off: the kernel rejected the probe");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    fn settings(listen: &str, batch: usize, offloads: bool) -> UdpSettings {
        UdpSettings {
            listen: listen.parse().unwrap(),
            reuse_port: false,
            batch,
            offloads,
        }
    }

    #[test]
    fn settings_from_config() {
        let c = clawbula_core::config::Config::from_toml_str(
            "routines = 2\n[listen]\nhost = \"::\"\nport = 4242\nudp_offloads = true\nread_buffer = 1000\nso_mark = 7\n",
        )
        .unwrap();
        let l = ListenSettings::from_config(&c);
        let s = UdpSettings::from_listen(&l);
        assert_eq!(s.listen, "[::]:4242".parse().unwrap());
        assert_eq!(s.batch, 64);
        assert!(s.reuse_port && s.offloads);
        let o = SocketOptions::from_listen(&l, true);
        assert_eq!(
            o,
            SocketOptions {
                read_buffer: 1000,
                write_buffer: 0,
                so_mark: 7,
                mark_required: true,
            }
        );
        let d = UdpSettings::from_listen(&ListenSettings::from_config(&Default::default()));
        assert_eq!(d.listen, "0.0.0.0:0".parse().unwrap());
        assert_eq!((d.batch, d.reuse_port, d.offloads), (64, false, true));
    }

    #[test]
    fn ephemeral_port_shared_by_routines() {
        let mut s = settings("127.0.0.1:0", 4, false);
        s.reuse_port = true;
        let socks = bind_listeners(&s, 3).unwrap();
        let port = socks[0].local_addr().unwrap().port();
        assert_ne!(port, 0);
        for sock in &socks {
            assert_eq!(
                sock.local_addr().unwrap(),
                SocketAddr::new("127.0.0.1".parse().unwrap(), port)
            );
        }
    }

    #[test]
    fn loopback_roundtrip_v4_and_dual_stack() {
        let rx = UdpSocket::bind(&settings("[::]:0", 8, false)).unwrap();
        assert!(!rx.is_v4());
        let port = rx.local_addr().unwrap().port();
        let tx = UdpSocket::bind(&settings("127.0.0.1:0", 8, false)).unwrap();
        let tx_addr = tx.local_addr().unwrap();
        let mut sb = SendBatch::new(8, MTU);
        let dst: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        for i in 0..3u8 {
            assert!(sb.push(dst, &[i; 100]));
        }
        assert!(sb.push(dst, &[9; 9000]));
        assert!(sb.push("[2001:db8::1]:1".parse().unwrap(), &[1]));
        assert_eq!(tx.send_batch(&mut sb).unwrap(), 4);

        let mut rb = rx.new_recv_batch();
        let mut got = vec![];
        while got.len() < 4 {
            rx.recv_batch(&mut rb).unwrap();
            for (src, p) in rb.packets() {
                assert_eq!(src, tx_addr);
                got.push((p[0], p.len()));
            }
        }
        assert_eq!(got, vec![(0, 100), (1, 100), (2, 100), (9, 9000)]);

        rx.send_to(b"hi", tx_addr).unwrap();
        let mut rb = tx.new_recv_batch();
        tx.recv_batch(&mut rb).unwrap();
        assert_eq!(
            rb.packets().next().unwrap(),
            (
                SocketAddr::new("127.0.0.1".parse().unwrap(), port),
                &b"hi"[..]
            )
        );
    }

    #[test]
    fn shutdown_wakes_reader() {
        let rx = Arc::new(UdpSocket::bind(&settings("127.0.0.1:0", 4, false)).unwrap());
        let r = rx.clone();
        let t = std::thread::spawn(move || {
            let mut b = r.new_recv_batch();
            r.recv_batch(&mut b)
        });
        std::thread::sleep(Duration::from_millis(50));
        rx.shutdown();
        let err = t.join().unwrap().unwrap_err();
        assert!(crate::linux::is_closed(&err), "{err}");
        let mut b = rx.new_recv_batch();
        assert!(crate::linux::is_closed(&rx.recv_batch(&mut b).unwrap_err()));
    }

    #[test]
    fn socket_options() {
        let s = UdpSocket::bind(&settings("127.0.0.1:0", 1, false)).unwrap();
        s.apply_options(&SocketOptions {
            read_buffer: 65536,
            write_buffer: 65536,
            so_mark: 7,
            mark_required: false,
        });
        assert!(s.recv_buffer().unwrap() >= 65536);
        assert!(s.send_buffer().unwrap() >= 65536);
        assert!(!s.gro_enabled());
        assert!(!s.gso_enabled());
        assert_eq!(s.batch_size(), 1);
    }
}
