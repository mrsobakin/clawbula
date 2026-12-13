//! Overlay DNS server (`[dns]`): UDP and TCP listeners on `dns.listen` backed
//! by [`NodeDns`].
//!
//! Because the default listen address is the node's first overlay address
//! (available only after the TUN device is activated), the runtime starts the
//! server last. On reload, the shared resolver is swapped in place; sockets and
//! threads restart only if `[dns]` config changed or the previous bind failed.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown as SockShutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use clawbula_core::config::{DNS_PORT, DnsConfig};
use clawbula_core::dns::{DnsSource, Handled, NodeDns, Transport};
use clawbula_core::time::Now;
use parking_lot::{Mutex, RwLock};
use tracing::{debug, error, info, warn};

use super::dnstap::{DnsTap, Sink};
use crate::linux::sys::Shutdown;

/// Maximum concurrent TCP connections; excess connections are closed immediately.
const MAX_TCP_CONNS: usize = 16;
/// Idle read/write timeout per TCP connection.
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle refresh cadence, so the index follows the published address book,
/// the sync state and certificate expiry without waiting for a query.
const REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Shared resolver handle swapped in place on config reload.
pub(crate) type Resolver = Arc<RwLock<Arc<NodeDns>>>;

pub(crate) struct DnsService {
    /// The active node's overlay addresses (the default listen address).
    vpn_addrs: Mutex<Vec<std::net::IpAddr>>,
    resolver: Resolver,
    state: Mutex<State>,
}

struct State {
    cfg: DnsConfig,
    server: Option<Server>,
    /// When set, queries arrive via the TUN device ([`DnsTap`]) and no sockets
    /// are opened.
    tap: Option<Arc<DnsTap>>,
}

impl DnsService {
    pub fn new(source: DnsSource, vpn_addrs: Vec<std::net::IpAddr>, cfg: &DnsConfig) -> DnsService {
        DnsService {
            vpn_addrs: Mutex::new(vpn_addrs),
            resolver: Arc::new(RwLock::new(Arc::new(NodeDns::new(source, cfg)))),
            state: Mutex::new(State {
                cfg: cfg.clone(),
                server: None,
                tap: None,
            }),
        }
    }

    /// Enables TUN-based DNS interception (see [`DnsTap`]), writing responses
    /// up to `mtu` bytes to `sink`.
    pub fn tap(&self, mtu: usize, sink: Sink) -> Arc<DnsTap> {
        let tap = DnsTap::start(self.resolver.clone(), mtu, sink);
        self.state.lock().tap = Some(tap.clone());
        tap
    }

    /// Starts, stops, or rebinds sockets to match the current config.
    pub fn apply(&self) {
        let mut st = self.state.lock();
        if st.tap.is_some() {
            return;
        }
        let want = st.cfg.enabled.then(|| self.listen_addr(&st.cfg)).flatten();
        if st.server.as_ref().map(|s| s.addr) == want {
            return;
        }
        if let Some(s) = st.server.take() {
            info!(addr = %s.addr, "dns server stopped");
            s.stop();
        }
        let Some(addr) = want else {
            if st.cfg.enabled {
                warn!("dns.enabled is set but there is no overlay address to listen on");
            }
            return;
        };
        match Server::start(addr, self.resolver.clone()) {
            Ok(s) => {
                let zone = self.resolver.read().zone().suffix.join(".");
                info!(addr = %addr, zone = %zone, "dns server listening");
                st.server = Some(s);
            }
            Err(e) => error!(addr = %addr, error = %e, "failed to start the dns server"),
        }
    }

    /// Swaps in the reloaded node and `[dns]` config, restarting sockets only
    /// if `[dns]` changed.
    pub fn replace(&self, source: DnsSource, vpn_addrs: Vec<std::net::IpAddr>, cfg: &DnsConfig) {
        *self.vpn_addrs.lock() = vpn_addrs;
        *self.resolver.write() = Arc::new(NodeDns::new(source, cfg));
        {
            let mut st = self.state.lock();
            if st.cfg != *cfg {
                if let Some(s) = st.server.take() {
                    debug!(addr = %s.addr, "[dns] changed, restarting the dns server");
                    s.stop();
                }
                st.cfg = cfg.clone();
            }
        }
        self.apply();
    }

    pub fn stop(&self) {
        let mut st = self.state.lock();
        if let Some(t) = &st.tap {
            t.close();
        }
        if let Some(s) = st.server.take() {
            s.stop();
        }
    }

    /// Queries the resolver refused ([`clawbula_core::dns::QUERY_RATE`]).
    pub fn limited(&self) -> u64 {
        self.resolver.read().limited()
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.state.lock().server.as_ref().map(|s| s.addr)
    }

    fn listen_addr(&self, cfg: &DnsConfig) -> Option<SocketAddr> {
        cfg.listen.or_else(|| {
            let ip = *self.vpn_addrs.lock().first()?;
            Some(SocketAddr::new(ip, DNS_PORT))
        })
    }
}

struct Server {
    addr: SocketAddr,
    stop: Arc<Shutdown>,
    conns: Arc<Mutex<HashMap<u64, TcpStream>>>,
    threads: Vec<JoinHandle<()>>,
}

impl Server {
    fn start(addr: SocketAddr, dns: Resolver) -> io::Result<Server> {
        let udp = UdpSocket::bind(addr)?;
        udp.set_nonblocking(true)?;
        let tcp = TcpListener::bind(addr)?;
        tcp.set_nonblocking(true)?;
        let stop = Arc::new(Shutdown::new()?);
        let conns = Arc::new(Mutex::new(HashMap::new()));
        let mut s = Server {
            addr,
            stop: stop.clone(),
            conns: conns.clone(),
            threads: Vec::new(),
        };
        let (st, d) = (stop.clone(), dns.clone());
        s.threads.push(
            std::thread::Builder::new()
                .name("dns-udp".into())
                .spawn(move || udp_loop(udp, &st, &d))?,
        );
        s.threads.push(
            std::thread::Builder::new()
                .name("dns-tcp".into())
                .spawn(move || tcp_loop(tcp, &stop, &dns, &conns))?,
        );
        Ok(s)
    }

    fn stop(mut self) {
        self.stop.trigger();
        // Join acceptor thread before shutting down active connections so no
        // new connections can be added after the loop below.
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
        for c in self.conns.lock().values() {
            let _ = c.shutdown(SockShutdown::Both);
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.trigger();
    }
}

fn udp_loop(sock: UdpSocket, stop: &Shutdown, dns: &Resolver) {
    let mut buf = vec![0u8; 65535];
    let mut out = Vec::with_capacity(1500);
    let send = |out: &[u8], to: SocketAddr| {
        if let Err(e) = sock.send_to(out, to) {
            debug!(error = %e, client = %to, "failed to send a dns response");
        }
    };
    loop {
        match stop.wait_timeout(sock.as_raw_fd(), libc::POLLIN, Some(REFRESH_INTERVAL)) {
            Err(_) => return,
            Ok(false) => dns.read().refresh(Now::system()),
            Ok(true) => loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        let d = dns.read().clone();
                        let now = Now::system();
                        match d.handle_query(now, src.ip(), &buf[..n], Transport::Udp, &mut out) {
                            Handled::Answered => send(&out, src),
                            Handled::Ignore => {}
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        debug!(error = %e, "dns udp receive failed");
                        break;
                    }
                }
            },
        }
    }
}

fn tcp_loop(
    listener: TcpListener,
    stop: &Shutdown,
    dns: &Resolver,
    conns: &Arc<Mutex<HashMap<u64, TcpStream>>>,
) {
    let next_id = AtomicU64::new(0);
    loop {
        if stop.wait(listener.as_raw_fd(), libc::POLLIN).is_err() {
            return;
        }
        loop {
            let (stream, peer) = match listener.accept() {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    // Back off briefly on transient accept errors (e.g. EMFILE).
                    debug!(error = %e, "dns tcp accept failed");
                    std::thread::sleep(Duration::from_millis(50));
                    break;
                }
            };
            if conns.lock().len() >= MAX_TCP_CONNS {
                debug!(client = %peer, "too many dns tcp connections, closing one");
                continue;
            }
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            let Ok(handle) = stream.try_clone() else {
                continue;
            };
            conns.lock().insert(id, handle);
            let (d, c) = (dns.clone(), conns.clone());
            let spawned = std::thread::Builder::new()
                .name("dns-tcp-conn".into())
                .spawn(move || {
                    if let Err(e) = serve_tcp(stream, &d) {
                        debug!(error = %e, client = %peer, "dns tcp connection ended");
                    }
                    c.lock().remove(&id);
                });
            if spawned.is_err() {
                conns.lock().remove(&id);
            }
        }
    }
}

/// Serves length-prefixed DNS messages (RFC 1035 4.2.2, RFC 7766) until EOF,
/// timeout, or an ignored query.
fn serve_tcp(mut s: TcpStream, dns: &Resolver) -> io::Result<()> {
    let client = s.peer_addr()?.ip();
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(TCP_TIMEOUT))?;
    s.set_write_timeout(Some(TCP_TIMEOUT))?;
    let mut msg = vec![0u8; 65535];
    let mut out = Vec::with_capacity(1500);
    loop {
        let mut len = [0u8; 2];
        match s.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let n = u16::from_be_bytes(len) as usize;
        s.read_exact(&mut msg[..n])?;
        let d = dns.read().clone();
        match d.handle_query(Now::system(), client, &msg[..n], Transport::Tcp, &mut out) {
            Handled::Answered => {}
            Handled::Ignore => return Ok(()),
        }
        let mut framed = Vec::with_capacity(2 + out.len());
        framed.extend_from_slice(&(out.len() as u16).to_be_bytes());
        framed.extend_from_slice(&out);
        s.write_all(&framed)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clawbula_core::cert::test_helpers::{new_test_ca, new_test_cert};
    use clawbula_core::config::Config;
    use clawbula_core::node::{Node, Transmit};
    use clawbula_core::pki::PkiMaterial;
    use std::time::Instant;

    fn query(name: &str) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        m
    }

    fn outcome(r: &[u8]) -> (u8, u16) {
        assert_eq!(&r[..2], &[0x12, 0x34]);
        (r[3] & 0xF, u16::from_be_bytes([r[6], r[7]]))
    }

    fn tcp_ask(addr: SocketAddr, name: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        let q = query(name);
        s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&q).unwrap();
        s
    }

    fn tcp_read(s: &mut TcpStream) -> (u8, u16) {
        let mut len = [0u8; 2];
        s.read_exact(&mut len).unwrap();
        let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut r).unwrap();
        outcome(&r)
    }

    #[derive(Default)]
    struct Out(Vec<(SocketAddr, Vec<u8>)>);

    impl Transmit for Out {
        fn send_udp(&mut self, dst: SocketAddr, data: &[u8]) {
            self.0.push((dst, data.to_vec()));
        }
        fn write_tun(&mut self, _packet: &[u8]) {}
    }

    /// Builds a node `me` (10.0.0.1) and its lighthouse (10.0.0.100) at
    /// `now`; with `sync`, exchanges their datagrams in memory until `me`
    /// has synced its book with the lighthouse (without, `me` is left
    /// unsynced, as on a cold boot).
    fn node(now: Now, sync: bool) -> DnsSource {
        let s = now.unix_secs();
        let ca = new_test_ca(s - 60, s + 3600, &[], &[], &[]);
        let material = |name: &str, ip: &str| {
            let host = new_test_cert(
                &ca,
                name,
                s - 60,
                s + 3600,
                &[format!("{ip}/24").parse().unwrap()],
                &[],
                &[],
            );
            PkiMaterial {
                cert_pem: host.cert.marshal_pem(),
                key_pem: host.private_key_pem.clone(),
                ca_pem: ca.cert.marshal_pem(),
                psk_files: Vec::new(),
            }
        };
        let psk = "[psk]\nkeys = [\"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=\"]\n";
        let lh_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let me_addr: SocketAddr = "127.0.0.1:10".parse().unwrap();
        let cfg = Config::from_toml_str(&format!(
            "[lighthouse]\nhosts = [\"10.0.0.100\"]\n\
             [static_host_map]\n\"10.0.0.100\" = [\"{lh_addr}\"]\n{psk}"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let lh_cfg = Config::from_toml_str(&format!(
            "[lighthouse]\nam_lighthouse = true\n[listen]\nport = 9\npublic = true\n{psk}"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let mut me = Node::new(&cfg, &material("me", "10.0.0.1"), now).unwrap();
        let mut lh = Node::new(&lh_cfg, &material("lh", "10.0.0.100"), now).unwrap();
        me.set_listen_port(me_addr.port());
        lh.set_listen_port(lh_addr.port());
        let source = DnsSource::of(&mut me);
        if !sync {
            assert!(!me.book_synced());
            return source;
        }
        let (wm, wl) = (&mut me, &mut lh);
        let mut t = now;
        for _ in 0..200 {
            if wm.book_synced() {
                return source;
            }
            let (mut om, mut ol) = (Out::default(), Out::default());
            wm.handle_timeout(t, &mut om);
            wl.handle_timeout(t, &mut ol);
            wm.finish_released(t, &mut om);
            while !om.0.is_empty() || !ol.0.is_empty() {
                let (mut nm, mut nl) = (Out::default(), Out::default());
                for (dst, d) in &mut om.0 {
                    if *dst == lh_addr {
                        wl.handle_udp(t, me_addr, d, &mut nl);
                        wl.finish_released(t, &mut nl);
                    }
                }
                for (dst, d) in &mut ol.0 {
                    if *dst == me_addr {
                        wm.handle_udp(t, lh_addr, d, &mut nm);
                        wm.finish_released(t, &mut nm);
                    }
                }
                (om, ol) = (nm, nl);
            }
            t = t.advance(Duration::from_millis(50));
        }
        panic!("the node never synced with its lighthouse");
    }

    fn serve(node: DnsSource) -> (Server, SocketAddr) {
        let cfg = Config::default();
        let resolver = Arc::new(RwLock::new(Arc::new(NodeDns::new(node, &cfg.dns))));
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        (Server::start(addr, resolver).unwrap(), addr)
    }

    #[test]
    fn misses_are_answered_at_once() {
        let (server, addr) = serve(node(Now::system(), true));
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 512];
        // Nothing holds a miss: both answers come back in send order.
        let t = Instant::now();
        udp.send_to(&query("nobody"), addr).unwrap();
        udp.send_to(&query("me"), addr).unwrap();
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(outcome(&buf[..n]), (3, 0), "NXDOMAIN at once");
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(outcome(&buf[..n]), (0, 1), "its own name");
        assert!(t.elapsed() < Duration::from_secs(1));

        let mut miss = tcp_ask(addr, "nobody.else");
        assert_eq!(tcp_read(&mut miss), (3, 0));
        let mut hit = tcp_ask(addr, "me");
        assert_eq!(tcp_read(&mut hit), (0, 1));
        server.stop();
    }

    #[test]
    fn misses_are_servfail_until_synced() {
        let (server, addr) = serve(node(Now::system(), false));
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 512];
        udp.send_to(&query("nobody"), addr).unwrap();
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(
            outcome(&buf[..n]),
            (2, 0),
            "SERVFAIL, not a cacheable NXDOMAIN"
        );
        udp.send_to(&query("me"), addr).unwrap();
        let n = udp.recv(&mut buf).unwrap();
        assert_eq!(outcome(&buf[..n]), (0, 1), "known names still answer");
        let mut miss = tcp_ask(addr, "nobody.else");
        assert_eq!(tcp_read(&mut miss), (2, 0));
        server.stop();
    }
}
