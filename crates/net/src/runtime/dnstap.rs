//! Split DNS for hosts with a single system resolver (e.g. Android).
//!
//! The host configures [`ADDRS`] as its DNS server and routes them into the
//! TUN device so lookups arrive as raw IP packets. Queries in the overlay zone
//! are answered locally by [`clawbula_core::dns::NodeDns`]. All other queries
//! are queued for the embedder to read via [`DnsTap::next_query`], resolve on
//! the underlay network, and return via [`DnsTap::answer`]. Responses are
//! injected back into the TUN device from the tapped server address.
//!
//! UDP only: TCP queries to [`ADDRS`] are not answered.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use clawbula_core::dns::{Handled, Transport, answer};
use clawbula_core::packet::{checksum, set_transport_checksum};
use clawbula_core::time::{Instant, Now};
use parking_lot::{Condvar, Mutex};

use super::dns::Resolver;

/// Synthetic DNS server addresses routed into the TUN device (one per IP family).
pub const ADDRS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 53)),
    IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x636c, 0x6177, 0, 0, 0, 0, 0x53)),
];

const DNS_PORT: u16 = 53;
const UDP: u8 = 17;
/// Maximum in-flight queries delegated to the host resolver; excess queries are dropped.
const MAX_ASKED: usize = 256;
/// Expiry timeout for in-flight host-delegated queries.
const ASK_TIMEOUT: Duration = Duration::from_secs(10);
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Flow {
    client: SocketAddr,
    server: IpAddr,
}

/// Pending query delegated to the host resolver; keeps the original query to
/// synthesize a `SERVFAIL` reply if resolution fails.
struct Asked {
    flow: Flow,
    query: Vec<u8>,
    at: Instant,
}

#[derive(Default)]
struct State {
    next_id: u64,
    foreign: VecDeque<(u64, Vec<u8>)>,
    asked: HashMap<u64, Asked>,
    closed: bool,
}

pub(crate) type Sink = Box<dyn Fn(&[u8]) + Send + Sync>;

pub struct DnsTap {
    resolver: Resolver,
    sink: Sink,
    /// Maximum response packet size; oversized answers are truncated to header
    /// and question with the TC bit set.
    mtu: usize,
    state: Mutex<State>,
    wake: Condvar,
}

impl DnsTap {
    pub(crate) fn start(resolver: Resolver, mtu: usize, sink: Sink) -> Arc<DnsTap> {
        Arc::new(DnsTap {
            resolver,
            sink,
            mtu,
            state: Mutex::default(),
            wake: Condvar::new(),
        })
    }

    /// Intercepts `pkt` if it is a UDP DNS query addressed to [`ADDRS`].
    /// Returns `false` to pass the packet through to the node.
    pub(crate) fn take(&self, pkt: &[u8], now: Now) -> bool {
        let Some((flow, msg)) = parse(pkt) else {
            return false;
        };
        let dns = self.resolver.read().clone();
        let mut out = Vec::with_capacity(512);
        // Check zone membership via `answer` without consuming client rate-limit
        // budget before deciding whether to delegate to the host resolver.
        if !answer(&dns.zone(), &dns.index(now), msg, Transport::Udp, &mut out) {
            return true;
        }
        if rcode(&out) == Some(RCODE_REFUSED) {
            self.ask_host(flow, msg, now);
            return true;
        }
        match dns.handle_query(now, flow.client.ip(), msg, Transport::Udp, &mut out) {
            Handled::Answered => self.reply(flow, &out),
            Handled::Ignore => {}
        }
        true
    }

    fn ask_host(&self, flow: Flow, msg: &[u8], now: Now) {
        let mut st = self.state.lock();
        st.asked.retain(|_, a| now.mono < a.at + ASK_TIMEOUT);
        if st.asked.len() >= MAX_ASKED {
            return;
        }
        st.next_id += 1;
        let id = st.next_id;
        st.asked.insert(
            id,
            Asked {
                flow,
                query: msg.to_vec(),
                at: now.mono,
            },
        );
        st.foreign.push_back((id, msg.to_vec()));
        drop(st);
        self.wake.notify_all();
    }

    /// Blocks until a non-overlay query is available for the host resolver,
    /// returning `(id, raw_dns_query)` or `None` after shutdown.
    pub fn next_query(&self) -> Option<(u64, Vec<u8>)> {
        let mut st = self.state.lock();
        loop {
            if st.closed {
                return None;
            }
            if let Some(q) = st.foreign.pop_front() {
                return Some(q);
            }
            self.wake.wait(&mut st);
        }
    }

    /// Supplies the host resolver's response for `id`, or `None` to reply with
    /// `SERVFAIL`.
    pub fn answer(&self, id: u64, msg: Option<&[u8]>) {
        let Some(asked) = self.state.lock().asked.remove(&id) else {
            return;
        };
        let mut out = match msg {
            Some(m) if m.len() >= 12 => m.to_vec(),
            _ => failure(&asked.query),
        };
        // Restore the client's original transaction ID.
        out[..2].copy_from_slice(&asked.query[..2]);
        self.reply(asked.flow, &out);
    }

    pub(crate) fn close(&self) {
        self.state.lock().closed = true;
        self.wake.notify_all();
    }

    fn reply(&self, flow: Flow, msg: &[u8]) {
        let pkt = match packet(flow, msg, self.mtu) {
            Some(p) => p,
            None => match truncated(msg).and_then(|m| packet(flow, &m, self.mtu)) {
                Some(p) => p,
                None => return,
            },
        };
        (self.sink)(&pkt);
    }
}

fn rcode(msg: &[u8]) -> Option<u8> {
    msg.get(3).map(|b| b & 0x0f)
}

fn failure(query: &[u8]) -> Vec<u8> {
    let mut m = query.to_vec();
    m[2] |= 0x80;
    m[3] = (m[3] & 0x70) | 0x80 | RCODE_SERVFAIL;
    m
}

/// Truncates `msg` to its header and single question with the TC bit set, or
/// returns `None` if the question cannot be parsed.
fn truncated(msg: &[u8]) -> Option<Vec<u8>> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return None;
    }
    let mut at = 12;
    loop {
        let len = *msg.get(at)? as usize;
        if len & 0xc0 != 0 {
            return None;
        }
        at += 1 + len;
        if len == 0 {
            break;
        }
    }
    let mut m = msg.get(..at + 4)?.to_vec();
    m[2] |= 0x02;
    m[6..12].fill(0);
    Some(m)
}

/// Extracts `(flow, dns_payload)` from an unfragmented UDP packet to port 53 on
/// one of [`ADDRS`].
fn parse(pkt: &[u8]) -> Option<(Flow, &[u8])> {
    let be16 = |b: &[u8], at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
    let (src, dst, udp): (IpAddr, IpAddr, &[u8]) = match *pkt.first()? >> 4 {
        4 => {
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            if pkt.len() < 20 || ihl < 20 || pkt[9] != UDP || be16(pkt, 6) & 0x3fff != 0 {
                return None;
            }
            let end = be16(pkt, 2) as usize;
            let s: [u8; 4] = pkt[12..16].try_into().ok()?;
            let d: [u8; 4] = pkt[16..20].try_into().ok()?;
            (s.into(), d.into(), pkt.get(ihl..end)?)
        }
        6 => {
            if pkt.len() < 40 || pkt[6] != UDP {
                return None;
            }
            let end = 40 + be16(pkt, 4) as usize;
            let s: [u8; 16] = pkt[8..24].try_into().ok()?;
            let d: [u8; 16] = pkt[24..40].try_into().ok()?;
            (s.into(), d.into(), pkt.get(40..end)?)
        }
        _ => return None,
    };
    if !ADDRS.contains(&dst) || udp.len() < 8 || be16(udp, 2) != DNS_PORT {
        return None;
    }
    let len = be16(udp, 4) as usize;
    let flow = Flow {
        client: SocketAddr::new(src, be16(udp, 0)),
        server: dst,
    };
    Some((flow, udp.get(8..len)?))
}

/// Builds a checksummed IP+UDP reply packet for `flow`, or `None` if it exceeds `mtu`.
fn packet(flow: Flow, msg: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let udp_len = 8 + msg.len();
    let mut p = match (flow.server, flow.client.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut p = vec![0u8; 20];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&u16::try_from(20 + udp_len).ok()?.to_be_bytes());
            p[6] = 0x40;
            p[8] = 64;
            p[9] = UDP;
            p[12..16].copy_from_slice(&src.octets());
            p[16..20].copy_from_slice(&dst.octets());
            let sum = !checksum(&p, 0);
            p[10..12].copy_from_slice(&sum.to_be_bytes());
            p
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut p = vec![0u8; 40];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&u16::try_from(udp_len).ok()?.to_be_bytes());
            p[6] = UDP;
            p[7] = 64;
            p[8..24].copy_from_slice(&src.octets());
            p[24..40].copy_from_slice(&dst.octets());
            p
        }
        _ => return None,
    };
    if p.len() + udp_len > mtu {
        return None;
    }
    p.extend_from_slice(&DNS_PORT.to_be_bytes());
    p.extend_from_slice(&flow.client.port().to_be_bytes());
    p.extend_from_slice(&(udp_len as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(msg);
    set_transport_checksum(&mut p);
    Some(p)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use clawbula_core::cert::test_helpers::{new_test_ca, new_test_cert};
    use clawbula_core::config::Config;
    use clawbula_core::dns::NodeDns;
    use clawbula_core::node::Node;
    use clawbula_core::pki::PkiMaterial;
    use parking_lot::RwLock;

    use super::*;

    fn query_packet(name: &str) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        let flow = Flow {
            client: SocketAddr::new(ADDRS[0], DNS_PORT),
            server: "10.0.0.1".parse().unwrap(),
        };
        let mut p = packet(flow, &m, 1500).unwrap();
        p[20..22].copy_from_slice(&4000u16.to_be_bytes());
        p[22..24].copy_from_slice(&DNS_PORT.to_be_bytes());
        set_transport_checksum(&mut p);
        p
    }

    type Sent = Arc<Mutex<Vec<Vec<u8>>>>;

    fn tap() -> (Arc<DnsTap>, Sent) {
        let now = Now::system();
        let s = now.unix_secs();
        let ca = new_test_ca(s - 60, s + 3600, &[], &[], &[]);
        let nets = ["10.0.0.1/24".parse().unwrap()];
        let host = new_test_cert(&ca, "me", s - 60, s + 3600, &nets, &[], &[]);
        let material = PkiMaterial {
            cert_pem: host.cert.marshal_pem(),
            key_pem: host.private_key_pem.clone(),
            ca_pem: ca.cert.marshal_pem(),
            psk_files: Vec::new(),
        };
        let cfg = Config::from_toml_str(
            "[dns]\nenabled = true\nsuffix = \"net.internal\"\n\
             [psk]\nkeys = [\"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=\"]\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let mut node = Node::new(&cfg, &material, now).unwrap();
        let source = clawbula_core::dns::DnsSource::of(&mut node);
        let resolver = Arc::new(RwLock::new(Arc::new(NodeDns::new(source, &cfg.dns))));
        let sent: Sent = Arc::default();
        let s = sent.clone();
        let tap = DnsTap::start(resolver, 1300, Box::new(move |p| s.lock().push(p.to_vec())));
        (tap, sent)
    }

    fn reply(pkt: &[u8]) -> &[u8] {
        assert_eq!(pkt[12..16], [100, 100, 100, 53], "from the tap's address");
        assert_eq!(pkt[16..20], [10, 0, 0, 1], "to the client");
        assert_eq!(pkt[20..24], [0, 53, 0x0f, 0xa0], "from port 53 to its port");
        assert_eq!(checksum(&pkt[..20], 0), 0xffff, "the IP header's checksum");
        let mut again = pkt.to_vec();
        again[26..28].fill(0);
        set_transport_checksum(&mut again);
        assert_eq!(again, pkt, "the UDP checksum");
        &pkt[28..]
    }

    #[test]
    fn overlay_names_are_ours_and_the_rest_the_hosts() {
        let (tap, sent) = tap();
        let now = Now::system();
        assert!(tap.take(&query_packet("me.net.internal"), now));
        let own = sent.lock().pop().expect("answered at once");
        let m = reply(&own);
        assert_eq!(m[..2], [0x12, 0x34]);
        assert_eq!((m[3] & 0x0f, m[7]), (0, 1), "one address, no error");
        assert!(m.windows(4).any(|w| w == [10, 0, 0, 1]), "its address");

        assert!(tap.take(&query_packet("example.com"), now));
        assert!(sent.lock().is_empty(), "not ours to answer");
        let (id, q) = tap.next_query().unwrap();
        assert_eq!(q[..2], [0x12, 0x34]);
        let mut a = q.clone();
        a[..4].copy_from_slice(&[0xaa, 0xbb, 0x81, 0x80]);
        tap.answer(id, Some(&a));
        let got = sent.lock().pop().unwrap();
        assert_eq!(reply(&got)[..4], [0x12, 0x34, 0x81, 0x80]);
        tap.answer(id, Some(&a));
        assert!(sent.lock().is_empty(), "an answer is taken once");

        assert!(tap.take(&query_packet("example.org"), now));
        let (id, _) = tap.next_query().unwrap();
        tap.answer(id, None);
        let got = sent.lock().pop().unwrap();
        assert_eq!(reply(&got)[3] & 0x0f, RCODE_SERVFAIL);
    }

    #[test]
    fn other_packets_are_the_nodes() {
        let (tap, sent) = tap();
        let now = Now::system();
        let q = query_packet("example.com");
        let mut elsewhere = q.clone();
        elsewhere[16..20].copy_from_slice(&[10, 0, 0, 9]);
        assert!(!tap.take(&elsewhere, now), "another server");
        let mut port = q.clone();
        port[22..24].copy_from_slice(&5353u16.to_be_bytes());
        assert!(!tap.take(&port, now), "another port");
        let mut tcp = q.clone();
        tcp[9] = 6;
        assert!(!tap.take(&tcp, now), "not UDP");
        assert!(!tap.take(&q[..20], now) && !tap.take(&[], now));
        assert!(sent.lock().is_empty());
    }

    #[test]
    fn long_answers_are_truncated_and_a_stop_ends_the_wait() {
        let (tap, sent) = tap();
        assert!(tap.take(&query_packet("example.com"), Now::system()));
        let (id, q) = tap.next_query().unwrap();
        let mut long = q.clone();
        long[2] |= 0x80;
        long[7] = 1;
        long.extend_from_slice(&[0; 1400]);
        tap.answer(id, Some(&long));
        let got = sent.lock().pop().unwrap();
        let m = reply(&got);
        assert_eq!(m.len(), q.len(), "the question and no more");
        assert_eq!((m[2] & 0x02, m[7]), (0x02, 0), "truncated, no answers");

        let t = tap.clone();
        let waiter = std::thread::spawn(move || t.next_query());
        std::thread::sleep(Duration::from_millis(50));
        tap.close();
        assert_eq!(waiter.join().unwrap(), None);
    }
}
