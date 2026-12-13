//! The split locks under real threads, through the driver's entry points
//! ([`ControlLock::udp`], [`ControlLock::tun`]): workers on several peers
//! commit inbound packets (each sent twice, and replayed again on every
//! pass) and plan outbound ones on the peers' cells for a few seconds while
//! a control thread churns (handshakes, rekeys, removals, timer steps).
//! Every delivered packet is delivered once, and no send counter repeats.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use std::time::Duration;

use super::datapath::{Lane, Seen, TunIn};
use super::keys::Classified;
use super::sim::{Ca, Datagram, Sim, node_cfg, udp_packet};
use super::{ControlLock, HEADROOM, KeyTable, Node, TAILROOM, Transmit};
use crate::time::Now;

/// How long the workers run.
const RUN: Duration = Duration::from_secs(3);

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Records what a step emits.
#[derive(Default)]
struct Rec {
    tun: Vec<Vec<u8>>,
    udp: Vec<(SocketAddr, Vec<u8>)>,
}

impl Transmit for Rec {
    fn send_udp(&mut self, dst: SocketAddr, data: &[u8]) {
        self.udp.push((dst, data.to_vec()));
    }
    fn write_tun(&mut self, packet: &[u8]) {
        self.tun.push(packet.to_vec());
    }
}

/// The data packet node `i` seals for `packet` (on its own sessions).
fn seal(sim: &mut Sim, i: usize, packet: &[u8]) -> Option<Datagram> {
    let mut buf = vec![0u8; HEADROOM + packet.len() + TAILROOM];
    buf[HEADROOM..HEADROOM + packet.len()].copy_from_slice(packet);
    let now = sim.now;
    let n = &mut sim.nodes[i];
    let job = n
        .node
        .plan_tun(now, &mut buf, HEADROOM, packet.len(), &mut n.out)?;
    n.out.udp.clear();
    let dst = job.dst();
    Some(Datagram {
        src: n.addr,
        dst,
        data: job.seal()?.to_vec(),
    })
}

/// One worker's part, as a driver's data thread runs it: its datagrams
/// in receive batches, each followed by a burst of `outbound` TUN packets,
/// pass after pass until `until`. Returns what it emitted, what its lane
/// saw, and the passes.
fn work(
    lock: &ControlLock,
    now: Now,
    ds: Vec<Datagram>,
    outbound: Vec<Vec<u8>>,
    until: std::time::Instant,
) -> (Rec, Seen, usize) {
    let mut rec = Rec::default();
    let mut lane = Lane::new(lock);
    let mut passes = 0;
    while passes == 0 || std::time::Instant::now() < until {
        for chunk in ds.chunks(16) {
            let mut bufs: Vec<_> = chunk.iter().map(|d| (d.src, d.data.clone())).collect();
            let dgrams = bufs.iter_mut().map(|(a, d)| (*a, &mut d[..])).collect();
            lock.udp(&mut lane, now, dgrams, &mut rec);
            let mut bufs: Vec<Vec<u8>> = outbound
                .iter()
                .map(|p| {
                    let mut b = vec![0u8; HEADROOM + p.len() + TAILROOM];
                    b[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
                    b
                })
                .collect();
            let reads = bufs
                .iter_mut()
                .zip(&outbound)
                .map(|(buf, p)| TunIn::Packet { buf, len: p.len() });
            lock.tun(&mut lane, now, reads, &mut rec);
        }
        passes += 1;
    }
    (rec, lane.seen, passes)
}

#[test]
fn split_locks_under_threads_accept_once_and_never_reuse_a_counter() {
    const PEERS: usize = 3;
    const PER_PEER: u32 = 400;
    const WORKERS: usize = 4;
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mh, _) = ca.host("hub", &["10.0.0.1/24"], &[], &[]);
    let hub_addr = sim.alloc_addr();
    let addrs: Vec<SocketAddr> = (0..PEERS).map(|_| sim.alloc_addr()).collect();
    let statics: Vec<(IpAddr, SocketAddr)> = (0..PEERS)
        .map(|k| (ip(&format!("10.0.0.{}", k + 2)), addrs[k]))
        .collect();
    let yh = node_cfg(&statics, &[], "");
    let hub = sim.add_node_at("hub", &yh, mh, hub_addr);
    let peers: Vec<usize> = (0..PEERS)
        .map(|k| {
            let name = format!("p{k}");
            let (m, _) = ca.host(&name, &[&format!("10.0.0.{}/24", k + 2)], &[], &[]);
            let y = node_cfg(&[(ip("10.0.0.1"), hub_addr)], &[], "");
            sim.add_node_at(&name, &y, m, addrs[k])
        })
        .collect();
    for &p in &peers {
        assert!(sim.ping_pong(p, hub, 1, 2));
    }
    // Inbound: every packet carries a unique id, and goes on the wire twice.
    let mut inbound = Vec::new();
    for (k, &p) in peers.iter().enumerate() {
        let src = sim.nodes[p].vpn;
        for id in 0..PER_PEER {
            let id = (k as u32) << 16 | id;
            let pkt = udp_packet(src, ip("10.0.0.1"), 7, 9, &id.to_be_bytes());
            let mut d = seal(&mut sim, p, &pkt).expect("a data packet");
            if id.is_multiple_of(10) {
                // From a roamed address: the path machine's, so the node's.
                d.src.set_port(d.src.port() + 1);
            }
            inbound.push(d.clone());
            inbound.push(d);
        }
    }
    // Outbound: the hub sends to every peer.
    let outbound: Vec<Vec<u8>> = (0..PEERS)
        .map(|k| {
            udp_packet(
                ip("10.0.0.1"),
                ip(&format!("10.0.0.{}", k + 2)),
                9,
                7,
                b"out",
            )
        })
        .collect();
    let peer_tables: Vec<Arc<KeyTable>> = peers
        .iter()
        .map(|&p| sim.node_mut(p).key_table().load_full())
        .collect();
    // The hub's node goes behind its control lock (a placeholder stays).
    let now = sim.now;
    let (cfg, material) = (sim.nodes[hub].cfg.clone(), sim.nodes[hub].material.clone());
    let mut node = std::mem::replace(
        &mut sim.nodes[hub].node,
        Node::new(&cfg, &material, now).unwrap(),
    );
    node.release_cells();
    let lock = Arc::new(ControlLock::new(node));
    let stop = Arc::new(AtomicBool::new(false));
    // Control churn: timer runs, rekeys started, a peer's tunnel closed
    // and wanted again, all while the workers run.
    let churn = {
        let (lock, stop) = (lock.clone(), stop.clone());
        let vpns: Vec<IpAddr> = (0..PEERS)
            .map(|k| ip(&format!("10.0.0.{}", k + 2)))
            .collect();
        std::thread::spawn(move || {
            let mut rec = Rec::default();
            let mut rounds = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let vpn = vpns[rounds as usize % vpns.len()];
                let mut g = lock.lock();
                match rounds % 3 {
                    0 => g.with_control(|env, ctl| {
                        if let Some(hid) = ctl.hostmap.by_vpn_addr(vpn) {
                            env.start_rekey(ctl, now, hid, super::tunnel::Why::Age, &mut rec);
                        }
                    }),
                    1 => {
                        g.close_tunnel(now, vpn, &mut rec);
                    }
                    _ => g.create_tunnel(now, vpn, &mut rec),
                }
                g.handle_timeout(now, &mut rec);
                drop(g);
                // The timer's step: the hints the workers posted.
                lock.timer(now, &mut rec);
                rounds += 1;
                std::thread::yield_now();
            }
            rounds
        })
    };
    // Workers take interleaved shares, so copies of one datagram race.
    let mut shares: Vec<Vec<Datagram>> = vec![Vec::new(); WORKERS];
    for (i, d) in inbound.into_iter().enumerate() {
        shares[(i / 2 + i % 2) % WORKERS].push(d);
    }
    let until = std::time::Instant::now() + RUN;
    let handles: Vec<_> = shares
        .into_iter()
        .map(|ds| {
            let (lock, outbound) = (lock.clone(), outbound.clone());
            std::thread::spawn(move || work(&lock, now, ds, outbound, until))
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    stop.store(true, Ordering::Relaxed);
    let rounds = churn.join().unwrap();
    // Accept once: no id reaches the TUN twice.
    let mut seen = HashSet::new();
    let mut delivered = 0usize;
    for (rec, _, _) in &results {
        for p in &rec.tun {
            let id = u32::from_be_bytes(p[p.len() - 4..].try_into().unwrap());
            assert!(seen.insert(id), "packet {id:#x} delivered twice");
            delivered += 1;
        }
    }
    // No send counter repeats on any of the hub's sessions.
    let mut counters: HashMap<(usize, u32), HashSet<u64>> = HashMap::new();
    let mut sent = 0usize;
    for (rec, _, _) in &results {
        for (dst, s) in &rec.udp {
            let Some(k) = addrs.iter().position(|a| a == dst) else {
                continue;
            };
            let mut d = s.clone();
            if let Classified::Opened(o) = peer_tables[k].classify(*dst, &mut d) {
                let fresh = counters
                    .entry((k, o.local_index()))
                    .or_default()
                    .insert(o.header().counter);
                assert!(fresh, "counter {} sent twice", o.header().counter);
                sent += 1;
            }
        }
    }
    // Witnesses: both paths taken both ways, replays offered, the churn
    // ran, traffic flowed both ways.
    let seen = results.iter().fold(Seen::default(), |a, r| Seen {
        junked: a.junked + r.1.junked,
        opened: a.opened + r.1.opened,
        handed: a.handed + r.1.handed,
        tun_handed: a.tun_handed + r.1.tun_handed,
    });
    let passes: usize = results.iter().map(|r| r.2).sum();
    assert!(
        seen.opened > seen.handed && seen.handed > 0 && seen.tun_handed > 0,
        "{seen:?}"
    );
    assert!(passes > WORKERS, "passes {passes}");
    assert!(rounds >= 3, "churn rounds {rounds}");
    assert!(
        delivered > 0 && sent > 0,
        "delivered {delivered}, sent {sent}"
    );
}
