//! One node with thousands of established sessions: what its control steps
//! cost, how long a control step holds a peer's cell, and how many flows
//! the firewall tracks. A measurement, not a check:
//! `PEERS=4096 cargo test --release -p clawbula-core --lib many_peers -- --ignored --nocapture`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::cells::take_longest_hold;
use super::sim::{Ca, Datagram, Sim, Sink, node_cfg, udp_packet};
use super::{HEADROOM, TAILROOM};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Peer `k`'s VPN and underlay addresses.
fn peer_addrs(k: usize) -> (IpAddr, SocketAddr) {
    let v = k + 2;
    let vpn = IpAddr::V4(Ipv4Addr::new(10, 1, (v >> 8) as u8, v as u8));
    let under = IpAddr::V4(Ipv4Addr::new(198, 19, (v >> 8) as u8, v as u8));
    (vpn, SocketAddr::new(under, 4242))
}

/// A data datagram peer `i` sends `to` (sealed, held back).
fn datagram(sim: &mut Sim, i: usize, to: IpAddr, n: u32) -> Datagram {
    let p = udp_packet(sim.nodes[i].vpn, to, 1, 2, &n.to_be_bytes());
    let mut buf = vec![0u8; HEADROOM + p.len() + TAILROOM];
    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
    let now = sim.now;
    let node = &mut sim.nodes[i];
    let job = node
        .node
        .plan_tun(now, &mut buf, HEADROOM, p.len(), &mut node.out)
        .expect("a direct data packet");
    node.out.udp.clear();
    Datagram {
        src: node.addr,
        dst: job.dst(),
        data: job.seal().expect("sealed").to_vec(),
    }
}

/// Mean and largest of `d`.
fn spread(d: &[Duration]) -> String {
    let max = d.iter().max().copied().unwrap_or_default();
    let mean = d.iter().sum::<Duration>() / d.len().max(1) as u32;
    format!("mean {mean:?}, max {max:?}")
}

#[test]
#[ignore]
fn many_peers() {
    let n: usize = std::env::var("PEERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4096);
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mh, _) = ca.host("hub", &["10.0.0.1/8"], &[], &[]);
    let hub_addr: SocketAddr = "198.18.0.1:4242".parse().unwrap();
    let hub = sim.add_node_at("hub", &node_cfg(&[], &[], ""), mh, hub_addr);
    let started = Instant::now();
    let mut peers = Vec::with_capacity(n);
    for k in 0..n {
        let (vpn, addr) = peer_addrs(k);
        let name = format!("p{k}");
        let (m, _) = ca.host(&name, &[&format!("{vpn}/8")], &[], &[]);
        let cfg = node_cfg(&[(ip("10.0.0.1"), hub_addr)], &[], "");
        let i = sim.add_node_at(&name, &cfg, m, addr);
        // Handshakes spaced within the hub's message 1 rate limit.
        sim.now = sim.now.advance(Duration::from_millis(20));
        assert!(sim.ping_pong(i, hub, 1, 2), "peer {k} up");
        peers.push(i);
    }
    let sessions = sim.node(hub).tunnels().len();
    println!(
        "{sessions} sessions on one node, set up in {:?}",
        started.elapsed()
    );
    assert_eq!(sessions, n);

    // A control step that touches one peer: a session packet the node
    // takes whole (as it takes one a cell hands it), cells released after.
    let now = sim.now;
    let hub_vpn = sim.nodes[hub].vpn;
    let ds: Vec<Datagram> = (0..1000)
        .map(|j| datagram(&mut sim, peers[j * 7 % n], hub_vpn, j as u32))
        .collect();
    let mut out = Sink::default();
    let node = &mut sim.nodes[hub].node;
    node.release_cells();
    take_longest_hold();
    let mut one = Vec::new();
    for d in ds {
        let mut data = d.data;
        let t = Instant::now();
        node.handle_udp(now, d.src, &mut data, &mut out);
        node.release_cells();
        one.push(t.elapsed());
    }
    assert_eq!(out.tun.len(), 1000, "delivered");
    println!(
        "control step on one peer: {}; longest cell hold {:?}",
        spread(&one),
        take_longest_hold()
    );

    // Include the copy-on-write cost of changing both indexes.
    let mut one_change = Vec::new();
    let ids: Vec<u32> = node.ctl.hostmap.primaries();
    for j in 0..20 {
        let id = ids[j * 37 % ids.len()];
        let keys = node.ctl.hostmap.entry(id).expect("live").keys.clone();
        let t = Instant::now();
        node.ctl.hostmap.set_keys(id, keys);
        node.ctl.hostmap.set_primary(id);
        node.release_cells();
        node.publish();
        one_change.push(t.elapsed());
    }
    println!(
        "one-session change including publication: {}",
        spread(&one_change)
    );

    // Timer steps over the next minute, with nothing answering.
    // Each a series of control holds (the driver bumps between them).
    let mut timer = Vec::new();
    let mut control = Vec::new();
    let mut holds = Vec::new();
    let mut at = now;
    for _ in 0..60 {
        at = at.advance(Duration::from_secs(1));
        out = Sink::default();
        let (mut all, mut longest) = (Duration::ZERO, Duration::ZERO);
        loop {
            let t = Instant::now();
            let step = node.timer_step(at, &mut out);
            node.release_cells();
            let hold = t.elapsed();
            all += hold;
            longest = longest.max(hold);
            if !step.more {
                break;
            }
        }
        timer.push(all);
        control.push(longest);
        holds.push(take_longest_hold());
    }
    println!(
        "timer step: {}; longest control hold in one: {}; longest cell hold in one: {}",
        spread(&timer),
        spread(&control),
        spread(&holds)
    );

    // Status (every peer).
    let t = Instant::now();
    let st = node.status(at);
    let status = t.elapsed();
    node.release_cells();
    println!(
        "status ({} peers): {status:?}; longest cell hold {:?}",
        st.peers.len(),
        take_longest_hold()
    );

    println!("tracked flows: {}", node.firewall.conntrack_len());
}

/// How long the driver's control steps hold a node while peers complete
/// handshakes with it (and it with them): every hold of a run of `PEERS`
/// handshakes (default 64; a small table, so publishing is cheap).
#[test]
#[ignore]
fn handshake_holds() {
    let n: usize = std::env::var("PEERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mh, _) = ca.host("hub", &["10.0.0.1/8"], &[], &[]);
    let hub_addr: SocketAddr = "198.18.0.1:4242".parse().unwrap();
    let hub = sim.add_node_at("hub", &node_cfg(&[], &[], ""), mh, hub_addr);
    let mut peers = Vec::new();
    for k in 0..n {
        let (vpn, addr) = peer_addrs(k);
        let name = format!("p{k}");
        let (m, _) = ca.host(&name, &[&format!("{vpn}/8")], &[], &[]);
        let cfg = node_cfg(&[(ip("10.0.0.1"), hub_addr)], &[], "");
        peers.push(sim.add_node_at(&name, &cfg, m, addr));
    }
    super::sim::take_holds();
    for &i in &peers {
        sim.now = sim.now.advance(Duration::from_millis(20));
        assert!(sim.ping_pong(i, hub, 1, 2));
    }
    let mut holds = super::sim::take_holds();
    holds.sort();
    let at = |q: f64| holds[((holds.len() - 1) as f64 * q) as usize];
    println!(
        "{n} handshakes: {} control holds, median {:?}, p99 {:?}, max {:?}",
        holds.len(),
        at(0.5),
        at(0.99),
        holds.last().copied().unwrap_or_default()
    );
}

/// The timer step takes at most [`super::TIMER_CHUNK`] due peers per hold
/// of the lock: with more due at once, it takes several holds, and none is
/// left due after them.
#[test]
fn the_timer_takes_due_peers_in_chunks() {
    let n = super::TIMER_CHUNK + 16;
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mh, _) = ca.host("hub", &["10.0.0.1/8"], &[], &[]);
    let hub_addr: SocketAddr = "198.18.0.1:4242".parse().unwrap();
    let hub = sim.add_node_at("hub", &node_cfg(&[], &[], ""), mh, hub_addr);
    for k in 0..n {
        let (vpn, addr) = peer_addrs(k);
        let name = format!("p{k}");
        let (m, _) = ca.host(&name, &[&format!("{vpn}/8")], &[], &[]);
        let cfg = node_cfg(&[(ip("10.0.0.1"), hub_addr)], &[], "");
        let i = sim.add_node_at(&name, &cfg, m, addr);
        assert!(sim.ping_pong(i, hub, 1, 2), "peer {k} up");
    }
    // Every peer's tunnel machine due at once: the hub's timer has not run.
    let at = sim.now.advance(Duration::from_secs(40));
    let node = &mut sim.nodes[hub].node;
    let mut out = Sink::default();
    // Hand the timer more path hints than fit in one hold, with the
    // tunnels also due. The first hold must leave the tunnel wheel alone.
    let mut hints = node
        .ctl
        .hostmap
        .primaries()
        .into_iter()
        .map(|hid| super::Hint::Path {
            hid,
            session: node.ctl.hostmap.entry(hid).unwrap().keys.epoch(),
        })
        .collect();
    assert!(node.env.hints.post(&mut hints));
    let due = |node: &super::Node| {
        node.ctl
            .tunnels
            .map
            .values()
            .filter(|s| s.peer.tunnel().next_wake().is_some_and(|t| t <= at.mono))
            .count()
    };
    assert_eq!(due(node), n);
    let mut holds = 0;
    loop {
        holds += 1;
        let step = node.timer_step(at, &mut out);
        if holds == 1 {
            assert!(step.drained && step.more);
            assert_eq!(node.ctl.work.promotes().len(), n - super::TIMER_CHUNK);
            assert_eq!(due(node), n);
        }
        node.release_cells();
        if !step.more {
            break;
        }
    }
    assert!(holds >= 3, "one hold took {n} due peers");
    assert!(
        node.poll_timeout().is_some_and(|t| t > at.mono),
        "work left due"
    );
}

#[derive(Clone, Copy)]
enum AttackKind {
    None,
    Keepalive,
    TestRequest,
    RoamFlip,
}

fn seal_attack_batch(
    sim: &mut Sim,
    peer: usize,
    hub_vpn: IpAddr,
    kind: AttackKind,
    count: usize,
) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut out = Vec::with_capacity(count);
    let base_addr = sim.nodes[peer].addr;
    let alt_addr = SocketAddr::new(base_addr.ip(), base_addr.port().wrapping_add(1));
    let mut scratch = Vec::new();
    for i in 0..count {
        match kind {
            AttackKind::None => unreachable!(),
            AttackKind::Keepalive => {
                let now = sim.now;
                let n = &mut sim.nodes[peer];
                let hid = n.node.hostmap().by_vpn_addr(hub_vpn).unwrap();
                n.out.udp.clear();
                n.node.send_keepalive(now, hid, &mut scratch, &mut n.out);
                let (_, pkt) = n.out.udp.pop().expect("keepalive packet");
                out.push((base_addr, pkt));
            }
            AttackKind::TestRequest => {
                let now = sim.now;
                let n = &mut sim.nodes[peer];
                let hid = n.node.hostmap().by_vpn_addr(hub_vpn).unwrap();
                n.out.udp.clear();
                n.node.send_test_request(now, hid, &mut scratch, &mut n.out);
                let (_, pkt) = n.out.udp.pop().expect("test_request packet");
                out.push((base_addr, pkt));
            }
            AttackKind::RoamFlip => {
                let d = datagram(sim, peer, hub_vpn, i as u32);
                let src = if i % 2 == 0 { base_addr } else { alt_addr };
                out.push((src, d.data));
            }
        }
    }
    out
}

/// Measures the impact of 1 or more authenticated malicious peers hammering
/// `ControlLock` (via `Keepalive`, `TestRequest`, or source-port roaming) on:
/// 1. An honest peer's established data-path throughput (separate `PeerCell`).
/// 2. `ControlLock` acquisition latency for a control/timer/handshake thread.
///
/// Run with:
/// `cargo test --release -p clawbula-core --lib node::many_tests::authed_control_dos -- --ignored --nocapture`
#[test]
#[ignore]
fn authed_control_dos() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct Discard;
    impl super::Transmit for Discard {
        fn send_udp(&mut self, _: SocketAddr, _: &[u8]) {}
        fn write_tun(&mut self, _: &[u8]) {}
    }

    let cases: &[(&str, AttackKind, usize)] = &[
        ("baseline (no attacker)", AttackKind::None, 0),
        ("1 attacker: Keepalive", AttackKind::Keepalive, 1),
        ("1 attacker: TestRequest", AttackKind::TestRequest, 1),
        ("1 attacker: RoamFlip", AttackKind::RoamFlip, 1),
        ("4 attackers: TestRequest", AttackKind::TestRequest, 4),
    ];

    const BATCH: usize = 64;
    const HONEST_PKTS: usize = 128_000;
    const ATTACK_PKTS: usize = 64_000;

    println!(
        "{:<26} | {:>12} | {:>12} | {:>28}",
        "scenario", "honest kpps", "attack kpps", "ControlLock wait p50/p99/max"
    );
    println!("{}", "-".repeat(88));

    for &(label, kind, n_att) in cases {
        let mut sim = Sim::new();
        let ca = Ca::new(sim.now);
        let (mh, _) = ca.host("hub", &["10.0.0.1/8"], &[], &[]);
        let hub_addr: SocketAddr = "198.18.0.1:4242".parse().unwrap();
        let hub = sim.add_node_at("hub", &node_cfg(&[], &[], ""), mh, hub_addr);
        let hub_vpn = sim.nodes[hub].vpn;

        let (honest_vpn, honest_addr) = peer_addrs(0);
        let (m0, _) = ca.host("honest", &[&format!("{honest_vpn}/8")], &[], &[]);
        let cfg0 = node_cfg(&[(hub_vpn, hub_addr)], &[], "");
        let honest = sim.add_node_at("honest", &cfg0, m0, honest_addr);
        assert!(sim.ping_pong(honest, hub, 1, 2));

        let mut attackers = Vec::new();
        for a in 0..n_att {
            let (vpn, addr) = peer_addrs(a + 1);
            let name = format!("att{a}");
            let (m, _) = ca.host(&name, &[&format!("{vpn}/8")], &[], &[]);
            let cfg = node_cfg(&[(hub_vpn, hub_addr)], &[], "");
            let idx = sim.add_node_at(&name, &cfg, m, addr);
            sim.now = sim.now.advance(Duration::from_millis(20));
            assert!(sim.ping_pong(idx, hub, 1, 2));
            attackers.push(idx);
        }

        let honest_pkts: Vec<(SocketAddr, Vec<u8>)> = (0..HONEST_PKTS)
            .map(|i| {
                let d = datagram(&mut sim, honest, hub_vpn, i as u32);
                (d.src, d.data)
            })
            .collect();
        let attack_sets: Vec<Vec<(SocketAddr, Vec<u8>)>> = attackers
            .iter()
            .map(|&a| seal_attack_batch(&mut sim, a, hub_vpn, kind, ATTACK_PKTS))
            .collect();

        let now = sim.now;
        let hub_node = sim.nodes.swap_remove(hub).node;
        let lock = Arc::new(super::ControlLock::new(hub_node));
        let stop = Arc::new(AtomicBool::new(false));
        let honest_done = Arc::new(AtomicU64::new(0));
        let attack_done = Arc::new(AtomicU64::new(0));

        let mut handles = Vec::new();

        // Attacker worker threads (one per malicious peer).
        for mut pkts in attack_sets {
            let lock = Arc::clone(&lock);
            let stop = Arc::clone(&stop);
            let attack_done = Arc::clone(&attack_done);
            handles.push(std::thread::spawn(move || {
                let mut lane = super::Lane::new(&lock);
                let mut out = Discard;
                let mut pos = 0;
                while !stop.load(Ordering::Relaxed) && pos + BATCH <= pkts.len() {
                    let slice = &mut pkts[pos..pos + BATCH];
                    let batch: Vec<(SocketAddr, &mut [u8])> = slice
                        .iter_mut()
                        .map(|(a, b)| (*a, b.as_mut_slice()))
                        .collect();
                    lock.udp(&mut lane, now, batch, &mut out);
                    pos += BATCH;
                    attack_done.fetch_add(BATCH as u64, Ordering::Relaxed);
                }
            }));
        }

        // Honest peer worker thread.
        let mut hpkts = honest_pkts;
        let h_lock = Arc::clone(&lock);
        let h_stop = Arc::clone(&stop);
        let h_done = Arc::clone(&honest_done);
        let h_thread = std::thread::spawn(move || {
            let mut lane = super::Lane::new(&h_lock);
            let mut out = Discard;
            let t0 = Instant::now();
            let mut pos = 0;
            while pos + BATCH <= hpkts.len() && !h_stop.load(Ordering::Relaxed) {
                let slice = &mut hpkts[pos..pos + BATCH];
                let batch: Vec<(SocketAddr, &mut [u8])> = slice
                    .iter_mut()
                    .map(|(a, b)| (*a, b.as_mut_slice()))
                    .collect();
                h_lock.udp(&mut lane, now, batch, &mut out);
                pos += BATCH;
                h_done.fetch_add(BATCH as u64, Ordering::Relaxed);
            }
            h_stop.store(true, Ordering::Relaxed);
            t0.elapsed()
        });

        // Control probe thread: samples ControlLock acquisition latency every 1 ms.
        let c_lock = Arc::clone(&lock);
        let c_stop = Arc::clone(&stop);
        let c_thread = std::thread::spawn(move || {
            let mut waits = Vec::new();
            while !c_stop.load(Ordering::Relaxed) {
                let t = Instant::now();
                let _g = c_lock.lock();
                waits.push(t.elapsed());
                drop(_g);
                std::thread::sleep(Duration::from_millis(1));
            }
            waits
        });

        let elapsed = h_thread.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        let mut waits = c_thread.join().unwrap();
        for h in handles {
            h.join().unwrap();
        }
        waits.sort();
        let pct = |p: usize| -> Duration {
            if waits.is_empty() {
                Duration::ZERO
            } else {
                waits[(waits.len() - 1) * p / 100]
            }
        };
        let secs = elapsed.as_secs_f64().max(1e-6);
        let h_kpps = honest_done.load(Ordering::Relaxed) as f64 / secs / 1000.0;
        let a_kpps = attack_done.load(Ordering::Relaxed) as f64 / secs / 1000.0;
        println!(
            "{:<26} | {:>12.1} | {:>12.1} | {:>7.1}µs / {:>7.1}µs / {:>7.1}µs",
            label,
            h_kpps,
            a_kpps,
            pct(50).as_secs_f64() * 1e6,
            pct(99).as_secs_f64() * 1e6,
            pct(100).as_secs_f64() * 1e6,
        );
    }
}
