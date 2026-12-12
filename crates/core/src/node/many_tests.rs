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
