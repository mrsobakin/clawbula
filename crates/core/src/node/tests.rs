//! Node scenario tests on the simulator and unit tests for connection/handshake managers.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::sim::{Ca, Datagram, Sim, merged, node_cfg, udp_packet};
use super::*;
use crate::node::path::{Remote, RolePreference};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

struct Pair {
    sim: Sim,
    a: usize,
    b: usize,
}

fn pair_with(extra_a: &str, extra_b: &str) -> Pair {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &["g-a"]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &["g-b"]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], extra_a);
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], extra_b);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    Pair { sim, a, b }
}

fn pair() -> Pair {
    pair_with("", "")
}

#[test]
fn local_interfaces_default_exclusion() {
    let net = |s: &str| s.parse::<IpNet>().unwrap();
    let ifs = || {
        vec![
            LocalInterface::new("eth0", vec![net("192.168.1.5/24")]),
            LocalInterface {
                default_exclude: Some("bridge without a physical port".into()),
                ..LocalInterface::new("docker0", vec![net("172.17.0.1/16")])
            },
            LocalInterface {
                default_exclude: Some("virtual link (wireguard)".into()),
                ..LocalInterface::new("wg0", vec![net("10.9.0.1/24")])
            },
        ]
    };
    let check = |extra: &str, nets: &[&str], addrs: &[&str]| {
        let p = pair_with(extra, "");
        let n = p.sim.node(p.a);
        n.set_local_interfaces(ifs());
        let want: Vec<IpNet> = nets.iter().map(|s| net(s).trunc()).collect();
        assert_eq!(**n.local_nets.load(), want, "{extra}");
        let want: Vec<IpAddr> = addrs.iter().map(|s| ip(s)).collect();
        assert_eq!(n.control.lock().lighthouse.local_addrs(), want, "{extra}");
    };
    check("", &["192.168.1.0/24"], &["192.168.1.5"]);
    check(
        "[lighthouse.local_allow_list]\n\"192.168.0.0/16\" = false\n",
        &["192.168.1.0/24"],
        &["192.168.1.5"],
    );
    check(
        "[lighthouse.local_allow_list.interfaces]\n\"eth.*\" = false\n",
        &[],
        &[],
    );
    check(
        "[lighthouse.local_allow_list.interfaces]\n\"docker.*\" = false\n",
        &["192.168.1.0/24"],
        &["192.168.1.5"],
    );
    check(
        "[lighthouse.local_allow_list.interfaces]\n\"wg0\" = true\n",
        &["10.9.0.0/24", "192.168.1.0/24"],
        &["192.168.1.5", "10.9.0.1"],
    );
    check(
        "[lighthouse.local_allow_list.interfaces]\n\"eth0\" = true\n\"docker0\" = true\n",
        &["172.17.0.0/16", "192.168.1.0/24"],
        &["192.168.1.5", "172.17.0.1"],
    );
}

#[test]
fn handshake_and_traffic() {
    let Pair { mut sim, a, b } = pair();
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000, 2000, b"hello");
    sim.send_tun(a, &pkt);
    assert!(sim.tunnel(a, b));
    assert!(sim.tunnel(b, a));
    assert_eq!(sim.nodes[b].take_tun(), vec![pkt.clone()]);
    assert!(sim.ping_pong(a, b, 1000, 2000));
    let hs = sim
        .node(a)
        .stats
        .handshakes_completed
        .load(Ordering::Relaxed);
    assert_eq!(hs, 1);
    let ha = sim.node(a).tunnel(ip("10.0.0.2")).unwrap();
    assert!(ha.message_counter >= 4);
    assert_eq!(ha.current_remote, Some(sim.nodes[b].addr));
    assert_eq!(ha.cert.unwrap().name(), "b");
}

#[test]
fn status_reports_peers_and_traffic() {
    let Pair { mut sim, a, b } = pair();
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000, 2000, b"hello");
    sim.send_tun(a, &pkt);
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a));
    for i in 0..5 {
        assert!(sim.ping_pong(a, b, 1000 + i, 2000));
    }
    sim.run();
    let now = sim.now;
    let (sa, sb) = (sim.node(a).status(now), sim.node(b).status(now));
    assert_eq!(sa.name, "a");
    assert_eq!(sa.now, now.unix_nanos / 1_000_000);
    assert_eq!(sa.network_id, sim.node(a).network_id());
    assert!(sa.handshakes.is_empty());
    let (pa, pb) = (&sa.peers[..], &sb.peers[..]);
    assert_eq!((pa.len(), pb.len()), (1, 1));
    let (pa, pb) = (&pa[0], &pb[0]);
    assert_eq!(pa.name, "b");
    assert_eq!(pa.vpn_addrs, vec![ip("10.0.0.2")]);
    assert_eq!(pa.remote, Some(sim.nodes[b].addr));
    assert_eq!(pa.relay, None);
    assert!(pa.initiator && !pb.initiator);
    assert!(!pa.fallback_psk && !pa.lighthouse);
    assert_eq!(pa.sessions, 1);
    assert_eq!(pa.latest_handshake, sa.now);
    assert!(pa.up_since.is_some() && pa.last_rx.is_some() && pa.last_tx.is_some());
    assert!(pa.tx_packets >= 6 && pb.tx_packets >= 5, "{pa:?}");
    assert_eq!((pa.tx_packets, pa.tx_bytes), (pb.rx_packets, pb.rx_bytes));
    assert_eq!((pa.rx_packets, pa.rx_bytes), (pb.tx_packets, pb.tx_bytes));
    assert!(pa.tx_bytes >= 6 * (pkt.len() as u64 + 28));
    let stats: std::collections::HashMap<_, _> = sa.stats.iter().copied().collect();
    assert_eq!(stats["handshakes_completed"], 1);

    sim.advance(Duration::from_secs(150), Duration::from_secs(1));
    assert!(sim.ping_pong(a, b, 1100, 2000));
    sim.advance(ms(500), ms(100));
    assert!(sim.ping_pong(a, b, 1101, 2000));
    sim.run();
    let pa2 = sim.node(a).status(sim.now).peers.remove(0);
    assert!(pa2.tx_packets > pa.tx_packets && pa2.rx_bytes > pa.rx_bytes);
    assert!(pa2.latest_handshake > pa.latest_handshake, "rekeyed");
    assert_eq!(pa2.up_since, pa.up_since);

    let json = serde_json::to_value(sim.node(a).status(sim.now)).unwrap();
    assert_eq!(json["peers"][0]["name"], "b");
    assert_eq!(json["stats"]["handshakes_completed"].as_u64(), Some(2));
    assert_eq!(json["peers"][0]["remote"], sim.nodes[b].addr.to_string());
}

#[test]
fn status_lists_pending_handshakes() {
    let Pair { mut sim, a, .. } = pair();
    sim.drop_fn = Some(Box::new(|_| true));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
    sim.advance(ms(1000), ms(100));
    let st = sim.node(a).status(sim.now);
    assert!(st.peers.is_empty());
    assert_eq!(st.handshakes.len(), 1);
    let h = &st.handshakes[0];
    assert_eq!(h.vpn_addr, ip("10.0.0.2"));
    assert!(h.attempts >= 2 && !h.rekey);
    assert!(h.started < st.now);
}

#[test]
fn cached_packets_flushed_after_handshake() {
    let Pair { mut sim, a, b } = pair();
    sim.drop_fn = Some(Box::new(|_| true));
    let pkts: Vec<_> = (0..3u16)
        .map(|i| {
            udp_packet(
                ip("10.0.0.1"),
                ip("10.0.0.2"),
                1000 + i,
                2000,
                &[i as u8; 32],
            )
        })
        .collect();
    for p in &pkts {
        sim.send_tun(a, p);
    }
    assert!(!sim.tunnel(a, b));
    assert_eq!(sim.node(a).pending_handshakes().len(), 1);
    sim.drop_fn = None;
    sim.advance(ms(300), ms(100));
    assert!(sim.tunnel(a, b));
    assert_eq!(sim.nodes[b].take_tun(), pkts);
    assert_eq!(
        sim.node(a)
            .stats
            .cached_packets_sent
            .load(Ordering::Relaxed),
        3
    );
    assert!(sim.node(a).pending_handshakes().is_empty());
}

#[test]
fn waiting_packets_join_the_attempt_without_the_control_mutex() {
    let Pair { mut sim, a, b } = pair();
    sim.drop_fn = Some(Box::new(|_| true));
    let pkt = |i: u16| udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000 + i, 2000, b"x");
    sim.send_tun(a, &pkt(0));
    let (node, now) = (sim.node(a).clone(), sim.now);
    let held = std::sync::atomic::AtomicBool::new(true);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let (node, held) = (&node, &held);
        s.spawn(move || {
            node.with_control(|_| {
                tx.send(()).unwrap();
                std::thread::sleep(ms(300));
                held.store(false, Ordering::Relaxed);
            })
        });
        rx.recv().unwrap();
        let cp = CachedPacket {
            kind: crate::wire::Inner::Ip,
            packet: pkt(1),
            firewall: true,
        };
        assert!(node.join_attempt(now, ip("10.0.0.2"), vec![cp]).is_ok());
        assert!(held.load(Ordering::Relaxed), "joined while it was held");
    });
    sim.drop_fn = None;
    sim.advance(ms(300), ms(100));
    assert_eq!(sim.nodes[b].take_tun(), vec![pkt(0), pkt(1)]);
}

#[test]
fn cached_packet_store_is_capped() {
    let Pair { mut sim, a, .. } = pair();
    sim.drop_fn = Some(Box::new(|_| true));
    for i in 0..110u16 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000 + i, 2000, b"x");
        sim.send_tun(a, &p);
    }
    assert_eq!(
        sim.node(a)
            .stats
            .cached_packets_dropped
            .load(Ordering::Relaxed),
        10
    );
}

#[test]
fn simultaneous_handshakes_converge() {
    let Pair { mut sim, a, b } = pair();
    let pa = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"a");
    let pb = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"b");
    {
        let now = sim.now;
        for (i, p) in [(a, &pa), (b, &pb)] {
            let mut buf = vec![0u8; HEADROOM + p.len() + TAILROOM];
            buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(p);
            let n = &mut sim.nodes[i];
            n.worker
                .handle_tun(now, &mut buf, HEADROOM, p.len(), &mut n.out);
        }
    }
    for i in [a, b] {
        let n = &mut sim.nodes[i];
        let src = n.addr;
        for (dst, data) in n.out.udp.drain(..) {
            sim.queue.push_back(super::sim::Datagram { src, dst, data });
        }
    }
    sim.run();
    sim.advance(ms(500), ms(100));
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a));
    assert!(sim.nodes[b].tun_rx.contains(&pa));
    assert!(sim.nodes[a].tun_rx.contains(&pb));
    assert!(sim.ping_pong(a, b, 5, 6));
    sim.advance(Duration::from_secs(30), Duration::from_millis(500));
    assert!(sim.ping_pong(a, b, 7, 8));
    assert!(sim.node(a).tunnels_by_index().len() <= 2);
}

#[test]
fn handshake_retries_with_loss_and_timeout() {
    let Pair { mut sim, a, b } = pair();
    let mut dropped = 0;
    sim.drop_fn = Some(Box::new(move |d| {
        if crate::wiretap::is_message_1(&d.data) && dropped < 2 {
            dropped += 1;
            return true;
        }
        false
    }));
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
    sim.send_tun(a, &pkt);
    assert!(!sim.tunnel(a, b));
    sim.advance(ms(400), ms(100));
    assert!(!sim.tunnel(a, b), "second attempt was dropped");
    sim.advance(ms(400), ms(100));
    assert!(sim.tunnel(a, b));
    assert_eq!(sim.nodes[b].take_tun(), vec![pkt]);

    let mut sim2 = Sim::new();
    let ca = Ca::new(sim2.now);
    let (m, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let ghost: SocketAddr = "192.0.2.99:4242".parse().unwrap();
    let y = node_cfg(&[(ip("10.0.0.9"), ghost)], &[], "");
    let n = sim2.add_node("a", &y, m);
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.9"), 1, 2, b"x");
    sim2.send_tun(n, &pkt);
    assert_eq!(sim2.node(n).pending_handshakes().len(), 1);
    sim2.advance(Duration::from_millis(5200), ms(100));
    assert_eq!(sim2.node(n).pending_handshakes().len(), 1);
    sim2.advance(Duration::from_secs(2), ms(100));
    assert!(sim2.node(n).pending_handshakes().is_empty());
    assert_eq!(
        sim2.node(n)
            .stats
            .handshakes_timed_out
            .load(Ordering::Relaxed),
        1
    );
    assert!(sim2.dropped >= 10, "sent {} handshakes", sim2.dropped);
}

#[test]
fn firewall_deny_and_reject() {
    let fw_b = "[firewall]\ninbound_action = \"reject\"\noutbound_action = \"reject\"\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = 2000, proto = \"udp\", groups = [\"g-a\"] }]\n";
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &["g-a"]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &["g-b"]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], fw_b);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);

    let ok = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000, 2000, b"ok");
    sim.send_tun(a, &ok);
    assert_eq!(sim.nodes[b].take_tun(), vec![ok]);
    let bad = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000, 2001, b"bad");
    sim.nodes[a].tun_rx.clear();
    sim.send_tun(a, &bad);
    assert!(sim.nodes[b].take_tun().is_empty());
    assert_eq!(sim.node(b).stats.fw_drops_in.load(Ordering::Relaxed), 1);
    let rejects = sim.nodes[a].take_tun();
    assert_eq!(rejects.len(), 1);
    assert_eq!(rejects[0][9], 1, "icmp");
    assert_eq!(rejects[0][20], 3, "destination unreachable");

    let fw_a_out_deny = "[firewall]\noutbound_action = \"reject\"\noutbound = [{ port = 1, proto = \"udp\", host = \"any\" }]\ninbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\n";
    let cfg = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], fw_a_out_deny);
    let material = sim.nodes[a].material.clone();
    sim.rebuild(a, &cfg, material).unwrap();
    assert!(sim.ping_pong(b, a, 2000, 1000));
    let syn = super::sim::tcp_syn(ip("10.0.0.1"), ip("10.0.0.2"), 4000, 80);
    sim.nodes[a].tun_rx.clear();
    sim.nodes[b].tun_rx.clear();
    sim.send_tun(a, &syn);
    assert!(sim.nodes[b].take_tun().is_empty());
    let rst = sim.nodes[a].take_tun();
    assert_eq!(rst.len(), 1);
    assert_eq!(rst[0][9], 6);
    assert!(rst[0][33] & 0x04 != 0, "RST flag");
}

#[test]
fn peer_restart_recovers_within_dead_peer_timeout() {
    let Pair { mut sim, a, b } = pair();
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.restart(b);
    assert!(!sim.tunnel(b, a));
    let started = sim.now;
    let mut recovered = None;
    for t in 0..40u64 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &t.to_be_bytes());
        sim.nodes[b].tun_rx.clear();
        sim.send_tun(a, &p);
        if sim.nodes[b].tun_rx.contains(&p) {
            recovered = Some(sim.now.mono - started.mono);
            break;
        }
        sim.advance(Duration::from_secs(1), ms(250));
    }
    let took = recovered.expect("traffic recovered");
    assert!(took <= Duration::from_secs(10), "recovered after {took:?}");
    assert!(sim.node(b).stats.rx_junk.load(Ordering::Relaxed) >= 10);
    assert!(sim.ping_pong(a, b, 3, 4));
}

#[test]
fn dead_peer_starts_handshakes() {
    let Pair { mut sim, a, b } = pair();
    assert!(sim.ping_pong(a, b, 1, 2));
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| d.dst == b_addr));
    let rekeys = |sim: &Sim| sim.node(a).stats.rekeys_started.load(Ordering::Relaxed);
    for _ in 0..2 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
        sim.send_tun(a, &p);
        sim.advance(Duration::from_secs(1), ms(250));
    }
    assert_eq!(rekeys(&sim), 0, "not before the path's death");
    for _ in 0..8 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
        sim.send_tun(a, &p);
        sim.advance(Duration::from_secs(1), ms(250));
    }
    assert!(rekeys(&sim) >= 1, "dead path detected");
    assert!(sim.tunnel(a, b), "the session stays");
    let before = rekeys(&sim);
    for _ in 0..20 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
        sim.send_tun(a, &p);
        sim.advance(Duration::from_secs(1), ms(250));
    }
    assert!(rekeys(&sim) > before);
    sim.drop_fn = None;
    sim.restart(b);
    let mut ok = false;
    for t in 0..20u64 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &t.to_be_bytes());
        sim.send_tun(a, &p);
        if sim.nodes[b].take_tun().contains(&p) {
            ok = true;
            break;
        }
        sim.advance(Duration::from_secs(1), ms(250));
    }
    assert!(ok);
    assert!(sim.ping_pong(a, b, 5, 6));
}

/// From cutting `b -> a`, right after `a`'s first challenge of a one-way
/// flow is answered, to `a`'s next challenge; with `data`, `b` sends one
/// data packet first (it ends the quiet grace).
fn next_challenge(data: bool) -> Duration {
    let Pair { mut sim, a, b } = pair();
    assert!(sim.ping_pong(a, b, 1, 2));
    let challenging = |sim: &Sim| {
        sim.node(a)
            .hostmap
            .by_vpn_addr(ip("10.0.0.2"))
            .and_then(|h| h.with_path(|m| m.challenging()))
            == Some(true)
    };
    let mut i = 0u16;
    let mut send_a = |sim: &mut Sim| {
        i += 1;
        sim.send_tun(
            a,
            &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, i, b"a->b"),
        );
        sim.advance(ms(100), ms(100));
    };
    // `b` answers the one-way flow only by passive keepalive, later than
    // the 3-RTT window: `a` challenges, and the challenge is answered (in
    // one step: seen on the wire).
    let replied = std::rc::Rc::new(std::cell::Cell::new(false));
    let r = replied.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        r.set(
            r.get() || crate::wiretap::kind(&d.data) == Some(crate::wiretap::Sent::PathProbeReply),
        );
        false
    }));
    for _ in 0..300 {
        send_a(&mut sim);
        if replied.get() && !challenging(&sim) {
            break;
        }
    }
    assert!(replied.get() && !challenging(&sim), "a challenge answered");
    if data {
        let p = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"b->a");
        sim.send_tun(b, &p);
        assert!(sim.nodes[a].take_tun().contains(&p));
    }
    let pb = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| d.src == pb));
    let cut = sim.now.mono;
    for _ in 0..300 {
        send_a(&mut sim);
        if challenging(&sim) {
            return sim.now.mono - cut;
        }
    }
    panic!("never challenged again");
}

/// A peer that answered a challenge but sent no data since gets the quiet
/// grace (`QUIET_SUSPECT`: it may answer only by passive keepalive); its
/// next data packet ends the grace, so a cut is suspected within the 3-RTT
/// window again.
#[test]
fn peer_data_ends_the_quiet_grace() {
    let quiet = next_challenge(false);
    let heard = next_challenge(true);
    let slack = ms(500);
    assert!(
        quiet + slack >= super::path::QUIET_SUSPECT && quiet <= super::path::QUIET_SUSPECT + slack,
        "quiet: {quiet:?}"
    );
    assert!(heard <= super::path::SUSPECT.1 + slack, "heard: {heard:?}");
}

/// A one-way flow is answered only by passive keepalives: its first
/// unanswered data is challenged once, after which quiet-peer grace
/// (`QUIET_SUSPECT > KEEPALIVE_LATEST`) prevents further challenges.
#[test]
fn passive_keepalive() {
    use crate::wiretap::Sent;
    type Log = std::rc::Rc<std::cell::RefCell<Vec<(Duration, usize, bool, Option<Sent>)>>>;
    let Pair { mut sim, a, b } = pair();
    assert!(sim.ping_pong(a, b, 1, 2));
    let a_addr = sim.nodes[a].addr;
    let log: Log = Default::default();
    let start = sim.now.mono;
    let clock = std::rc::Rc::new(std::cell::Cell::new(start));
    let (l, c) = (log.clone(), clock.clone());
    // Every datagram, unfiltered: (time, size, to a, kind).
    sim.drop_fn = Some(Box::new(move |d| {
        let kind = crate::wiretap::kind(&d.data);
        l.borrow_mut()
            .push((c.get() - start, d.data.len(), d.dst == a_addr, kind));
        false
    }));
    for t in 0..60u64 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &t.to_be_bytes());
        sim.send_tun(a, &p);
        sim.advance(Duration::from_secs(1), ms(250));
        clock.set(sim.now.mono);
    }
    let flow = std::mem::take(&mut *log.borrow_mut());
    let probes: Vec<Duration> = (flow.iter())
        .filter(|x| !x.2 && x.3 == Some(Sent::PathProbe))
        .map(|x| x.0)
        .collect();
    // One challenge, of the flow's first unanswered data, and no other.
    assert_eq!(probes.len(), 1, "one initial challenge: {flow:?}");
    assert!(
        probes[0] <= super::path::SUSPECT.1 + Duration::from_secs(1),
        "the initial one: {flow:?}"
    );
    let b_to_a: Vec<(Duration, usize)> =
        (flow.iter()).filter(|x| x.2).map(|x| (x.0, x.1)).collect();
    let replies = (flow.iter())
        .filter(|x| x.2 && x.3 == Some(Sent::PathProbeReply))
        .count();
    assert_eq!(replies, 1, "the challenge is answered: {flow:?}");
    // The reply, then ~1 keepalive per 10 s (KEEPALIVE_TIMEOUT +/-20% plus
    // check jitter): nothing else goes back to a.
    assert!((4..=10).contains(&b_to_a.len()), "{b_to_a:?}");
    for w in b_to_a.windows(2) {
        let gap = w[1].0 - w[0].0;
        assert!(
            gap >= Duration::from_secs(6) && gap <= Duration::from_secs(15),
            "{b_to_a:?}"
        );
    }
    let mut sizes: Vec<usize> = (flow.iter())
        .filter(|x| x.2 && x.3 != Some(Sent::PathProbeReply))
        .map(|x| x.1)
        .collect();
    sizes.sort();
    sizes.dedup();
    assert!(sizes.len() > 1, "keepalive sizes vary: {b_to_a:?}");
    assert_eq!(sim.node(a).stats.rekeys_started.load(Ordering::Relaxed), 0);

    // Idle: at most one final keepalive and no challenge. Use 250 ms steps
    // (< the 500 ms `QUIET_SUSPECT - KEEPALIVE_LATEST` margin; real wheels are 50 ms).
    let before = sim.delivered;
    sim.advance(Duration::from_secs(60), ms(250));
    let idle = std::mem::take(&mut *log.borrow_mut());
    assert!(idle.len() <= 1, "at most the last keepalive: {idle:?}");
    assert!(
        idle.iter()
            .all(|x| x.2 && x.3 != Some(Sent::PathProbeReply)),
        "{idle:?}"
    );
    assert!(sim.delivered - before <= 1);
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a));
    sim.advance(Duration::from_secs(120), Duration::from_secs(1));
    assert!(!sim.tunnel(a, b) && !sim.tunnel(b, a));
}

#[test]
fn close_tunnel_and_shutdown() {
    let Pair { mut sim, a, b } = pair();
    assert!(sim.ping_pong(a, b, 1, 2));
    let hs = sim
        .node(b)
        .stats
        .handshakes_completed
        .load(Ordering::Relaxed);
    let old_b = sim
        .node(b)
        .hostmap
        .by_vpn_addr(ip("10.0.0.1"))
        .unwrap()
        .local_index;
    assert!(sim.with_node(a, |n, now, out| n.close_tunnel(now, ip("10.0.0.2"), out)));
    assert!(!sim.tunnel(a, b));
    assert!(sim.tunnel(b, a), "the peer is not told");
    assert!(sim.ping_pong(a, b, 3, 4));
    assert_eq!(
        sim.node(b)
            .stats
            .handshakes_completed
            .load(Ordering::Relaxed),
        hs + 1
    );
    // The old session stays as `previous` until it expires.
    sim.advance(Duration::from_secs(12), Duration::from_secs(1));
    assert!(sim.node(b).hostmap.by_index(old_b).is_some(), "kept");
    for i in 0..10 {
        sim.advance(Duration::from_secs(20), Duration::from_secs(1));
        assert!(sim.ping_pong(a, b, 5, 6 + i));
    }
    assert!(
        sim.node(b).hostmap.by_index(old_b).is_none(),
        "the old session went"
    );
    assert_eq!(sim.node(a).shutdown(), 1);
    assert!(sim.node(a).is_retired() && sim.node(a).poll_timeout().is_none());
}

#[test]
fn unsafe_route_through_gateway_with_ecmp() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mg, _) = ca.host("gw", &["10.0.0.3/24"], &["192.168.100.0/24"], &[]);
    let (mg2, _) = ca.host("gw2", &["10.0.0.4/24"], &["192.168.100.0/24"], &[]);
    let addr_a = sim.alloc_addr();
    let addr_g = sim.alloc_addr();
    let addr_g2 = sim.alloc_addr();
    let routes = "[[tun.unsafe_routes]]\nroute = \"192.168.100.0/24\"\nvia = [{ gateway = \"10.0.0.3\", weight = 1 }, { gateway = \"10.0.0.4\", weight = 1 }]\n[[tun.unsafe_routes]]\nroute = \"192.168.200.0/24\"\nvia = \"10.0.0.3\"\ninstall = false\n";
    let ya = node_cfg(
        &[(ip("10.0.0.3"), addr_g), (ip("10.0.0.4"), addr_g2)],
        &[],
        routes,
    );
    let fw_gw = "[firewall]\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = \"any\", proto = \"any\", host = \"any\", local_cidr = \"192.168.100.0/24\" }]\n";
    let fw_gw2 = "[firewall]\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = \"any\", proto = \"any\", host = \"any\", local_cidr = \"any\" }]\n";
    let yg = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], fw_gw);
    let yg2 = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], fw_gw2);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let g = sim.add_node_at("gw", &yg, mg, addr_g);
    let g2 = sim.add_node_at("gw2", &yg2, mg2, addr_g2);

    let ts = sim.node(a).tun_settings();
    assert_eq!(ts.unsafe_routes.len(), 2);
    assert!(!ts.unsafe_routes[1].install);

    let mut hits = [0, 0];
    for port in 1000..1040u16 {
        let p = udp_packet(ip("10.0.0.1"), ip("192.168.100.5"), port, 53, b"dns");
        sim.send_tun(a, &p);
        sim.advance(ms(200), ms(100));
        if sim.nodes[g].take_tun().contains(&p) {
            hits[0] += 1;
        }
        if sim.nodes[g2].take_tun().contains(&p) {
            hits[1] += 1;
        }
    }
    assert_eq!(hits[0] + hits[1], 40, "every packet reached a gateway");
    assert!(hits[0] > 5 && hits[1] > 5, "ECMP split {hits:?}");
    assert!(sim.tunnel(a, g) && sim.tunnel(a, g2));

    let p = udp_packet(ip("10.0.0.1"), ip("172.16.0.1"), 1, 2, b"nowhere");
    sim.send_tun(a, &p);
    assert!(sim.nodes[g].take_tun().is_empty());

    let r = udp_packet(ip("192.168.100.5"), ip("10.0.0.1"), 53, 1000, b"answer");
    sim.send_tun(g, &r);
    assert_eq!(sim.nodes[a].take_tun(), vec![r]);
}

#[test]
fn exit_node_and_the_overlay_range() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (mx, _) = ca.host("exit", &["10.0.0.3/24"], &["0.0.0.0/0"], &[]);
    let (addr_a, addr_b, addr_x) = (sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr());
    let routes = "[[tun.unsafe_routes]]\nroute = \"0.0.0.0/0\"\nvia = \"10.0.0.3\"\n";
    let ya = node_cfg(
        &[(ip("10.0.0.2"), addr_b), (ip("10.0.0.3"), addr_x)],
        &[],
        routes,
    );
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let fw_exit = "[firewall]\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = \"any\", proto = \"any\", host = \"any\", local_cidr = \"any\" }]\n";
    let yx = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], fw_exit);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    let x = sim.add_node_at("exit", &yx, mx, addr_x);

    let p = udp_packet(ip("10.0.0.1"), ip("1.1.1.1"), 1000, 53, b"query");
    sim.send_tun(a, &p);
    sim.advance(ms(200), ms(100));
    assert_eq!(sim.nodes[x].take_tun(), vec![p]);
    let r = udp_packet(ip("1.1.1.1"), ip("10.0.0.1"), 53, 1000, b"answer");
    sim.send_tun(x, &r);
    assert_eq!(sim.nodes[a].take_tun(), vec![r]);
    let own = udp_packet(ip("10.0.0.3"), ip("10.0.0.1"), 7, 1000, b"own");
    sim.send_tun(x, &own);
    assert_eq!(sim.nodes[a].take_tun(), vec![own]);

    assert!(sim.ping_pong(a, b, 1, 2));
    sim.nodes[a].take_tun();
    assert!(sim.nodes[x].take_tun().is_empty());
    let nobody = udp_packet(ip("10.0.0.1"), ip("10.1.0.9"), 1000, 7, b"nobody");
    sim.send_tun(a, &nobody);
    sim.advance(ms(200), ms(100));
    assert!(sim.nodes[x].take_tun().is_empty());

    // Inject raw tunnel packets bypassing sender-side checks to test receiver validation.
    let inject = |sim: &mut Sim, from: usize, to: IpAddr, packet: &[u8]| {
        sim.with_node(from, |n, now, out| {
            let hi = n.hostmap.by_vpn_addr(to).expect("tunnel");
            let snap = hi.path.load();
            assert!(n.send_to(now, &hi, &snap, None, send::Msg::ip(packet), &mut [], out));
        });
    };
    let drops = |sim: &Sim, i: usize| sim.node(i).stats.fw_drops_in.load(Ordering::Relaxed);
    let spoof = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 7, 1000, b"spoof");
    let before = drops(&sim, a);
    inject(&mut sim, x, ip("10.0.0.1"), &spoof);
    assert!(sim.nodes[a].take_tun().is_empty());
    assert_eq!(drops(&sim, a), before + 1);
    let spoof = udp_packet(ip("10.1.0.9"), ip("10.0.0.1"), 7, 1000, b"spoof");
    inject(&mut sim, x, ip("10.0.0.1"), &spoof);
    assert!(sim.nodes[a].take_tun().is_empty());
    let r = udp_packet(ip("8.8.8.8"), ip("10.0.0.1"), 53, 1000, b"answer");
    inject(&mut sim, x, ip("10.0.0.1"), &r);
    assert_eq!(sim.nodes[a].take_tun(), vec![r]);

    let before = drops(&sim, x);
    for dst in ["10.0.0.2", "10.1.0.9"] {
        let relay = udp_packet(ip("10.0.0.1"), ip(dst), 1000, 7, b"relay");
        inject(&mut sim, a, ip("10.0.0.3"), &relay);
        assert!(sim.nodes[x].take_tun().is_empty(), "{dst}");
    }
    assert_eq!(drops(&sim, x), before + 2);
    let fine = udp_packet(ip("10.0.0.1"), ip("9.9.9.9"), 1000, 7, b"fine");
    inject(&mut sim, a, ip("10.0.0.3"), &fine);
    assert_eq!(sim.nodes[x].take_tun(), vec![fine]);

    // Routing ::/0 through an IPv4-only exit returns ICMPv6 unreachable immediately.
    let mut v6 = vec![0u8; 48];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&8u16.to_be_bytes());
    v6[6] = 17;
    v6[7] = 64;
    v6[8..24].copy_from_slice(&"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    v6[24..40].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    v6[40..42].copy_from_slice(&1000u16.to_be_bytes());
    v6[42..44].copy_from_slice(&443u16.to_be_bytes());
    v6[44..46].copy_from_slice(&8u16.to_be_bytes());
    let cfg6 = merged(
        &ya,
        "[[tun.unsafe_routes]]\nroute = \"::/0\"\nvia = \"10.0.0.3\"\n",
    );
    let ma2 = sim.nodes[a].material.clone();
    sim.rebuild(a, &cfg6, ma2).unwrap();
    let p = udp_packet(ip("10.0.0.1"), ip("1.1.1.1"), 1000, 53, b"query");
    sim.send_tun(a, &p);
    sim.advance(ms(500), ms(100));
    assert_eq!(sim.nodes[x].take_tun(), vec![p]);
    sim.nodes[a].take_tun();
    sim.send_tun(a, &v6);
    sim.advance(ms(300), ms(100));
    let got = sim.nodes[a].take_tun();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        (got[0][0] >> 4, got[0][6], got[0][40]),
        (6, 58, 1),
        "ICMPv6 unreachable"
    );
    assert!(sim.nodes[x].take_tun().is_empty());
}

#[test]
fn blocklist_and_expiry_disconnect() {
    let mut sim = Sim::new();
    let mut ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, cert_b) = ca.host_valid("b", &["10.0.0.2/24"], &[], &[], sim.now.unix_secs() + 100);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));

    let fp = cert_b.fingerprint();
    let cfg = merged(&ya, &format!("[pki]\nblocklist = [\"{fp}\"]\n"));
    let ma2 = sim.nodes[a].material.clone();
    sim.rebuild(a, &cfg, ma2.clone()).unwrap();
    assert!(!sim.tunnel(a, b));
    let p = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"x");
    sim.send_tun(b, &p);
    sim.advance(ms(500), ms(100));
    assert!(!sim.tunnel(a, b));
    sim.advance(Duration::from_secs(30), ms(500));
    assert!(!sim.tunnel(a, b));
    assert!(sim.nodes[a].take_tun().is_empty());

    sim.rebuild(a, &ya, ma2.clone()).unwrap();
    sim.advance(Duration::from_secs(10), Duration::from_secs(1));
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(120), Duration::from_secs(1));
    assert!(
        !sim.tunnel(a, b),
        "expired peer disconnected (disconnect_invalid default true)"
    );

    // A new certificate must outrank the expired one, which the book keeps
    // as a blocker for its address.
    ca.not_before = sim.now.unix_secs() - 10;
    let (mb2, _) = ca.host_valid("b", &["10.0.0.2/24"], &[], &[], sim.now.unix_secs() + 100);
    sim.nodes[b].material = mb2;
    sim.nodes[b].cfg = yb.clone();
    sim.restart(b);
    let cfg = merged(&ya, "[pki]\ndisconnect_invalid = false\n");
    sim.rebuild(a, &cfg, ma2).unwrap();
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"y"));
    sim.advance(Duration::from_secs(7), ms(100));
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(120), Duration::from_secs(1));
    assert!(sim.tunnel(a, b));
}

#[test]
fn rebuild_with_renewed_cert_rehandshakes_at_once() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma.clone(), addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));
    let hs = sim
        .node(b)
        .stats
        .handshakes_completed
        .load(Ordering::Relaxed);
    let stale = sim
        .node(b)
        .hostmap
        .by_vpn_addr(ip("10.0.0.1"))
        .unwrap()
        .local_index;

    let new_not_after = sim.now.unix_secs() + 90 * 86400;
    let renewed = ca.reissue(&ma, new_not_after);
    sim.rebuild(a, &ya, renewed).unwrap();
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a));
    assert!(sim.ping_pong(b, a, 3, 4));
    assert!(sim.ping_pong(a, b, 5, 6));
    sim.advance(Duration::from_secs(12), Duration::from_secs(1));
    assert_eq!(
        sim.node(b)
            .stats
            .handshakes_completed
            .load(Ordering::Relaxed),
        hs + 1
    );
    assert_eq!(
        sim.node(b)
            .cert_by_vpn_addr(ip("10.0.0.1"))
            .unwrap()
            .not_after(),
        new_not_after
    );
    // The stale session stays as `previous` until it expires.
    assert!(sim.node(b).hostmap.by_index(stale).is_some());
    for i in 0..10 {
        sim.advance(Duration::from_secs(20), Duration::from_secs(1));
        assert!(sim.ping_pong(a, b, 7, 8 + i));
    }
    assert!(
        sim.node(b).hostmap.by_index(stale).is_none(),
        "no stale session"
    );
}

#[test]
fn hosts_report_again_to_a_rebuilt_lighthouse() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let yh = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &yh, ma);
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(l, a));
    let va = sim.nodes[a].vpn;
    let old = Arc::clone(sim.node(l));

    let (cfg, m) = (sim.nodes[l].cfg.clone(), sim.nodes[l].material.clone());
    sim.rebuild(l, &cfg, m).unwrap();
    assert!(old.is_retired());
    assert!(old.poll_timeout().is_none());
    assert!(sim.tunnel(a, l) && sim.tunnel(l, a));
    let rl = sim.node(l).query_lighthouse(va).expect("a reported");
    assert!(!rl.copy_addrs().is_empty());
}

#[test]
fn failed_rebuild_keeps_the_old_node() {
    let Pair { mut sim, a, b } = pair();
    assert!(sim.ping_pong(a, b, 1, 2));
    let idx = sim.node(a).tunnel(sim.nodes[b].vpn).unwrap().local_index;
    let old = Arc::clone(sim.node(a));
    let bad = merged(
        &sim.nodes[a].cfg,
        "[[firewall.inbound]]\nproto = \"tcp\"\nport = 22\n",
    );
    let m = sim.nodes[a].material.clone();
    assert!(sim.rebuild(a, &bad, m).is_err());
    assert!(Arc::ptr_eq(&old, sim.node(a)));
    assert!(sim.tunnel(b, a), "b was not told anything");
    assert!(sim.ping_pong(a, b, 3, 4));
    assert_eq!(
        sim.node(a).tunnel(sim.nodes[b].vpn).unwrap().local_index,
        idx
    );
}

#[test]
fn handshake_through_the_lighthouse() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let ya = node_cfg(&[(lh, addr_l)], &[lh], "");
    let yb = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &ya, ma);
    let b = sim.add_node("b", &yb, mb);
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
    assert!(sim.node(l).tunnels().len() == 2);
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"via lh");
    sim.send_tun(a, &p);
    sim.advance(Duration::from_secs(2), ms(100));
    assert!(sim.tunnel(a, b), "a reached b through the lighthouse");
    assert!(sim.nodes[b].take_tun().contains(&p));
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.node(l).stats.get(&sim.node(l).stats.relay_forwarded) > 0);
    assert!(
        sim.node(a)
            .tunnel(ip("10.0.0.2"))
            .unwrap()
            .current_remote
            .is_some()
    );
}

#[test]
fn lighthouse_starts_no_handshake_without_an_address() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let ya = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &ya, ma);
    sim.tick();
    assert!(sim.tunnel(a, l));
    let p = udp_packet(lh, ip("10.0.0.7"), 1, 2, b"nowhere");
    sim.send_tun(l, &p);
    sim.advance(Duration::from_secs(1), ms(100));
    assert!(sim.node(l).pending_handshake(ip("10.0.0.7")).is_none());
}

const NAT_TIMEOUT: Duration = Duration::from_secs(30);

fn behind_nats() -> (Sim, usize, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let y = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &y, ma);
    let b = sim.add_node("b", &y, mb);
    sim.add_nat(a, NAT_TIMEOUT);
    sim.add_nat(b, NAT_TIMEOUT);
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
    (sim, l, a, b)
}

fn reaches(sim: &mut Sim, a: usize, b: usize, p: &[u8], limit: Duration) -> bool {
    sim.nodes[b].tun_rx.clear();
    let mut waited = Duration::ZERO;
    while waited < limit {
        if waited.subsec_millis() == 0 {
            sim.send_tun(a, p);
        }
        if sim.nodes[b].tun_rx.iter().any(|x| x == p) {
            return true;
        }
        sim.advance(ms(100), ms(100));
        waited += ms(100);
    }
    false
}

fn count_between(sim: &mut Sim, a: usize, b: usize) -> std::rc::Rc<std::cell::Cell<usize>> {
    let (pa, pb) = (sim.public_addr(a), sim.public_addr(b));
    let n = std::rc::Rc::new(std::cell::Cell::new(0));
    let c = n.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        if (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa) {
            c.set(c.get() + 1);
        }
        false
    }));
    n
}

#[test]
fn idle_past_reject_after_behind_nats() {
    let (mut sim, l, a, b) = behind_nats();
    let (va, vb) = (sim.nodes[a].vpn, sim.nodes[b].vpn);
    let before = sim.nat_dropped;
    let (pa, pb) = (sim.public_addr(a), sim.public_addr(b));
    sim.queue.push_back(sim::Datagram {
        src: pa,
        dst: pb,
        data: vec![0; 64],
    });
    sim.run();
    assert_eq!(sim.nat_dropped, before + 1);

    let p = udp_packet(va, vb, 1, 2, b"first");
    assert!(reaches(&mut sim, a, b, &p, Duration::from_secs(15)));
    assert!(sim.ping_pong(a, b, 3, 4));

    sim.advance(Duration::from_secs(20), Duration::from_secs(1));
    let between = count_between(&mut sim, a, b);
    sim.advance(
        REJECT_AFTER_TIME + Duration::from_secs(10),
        Duration::from_secs(1),
    );
    assert_eq!(between.get(), 0, "nothing kept the idle tunnel alive");
    sim.drop_fn = None;
    assert!(!sim.tunnel(a, b) && !sim.tunnel(b, a));
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));

    let p = udp_packet(va, vb, 1, 2, b"again");
    assert!(reaches(&mut sim, a, b, &p, Duration::from_secs(15)));
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.ping_pong(b, a, 4, 3));
}

#[test]
fn idle_past_nat_timeout_behind_nats() {
    let (mut sim, _l, a, b) = behind_nats();
    let (va, vb) = (sim.nodes[a].vpn, sim.nodes[b].vpn);
    let p = udp_packet(va, vb, 1, 2, b"first");
    assert!(reaches(&mut sim, a, b, &p, Duration::from_secs(15)));
    assert!(sim.ping_pong(a, b, 3, 4));

    sim.advance(NAT_TIMEOUT * 3, Duration::from_secs(1));
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a));
    let p = udp_packet(va, vb, 1, 2, b"again");
    assert!(reaches(&mut sim, a, b, &p, Duration::from_secs(30)));
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.ping_pong(b, a, 4, 3));
}

#[test]
fn unauthenticated_input_gets_no_answer() {
    let Pair { mut sim, a, b } = pair();
    let m1s = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let data = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let (m, d) = (m1s.clone(), data.clone());
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |dg| {
        if crate::wiretap::is_message_1(&dg.data) {
            m.borrow_mut().push(dg.data.clone());
        } else if crate::wiretap::kind(&dg.data).is_none() && dg.dst == b_addr {
            d.borrow_mut().push(dg.data.clone());
        }
        false
    }));
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.drop_fn = None;
    let m1 = m1s.borrow()[0].clone();
    let session_pkt = data.borrow().last().unwrap().clone();
    let hosts = sim.node(b).tunnels_by_index().len();
    let from: SocketAddr = "198.51.100.7:31000".parse().unwrap();

    let mut probes: Vec<Vec<u8>> = Vec::new();
    for len in (0..1300).step_by(7) {
        let mut v = vec![0u8; len];
        crate::random::bytes(&mut v);
        probes.push(v);
    }
    let mut v = session_pkt.clone();
    *v.last_mut().unwrap() ^= 1; // the tag
    probes.push(v);
    let mut v = session_pkt.clone();
    v[5] ^= 1; // the masked counter
    probes.push(v);
    probes.push(session_pkt.clone()); // a replay
    probes.push(session_pkt[..28].to_vec());
    for pos in [0, 31, 40, 100, m1.len() - 1] {
        let mut v = m1.clone();
        v[pos] ^= 0x80;
        probes.push(v);
    }
    probes.push(m1[..m1.len() - 1].to_vec());
    let mut v = m1.clone();
    v.push(0);
    probes.push(v);
    let other = crate::crypto::Psk::new([0x77; 32]);
    let cred = crate::handshake::Credential {
        psks: crate::crypto::PskSet::configured(vec![other.clone()]).unwrap(),
        ..(*sim.node(a).pki.credential).clone()
    };
    let (_, wrong, wrong_tail) = crate::handshake::Initiator::new(
        &cred,
        &other,
        sim.node(b).pki.credential.keys.public(),
        9,
        (sim.now.unix_nanos, RolePreference::Either, 0),
        &[],
        crate::handshake::Pad::Random,
    )
    .unwrap();
    probes.push(wrong);
    probes.push(wrong_tail);

    let now = sim.now;
    for p in &probes {
        for src in [from, "10.0.0.5:31000".parse().unwrap()] {
            let n = &mut sim.nodes[b];
            n.worker.handle_udp(now, src, &mut p.clone(), &mut n.out);
            assert!(n.out.udp.is_empty(), "answered a {}-byte probe", p.len());
            assert!(n.out.tun.is_empty());
        }
    }
    assert_eq!(sim.node(b).tunnels_by_index().len(), hosts);
    assert!(sim.node(b).pending_handshakes().is_empty());
    let st = &sim.node(b).stats;
    assert!(st.rx_junk.load(Ordering::Relaxed) > 50);
    assert!(st.handshakes_psk_rejected.load(Ordering::Relaxed) >= 8);
    assert!(st.rx_auth_failed.load(Ordering::Relaxed) >= 3);
    assert!(st.rx_invalid.load(Ordering::Relaxed) >= probes.len() as u64 - 1);
    assert_eq!(
        sim.node(b).tunnel(ip("10.0.0.1")).unwrap().current_remote,
        Some(sim.nodes[a].addr)
    );
    assert!(sim.ping_pong(a, b, 3, 4));
}

#[test]
fn drop_local_broadcast_and_multicast() {
    let extra = "[tun]\ndrop_local_broadcast = true\ndrop_multicast = true\n";
    let Pair { mut sim, a, .. } = pair_with(extra, "");
    let bcast = udp_packet(ip("10.0.0.1"), ip("10.0.0.255"), 1, 2, b"x");
    let mcast = udp_packet(ip("10.0.0.1"), ip("224.0.0.1"), 1, 2, b"x");
    let to_self = udp_packet(ip("10.0.0.1"), ip("10.0.0.1"), 1, 2, b"x");
    for p in [&bcast, &mcast, &to_self] {
        sim.send_tun(a, p);
    }
    assert!(
        sim.node(a).pending_handshakes().is_empty(),
        "no handshakes started"
    );
    assert!(sim.queue.is_empty());
}

/// [`pair_with`] under a CA with `derivedV6` `fc00:a::/96`: a is
/// `fc00:a::a00:1`, b `fc00:a::a00:2`.
fn derived_pair_with(extra_a: &str, extra_b: &str) -> Pair {
    let mut sim = Sim::new();
    let ca = Ca::with_derived(sim.now, Some("fc00:a::/96"));
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &["g-a"]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &["g-b"]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], extra_a);
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], extra_b);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    Pair { sim, a, b }
}

#[test]
fn drop_local_broadcast_covers_the_alias() {
    let bcast6 = super::sim::udp6_packet(ip("fc00:a::a00:1"), ip("fc00:a::a00:ff"), 1, 2, b"x");
    // Witness: without the setting, it is just another overlay address.
    let Pair { mut sim, a, .. } = derived_pair_with("", "");
    sim.send_tun(a, &bcast6);
    assert!(
        !sim.node(a).pending_handshakes().is_empty(),
        "the alias broadcast is routed when not dropped"
    );
    let extra = "[tun]\ndrop_local_broadcast = true\n";
    let Pair { mut sim, a, .. } = derived_pair_with(extra, "");
    sim.send_tun(a, &bcast6);
    assert!(
        sim.node(a).pending_handshakes().is_empty(),
        "the alias of our broadcast address is dropped"
    );
    assert!(sim.queue.is_empty());
}

/// A config naming a peer by its derived alias reaches the peer by its
/// certificate's IPv4 address.
#[test]
fn static_host_map_alias_is_canonical() {
    let mut sim = Sim::new();
    let ca = Ca::with_derived(sim.now, Some("fc00:a::/96"));
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("fc00:a::a00:2"), addr_b)], &[], "");
    let yb = node_cfg(&[], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(
        sim.node(a)
            .control
            .lock()
            .lighthouse
            .is_static_host(ip("10.0.0.2"))
    );
    assert!(sim.ping_pong(a, b, 1, 2));
}

/// Underlay datagrams from an overlay address are dropped before any
/// lookup, including from the derived alias of one.
#[test]
fn underlay_from_an_alias_is_dropped() {
    let Pair { mut sim, b, .. } = derived_pair_with("", "");
    let invalid = |sim: &Sim| sim.node(b).stats.rx_invalid.load(Ordering::Relaxed);
    let send = |sim: &mut Sim, src: &str| {
        let before = invalid(sim);
        let now = sim.now;
        let n = &mut sim.nodes[b];
        n.worker
            .handle_udp(now, src.parse().unwrap(), &mut [0x55u8; 100], &mut n.out);
        invalid(sim) - before
    };
    // Witness: an ordinary underlay address is not an overlay one.
    assert_eq!(send(&mut sim, "[2001:db8::5]:31000"), 0);
    assert_eq!(send(&mut sim, "10.0.0.5:31000"), 1);
    assert_eq!(send(&mut sim, "[fc00:a::a00:5]:31000"), 1);
    assert_eq!(send(&mut sim, "[::ffff:10.0.0.5]:31000"), 1);
}

mod session_helpers {
    use super::*;
    use crate::cert::CachedCertificate;
    use crate::firewall::PeerNetworks;
    use crate::lighthouse::RemoteList;
    use crate::node::session::SessionInit;
    use std::sync::Arc;

    pub fn add_fake_tunnel(
        sim: &mut Sim,
        i: usize,
        vpn: IpAddr,
        local_index: u32,
        remote_index: u32,
    ) -> Arc<Session> {
        let node = sim.node(i).clone();
        let pki = node.pki();
        let my_cert = pki.certificate().clone();
        let peer = Arc::new(CachedCertificate {
            certificate: my_cert.clone(),
            inverted_groups: Default::default(),
            fingerprint: "peer".into(),
            signer_fingerprint: String::new(),
        });
        let cs = ConnectionState::with_keys(
            &[1; 32],
            &[2; 32],
            my_cert,
            peer,
            PeerNetworks::new(
                pki.vpn_networks(),
                pki.overlay(),
                &[format!("{vpn}/24").parse().unwrap()],
                &[],
            ),
            true,
        );
        let mut cs = cs;
        cs.psk_id = Some(node.pki.credential.psks.primary().id());
        let hi = Arc::new(Session::new(SessionInit {
            vpn_addrs: vec![vpn],
            local_index,
            remote_index,
            cs,
            remotes: Arc::new(RemoteList::new(&[vpn])),
            reply: None,
            expires: false,
            peer: node.with_control(|ctl| ctl.tunnels.entry(vpn)),
            remote: Remote::Direct("203.0.113.9:31000".parse().unwrap()),
            cands: Default::default(),
            peer_epoch: 0,
            roles: (RolePreference::Either, RolePreference::Either),
            level: crate::config::Level::Direct,
            epoch: 0,
            now: sim.now.mono,
        }));
        let now = sim.now;
        let mut sink = crate::node::sim::Sink::default();
        node.with_control(|ctl| {
            let ev = crate::node::tunnel::Event::Install(hi.local_index);
            node.tunnel_event_on(ctl, now, vpn, ev, &hi, &mut sink)
        });
        hi
    }

    pub fn tunnel_tick(
        node: &crate::node::Node,
        now: Now,
        vpn: IpAddr,
        sink: &mut crate::node::sim::Sink,
    ) {
        node.with_control(|ctl| {
            node.tunnel_event(ctl, now, vpn, crate::node::tunnel::Event::Tick, sink)
        });
    }
}

pub(super) use session_helpers::{add_fake_tunnel, tunnel_tick};

pub(super) fn single_node(extra: &str) -> Sim {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (m, _) = ca.host("a", &["172.1.1.1/24"], &[], &[]);
    let y = node_cfg(&[], &[], extra);
    sim.add_node("a", &y, m);
    sim
}

#[test]
fn connection_manager_timers() {
    let mut sim = single_node("");
    let vpn = ip("172.1.1.2");
    let hi = add_fake_tunnel(&mut sim, 0, vpn, 1099, 9901);
    let node = sim.node(0).clone();
    let mut sink = super::sim::Sink::default();
    let t0 = sim.now;
    hi.note_rx(t0.mono);

    let t0 = t0.advance(Duration::from_secs(1));
    hi.timers.on_receive(t0.mono, true, true);
    let t7 = t0.advance(Duration::from_secs(7));
    tunnel_tick(&node, t7, vpn, &mut sink);
    assert!(sink.udp.is_empty());
    let t13 = t0.advance(Duration::from_secs(13));
    tunnel_tick(&node, t13, vpn, &mut sink);
    assert_eq!(sink.udp.len(), 1, "keepalive");
    assert!(hi.timers.keepalive_since().is_none(), "answered");
    sink.udp.clear();
    hi.timers.on_receive(t13.mono, false, true);
    let t30 = t0.advance(Duration::from_secs(30));
    tunnel_tick(&node, t30, vpn, &mut sink);
    assert!(sink.udp.is_empty());

    // The dead-peer timer (`DEAD_PEER_TIMEOUT`, 20 s) runs from the first
    // unanswered send: not yet past 19 s, and an answer disarms it.
    hi.timers.on_send(t30.mono, true);
    let t49 = t30.advance(Duration::from_secs(19));
    tunnel_tick(&node, t49, vpn, &mut sink);
    assert!(node.pending_handshake(vpn).is_none());
    hi.timers.on_receive(t49.mono, false, true);
    let t51 = t30.advance(Duration::from_secs(21));
    tunnel_tick(&node, t51, vpn, &mut sink);
    assert!(node.pending_handshake(vpn).is_none(), "disarmed");
    // Later sends do not push it back.
    hi.timers.on_send(t51.mono, true);
    hi.timers.on_send(t51.mono + Duration::from_secs(5), true);
    let t70 = t51.advance(Duration::from_secs(19));
    tunnel_tick(&node, t70, vpn, &mut sink);
    assert!(node.pending_handshake(vpn).is_none(), "not yet");
    let t72 = t51.advance(Duration::from_secs(21));
    tunnel_tick(&node, t72, vpn, &mut sink);
    assert!(
        node.pending_handshake(vpn).is_some(),
        "dead peer: handshake"
    );
    assert!(hi.timers.dead_since().is_none(), "one shot");
}

/// A displaced `previous` session stays, silent or not, until it expires
/// or the next session switch evicts it.
#[test]
fn connection_manager_old_sessions() {
    let mut sim = single_node("");
    let vpn = ip("172.1.1.2");
    let old = add_fake_tunnel(&mut sim, 0, vpn, 1099, 9901);
    let new = add_fake_tunnel(&mut sim, 0, vpn, 2099, 9902);
    let node = sim.node(0).clone();
    let mut sink = super::sim::Sink::default();
    let t0 = sim.now;
    assert!(Arc::ptr_eq(&node.hostmap.by_vpn_addr(vpn).unwrap(), &new));

    let t30 = t0.advance(Duration::from_secs(30));
    tunnel_tick(&node, t30, vpn, &mut sink);
    assert!(node.hostmap.by_index(1099).is_some());

    new.note_rx(t30.mono);
    old.note_rx(t30.mono);
    for secs in [5, 11, 60] {
        let t = t30.advance(Duration::from_secs(secs));
        tunnel_tick(&node, t, vpn, &mut sink);
        assert!(node.hostmap.by_index(1099).is_some(), "silent {secs} s");
    }
    assert!(node.hostmap.by_index(2099).is_some());
}

#[test]
fn connection_manager_counter_limits() {
    let mut sim = single_node("");
    let vpn = ip("172.1.1.2");
    let hi = add_fake_tunnel(&mut sim, 0, vpn, 1099, 9901);
    let node = sim.node(0).clone();
    let mut sink = super::sim::Sink::default();
    let t0 = sim.now;
    hi.note_rx(t0.mono);

    // No soft counter threshold: traffic alone starts no rehandshake.
    hi.cs.set_message_counter(REJECT_AFTER - 1);
    hi.timers.on_send(t0.mono, false);
    let t5 = t0.advance(Duration::from_secs(6));
    tunnel_tick(&node, t5, vpn, &mut sink);
    assert!(node.pending_handshake(vpn).is_none());
    assert!(node.hostmap.by_index(1099).is_some());

    // The hard stop drops the session.
    hi.cs.set_message_counter(REJECT_AFTER);
    let t11 = t5;
    let t17 = t11.advance(Duration::from_secs(6));
    tunnel_tick(&node, t17, vpn, &mut sink);
    assert!(node.hostmap.by_index(1099).is_none());
}

#[test]
fn connection_manager_disconnect_invalid() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["172.1.1.1/24"], &[], &[]);
    let (_, peer) = ca.host_valid(
        "host",
        &["172.1.1.2/24"],
        &[],
        &[],
        sim.now.unix_secs() + 60,
    );
    let y = node_cfg(&[], &[], "");
    let i = sim.add_node("a", &y, ma);
    let node = sim.node(i).clone();
    let cached = std::sync::Arc::new(
        node.pki()
            .ca_pool()
            .verify_certificate(sim.now.unix_secs(), peer)
            .unwrap(),
    );
    let hi = add_fake_tunnel(&mut sim, i, ip("172.1.1.2"), 1, 2);
    let cs = ConnectionState::with_keys(
        &[1; 32],
        &[2; 32],
        node.pki().certificate().clone(),
        cached,
        crate::firewall::PeerNetworks::new(&[], &crate::overlay::Overlay::EMPTY, &[], &[]),
        true,
    );
    let hi2 = std::sync::Arc::new(Session::new(session::SessionInit {
        vpn_addrs: hi.vpn_addrs.clone(),
        local_index: 3,
        remote_index: 4,
        cs,
        remotes: hi.remotes.clone(),
        reply: None,
        expires: false,
        peer: node.with_control(|ctl| ctl.tunnels.entry(hi.vpn_addrs[0])),
        remote: Remote::None,
        cands: Default::default(),
        peer_epoch: 0,
        roles: (RolePreference::Either, RolePreference::Either),
        level: crate::config::Level::Direct,
        epoch: 0,
        now: sim.now.mono,
    }));
    assert!(
        node.is_invalid_certificate(sim.now.advance(Duration::from_secs(45)), &hi2)
            .is_none()
    );
    assert!(
        node.is_invalid_certificate(sim.now.advance(Duration::from_secs(61)), &hi2)
            .is_some()
    );
}

#[test]
fn handshake_manager_pending_lifecycle() {
    let mut sim = single_node("");
    let vpn = ip("172.1.1.2");
    sim.with_node(0, |n, now, out| {
        n.create_tunnel(now, vpn, out);
        n.create_tunnel(now, vpn, out);
    });
    assert_eq!(sim.node(0).pending_handshakes().len(), 1);
    assert!(sim.node(0).tunnels().is_empty());
    for i in 1..=HANDSHAKE_RETRIES {
        sim.now = sim.now.advance(HANDSHAKE_TRY_INTERVAL * u32::from(i));
        sim.tick();
    }
    assert_eq!(sim.node(0).pending_handshakes().len(), 1);
    sim.now = sim.now.advance(Duration::from_secs(60));
    sim.tick();
    assert!(sim.node(0).pending_handshakes().is_empty());
}

#[test]
fn refuses_handshake_with_self_address() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("evil", &["10.0.0.1/24"], &[], &[]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.5"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.5"), 1, 2, b"x");
    sim.send_tun(b, &p);
    sim.advance(ms(300), ms(100));
    assert!(sim.node(a).tunnels().is_empty());
    assert!(sim.node(b).tunnels().is_empty());
}

#[test]
fn connection_state_seeds_counters() {
    let Pair { mut sim, a, b } = pair();
    sim.with_node(a, |n, now, out| n.create_tunnel(now, ip("10.0.0.2"), out));
    let ha = sim.node(a).hostmap.by_vpn_addr(ip("10.0.0.2")).unwrap();
    let hb = sim.node(b).hostmap.by_vpn_addr(ip("10.0.0.1")).unwrap();
    assert!(ha.cs.initiator);
    assert!(!hb.cs.initiator);
    // Counters 1 and 2 are used by the handshake; 3 is the confirmation exchange.
    assert_eq!(ha.cs.message_counter(), 3);
    assert_eq!(hb.cs.message_counter(), 3);
    for cs in [&ha.cs, &hb.cs] {
        assert!(!cs.window_check(1));
        assert!(!cs.window_check(2));
        assert!(!cs.window_check(3));
        assert!(cs.window_check(4));
    }
    assert!(ha.rx_seen() && hb.rx_seen(), "both ends confirmed");
    assert_eq!(ha.remote_index, hb.local_index);
    assert_eq!(hb.remote_index, ha.local_index);
}

#[test]
fn settings_for_driver() {
    let Pair { sim, a, .. } = pair();
    let t = sim.node(a).tun_settings();
    assert_eq!(
        t.networks,
        vec!["10.0.0.1/24".parse::<ipnet::IpNet>().unwrap()]
    );
    assert_eq!(t.mtu, 1300);
    assert_eq!(t.routines, 1);
    let l = sim.node(a).listen_settings();
    assert_eq!(l.port, 4242);
}

#[test]
fn timer_waker_fires_for_data_path_work() {
    let Pair { mut sim, a, b } = pair();
    let woke = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let w = woke.clone();
    sim.node(a).set_timer_waker(Box::new(move || {
        w.fetch_add(1, Ordering::Relaxed);
    }));
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.tick();
    let armed = sim.node(a).poll_timeout().unwrap();
    assert!(armed > sim.now.mono, "nothing due right now");
    sim.drop_fn = Some(Box::new(|_| true));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
    sim.send_tun(a, &p);
    assert!(woke.load(Ordering::Relaxed) >= 1);
}

pub(super) struct Bounce {
    pub datagram: Vec<u8>,
    pub dst: Option<SocketAddr>,
    pub tun_bytes: usize,
}

impl Bounce {
    pub fn new() -> Bounce {
        Bounce {
            datagram: Vec::with_capacity(2048),
            dst: None,
            tun_bytes: 0,
        }
    }
}

impl Transmit for Bounce {
    fn send_udp(&mut self, dst: SocketAddr, data: &[u8]) {
        self.datagram.clear();
        self.datagram.extend_from_slice(data);
        self.dst = Some(dst);
    }
    fn write_tun(&mut self, packet: &[u8]) {
        self.tun_bytes += packet.len();
    }
}

/// Round trips through two in-memory nodes for 1400-byte packets on 1 and 4
/// threads. Run with `cargo test -p clawbula-core --release --lib -- --ignored --nocapture bench_`.
#[test]
#[ignore]
fn bench_round_trip() {
    use crate::time::Instant;
    for threads in [1usize, 4] {
        let extra = format!("routines = {threads}\n");
        let Pair { mut sim, a, b } = pair_with(&extra, &extra);
        assert!(sim.ping_pong(a, b, 1, 2));
        let na = sim.node(a).clone();
        let nb = sim.node(b).clone();
        let addr_a = sim.nodes[a].addr;
        let now = sim.now;
        let iters = 200_000usize;
        let start = Instant::now();
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let na = na.clone();
                let nb = nb.clone();
                let payload = vec![0xabu8; 1400 - 28];
                let pkt = udp_packet(
                    ip("10.0.0.1"),
                    ip("10.0.0.2"),
                    1000 + t as u16,
                    2000,
                    &payload,
                );
                std::thread::spawn(move || {
                    let mut wa = na.new_worker();
                    let mut wb = nb.new_worker();
                    let mut out = Bounce::new();
                    let mut buf = vec![0u8; HEADROOM + pkt.len() + TAILROOM];
                    for _ in 0..iters {
                        buf[HEADROOM..HEADROOM + pkt.len()].copy_from_slice(&pkt);
                        wa.handle_tun(now, &mut buf, HEADROOM, pkt.len(), &mut out);
                        let mut d = std::mem::take(&mut out.datagram);
                        wb.handle_udp(now, addr_a, &mut d, &mut out);
                        out.datagram = d;
                    }
                    (out.tun_bytes, pkt.len())
                })
            })
            .collect();
        let res: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let elapsed = start.elapsed().as_secs_f64();
        let total_bytes: usize = res.iter().map(|r| r.0).sum();
        let pkts = iters * threads;
        // Allow tiny replay-window drops when worker threads race on counters.
        assert!(
            total_bytes * 1000 >= pkts * res[0].1 * 999,
            "packets lost: {} of {pkts}",
            pkts - total_bytes / res[0].1
        );
        println!(
            "{threads} thread(s): {:>10.0} pkt/s round trips, {:.2} GB/s plaintext",
            pkts as f64 / elapsed,
            total_bytes as f64 / elapsed / 1e9
        );
    }
}

#[test]
fn a_newer_certificate_for_an_address_supersedes_the_old_key() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (md, cd) = ca.host_nb("a-copy", &["10.0.0.1/24"], ca.not_before + 5);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let yh = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &yh, ma.clone());
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(l, a));
    let stat = |sim: &Sim, f: fn(&super::Stats) -> &std::sync::atomic::AtomicU64| {
        let s = &sim.node(l).stats;
        s.get(f(s))
    };

    // Rekeys and a same-key renewal keep the address and evict nothing.
    for i in 0..200u16 {
        assert!(sim.ping_pong(a, l, 100 + i, 200), "round {i}");
        sim.advance(Duration::from_secs(1), ms(500));
    }
    let s = &sim.node(a).stats;
    assert!(s.get(&s.rekeys_started) > 0);
    let renewed = ca.reissue(&ma, sim.now.unix_secs() + 90 * 86400);
    let before = sim.node(l).tunnel(sim.nodes[a].vpn).unwrap().local_index;
    let cfg = sim.nodes[a].cfg.clone();
    sim.rebuild(a, &cfg, renewed).unwrap();
    for i in 0..10u16 {
        assert!(sim.ping_pong(a, l, 400 + i, 200), "round {i}");
        sim.advance(Duration::from_secs(1), ms(500));
    }
    assert_ne!(
        sim.node(l).tunnel(sim.nodes[a].vpn).unwrap().local_index,
        before,
        "re-handshaked"
    );
    assert_eq!(stat(&sim, |s| &s.book_evictions), 0);
    assert_eq!(stat(&sim, |s| &s.handshakes_superseded), 0);

    // A newer certificate for the address with another key takes it over:
    // the old key's sessions are evicted, and its handshakes refused.
    let d = sim.add_node("a-copy", &yh, md);
    sim.tick();
    assert!(sim.tunnel(d, l));
    assert_eq!(
        peer_key(&sim, l, ip("10.0.0.1")).as_deref(),
        Some(cd.public_key())
    );
    assert_eq!(stat(&sim, |s| &s.book_evictions), 1);
    sim.advance(Duration::from_secs(60), ms(500));
    assert!(
        stat(&sim, |s| &s.handshakes_superseded) > 0,
        "the old key is refused"
    );
    assert_eq!(
        peer_key(&sim, l, ip("10.0.0.1")).as_deref(),
        Some(cd.public_key())
    );
}

struct LhSetup {
    sim: Sim,
    ca: Ca,
    l: usize,
    a: usize,
    lh: IpAddr,
    addr_a: SocketAddr,
    lh_material: crate::pki::PkiMaterial,
    lh_cert: crate::cert::Certificate,
}

fn lh_setup() -> LhSetup {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, cl) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let addr_a = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    // Mark `a` public so impostors can fetch its certificate before initiating.
    let ya = node_cfg(&[(lh, addr_l)], &[lh], "[listen]\npublic = true\n");
    let l = sim.add_node_at("lh", &yl, ml.clone(), addr_l);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(l, a));
    LhSetup {
        sim,
        ca,
        l,
        a,
        lh,
        addr_a,
        lh_material: ml,
        lh_cert: cl,
    }
}

fn peer_key(sim: &Sim, a: usize, vpn: IpAddr) -> Option<Vec<u8>> {
    sim.node(a)
        .tunnel(vpn)
        .and_then(|h| h.cert)
        .map(|c| c.public_key().to_vec())
}

fn lh_refused(sim: &Sim, i: usize) -> u64 {
    let s = &sim.node(i).stats;
    s.get(&s.handshakes_superseded)
}

/// Another key's certificate for the lighthouse's address, `dnb` seconds
/// after the lighthouse's own `not_before`, sending to `a`.
fn add_impostor(t: &mut LhSetup, dnb: i64) -> (usize, crate::cert::Certificate) {
    let nb = t.ca.not_before.checked_add_signed(dnb).unwrap();
    let (mx, cx) = t.ca.host_nb("lh-impostor", &["10.0.0.100/24"], nb);
    let va = t.sim.nodes[t.a].vpn;
    let yx = node_cfg(&[(va, t.addr_a)], &[], "");
    let x = t.sim.add_node("lh-impostor", &yx, mx);
    t.sim
        .send_tun(x, &udp_packet(t.lh, va, 7000, 7000, b"hello"));
    (x, cx)
}

#[test]
fn lighthouse_address_is_kept_from_another_key() {
    let mut t = lh_setup();
    let (a, l, lh) = (t.a, t.l, t.lh);
    // An older certificate for the lighthouse's address never takes it.
    let (x, _) = add_impostor(&mut t, -10);
    t.sim.advance(Duration::from_secs(5), ms(100));
    let refused = lh_refused(&t.sim, a);
    assert!(refused > 0);
    assert!(!t.sim.tunnel(x, a), "the impostor got no answer");
    assert_eq!(
        peer_key(&t.sim, a, lh).as_deref(),
        Some(t.lh_cert.public_key())
    );
    assert!(t.sim.ping_pong(a, l, 100, 200));
    let s = &t.sim.node(a).stats;
    assert_eq!(s.get(&s.book_evictions), 0);

    let addr_x = t.sim.nodes[x].addr;
    t.sim.drop_fn = Some(Box::new(move |d| d.src == addr_x || d.dst == addr_x));
    for i in 0..200u16 {
        assert!(t.sim.ping_pong(a, l, 300 + i, 200), "round {i}");
        t.sim.advance(Duration::from_secs(1), ms(500));
    }
    let s = &t.sim.node(a).stats;
    assert!(s.get(&s.rekeys_started) > 0);
    assert_eq!(lh_refused(&t.sim, a), refused);

    let renewed =
        t.ca.reissue(&t.lh_material, t.sim.now.unix_secs() + 90 * 86400);
    let (renewed_cert, _) = crate::cert::unmarshal_certificate_from_pem(&renewed.cert_pem).unwrap();
    let cfg = t.sim.nodes[l].cfg.clone();
    t.sim.rebuild(l, &cfg, renewed).unwrap();
    t.sim.advance(Duration::from_secs(1), ms(100));
    for i in 0..160u16 {
        assert!(t.sim.ping_pong(a, l, 600 + i, 200), "round {i}");
        t.sim.advance(Duration::from_secs(1), ms(500));
    }
    let cert = t.sim.node(a).tunnel(lh).and_then(|h| h.cert).unwrap();
    assert_eq!(cert.fingerprint(), renewed_cert.fingerprint());
    assert_eq!(lh_refused(&t.sim, a), refused);
    let s = &t.sim.node(a).stats;
    assert_eq!(
        s.get(&s.book_evictions),
        0,
        "a same-key renewal evicts nothing"
    );
}

#[test]
fn a_newer_lighthouse_certificate_evicts_the_live_session() {
    let mut t = lh_setup();
    let (a, lh) = (t.a, t.lh);
    assert!(t.sim.tunnel(a, t.l));
    let (x, cx) = add_impostor(&mut t, 10);
    t.sim.advance(Duration::from_secs(5), ms(100));
    assert!(t.sim.tunnel(x, a));
    assert_eq!(peer_key(&t.sim, a, lh).as_deref(), Some(cx.public_key()));
    let s = &t.sim.node(a).stats;
    assert_eq!(s.get(&s.book_evictions), 1);
    assert_eq!(lh_refused(&t.sim, a), 0);
}

#[test]
fn rekeyed_lighthouse_takes_over_after_dead_peer() {
    let mut t = lh_setup();
    let (a, l, lh) = (t.a, t.l, t.lh);
    let (ml2, cl2) = t.ca.host_nb("lh", &["10.0.0.100/24"], t.ca.not_before + 10);
    assert_ne!(cl2.public_key(), t.lh_cert.public_key());
    t.sim.nodes[l].material = ml2;
    t.sim.restart(l);
    t.sim.advance(Duration::from_secs(45), ms(100));
    assert_eq!(peer_key(&t.sim, a, lh).as_deref(), Some(cl2.public_key()));
    assert!(t.sim.ping_pong(a, l, 100, 200));
}

#[test]
fn lighthouse_key_from_a_certificate_request() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, cl) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (addr_l, addr_a) = (sim.alloc_addr(), sim.alloc_addr());
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let ya = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let sent: std::rc::Rc<std::cell::RefCell<Vec<Datagram>>> = Default::default();
    let s = sent.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        s.borrow_mut().push(d.clone());
        false
    }));
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(l, a));
    let st = &sim.node(l).stats;
    assert!(st.get(&st.cert_requests_answered) >= 1);
    let sent = sent.borrow();
    let (req, reply) = (&sent[0], &sent[1]);
    assert_eq!((req.src, req.dst), (addr_a, addr_l));
    assert_eq!((reply.src, reply.dst), (addr_l, addr_a));
    assert!(reply.data.len() <= req.data.len());
    assert!(
        !reply.data.windows(32).any(|w| w == cl.public_key()),
        "the certificate is encrypted"
    );
    let key: [u8; 32] = cl.public_key().try_into().unwrap();
    let now = sim.now.unix_secs();
    assert_eq!(sim.node(a).book_key(lh, now), Some(key));
}

#[test]
fn certificate_requests_answered_by_public_nodes_and_lighthouses() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let psk = crate::crypto::Psk::from_base64(super::sim::SIM_PSK).unwrap();
    let lh = "[lighthouse]\nam_lighthouse = true\n";
    let cases = [
        ("private", "[listen]\npublic = false\n", false),
        ("public", "[listen]\npublic = true\n", true),
        (
            "lh",
            "[listen]\npublic = false\n[lighthouse]\nam_lighthouse = true\n",
            true,
        ),
        ("lh-default", lh, true),
    ];
    for (i, (name, extra, answers)) in cases.into_iter().enumerate() {
        let (m, c) = ca.host(name, &[&format!("10.0.0.{}/24", i + 1)], &[], &[]);
        let lh = (ip("10.0.0.100"), sim.alloc_addr());
        let n = sim.add_node(name, &node_cfg(&[lh], &[lh.0], extra), m);
        use crate::handshake::cert_request::{PERIOD, request};
        let src: SocketAddr = "203.0.113.9:1234".parse().unwrap();
        let now = sim.now;
        let own = ip(&format!("10.0.0.{}", i + 1));
        let node = &mut sim.nodes[n];
        let stale = now.unix_secs() - 2 * PERIOD.as_secs();
        for (asked, made) in [(ip("10.0.0.200"), now.unix_secs()), (own, stale)] {
            let (_, mut req) = request(&psk, asked, made, 600);
            node.worker.handle_udp(now, src, &mut req, &mut node.out);
            assert!(node.out.udp.is_empty(), "{name}");
        }
        let (pending, req) = request(&psk, own, now.unix_secs(), 600);
        node.worker
            .handle_udp(now, src, &mut req.clone(), &mut node.out);
        let sent = std::mem::take(&mut node.out.udp);
        assert_eq!(sent.len(), usize::from(answers), "{name}");
        if let Some((to, reply)) = sent.first() {
            assert_eq!(*to, src);
            assert!(reply.len() <= req.len());
            assert_eq!(pending.read(reply), Some(c.marshal()), "{name}");
        }
        let st = &sim.node(n).stats;
        assert_eq!(st.get(&st.cert_requests_answered), u64::from(answers));
    }
}

#[test]
fn lighthouse_less_static_pair_with_one_public_side() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let private = "[listen]\npublic = false\n";
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], private);
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    assert!(!ya.listen.public && yb.listen.public);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    let p = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 1, 2, b"first");
    sim.send_tun(b, &p);
    sim.advance(Duration::from_secs(1), ms(100));
    assert!(!sim.tunnel(b, a));
    sim.advance(Duration::from_secs(10), ms(100));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"hello");
    sim.send_tun(a, &p);
    sim.advance(Duration::from_secs(1), ms(100));
    assert!(sim.nodes[b].take_tun().contains(&p));
    assert!(sim.ping_pong(a, b, 3, 4) && sim.ping_pong(b, a, 5, 6));
    let st = &sim.node(b).stats;
    assert!(st.get(&st.cert_requests_answered) >= 1);
    sim.restart(a);
    sim.advance(Duration::from_secs(1), ms(100));
    assert!(sim.ping_pong(a, b, 7, 8));
}

#[test]
fn a_peer_with_a_new_key_is_found_again_through_the_lighthouse() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, cb) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let y = node_cfg(&[(lh, addr_l)], &[lh], "");
    sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &y, ma);
    let b = sim.add_node("b", &y, mb);
    sim.tick();
    let vb = ip("10.0.0.2");
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 1, 2, b"x"));
    sim.advance(Duration::from_secs(2), ms(100));
    assert!(sim.ping_pong(a, b, 3, 4));
    let now = sim.now.unix_secs();
    let old: [u8; 32] = cb.public_key().try_into().unwrap();
    assert_eq!(sim.node(a).book_key(vb, now), Some(old));

    let (mb2, cb2) = ca.host_nb("b", &["10.0.0.2/24"], ca.not_before + 10);
    sim.nodes[b].material = mb2;
    sim.restart(b);
    sim.tick();
    sim.advance(Duration::from_secs(200), Duration::from_secs(1));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 5, 6, b"y"));
    sim.advance(Duration::from_secs(20), ms(100));
    assert!(sim.ping_pong(a, b, 7, 8), "found again");
    let new: [u8; 32] = cb2.public_key().try_into().unwrap();
    let now = sim.now.unix_secs();
    assert_eq!(sim.node(a).book_key(vb, now), Some(new));
}

fn private_and_public_pair() -> (Sim, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(
        &[(ip("10.0.0.2"), addr_b)],
        &[],
        "[listen]\npublic = false\n",
    );
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    sim.tick();
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(200), Duration::from_secs(1));
    assert!(!sim.tunnel(a, b) && !sim.tunnel(b, a));
    (sim, a, b)
}

fn timed_out(sim: &Sim, n: usize) -> u64 {
    let st = &sim.node(n).stats;
    st.get(&st.handshakes_timed_out)
}

fn sent_kinds(seen: &[Datagram], from: SocketAddr, to: SocketAddr) -> (usize, usize) {
    let of = |k| {
        seen.iter()
            .filter(|d| (d.src, d.dst) == (from, to) && crate::wiretap::kind(&d.data) == Some(k))
            .count()
    };
    (
        of(crate::wiretap::Sent::Msg1),
        of(crate::wiretap::Sent::CertRequest),
    )
}

#[test]
fn a_retry_asks_for_the_certificate_beside_message_1() {
    let (mut sim, a, b) = private_and_public_pair();
    let (addr_a, addr_b) = (sim.nodes[a].addr, sim.nodes[b].addr);
    let vb = ip("10.0.0.2");
    let now = sim.now.unix_secs();
    let key = sim.node(a).book_key(vb, now);
    assert!(key.is_some());
    let cut = std::rc::Rc::new(std::cell::Cell::new(true));
    let seen: std::rc::Rc<std::cell::RefCell<Vec<Datagram>>> = Default::default();
    let (c, s) = (cut.clone(), seen.clone());
    sim.drop_fn = Some(Box::new(move |d| {
        s.borrow_mut().push(d.clone());
        c.get()
    }));
    // Every round sends message 1; from the second on, a certificate
    // request rides along.
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 3, 4, b"x"));
    sim.advance(Duration::from_secs(7), ms(100));
    assert_eq!(timed_out(&sim, a), 1);
    assert_eq!(sent_kinds(&seen.borrow(), addr_a, addr_b), (10, 9));
    let now = sim.now.unix_secs();
    assert_eq!(
        sim.node(a).book_key(vb, now),
        key,
        "a give-up keeps the key"
    );
    seen.borrow_mut().clear();
    cut.set(false);
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 3, 4, b"x"));
    sim.advance(Duration::from_secs(1), ms(100));
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 5, 6));
    assert_eq!(
        sent_kinds(&seen.borrow(), addr_a, addr_b),
        (1, 0),
        "the first round of an attempt only sends message 1"
    );
    assert_eq!(timed_out(&sim, a), 1);
}

#[test]
fn a_peer_that_rekeyed_offline_is_reached_through_round_ask() {
    // No lighthouse: the asked certificate request is the only way to learn
    // the new key.
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(200), Duration::from_secs(1));
    assert!(!sim.tunnel(a, b));
    let vb = ip("10.0.0.2");
    let ca_nb = ca.not_before;
    let (mb2, cb2) = ca.host_nb("b", &["10.0.0.2/24"], ca_nb + 5);
    sim.nodes[b].material = mb2;
    sim.restart(b);
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 3, 4, b"x"));
    sim.advance(Duration::from_secs(5), ms(100));
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 5, 6));
    let key2: [u8; 32] = cb2.public_key().try_into().unwrap();
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), Some(key2));
    assert_eq!(timed_out(&sim, a), 0, "found within the first attempt");
}

#[test]
fn a_key_learned_on_the_last_try_gets_its_message_1() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(
        &[(ip("10.0.0.2"), addr_b)],
        &[],
        "[listen]\npublic = false\n",
    );
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    let asked = std::rc::Rc::new(std::cell::Cell::new(0));
    let n = asked.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        if (d.src, d.dst) == (addr_a, addr_b)
            && crate::wiretap::kind(&d.data) == Some(crate::wiretap::Sent::CertRequest)
        {
            n.set(n.get() + 1);
        }
        d.src == addr_b && n.get() < 10
    }));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
    sim.advance(Duration::from_secs(8), ms(100));
    assert_eq!(asked.get(), 10);
    assert_eq!(timed_out(&sim, a), 0);
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4));
}

#[test]
fn a_private_peer_is_reached_again_after_a_give_up() {
    let (mut sim, a, b) = private_and_public_pair();
    let cut = std::rc::Rc::new(std::cell::Cell::new(true));
    let c = cut.clone();
    sim.drop_fn = Some(Box::new(move |_| c.get()));
    sim.send_tun(b, &udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 3, 4, b"x"));
    sim.advance(Duration::from_secs(7), ms(100));
    assert_eq!(timed_out(&sim, b), 1);
    cut.set(false);
    sim.advance(Duration::from_secs(5), ms(100));
    assert!(sim.ping_pong(b, a, 5, 6), "b reached a");
    assert_eq!(timed_out(&sim, b), 1);
}

#[test]
fn reload_blocklist_filters_key_cache_and_sends_no_msg1() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, cert_b) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma.clone(), addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));

    let seen: std::rc::Rc<std::cell::RefCell<Vec<Datagram>>> = Default::default();
    let s = seen.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        s.borrow_mut().push(d.clone());
        false
    }));

    let fp = cert_b.fingerprint();
    let cfg = merged(&ya, &format!("[pki]\nblocklist = [\"{fp}\"]\n"));
    sim.rebuild(a, &cfg, ma).unwrap();
    sim.advance(Duration::from_secs(1), ms(100));

    let vb = ip("10.0.0.2");
    assert!(
        sim.node(a).book_key(vb, sim.now.unix_secs()).is_none(),
        "blocklisted peer unusable in the book after reload"
    );
    assert_eq!(
        sent_kinds(&seen.borrow(), addr_a, addr_b),
        (0, 0),
        "no reconnect msg1 or cert_request sent to blocklisted peer on reload"
    );

    // Outbound TUN traffic still does not leak candidates in msg1 to the blocklisted peer.
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 3, 4, b"x"));
    sim.advance(Duration::from_secs(2), ms(100));
    let (m1, _cr) = sent_kinds(&seen.borrow(), addr_a, addr_b);
    assert_eq!(m1, 0, "no msg1 sent to blocklisted peer");
    assert!(!sim.tunnel(a, b));
}

#[test]
fn old_cert_reply_cannot_pin_key_rotation() {
    let mut sim = Sim::new();
    let mut ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb1, cb1) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb1, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));

    // Rotate b to a strictly newer certificate (`not_before` > cb1's).
    ca.not_before = sim.now.unix_secs() - 10;
    let (mb2, cb2) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    assert!(cb2.not_before() > cb1.not_before());
    sim.nodes[b].material = mb2;
    sim.restart(b);
    sim.advance(Duration::from_secs(200), Duration::from_secs(1));

    // An attacker sharing the network PSK races a forged cert_reply carrying the
    // old (unexpired) cert ahead of b's genuine reply.
    let vb = ip("10.0.0.2");
    let psk = sim.node(a).pki.credential.psks.primary().clone();
    let old_der = cb1.marshal();
    let attacker_addr = sim.alloc_addr();
    let forged_replies: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>> = Default::default();
    let held_from_b: std::rc::Rc<std::cell::RefCell<Vec<Datagram>>> = Default::default();
    let (fr, hb) = (forged_replies.clone(), held_from_b.clone());
    sim.drop_fn = Some(Box::new(move |d| {
        if d.src == addr_a
            && d.dst == addr_b
            && crate::wiretap::kind(&d.data) == Some(crate::wiretap::Sent::CertRequest)
            && let Some(rep) = crate::handshake::cert_request::reply(&psk, &d.data, &old_der)
        {
            fr.borrow_mut().push(rep);
        }
        if d.src == addr_b && d.dst == addr_a {
            hb.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    // The cached old key gets no answer; the second round asks beside it.
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 3, 4, b"y"));
    sim.advance(Duration::from_secs(1), ms(100));
    assert!(
        !forged_replies.borrow().is_empty() && !held_from_b.borrow().is_empty(),
        "both forged and genuine replies exist"
    );
    // Deliver the attacker's forged old-cert replies first.
    for rep in forged_replies.borrow_mut().drain(..) {
        let mut buf = rep;
        let now = sim.now;
        let na = &mut sim.nodes[a];
        na.worker
            .handle_udp(now, attacker_addr, &mut buf, &mut na.out);
    }
    let key1: [u8; 32] = cb1.public_key().try_into().unwrap();
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), Some(key1));
    // Now deliver b's delayed genuine replies and clear the filter.
    sim.drop_fn = None;
    for d in held_from_b.borrow_mut().drain(..) {
        sim.queue.push_back(d);
    }
    sim.run();
    sim.advance(Duration::from_secs(2), ms(100));
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 5, 6));
    let key2: [u8; 32] = cb2.public_key().try_into().unwrap();
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), Some(key2));
    // The old certificate can no longer pin it back.
    {
        let pki = sim.node(a).pki.clone();
        let v = crate::book::verify_for_book(pki.state.ca_pool(), cb1.clone()).unwrap();
        let outcome = sim.with_node(a, |n, now, out| {
            n.with_control(|c| n.merge_offered(c, now, v, out))
        });
        assert_eq!(outcome, crate::book::MergeOutcome::Unchanged);
    }
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), Some(key2));
}

#[test]
fn large_cert_responder_handshakes_on_first_request() {
    // A cold initiator asks for the cert first; every request is long enough
    // for a maximum-size cert reply, and every message 1 for a maximum-size
    // cert in message 2, so every seed connects on its first request.
    for seed in 0..16 {
        crate::random::seed(Some(seed));
        let mut sim = Sim::new();
        let ca = Ca::new(sim.now);
        let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
        let (mb, cb) = max_size_host(&ca);
        assert!(
            crate::handshake::cert_request::REPLY_OVERHEAD + cb.der_len() <= crate::wire::HS_FLOOR
        );
        let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
        let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
        let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
        let a = sim.add_node_at("a", &ya, ma, addr_a);
        let b = sim.add_node_at("b", &yb, mb, addr_b);
        let reqs = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let heads = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let (m, h) = (reqs.clone(), heads.clone());
        sim.drop_fn = Some(Box::new(move |d| {
            match crate::wiretap::kind(&d.data) {
                Some(crate::wiretap::Sent::CertRequest) => m.set(m.get() + 1),
                Some(crate::wiretap::Sent::Msg1) => h.set(h.get() + 1),
                _ => {}
            }
            false
        }));
        sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"big"));
        sim.advance(Duration::from_secs(5), ms(100));
        assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4), "seed {seed}");
        assert_eq!((reqs.get(), heads.get()), (1, 1), "seed {seed}");
    }
    crate::random::seed(None);
}

/// A host cert padded with groups to within a few bytes of `MAX_CERT_DER`.
fn max_size_host(ca: &Ca) -> (crate::pki::PkiMaterial, crate::cert::Certificate) {
    let mut best = None;
    for n in 1..64 {
        let groups: Vec<String> = (0..n)
            .map(|i| format!("group-name-{i:02}-padding"))
            .collect();
        let refs: Vec<&str> = groups.iter().map(String::as_str).collect();
        let Ok(h) = ca.try_host("b", &["10.0.0.2/24"], &[], &refs) else {
            break;
        };
        best = Some(h);
    }
    let (m, c) = best.expect("some size fits");
    assert!(
        c.der_len() > crate::cert::MAX_CERT_DER - 32,
        "{}",
        c.der_len()
    );
    (m, c)
}

#[test]
fn lighthouse_records_reflexive_and_relays() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let yn = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &yn, ma);
    let b = sim.add_node("b", &yn, mb);
    let nat_a = sim.add_nat(a, Duration::from_secs(60));
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));

    // A must have recorded its NAT-mapped reflexive address from L's TestReply.
    let cands = sim.node(a).with_control(|c| c.lighthouse.own_candidates());
    assert!(
        cands.contains(&nat_a),
        "reflexive {nat_a} missing from {cands:?}"
    );

    // A <-> B: the lighthouse is the tunnel's one relay path, and never a
    // relay path of its own tunnel.
    assert!(sim.ping_pong(a, b, 1, 2));
    let hi_b = sim.node(a).hostmap.by_vpn_addr(ip("10.0.0.2")).unwrap();
    assert_eq!(sim.node(a).relays_for(&hi_b.vpn_addrs), vec![lh]);
    assert!(sim.node(a).relays_for(&[lh]).is_empty());
}
