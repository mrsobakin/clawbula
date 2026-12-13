//! Simulator tests for wire obfuscation and message 1 rate limiting.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use super::sim::{Ca, Datagram, Sim, node_cfg, udp_packet};
use crate::wire::{self, HEADER_LEN};
use crate::wiretap::{Sent, kind};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn pair(extra: &str) -> (Sim, usize, usize) {
    pair_of(extra, extra)
}

fn pair_of(extra_a: &str, extra_b: &str) -> (Sim, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], extra_a);
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], extra_b);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    (sim, a, b)
}

#[test]
fn data_padding() {
    let (mut sim, a, b) = pair_of("[obfuscation]\npad_data = [10, 200]\n", "");
    assert!(sim.ping_pong(a, b, 1, 1));
    let seen = tap(&mut sim);
    for n in 2..40 {
        assert!(sim.ping_pong(a, b, 1, n));
    }
    let full = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &[7; 1300 - 28]);
    sim.send_tun(a, &full);
    assert!(sim.nodes[b].take_tun().contains(&full));
    let pads = |sim: &Sim, to: usize| -> Vec<usize> {
        let addr = sim.nodes[to].addr;
        let mut pads = Vec::new();
        for d in seen.borrow().iter().filter(|d| d.dst == addr) {
            let mut buf = d.data.clone();
            let idx = sim.node(to).unmask_index(&mut buf);
            let hi = sim.node(to).hostmap().by_index(idx).expect("a session");
            let (_, plain) = hi.cs.peek(&mut buf).expect("authentic");
            if let Some(n) = crate::packet::ip_len(plain) {
                assert!(plain[n..].iter().all(|b| *b == 0));
                pads.push(plain.len() - n);
            }
        }
        pads
    };
    let (to_b, to_a) = (pads(&sim, b), pads(&sim, a));
    let (full, small) = to_b.split_last().unwrap();
    assert_eq!(*full, 0, "no room under the MTU");
    assert!(small.len() >= 38 && small.iter().all(|p| (10..=200).contains(p)));
    assert!(small.iter().collect::<std::collections::HashSet<_>>().len() > 10);
    assert!(
        to_a.len() >= 38 && to_a.iter().all(|p| *p == 0),
        "b pads nothing"
    );
}

/// Every session packet's index is masked: none shows the receiver's
/// index in the clear, and each unmasks to it under the receiver's key.
#[test]
fn indexes_are_always_masked() {
    for a_starts in [true, false] {
        let (mut sim, a, b) = pair("");
        let (x, y) = if a_starts { (a, b) } else { (b, a) };
        assert!(sim.ping_pong(x, y, 1, 1), "{a_starts}");
        let seen = tap(&mut sim);
        for n in 2..6 {
            assert!(sim.ping_pong(x, y, 1, n));
        }
        let (ip_a, ip_b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        for (to, from_ip) in [(a, ip_b), (b, ip_a)] {
            let node = sim.node(to);
            let index = node.hostmap().session_by_vpn(from_ip).unwrap().local_index;
            let addr = sim.nodes[to].addr;
            let datagrams: Vec<Vec<u8>> = seen
                .borrow()
                .iter()
                .filter(|d| d.dst == addr)
                .map(|d| d.data.clone())
                .collect();
            assert!(datagrams.len() >= 4, "{a_starts}");
            for d in &datagrams {
                assert_ne!(wire::index(d), Some(index), "{a_starts}");
                assert_eq!(wire::unmasked_index(&node.index_key, d), Some(index));
            }
        }
    }
}

fn tap(sim: &mut Sim) -> Rc<RefCell<Vec<Datagram>>> {
    let seen: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let s = seen.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        s.borrow_mut().push(d.clone());
        false
    }));
    seen
}

#[test]
fn reserved_inner_types_are_dropped() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let mut probes: Vec<Vec<u8>> = [0x00u8, 0x07, 0x10, 0x3f, 0x50, 0x7f, 0x80, 0xff]
        .iter()
        .map(|&t| {
            let mut p = vec![t; 40];
            p[1] = 0;
            p
        })
        .collect();
    probes.push(vec![0x01, 0x00, 0x40, 1, 1]);
    probes.push(vec![0x05, 0xff, 0xff]);
    let before = sim.node(b).stats().rx_invalid;

    for p in &probes {
        let (keys, remote_index, c) = {
            let h = sim.node_mut(a).session_mut(ip("10.0.0.2")).unwrap();
            let c = h.cs.next_message_counter().unwrap();
            (h.cs.keys().clone(), h.remote_index, c)
        };
        let mut buf = vec![0u8; HEADER_LEN + p.len() + 16];
        buf[HEADER_LEN..HEADER_LEN + p.len()].copy_from_slice(p);
        let n = keys
            .seal(remote_index, c, 0, Default::default(), &mut buf, p.len())
            .unwrap();
        let from = sim.nodes[a].addr;
        sim.receive(b, from, &mut buf[..n]);
        let n2 = &mut sim.nodes[b];
        assert!(n2.out.udp.is_empty(), "answered {:#x}", p[0]);
        assert!(n2.out.tun.is_empty());
    }
    assert_eq!(sim.node(b).stats().rx_invalid, before + probes.len() as u64);
    assert!(sim.ping_pong(a, b, 3, 4));
}

#[test]
fn counters_are_masked() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let seen = tap(&mut sim);
    for i in 0..200u16 {
        sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, i, b""));
    }
    let seen = seen.borrow();
    let pkts: Vec<&Vec<u8>> = seen.iter().map(|d| &d.data).collect();
    assert_eq!(pkts.len(), 200);
    let mut ctr: Vec<&[u8]> = pkts.iter().map(|p| &p[4..12]).collect();
    ctr.sort();
    ctr.dedup();
    assert_eq!(ctr.len(), 200);
    for bit in 0..64 {
        let ones = pkts
            .iter()
            .filter(|p| p[4 + bit / 8] & (0x80 >> (bit % 8)) != 0)
            .count();
        assert!((50..150).contains(&ones), "counter bit {bit}: {ones}/200");
    }
    assert!(pkts.iter().all(|p| p.len() >= wire::MIN_SESSION_PACKET));
}

#[test]
fn junk_before_message_1() {
    let (mut sim, a, b) = pair("[obfuscation]\njunk_count = 3\njunk_size = [20, 80]\n");
    let seen = tap(&mut sim);
    assert!(sim.ping_pong(a, b, 1, 2));
    {
        let seen = seen.borrow();
        let kinds: Vec<Option<Sent>> = seen.iter().map(|d| kind(&d.data)).collect();
        assert_eq!(
            &kinds[..4],
            &[
                Some(Sent::Junk),
                Some(Sent::Junk),
                Some(Sent::Junk),
                Some(Sent::CertRequest)
            ]
        );
        let m1 = kinds.iter().position(|k| *k == Some(Sent::Msg1)).unwrap();
        assert_eq!(&kinds[m1 - 3..m1], &[Some(Sent::Junk); 3]);
        for d in &seen[..3] {
            assert!((20..=80).contains(&d.data.len()));
        }
    }
    let junk = sim.node(b).stats().rx_junk;
    assert_eq!(junk, 6, "junk dropped as junk");
    assert!(sim.tunnel(a, b));
}

const JUNK: &str = "[obfuscation]\njunk_count = 3\njunk_size = [20, 80]\n";

fn lh_net(extra: &str) -> (Sim, usize, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_l, addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr());
    let lh = ip("10.0.0.100");
    let yl = node_cfg(
        &[],
        &[],
        &format!("[lighthouse]\nam_lighthouse = true\n{extra}"),
    );
    let ya = node_cfg(&[(lh, addr_l), (ip("10.0.0.2"), addr_b)], &[lh], extra);
    let yb = node_cfg(&[(lh, addr_l), (ip("10.0.0.1"), addr_a)], &[lh], extra);
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
    (sim, l, a, b)
}

fn kinds(sim: &Sim, seen: &[Datagram], from: usize, to: usize) -> Vec<Option<Sent>> {
    let (s, d) = (sim.nodes[from].addr, sim.nodes[to].addr);
    seen.iter()
        .filter(|g| g.src == s && g.dst == d)
        .map(|g| kind(&g.data))
        .collect()
}

fn junk_count(k: &[Option<Sent>]) -> usize {
    k.iter().filter(|k| **k == Some(Sent::Junk)).count()
}

const J: Option<Sent> = Some(Sent::Junk);

#[test]
fn junk_before_the_first_packet_after_a_network_change() {
    let (mut sim, l, a, b) = lh_net(JUNK);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(3), ms(500));
    let seen = tap(&mut sim);
    sim.network_changed(a);
    let to_l = kinds(&sim, &seen.borrow(), a, l);
    assert!(to_l.len() > 3, "{to_l:?}");
    assert_eq!(&to_l[..4], &[J, J, J, None], "junk, then the keepalive");
    assert_eq!(junk_count(&to_l), 3, "{to_l:?}");
    let to_b = kinds(&sim, &seen.borrow(), a, b);
    assert_eq!(
        to_b[0],
        Some(Sent::PathProbe),
        "the probe first, without junk"
    );
    assert_eq!(&to_b[1..5], [J, J, J, None], "junk, then the keepalive");

    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"after");
    sim.send_tun(a, &p);
    sim.send_tun(a, &p);
    let to_b = kinds(&sim, &seen.borrow(), a, b);
    assert_eq!(junk_count(&to_b), 3, "{to_b:?}");
    assert!(!to_b.contains(&Some(Sent::Msg1)), "no handshake");
    assert!(sim.nodes[b].take_tun().contains(&p));
}

#[test]
fn junk_first_on_new_sockets_before_the_rebind() {
    let (mut sim, l, a, b) = lh_net(JUNK);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(3), ms(500));
    let seen = tap(&mut sim);
    sim.nodes[b].take_tun();
    sim.nodes[a].out.epoch += 1;
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"new sockets");
    sim.send_tun(a, &p);
    sim.send_tun(a, &p);
    assert_eq!(kinds(&sim, &seen.borrow(), a, b), vec![J, J, J, None, None]);
    assert_eq!(sim.nodes[b].take_tun(), vec![p.clone(), p]);
    sim.with_node(a, |n, now, out| n.rebind(now, out));
    let to_l = kinds(&sim, &seen.borrow(), a, l);
    assert_eq!(&to_l[..4], &[J, J, J, None], "junk, then the keepalive");
    assert_eq!(junk_count(&to_l), 3, "{to_l:?}");
    let to_b = kinds(&sim, &seen.borrow(), a, b);
    assert!(to_b.len() > 5, "{to_b:?}");
    assert_eq!(junk_count(&to_b), 3, "{to_b:?}");
    assert_eq!(junk_count(&kinds(&sim, &seen.borrow(), b, a)), 0);
}

#[test]
fn junk_before_a_keepalive_on_new_sockets() {
    let (mut sim, a, b) = pair(JUNK);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(3), ms(500));
    let seen = tap(&mut sim);
    sim.nodes[a].take_tun();
    sim.nodes[a].out.epoch += 1;
    let p = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"one way");
    sim.send_tun(b, &p);
    // Max passive keepalive delay is KEEPALIVE_TIMEOUT * (1 + KEEPALIVE_JITTER) = 12s.
    sim.advance(Duration::from_secs(13), ms(500));
    assert_eq!(sim.nodes[a].take_tun(), vec![p]);
    let mut to_b = kinds(&sim, &seen.borrow(), a, b);
    to_b.retain(|k| *k != Some(Sent::PathProbeReply));
    assert_eq!(&to_b[..4], &[J, J, J, None], "junk, then the keepalive");
    assert_eq!(junk_count(&to_b), 3, "{to_b:?}");
}

#[test]
fn junk_before_a_relayed_packet_on_new_sockets() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mr, _) = ca.host("r", &["10.0.0.50/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_r = sim.alloc_addr();
    let r_vpn = ip("10.0.0.50");
    let yr = node_cfg(
        &[],
        &[],
        &format!("[lighthouse]\nam_lighthouse = true\n{JUNK}"),
    );
    let ya = node_cfg(&[(r_vpn, addr_r)], &[r_vpn], JUNK);
    let r = sim.add_node_at("r", &yr, mr, addr_r);
    let a = sim.add_node("a", &ya, ma);
    let b = sim.add_node("b", &ya, mb);
    let (pa, pb) = (sim.nodes[a].addr, sim.nodes[b].addr);
    let seen: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let s = seen.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        s.borrow_mut().push(d.clone());
        (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa)
    }));
    sim.tick();
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"relayed");
    sim.send_tun(a, &p);
    sim.advance(Duration::from_secs(5), ms(100));
    assert!(sim.ping_pong(a, b, 1, 2));
    let hi = sim.node(a).hostmap().by_vpn_addr(ip("10.0.0.2")).unwrap();
    assert!(
        matches!(
            sim.node(a).remote_of(hi),
            crate::node::path::Remote::Relay(_)
        ),
        "relayed"
    );
    sim.advance(Duration::from_secs(3), ms(500));
    seen.borrow_mut().clear();
    sim.nodes[a].out.epoch += 1;
    sim.send_tun(a, &p);
    sim.send_tun(a, &p);
    let to_r = kinds(&sim, &seen.borrow(), a, r);
    assert_eq!(to_r, vec![J, J, J, None, None]);
    assert_eq!(junk_count(&kinds(&sim, &seen.borrow(), r, b)), 0);
    assert!(sim.nodes[b].take_tun().contains(&p));
}

#[test]
fn junk_before_the_first_packet_after_silence() {
    let (mut sim, a, b) = pair(JUNK);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(15), ms(500));
    let seen = tap(&mut sim);
    sim.advance(
        crate::obfs::FRESH_FLOW_AFTER + Duration::from_secs(1),
        ms(500),
    );
    assert!(seen.borrow().is_empty(), "an idle tunnel is silent");
    sim.nodes[b].take_tun();
    let rx_junk = sim.node(b).stats().rx_junk;
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"again");
    sim.send_tun(a, &p);
    sim.send_tun(a, &p);
    // The first packet after silence wakes the path machine: the driver
    // finishes that work at the end of its control hold, so its probe goes
    // out behind the junk and before the sealed data.
    let probe = Some(Sent::PathProbe);
    assert_eq!(
        kinds(&sim, &seen.borrow(), a, b),
        vec![J, J, J, probe, None, None]
    );
    for g in seen.borrow().iter().take(3) {
        assert!((20..=80).contains(&g.data.len()));
    }
    assert_eq!(sim.node(b).stats().rx_junk, rx_junk + 3, "dropped as junk");
    assert_eq!(sim.nodes[b].take_tun(), vec![p.clone(), p]);
    let r = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"reply");
    sim.send_tun(b, &r);
    // b answered the probe (no junk: b's flow was not fresh).
    let reply = Some(Sent::PathProbeReply);
    assert_eq!(kinds(&sim, &seen.borrow(), b, a), vec![reply, None]);
}

#[test]
fn no_junk_on_an_active_tunnel() {
    let (mut sim, a, b) = pair(JUNK);
    assert!(sim.ping_pong(a, b, 1, 2));
    let seen = tap(&mut sim);
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"stream");
    for _ in 0..12 {
        sim.send_tun(a, &p);
        sim.advance(Duration::from_secs(5), ms(500));
    }
    sim.advance(Duration::from_secs(15), ms(500));
    assert!(sim.ping_pong(a, b, 1, 2));
    let seen = seen.borrow();
    assert!(seen.len() > 12);
    assert!(
        !seen.iter().any(|g| kind(&g.data) == Some(Sent::Junk)),
        "no junk"
    );
}

#[test]
fn no_fresh_flow_junk_when_off() {
    let (mut sim, _l, a, b) = lh_net("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let seen = tap(&mut sim);
    sim.network_changed(a);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(Duration::from_secs(60), Duration::from_secs(1));
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(
        !seen
            .borrow()
            .iter()
            .any(|g| kind(&g.data) == Some(Sent::Junk)),
        "no junk"
    );
}

#[test]
fn handshake_during_a_junk_flood() {
    let (mut sim, a, b) = pair("");
    let attacker: SocketAddr = "203.0.113.66:31337".parse().unwrap();
    let dst = sim.nodes[b].addr;
    let flood = |sim: &mut Sim, n: usize| {
        for _ in 0..n {
            let mut data = vec![0u8; crate::random::in_range(wire::MSG1_MIN, wire::MSG1_MAX)];
            crate::random::bytes(&mut data);
            sim.queue.push_back(Datagram {
                src: attacker,
                dst,
                data,
            });
        }
    };
    for _ in 0..100 {
        flood(&mut sim, 100);
        sim.advance(ms(10), ms(10));
    }
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"during the flood");
    let mut up = false;
    for _ in 0..100 {
        flood(&mut sim, 100);
        if !up {
            sim.nodes[a].out.udp.clear();
            sim.send_tun(a, &pkt);
            up = sim.tunnel(a, b);
        }
        sim.advance(ms(10), ms(10));
    }
    assert!(up, "the handshake got through");
    assert!(sim.tunnel(b, a));
    let st = &sim.node(b).stats();
    let limited = st.handshakes_rate_limited;
    let tried = st.handshakes_psk_rejected;
    assert!(limited > 10_000, "{limited} rate limited");
    assert!(tried <= 2 * 4000 + 1000, "{tried} trials");
    assert!(sim.ping_pong(a, b, 3, 4));
}

#[test]
fn many_hosts_behind_one_address() {
    for with_flood in [false, true] {
        let mut sim = Sim::new();
        let ca = Ca::new(sim.now);
        let (ml, _) = ca.host("lh", &["10.0.0.1/16"], &[], &[]);
        let addr_l = sim.alloc_addr();
        let l = sim.add_node_at("lh", &node_cfg(&[], &[], ""), ml, addr_l);
        let nat = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
        let n_hosts = 40;
        let hosts: Vec<usize> = (0..n_hosts)
            .map(|i| {
                let (m, _) = ca.host(
                    &format!("h{i}"),
                    &[&format!("10.0.1.{}/16", i + 1)],
                    &[],
                    &[],
                );
                let y = node_cfg(&[(ip("10.0.0.1"), addr_l)], &[], "");
                sim.add_node_at(
                    &format!("h{i}"),
                    &y,
                    m,
                    SocketAddr::new(nat, 20000 + i as u16),
                )
            })
            .collect();
        let attacker: SocketAddr = "203.0.113.66:31337".parse().unwrap();
        for step in 0..1300 {
            if with_flood {
                for _ in 0..100 {
                    // Of message 1 length, so each is tried as a head.
                    let mut data = vec![0u8; wire::MSG1_MIN + 67];
                    crate::random::bytes(&mut data);
                    sim.queue.push_back(Datagram {
                        src: attacker,
                        dst: addr_l,
                        data,
                    });
                }
            }
            if step == 50 || step == 650 {
                let waiting: Vec<usize> = hosts
                    .iter()
                    .copied()
                    .filter(|&h| step == 50 || !sim.tunnel(h, l))
                    .collect();
                for &h in &waiting {
                    let p = udp_packet(sim.nodes[h].vpn, ip("10.0.0.1"), 1, 2, b"hi");
                    let now = sim.now;
                    let mut buf = vec![0u8; super::HEADROOM + p.len() + super::TAILROOM];
                    buf[super::HEADROOM..super::HEADROOM + p.len()].copy_from_slice(&p);
                    let n = &mut sim.nodes[h];
                    n.node
                        .handle_tun(now, &mut buf, super::HEADROOM, p.len(), &mut n.out);
                }
                for &h in &hosts {
                    let src = sim.nodes[h].addr;
                    for (dst, data) in std::mem::take(&mut sim.nodes[h].out.udp) {
                        sim.queue.push_back(Datagram { src, dst, data });
                    }
                }
            }
            sim.advance(ms(10), ms(10));
        }
        let up = hosts.iter().filter(|&&h| sim.tunnel(h, l)).count();
        assert_eq!(up, n_hosts, "flood {with_flood}");
        if with_flood {
            assert!(sim.node(l).stats().handshakes_rate_limited > 0);
        } else {
            assert_eq!(
                sim.node(l).stats().handshakes_rate_limited,
                0,
                "no limit without pressure"
            );
        }
    }
}

#[test]
fn observer_view_of_handshakes() {
    let (mut sim, a, b) = pair("");
    let seen = tap(&mut sim);
    let mut m1: Vec<Vec<u8>> = Vec::new();
    let mut m2: Vec<Vec<u8>> = Vec::new();
    for round in 0..30u16 {
        seen.borrow_mut().clear();
        assert!(sim.ping_pong(a, b, 1, round));
        for d in seen.borrow().iter() {
            match kind(&d.data) {
                Some(Sent::Msg1) => m1.push(d.data.clone()),
                Some(Sent::Msg2) => m2.push(d.data.clone()),
                _ => {}
            }
        }
        let hi = sim
            .node(a)
            .hostmap()
            .session_by_vpn(ip("10.0.0.2"))
            .unwrap();
        let a_addr = sim.nodes[a].addr;
        let mut shown = std::collections::HashSet::new();
        for d in seen
            .borrow()
            .iter()
            .filter(|d| d.dst == a_addr && kind(&d.data) != Some(Sent::CertReply))
        {
            let idx = sim.node(a).unmask_index(&mut d.data.clone());
            assert_eq!(idx, hi.local_index);
            assert_ne!(wire::index(&d.data), Some(idx), "in the clear");
            assert!(shown.insert(wire::index(&d.data)), "an index shown twice");
        }
        assert!(shown.len() > 2);
        assert!(sim.with_node(a, |n, now, out| n.close_tunnel(now, ip("10.0.0.2"), out)));
    }
    assert_eq!(m1.len(), 30);
    assert_eq!(m2.len(), 30);
    for set in [&m1, &m2] {
        for (i, x) in set.iter().enumerate() {
            for y in &set[..i] {
                let off = if std::ptr::eq(set, &m2) { 4 } else { 0 };
                assert_ne!(x[off..off + 8], y[off..off + 8]);
            }
        }
    }
    let tops: Vec<u8> = m1
        .iter()
        .map(|m| m[31] >> 7)
        .chain(m2.iter().map(|m| m[35] >> 7))
        .collect();
    assert!(tops.contains(&0) && tops.contains(&1));
    let lens: std::collections::BTreeSet<usize> = m1.iter().map(Vec::len).collect();
    assert!(lens.len() > 20, "message 1 sizes vary");
    for (x, y) in m1.iter().zip(&m2) {
        assert!(y.len() <= x.len());
    }
}
