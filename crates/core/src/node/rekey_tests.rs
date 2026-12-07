//! Session lifetime, rekey, and handshake replay tests.

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::conn_state::jittered_rekey_after;
use super::send::Msg;
use super::session::Session;
use super::sim::{Ca, Datagram, Sim, node_cfg, udp_packet};
use super::{HEADROOM, TAILROOM};
use super::{MAX_CLOCK_SKEW, REJECT_AFTER_TIME, REKEY_AFTER_TIME, RX_REKEY_AFTER_TIME};
use crate::time::Now;
use crate::wire::Inner;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn pair(extra: &str) -> (Sim, usize, usize) {
    let mut sim = Sim::new();
    let mut ca = Ca::new(sim.now);
    // Backdate validity so clock-skew tests with clocks behind still accept certs.
    ca.not_before -= 1800;
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], extra);
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], extra);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    (sim, a, b)
}

fn primary(sim: &Sim, from: usize, to: usize) -> Arc<Session> {
    sim.node(from)
        .hostmap
        .by_vpn_addr(sim.nodes[to].vpn)
        .expect("tunnel")
}

fn stat(sim: &Sim, i: usize, f: impl Fn(&super::Stats) -> &std::sync::atomic::AtomicU64) -> u64 {
    f(&sim.node(i).stats).load(Ordering::Relaxed)
}

use crate::wiretap::{is_handshake, is_message_1};

fn traffic(
    sim: &mut Sim,
    a: usize,
    b: usize,
    total: u64,
    sends: (bool, bool),
) -> (usize, Vec<u64>) {
    let mut lost = 0;
    let mut switches = Vec::new();
    let mut idx = primary(sim, a, b).local_index;
    for t in 0..total {
        let (va, vb) = (sim.nodes[a].vpn, sim.nodes[b].vpn);
        if sends.0 {
            let p = udp_packet(va, vb, 1000, 2000, &t.to_be_bytes());
            sim.nodes[b].tun_rx.clear();
            sim.send_tun(a, &p);
            if !sim.nodes[b].tun_rx.contains(&p) {
                lost += 1;
            }
        }
        if sends.1 {
            let p = udp_packet(vb, va, 2000, 1000, &t.to_be_bytes());
            sim.nodes[a].tun_rx.clear();
            sim.send_tun(b, &p);
            if !sim.nodes[a].tun_rx.contains(&p) {
                lost += 1;
            }
        }
        sim.advance(secs(1), ms(250));
        if let Some(h) = sim.node(a).hostmap.by_vpn_addr(vb)
            && h.local_index != idx
        {
            idx = h.local_index;
            switches.push(t + 1);
        }
    }
    (lost, switches)
}

fn gaps(switches: &[u64]) -> Vec<u64> {
    let mut prev = 0;
    switches
        .iter()
        .map(|&s| {
            let g = s - prev;
            prev = s;
            g
        })
        .collect()
}

#[test]
fn jitter_is_about_fifteen_percent() {
    assert_eq!(REKEY_AFTER_TIME, secs(120));
    assert_eq!(REJECT_AFTER_TIME, secs(180));
    assert_eq!(MAX_CLOCK_SKEW, secs(300));
    let v: Vec<f64> = (0..2000)
        .map(|_| jittered_rekey_after().as_secs_f64() / REKEY_AFTER_TIME.as_secs_f64())
        .collect();
    let (lo, hi) = v
        .iter()
        .fold((f64::MAX, f64::MIN), |(a, b), &x| (a.min(x), b.max(x)));
    assert!(lo >= 0.85 - 1e-9 && hi <= 1.15 + 1e-9, "{lo}..{hi}");
    assert!(lo < 0.87 && hi > 1.13, "spread {lo}..{hi}");
    // REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT.
    assert_eq!(RX_REKEY_AFTER_TIME, secs(165));
}

#[test]
fn traffic_flows_across_rekeys_without_loss() {
    for opener in [0, 1] {
        let (mut sim, a, b) = pair("");
        let (init, resp) = if opener == 0 { (a, b) } else { (b, a) };
        assert!(sim.ping_pong(init, resp, 1, 2));
        assert!(primary(&sim, init, resp).cs.initiator);
        let (lost, switches) = traffic(&mut sim, init, resp, 600, (true, true));
        assert_eq!(lost, 0, "opener {opener}");
        let n = stat(&sim, init, |s| &s.rekeys_started);
        assert!((4..=6).contains(&n), "{n} rekeys in 600s");
        assert_eq!(
            stat(&sim, resp, |s| &s.rekeys_started),
            0,
            "responder never rekeys"
        );
        assert_eq!(switches.len() as u64, n, "{switches:?}");
        for g in gaps(&switches) {
            assert!((101..=140).contains(&g), "rekey after {g}s: {switches:?}");
        }
        let (hi, hr) = (primary(&sim, init, resp), primary(&sim, resp, init));
        assert_eq!(hi.local_index, hr.remote_index);
        assert!(hi.cs.initiator && !hr.cs.initiator);
        for i in [a, b] {
            assert!(sim.node(i).tunnels_by_index().len() <= 2);
        }
        assert_eq!(stat(&sim, a, |s| &s.sessions_expired), 0);
        assert_eq!(stat(&sim, b, |s| &s.sessions_expired), 0);
    }
}

#[test]
fn one_way_traffic_rekeys_from_the_initiator() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let (lost, switches) = traffic(&mut sim, a, b, 400, (true, false));
    assert_eq!(lost, 0);
    assert!(switches.len() >= 2, "{switches:?}");
    assert_eq!(stat(&sim, b, |s| &s.rekeys_started), 0);

    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let (lost, switches) = traffic(&mut sim, a, b, 400, (false, true));
    assert_eq!(lost, 0);
    assert_eq!(stat(&sim, b, |s| &s.rekeys_started), 0);
    assert!(switches.len() >= 2, "{switches:?}");
    for g in gaps(&switches) {
        assert!((100..=152).contains(&g), "{switches:?}");
    }
}

#[test]
fn idle_tunnels_do_not_rekey_and_expire() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(secs(170), ms(500));
    assert_eq!(stat(&sim, a, |s| &s.rekeys_started), 0);
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a));
    sim.advance(secs(20), ms(500));
    assert!(!sim.tunnel(a, b) && !sim.tunnel(b, a), "expired");
    assert_eq!(stat(&sim, a, |s| &s.rekeys_started), 0);
    assert_eq!(stat(&sim, a, |s| &s.sessions_expired), 1);
    assert_eq!(stat(&sim, b, |s| &s.sessions_expired), 1);
    let p = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 1, 2, b"again");
    sim.nodes[a].tun_rx.clear();
    sim.send_tun(b, &p);
    assert_eq!(sim.nodes[a].take_tun(), vec![p]);
    assert!(primary(&sim, b, a).cs.initiator);
}

#[test]
fn reject_after_drops_a_tunnel_whose_rekeys_fail() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| d.dst == b_addr && is_handshake(&d.data)));
    let mut first_loss = None;
    for t in 1..=200u64 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &t.to_be_bytes());
        sim.nodes[b].tun_rx.clear();
        sim.send_tun(a, &p);
        if first_loss.is_none() && !sim.nodes[b].tun_rx.contains(&p) {
            first_loss = Some(t);
        }
        sim.advance(secs(1), ms(250));
    }
    let first_loss = first_loss.expect("tunnel dropped");
    assert!(
        (179..=182).contains(&first_loss),
        "first loss at {first_loss}s"
    );
    assert!(!sim.tunnel(a, b), "a dropped the tunnel");
    assert!(!sim.tunnel(b, a), "b dropped the expired session too");
    assert!(stat(&sim, a, |s| &s.rekeys_started) >= 3, "rekeys retried");
    assert!(stat(&sim, a, |s| &s.handshakes_timed_out) >= 3);
    sim.drop_fn = None;
    sim.advance(secs(10), ms(100));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"back");
    sim.nodes[b].tun_rx.clear();
    sim.send_tun(a, &p);
    sim.advance(secs(1), ms(100));
    assert!(sim.nodes[b].tun_rx.contains(&p));
}

fn hold_tun(sim: &mut Sim, i: usize, packet: &[u8]) -> Vec<Datagram> {
    let mut buf = vec![0u8; HEADROOM + packet.len() + TAILROOM];
    buf[HEADROOM..HEADROOM + packet.len()].copy_from_slice(packet);
    let now = sim.now;
    let n = &mut sim.nodes[i];
    n.worker
        .handle_tun(now, &mut buf, HEADROOM, packet.len(), &mut n.out);
    let src = n.addr;
    n.out
        .udp
        .drain(..)
        .map(|(dst, data)| Datagram { src, dst, data })
        .collect()
}

#[test]
fn packets_in_flight_during_the_switch_are_delivered() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let (old_a, old_b) = (primary(&sim, a, b), primary(&sim, b, a));
    sim.advance(secs(139), secs(1));
    assert_eq!(stat(&sim, a, |s| &s.rekeys_started), 0);

    let pb = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"late from b");
    let held_b = hold_tun(&mut sim, b, &pb);
    let pa = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"late from a");
    let held_a = hold_tun(&mut sim, a, &pa);
    assert_eq!((held_a.len(), held_b.len()), (1, 1));
    sim.advance(ms(100), ms(100));
    assert_eq!(stat(&sim, a, |s| &s.rekeys_started), 1);
    let (new_a, new_b) = (primary(&sim, a, b), primary(&sim, b, a));
    assert_ne!(new_a.local_index, old_a.local_index);
    assert_ne!(new_b.local_index, old_b.local_index);
    assert_eq!(new_a.local_index, new_b.remote_index);

    sim.nodes[a].tun_rx.clear();
    sim.nodes[b].tun_rx.clear();
    sim.queue.extend(held_a.into_iter().chain(held_b));
    sim.run();
    assert_eq!(sim.nodes[b].take_tun(), vec![pa]);
    assert_eq!(sim.nodes[a].take_tun(), vec![pb]);
    assert!(sim.ping_pong(a, b, 3, 4));
    sim.advance(secs(30), ms(500));
    assert!(sim.node(a).hostmap.by_index(old_a.local_index).is_none());
    assert!(sim.node(b).hostmap.by_index(old_b.local_index).is_none());
    assert!(sim.ping_pong(a, b, 5, 6));
}

fn rekey_with_held_packet(sim: &mut Sim, a: usize, b: usize) -> Datagram {
    assert!(sim.ping_pong(a, b, 1, 2));
    let old = primary(sim, a, b).local_index;
    sim.advance(secs(139), secs(1));
    let pb = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"old session");
    let mut held = hold_tun(sim, b, &pb);
    assert_eq!(held.len(), 1);
    let pa = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"rekey");
    sim.send_tun(a, &pa);
    sim.advance(ms(100), ms(100));
    assert_eq!(stat(sim, a, |s| &s.rekeys_started), 1);
    assert_ne!(primary(sim, a, b).local_index, old);
    assert!(sim.ping_pong(a, b, 3, 4));
    held.pop().unwrap()
}

#[test]
fn rekey_during_a_move_old_session_moves_nothing() {
    let (mut sim, a, b) = pair("");
    let old_addr = sim.nodes[b].addr;
    let late = rekey_with_held_packet(&mut sim, a, b);
    let new: SocketAddr = "192.0.2.77:5000".parse().unwrap();
    sim.nodes[b].addr = new;
    let end = sim.now.mono + std::time::Duration::from_secs(15);
    while sim.now.mono < end && primary(&sim, a, b).remote() != Some(new) {
        sim.ping_pong(b, a, 2, 1);
        sim.advance(
            std::time::Duration::from_millis(100),
            std::time::Duration::from_millis(100),
        );
    }
    assert_eq!(primary(&sim, a, b).remote(), Some(new));
    sim.nodes[a].tun_rx.clear();
    assert_eq!(late.src, old_addr);
    let idx = sim.node(a).unmask_index(&mut late.data.clone());
    let alive = sim.node(a).hostmap.by_index(idx).is_some();
    sim.queue.push_back(late);
    sim.run();
    assert_eq!(
        sim.nodes[a].take_tun().len(),
        usize::from(alive),
        "the late packet is delivered while its session lives"
    );
    assert_eq!(primary(&sim, a, b).remote(), Some(new), "but moves nothing");
    assert!(sim.ping_pong(b, a, 2, 1));
}

#[test]
fn peer_rebinding_during_our_rekey_is_followed() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let old = primary(&sim, a, b).local_index;
    sim.advance(secs(139), secs(1));
    let addr_b = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d: &Datagram| {
        d.dst == addr_b && !is_handshake(&d.data)
    }));
    let pa = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"rekey");
    sim.send_tun(a, &pa);
    sim.advance(ms(100), ms(100));
    assert_eq!(stat(&sim, a, |s| &s.rekeys_started), 1);
    assert_ne!(primary(&sim, a, b).local_index, old);
    let new: SocketAddr = "192.0.2.77:5000".parse().unwrap();
    sim.drop_fn = None;
    sim.nodes[b].addr = new;
    let pb = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"after rebind");
    sim.send_tun(b, &pb);
    assert_eq!(
        primary(&sim, a, b).remote(),
        Some(new),
        "a follows b at once"
    );
    assert!(sim.ping_pong(a, b, 5, 6));
}

#[test]
fn raced_old_session_packet_does_not_roam() {
    let (mut sim, a, b) = pair("");
    let late = rekey_with_held_packet(&mut sim, a, b);
    let attacker: SocketAddr = "198.51.100.66:31337".parse().unwrap();
    let mut copy = late.clone();
    copy.src = attacker;
    sim.nodes[a].tun_rx.clear();
    sim.queue.push_back(copy);
    sim.queue.push_back(late);
    sim.run();
    assert_eq!(sim.nodes[a].take_tun().len(), 1, "delivered once");
    assert_eq!(primary(&sim, a, b).remote(), Some(sim.nodes[b].addr));
    assert!(sim.ping_pong(a, b, 5, 6));
}

#[test]
fn a_non_roaming_packet_does_not_stop_earlier_data_roaming() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let new: SocketAddr = "192.0.2.77:5000".parse().unwrap();
    sim.nodes[b].addr = new;
    let pb = udp_packet(
        ip("10.0.0.2"),
        ip("10.0.0.1"),
        2,
        1,
        b"from b's new address",
    );
    let held = hold_tun(&mut sim, b, &pb);
    assert_eq!(held.len(), 1);
    let hi = primary(&sim, b, a);
    sim.with_node(b, |n, now, out| {
        let mut buf = vec![0u8; super::MTU + HEADROOM + TAILROOM];
        let msg = Msg::new(Inner::Punch, &[]);
        n.send_to(now, &hi, &hi.path.load(), None, msg, &mut buf, out);
    });
    assert_ne!(primary(&sim, a, b).remote(), Some(new));
    sim.queue.extend(held);
    sim.run();
    assert_eq!(primary(&sim, a, b).remote(), Some(new));
}

#[test]
fn responder_switches_only_after_the_initiator_confirms() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let old_b = primary(&sim, b, a);
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| d.dst == b_addr && !is_handshake(&d.data)));
    sim.with_node(a, |n, now, out| {
        n.with_control(|ctl| {
            let hi = n.hostmap.by_vpn_addr(ip("10.0.0.2")).unwrap();
            n.start_rekey(ctl, now, &hi, super::tunnel::Why::Age, out);
        })
    });
    assert_eq!(
        sim.node(b).tunnels_by_index().len(),
        2,
        "b has the new session"
    );
    assert!(
        Arc::ptr_eq(&primary(&sim, b, a), &old_b),
        "but still sends on the old one"
    );
    let p = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"old");
    sim.nodes[a].tun_rx.clear();
    sim.send_tun(b, &p);
    assert_eq!(sim.nodes[a].take_tun(), vec![p]);
    sim.drop_fn = None;
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(!Arc::ptr_eq(&primary(&sim, b, a), &old_b));
    assert_eq!(
        primary(&sim, b, a).remote_index,
        primary(&sim, a, b).local_index
    );
}

#[test]
fn a_test_reply_confirms_the_new_session() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let old_b = primary(&sim, b, a);
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| d.dst == b_addr && !is_handshake(&d.data)));
    sim.with_node(a, |n, now, out| {
        n.with_control(|ctl| {
            let hi = n.hostmap.by_vpn_addr(ip("10.0.0.2")).unwrap();
            n.start_rekey(ctl, now, &hi, super::tunnel::Why::Age, out);
        })
    });
    assert!(Arc::ptr_eq(&primary(&sim, b, a), &old_b));
    sim.drop_fn = None;
    sim.with_node(b, |n, now, out| {
        let mut buf = vec![0u8; super::MTU + HEADROOM + TAILROOM];
        let msg = Msg::new(Inner::TestRequest, &[]);
        n.send_to(now, &old_b, &old_b.path.load(), None, msg, &mut buf, out);
    });
    assert_eq!(
        primary(&sim, b, a).remote_index,
        primary(&sim, a, b).local_index,
        "b sends on the new session"
    );
}

#[test]
fn conntrack_state_survives_rekeys() {
    let fw_b = "[firewall]\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = []\n";
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let a = sim.add_node_at(
        "a",
        &node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], ""),
        ma,
        addr_a,
    );
    let b = sim.add_node_at(
        "b",
        &node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], fw_b),
        mb,
        addr_b,
    );
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 9, 9, b"no");
    sim.send_tun(a, &p);
    assert!(sim.nodes[b].take_tun().is_empty());
    let (lost, switches) = traffic(&mut sim, b, a, 400, (true, true));
    assert_eq!(lost, 0, "replies from a were dropped");
    assert!(switches.len() >= 2, "{switches:?}");
    assert!(stat(&sim, b, |s| &s.fw_drops_in) == 1);
}

#[test]
fn retries_send_distinct_message_1s() {
    let (mut sim, a, b) = pair("");
    let sent: Rc<RefCell<Vec<Vec<u8>>>> = Rc::default();
    let s = sent.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1(&d.data) {
            s.borrow_mut().push(d.data.clone());
            return true;
        }
        false
    }));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
    sim.send_tun(a, &p);
    sim.advance(secs(4), ms(50));
    let sent = sent.borrow();
    assert!(sent.len() >= 5, "{} attempts", sent.len());
    for (i, x) in sent.iter().enumerate() {
        for y in &sent[..i] {
            assert_ne!(x, y);
            // Message 1 has no header; bytes 0..32 are the ephemeral public key.
            assert_ne!(x[..32], y[..32]);
        }
    }
    let open = sim.node(a).with_control(|c| {
        c.tunnels
            .with(ip("10.0.0.2"), |st| st.peer.tunnel().open_round())
            .flatten()
    });
    assert!(open.is_some());
    assert_eq!(sim.node(a).with_control(|c| c.hs.by_index.len()), 1);
}

#[test]
fn message_2_for_a_cancelled_round_is_ignored() {
    let (mut sim, a, b) = pair("");
    let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let h = held.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1(&d.data) {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"cached");
    sim.send_tun(a, &p);
    while held.borrow().len() < 3 {
        sim.advance(ms(10), ms(10));
    }
    let newest = sim
        .node(a)
        .with_control(|c| {
            c.tunnels
                .with(ip("10.0.0.2"), |st| st.peer.tunnel().open_round())
                .flatten()
        })
        .unwrap();
    sim.drop_fn = None;
    let first = held.borrow()[0].clone();
    sim.queue.push_back(first);
    sim.run();
    assert!(!sim.tunnel(a, b), "round 1 was cancelled");
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
    let third = held.borrow()[2].clone();
    sim.queue.push_back(third);
    sim.run();
    assert!(sim.tunnel(a, b));
    assert_eq!(primary(&sim, a, b).local_index, newest);
    assert_eq!(sim.nodes[b].take_tun(), vec![p]);
    assert!(sim.node(a).pending_handshakes().is_empty());
    assert!(sim.node(a).with_control(|c| c.hs.by_index.is_empty()));
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
    assert_eq!(primary(&sim, b, a).remote_index, newest);
    assert!(sim.ping_pong(a, b, 3, 4));
}

fn record_message_1s(sim: &mut Sim, b: usize) -> Rc<RefCell<Vec<Datagram>>> {
    let seen: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let s = seen.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1(&d.data) {
            s.borrow_mut().push(d.clone());
        }
        false
    }));
    seen
}

fn inject(sim: &mut Sim, i: usize, d: &Datagram, now: Now) -> Vec<(SocketAddr, Vec<u8>)> {
    let n = &mut sim.nodes[i];
    let mut data = d.data.clone();
    n.worker.handle_udp(now, d.src, &mut data, &mut n.out);
    std::mem::take(&mut n.out.udp)
}

#[test]
fn replayed_message_1_gets_no_response() {
    let (mut sim, a, b) = pair("");
    let seen = record_message_1s(&mut sim, b);
    assert!(sim.ping_pong(a, b, 1, 2));
    let m1 = seen.borrow()[0].clone();
    let sessions = sim.node(b).tunnels_by_index().len();
    let key: [u8; 32] = primary(&sim, b, a)
        .cs
        .peer_cert
        .certificate
        .public_key()
        .try_into()
        .unwrap();
    let last = sim.node(b).with_control(|c| c.hs.replay.last(&key));
    assert!(last.is_some());
    sim.advance(secs(1), ms(500));
    let now = sim.now;
    for src in [sim.nodes[a].addr, "203.0.113.66:31337".parse().unwrap()] {
        let d = Datagram { src, ..m1.clone() };
        let sent = inject(&mut sim, b, &d, now);
        assert!(sent.is_empty(), "replay answered");
    }
    assert_eq!(stat(&sim, b, |s| &s.handshakes_replayed), 2);
    assert_eq!(sim.node(b).tunnels_by_index().len(), sessions);
    assert_eq!(sim.node(b).with_control(|c| c.hs.replay.last(&key)), last);
    assert_eq!(primary(&sim, b, a).remote(), Some(sim.nodes[a].addr));
    assert!(sim.ping_pong(a, b, 3, 4));

    let (mut sim, a, b) = pair("");
    let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let h = held.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1(&d.data) && h.borrow().is_empty() {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
    sim.advance(ms(400), ms(50));
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4));
    let m1 = held.borrow()[0].clone();
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1, now).is_empty());
    assert_eq!(stat(&sim, b, |s| &s.handshakes_replayed), 1);
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
}

#[test]
fn copies_of_message_1_get_the_same_message_2() {
    let (mut sim, a, b) = pair("");
    let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let h = held.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1(&d.data) {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
    sim.drop_fn = None;
    let m1 = held.borrow()[0].clone();
    let now = sim.now;
    let first = inject(&mut sim, b, &m1, now);
    let other: SocketAddr = "203.0.113.7:4242".parse().unwrap();
    let copy = Datagram {
        src: other,
        ..m1.clone()
    };
    let second = inject(&mut sim, b, &copy, now);
    assert_eq!(first.len(), 1, "one message 2");
    assert_eq!(second.len(), 1, "the copy answered");
    assert_eq!(first[0].0, sim.nodes[a].addr);
    assert_eq!(second[0], (other, first[0].1.clone()), "the same bytes");
    assert_eq!(stat(&sim, b, |s| &s.handshakes_resent), 1);
    assert_eq!(stat(&sim, b, |s| &s.handshakes_replayed), 0);
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
    let src = sim.nodes[b].addr;
    for (dst, data) in first {
        sim.queue.push_back(Datagram { src, dst, data });
    }
    sim.run();
    assert!(sim.tunnel(a, b));
    assert!(sim.ping_pong(a, b, 3, 4));
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1, now).is_empty());
    assert_eq!(stat(&sim, b, |s| &s.handshakes_replayed), 1);
}

#[test]
fn replay_after_responder_restart() {
    let (mut sim, a, b) = pair("");
    let seen = record_message_1s(&mut sim, b);
    assert!(sim.ping_pong(a, b, 1, 2));
    let m1 = seen.borrow()[0].clone();
    sim.drop_fn = None;

    sim.advance(secs(10), secs(1));
    sim.restart(b);
    let now = sim.now;
    let sent = inject(&mut sim, b, &m1, now);
    assert_eq!(sent.len(), 1, "fresh enough: answered");
    assert!(sim.node(b).hostmap.by_vpn_addr(sim.nodes[a].vpn).is_none());
    let hb = sim.node(b).hostmap.read().host_list(sim.nodes[a].vpn)[0].clone();
    assert!(!hb.rx_seen() && !hb.usable());
    let src = sim.nodes[b].addr;
    for (dst, data) in sent {
        sim.queue.push_back(Datagram { src, dst, data });
    }
    sim.run();
    assert!(sim.node(a).pending_handshakes().is_empty());
    sim.advance(
        super::UNCONFIRMED_TIMEOUT + 2 * super::CHECK_INTERVAL,
        secs(1),
    );
    assert!(sim.node(b).hostmap.by_index(hb.local_index).is_some());
    assert!(sim.node(b).hostmap.by_vpn_addr(sim.nodes[a].vpn).is_none());
    sim.advance(super::conn_state::REJECT_AFTER_TIME, secs(5));
    assert!(sim.node(b).hostmap.by_index(hb.local_index).is_none());
    assert!(sim.ping_pong(a, b, 3, 4));

    sim.advance(MAX_CLOCK_SKEW, secs(5));
    sim.restart(b);
    let now = sim.now;
    let sent = inject(&mut sim, b, &m1, now);
    assert!(sent.is_empty());
    assert_eq!(stat(&sim, b, |s| &s.handshakes_stale), 1);
    assert!(sim.node(b).tunnels_by_index().is_empty());
}

#[test]
fn clock_skew_is_rejected() {
    let skew = MAX_CLOCK_SKEW.as_secs() as i64;
    for (ahead, accepted) in [
        (skew + 2, false),
        (-(skew + 2), false),
        (skew - 2, true),
        (-(skew - 2), true),
        (360, false),
        (-360, false),
        (240, true),
        (-240, true),
    ] {
        let (mut sim, a, b) = pair("");
        let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
        let h = held.clone();
        let b_addr = sim.nodes[b].addr;
        sim.drop_fn = Some(Box::new(move |d| {
            if d.dst == b_addr && is_message_1(&d.data) {
                h.borrow_mut().push(d.clone());
                return true;
            }
            false
        }));
        sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
        let m1 = held.borrow()[0].clone();
        let mut now = sim.now;
        now.unix_nanos = (now.unix_nanos as i64 + ahead * 1_000_000_000) as u64;
        let sent = inject(&mut sim, b, &m1, now);
        assert_eq!(!sent.is_empty(), accepted, "{ahead}s");
        assert_eq!(stat(&sim, b, |s| &s.handshakes_stale), u64::from(!accepted));
    }
}

#[test]
fn forged_message_1_is_refused_and_changes_nothing() {
    use crate::handshake::{Credential, Initiator, Pad, StaticKeys};
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let old_b = primary(&sim, b, a);
    let a_cred = sim.node(a).pki.load().credential.clone();
    let b_key = *sim.node(b).pki.load().credential.keys.public();
    let a_key = *a_cred.keys.public();
    let replay_before = sim.node(b).with_control(|c| c.hs.replay.last(&a_key));
    let sessions = sim.node(b).tunnels_by_index().len();

    let other = crate::crypto::dh::generate_private().unwrap();
    let forgers = [
        StaticKeys::new(other.clone()),
        StaticKeys::forged(other, a_key),
    ];
    let future = sim.now.unix_nanos + 240_000_000_000;
    let attacker: SocketAddr = "203.0.113.66:31337".parse().unwrap();
    for keys in forgers {
        let forged = Credential {
            keys,
            ..(*a_cred).clone()
        };
        let (_, pkt) = Initiator::new(
            &forged,
            forged.psks.primary(),
            &b_key,
            0x1234,
            (future, crate::node::path::RolePreference::Either),
            &[],
            Pad::Random,
        )
        .unwrap();
        for src in [attacker, sim.nodes[a].addr] {
            let now = sim.now;
            let d = Datagram {
                src,
                dst: sim.nodes[b].addr,
                data: pkt.clone(),
            };
            let sent = inject(&mut sim, b, &d, now);
            assert!(sent.is_empty(), "forged message 1 answered");
        }
    }
    assert_eq!(sim.node(b).tunnels_by_index().len(), sessions);
    assert!(Arc::ptr_eq(&primary(&sim, b, a), &old_b));
    assert_eq!(old_b.remote(), Some(sim.nodes[a].addr));
    assert_eq!(
        sim.node(b).with_control(|c| c.hs.replay.last(&a_key)),
        replay_before
    );
    assert_eq!(stat(&sim, b, |s| &s.handshakes_completed), 1);
    assert!(sim.ping_pong(a, b, 3, 4));

    let (lost, switches) = traffic(&mut sim, a, b, 150, (true, true));
    assert_eq!(lost, 0);
    assert_eq!(switches.len(), 1);
    let (na, nb) = (primary(&sim, a, b), primary(&sim, b, a));
    assert_eq!(nb.remote_index, na.local_index);
    let last = sim.node(b).with_control(|c| c.hs.replay.last(&a_key));
    assert!(last > replay_before && last < Some(future));
}

#[test]
fn simultaneous_open_converges_on_one_session() {
    let (mut sim, a, b) = pair("");
    let pa = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"a");
    let pb = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"b");
    let mut held = hold_tun(&mut sim, a, &pa);
    held.extend(hold_tun(&mut sim, b, &pb));
    sim.queue.extend(held);
    sim.run();
    assert!(sim.nodes[b].tun_rx.contains(&pa));
    assert!(sim.nodes[a].tun_rx.contains(&pb));
    assert!(sim.ping_pong(a, b, 5, 6));
    let (ha, hb) = (primary(&sim, a, b), primary(&sim, b, a));
    assert_eq!(ha.local_index, hb.remote_index, "same session");
    sim.advance(secs(30), ms(500));
    assert!(sim.ping_pong(a, b, 7, 8));
    assert_eq!(sim.node(a).tunnels_by_index().len(), 1);
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
    let (lost, switches) = traffic(&mut sim, a, b, 300, (true, true));
    assert_eq!(lost, 0);
    assert!(switches.len() >= 2);
}

#[test]
fn backward_clock_jump_recovers_without_wedging_hs_time() {
    let (mut sim, a, b) = pair("");
    let a_key = *sim.node(a).pki.load().credential.keys.public();

    // Small backward step (up to and including MAX_CLOCK_SKEW) stays strictly monotonic;
    // stepping past MAX_CLOCK_SKEW resets to `now`.
    let t1 = sim.node(a).next_handshake_time(sim.now);
    let skew_ns = MAX_CLOCK_SKEW.as_nanos() as u64;
    let at_skew = crate::time::Now {
        mono: sim.now.mono,
        unix_nanos: t1 - skew_ns,
    };
    let t2 = sim.node(a).next_handshake_time(at_skew);
    assert_eq!(t2, t1 + 1, "jump equal to MAX_CLOCK_SKEW stays monotonic");
    let past_skew = crate::time::Now {
        mono: sim.now.mono,
        unix_nanos: t2 - skew_ns - 1,
    };
    let t3 = sim.node(a).next_handshake_time(past_skew);
    assert_eq!(t3, past_skew.unix_nanos, "jump past MAX_CLOCK_SKEW resets");

    // Simulate an RTC-less router booting +10 minutes ahead of the peer.
    let future_offset = (MAX_CLOCK_SKEW.as_secs() + 300) * 1_000_000_000;
    // First learn b's key so a sends msg1 directly.
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(secs(200), secs(1));
    assert!(!sim.tunnel(a, b));
    let real_now = sim.now;
    let a_future = crate::time::Now {
        mono: real_now.mono,
        unix_nanos: real_now.unix_nanos + future_offset,
    };
    let replay_before = sim.node(b).with_control(|c| c.hs.replay.last(&a_key));

    // Generate msg1 with a's wrong future clock and deliver it to b at real_now.
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 3, 4, b"skewed");
    let mut buf = vec![0u8; super::HEADROOM + p.len() + super::TAILROOM];
    buf[super::HEADROOM..super::HEADROOM + p.len()].copy_from_slice(&p);
    let na = &mut sim.nodes[a];
    na.out.udp.clear();
    na.worker
        .handle_tun(a_future, &mut buf, super::HEADROOM, p.len(), &mut na.out);
    let future_m1s: Vec<Datagram> = std::mem::take(&mut na.out.udp)
        .into_iter()
        .map(|(dst, data)| Datagram {
            src: na.addr,
            dst,
            data,
        })
        .collect();
    assert!(!future_m1s.is_empty());
    for d in &future_m1s {
        let sent = inject(&mut sim, b, d, real_now);
        assert!(sent.is_empty(), "future-skew msg1 must be rejected");
    }
    assert!(stat(&sim, b, |s| &s.handshakes_stale) >= 1);
    assert_eq!(
        sim.node(b).with_control(|c| c.hs.replay.last(&a_key)),
        replay_before,
        "rejected future-skew msg1 must not record a timestamp in ReplayTable"
    );

    // NTP steps a's clock backward by >MAX_CLOCK_SKEW to real_now; hs_time resets
    // cleanly and the next handshake completes.
    sim.advance(secs(7), ms(100));
    assert!(sim.ping_pong(a, b, 5, 6));
}
