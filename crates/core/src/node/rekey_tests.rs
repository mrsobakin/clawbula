//! Session lifetime, rekey, and handshake replay tests.

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use super::conn_state::jittered_rekey_after;
use super::send::Msg;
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

/// What `from`'s primary session with `to` is, at this moment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Prim {
    local_index: u32,
    remote_index: u32,
    remote: super::path::Remote,
    initiator: bool,
    vpn_addrs: Vec<IpAddr>,
    peer_key: Vec<u8>,
}

impl Prim {
    fn remote(&self) -> super::path::Remote {
        self.remote
    }
}

fn primary(sim: &Sim, from: usize, to: usize) -> Prim {
    let n = sim.node(from);
    let h = n
        .hostmap()
        .session_by_vpn(sim.nodes[to].vpn)
        .expect("tunnel");
    Prim {
        local_index: h.local_index,
        remote_index: h.remote_index,
        remote: n.remote_of(h.local_index),
        initiator: h.cs.initiator,
        vpn_addrs: h.vpn_addrs.clone(),
        peer_key: h.cs.peer_cert.certificate.public_key().to_vec(),
    }
}

/// Sends `msg` on node `n`'s session `id` by its peer's snapshot.
fn send_on(
    n: &mut super::Node,
    now: Now,
    id: u32,
    msg: Msg<'_>,
    buf: &mut Vec<u8>,
    out: &mut dyn super::Transmit,
) -> bool {
    let snap = n.snap_of(id).expect("a snapshot");
    let (e, c) = n.parts();
    e.send_to(c, now, id, &snap, None, msg, buf, out)
}

fn stat(sim: &Sim, i: usize, f: impl Fn(&super::Stats) -> &u64) -> u64 {
    *f(sim.node(i).stats())
}

use crate::wiretap::{Sent, is_handshake, is_message_1};

/// A head or tail of message 1.
fn is_message_1_part(data: &[u8]) -> bool {
    matches!(
        crate::wiretap::kind(data),
        Some(Sent::Msg1 | Sent::Msg1Tail)
    )
}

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
        if let Some(h) = sim.node(a).hostmap().session_by_vpn(vb)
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
        assert!(primary(&sim, init, resp).initiator);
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
        assert!(hi.initiator && !hr.initiator);
        for i in [a, b] {
            assert!(sim.node(i).tunnels_by_index().len() <= 2);
        }
        // Only a switch's `previous` expires (at `REJECT_AFTER_TIME`,
        // unless the next switch evicts it first), never the primary.
        for i in [a, b] {
            assert!(stat(&sim, i, |s| &s.sessions_expired) <= n);
        }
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
    assert!(primary(&sim, b, a).initiator);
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
    n.node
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
    // The old sessions stay as `previous` until they expire (or a later
    // switch evicts them).
    sim.advance(secs(30), ms(500));
    assert!(sim.node(a).hostmap().by_index(old_a.local_index).is_some());
    sim.advance(super::conn_state::REJECT_AFTER_TIME, ms(500));
    assert!(sim.node(a).hostmap().by_index(old_a.local_index).is_none());
    assert!(sim.node(b).hostmap().by_index(old_b.local_index).is_none());
    assert!(sim.ping_pong(a, b, 5, 6));
}

#[test]
fn collecting_rekey_halves_leaves_the_data_path_unlocked() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let old = primary(&sim, a, b).local_index;
    sim.advance(secs(139), secs(1));
    let parts: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let captured = parts.clone();
    let addr = sim.nodes[a].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == addr
            && matches!(
                crate::wiretap::kind(&d.data),
                Some(Sent::Msg2 | Sent::Msg2Tail)
            )
        {
            captured.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    sim.send_tun(
        a,
        &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"rekey"),
    );
    sim.advance(ms(100), ms(100));
    sim.drop_fn = None;
    assert_eq!(parts.borrow().len(), 2);
    assert_eq!(primary(&sim, a, b).local_index, old);
    sim.with_node(a, |n, now, out| {
        assert!(
            n.hostmap().any_held(),
            "reading the primary locked the cell"
        );
        n.release_cells();
        for mut d in parts.take() {
            n.handle_udp(now, d.src, &mut d.data, out);
            assert!(!n.hostmap().any_held(), "message 2 took a peer lock");
        }
        n.finish_released(now, out);
    });
    assert_ne!(primary(&sim, a, b).local_index, old);
    assert!(sim.ping_pong(a, b, 3, 4));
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
    while sim.now.mono < end && primary(&sim, a, b).remote().addr() != Some(new) {
        sim.ping_pong(b, a, 2, 1);
        sim.advance(
            std::time::Duration::from_millis(100),
            std::time::Duration::from_millis(100),
        );
    }
    assert_eq!(primary(&sim, a, b).remote().addr(), Some(new));
    sim.nodes[a].tun_rx.clear();
    assert_eq!(late.src, old_addr);
    let idx = sim.node(a).unmask_index(&mut late.data.clone());
    let alive = sim.node(a).hostmap().by_index(idx).is_some();
    sim.queue.push_back(late);
    sim.run();
    assert_eq!(
        sim.nodes[a].take_tun().len(),
        usize::from(alive),
        "the late packet is delivered while its session lives"
    );
    assert_eq!(
        primary(&sim, a, b).remote().addr(),
        Some(new),
        "but moves nothing"
    );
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
        primary(&sim, a, b).remote().addr(),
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
    assert_eq!(primary(&sim, a, b).remote().addr(), Some(sim.nodes[b].addr));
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
        send_on(n, now, hi.local_index, msg, &mut buf, out);
    });
    assert_ne!(primary(&sim, a, b).remote().addr(), Some(new));
    sim.queue.extend(held);
    sim.run();
    assert_eq!(primary(&sim, a, b).remote().addr(), Some(new));
}

#[test]
fn responder_switches_only_after_the_initiator_confirms() {
    let (mut sim, a, b) = pair("");
    assert!(sim.ping_pong(a, b, 1, 2));
    let old_b = primary(&sim, b, a);
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| d.dst == b_addr && !is_handshake(&d.data)));
    sim.with_node(a, |n, now, out| {
        n.with_control(|e, ctl| {
            let hi = ctl.hostmap.by_vpn_addr(ip("10.0.0.2")).unwrap();
            e.start_rekey(ctl, now, hi, super::tunnel::Why::Age, out);
        })
    });
    assert_eq!(
        sim.node(b).tunnels_by_index().len(),
        2,
        "b has the new session"
    );
    assert!(
        (primary(&sim, b, a)).local_index == (old_b).local_index,
        "but still sends on the old one"
    );
    let p = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"old");
    sim.nodes[a].tun_rx.clear();
    sim.send_tun(b, &p);
    assert_eq!(sim.nodes[a].take_tun(), vec![p]);
    sim.drop_fn = None;
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!((primary(&sim, b, a)).local_index != (old_b).local_index);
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
        n.with_control(|e, ctl| {
            let hi = ctl.hostmap.by_vpn_addr(ip("10.0.0.2")).unwrap();
            e.start_rekey(ctl, now, hi, super::tunnel::Why::Age, out);
        })
    });
    assert!((primary(&sim, b, a)).local_index == (old_b).local_index);
    sim.drop_fn = None;
    sim.with_node(b, |n, now, out| {
        let mut buf = vec![0u8; super::MTU + HEADROOM + TAILROOM];
        let msg = Msg::new(Inner::TestRequest, &[]);
        send_on(n, now, old_b.local_index, msg, &mut buf, out);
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
    let open = sim.node(a).read(|c| {
        c.tunnels
            .get(ip("10.0.0.2"))
            .and_then(|st| st.peer.tunnel().open_round())
    });
    assert!(open.is_some());
    // The open round and the certificate request riding along with it.
    assert_eq!(sim.node(a).read(|c| c.hs.by_index.len()), 2);
}

#[test]
fn message_2_for_a_cancelled_round_is_ignored() {
    let (mut sim, a, b) = pair("");
    let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let h = held.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1_part(&d.data) {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"cached");
    sim.send_tun(a, &p);
    // Three rounds, each a head and a tail.
    while held.borrow().len() < 6 {
        sim.advance(ms(10), ms(10));
    }
    let newest = sim
        .node(a)
        .read(|c| {
            c.tunnels
                .get(ip("10.0.0.2"))
                .and_then(|st| st.peer.tunnel().open_round())
        })
        .unwrap();
    sim.drop_fn = None;
    sim.queue.extend(held.borrow()[..2].iter().cloned());
    sim.run();
    assert!(!sim.tunnel(a, b), "round 1 was cancelled");
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
    sim.queue.extend(held.borrow()[4..6].iter().cloned());
    sim.run();
    assert!(sim.tunnel(a, b));
    assert_eq!(primary(&sim, a, b).local_index, newest);
    assert_eq!(sim.nodes[b].take_tun(), vec![p]);
    assert!(sim.node(a).pending_handshakes().is_empty());
    assert!(sim.node(a).read(|c| c.hs.by_index.is_empty()));
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
    assert_eq!(primary(&sim, b, a).remote_index, newest);
    assert!(sim.ping_pong(a, b, 3, 4));
}

fn record_message_1s(sim: &mut Sim, b: usize) -> Rc<RefCell<Vec<Datagram>>> {
    let seen: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let s = seen.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1_part(&d.data) {
            s.borrow_mut().push(d.clone());
        }
        false
    }));
    seen
}

fn inject(sim: &mut Sim, i: usize, d: &Datagram, now: Now) -> Vec<(SocketAddr, Vec<u8>)> {
    // At the injection's own clock.
    let at = std::mem::replace(&mut sim.now, now);
    sim.receive(i, d.src, &mut d.data.clone());
    sim.now = at;
    std::mem::take(&mut sim.nodes[i].out.udp)
}

/// Injects every datagram of `ds` from `src` (or each one's own source),
/// collecting what `i` sends.
fn inject_all(
    sim: &mut Sim,
    i: usize,
    ds: &[Datagram],
    src: Option<SocketAddr>,
    now: Now,
) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut sent = Vec::new();
    for d in ds {
        let d = Datagram {
            src: src.unwrap_or(d.src),
            ..d.clone()
        };
        sent.extend(inject(sim, i, &d, now));
    }
    sent
}

#[test]
fn replayed_message_1_gets_no_response() {
    let (mut sim, a, b) = pair("");
    let seen = record_message_1s(&mut sim, b);
    assert!(sim.ping_pong(a, b, 1, 2));
    let m1 = seen.borrow()[..2].to_vec();
    let sessions = sim.node(b).tunnels_by_index().len();
    let key: [u8; 32] = primary(&sim, b, a).peer_key.try_into().unwrap();
    let last = sim.node(b).read(|c| c.hs.replay.last(&key));
    assert!(last.is_some());
    sim.advance(secs(1), ms(500));
    let now = sim.now;
    for src in [sim.nodes[a].addr, "203.0.113.66:31337".parse().unwrap()] {
        let sent = inject_all(&mut sim, b, &m1, Some(src), now);
        assert!(sent.is_empty(), "replay answered");
    }
    assert_eq!(stat(&sim, b, |s| &s.handshakes_replayed), 2);
    assert_eq!(sim.node(b).tunnels_by_index().len(), sessions);
    assert_eq!(sim.node(b).read(|c| c.hs.replay.last(&key)), last);
    assert_eq!(primary(&sim, b, a).remote().addr(), Some(sim.nodes[a].addr));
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
        if d.dst == b_addr && is_message_1_part(&d.data) {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
    sim.drop_fn = None;
    let m1 = held.borrow()[..2].to_vec();
    let now = sim.now;
    let first = inject_all(&mut sim, b, &m1, None, now);
    let other: SocketAddr = "203.0.113.7:4242".parse().unwrap();
    let second = inject_all(&mut sim, b, &m1, Some(other), now);
    assert_eq!(first.len(), 2, "one message 2: p1 and p2");
    assert_eq!(second.len(), 2, "the copies answered");
    assert!(first.iter().all(|(to, _)| *to == sim.nodes[a].addr));
    for (f, s) in first.iter().zip(&second) {
        assert_eq!(*s, (other, f.1.clone()), "the same bytes");
    }
    assert_eq!(stat(&sim, b, |s| &s.handshakes_resent), 2);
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
    assert!(inject_all(&mut sim, b, &m1, None, now).is_empty());
    assert_eq!(stat(&sim, b, |s| &s.handshakes_replayed), 1);
}

#[test]
fn replay_after_responder_restart() {
    let (mut sim, a, b) = pair("");
    let seen = record_message_1s(&mut sim, b);
    assert!(sim.ping_pong(a, b, 1, 2));
    let m1 = seen.borrow()[..2].to_vec();
    sim.drop_fn = None;

    sim.advance(secs(10), secs(1));
    sim.restart(b);
    let now = sim.now;
    let sent = inject_all(&mut sim, b, &m1, None, now);
    assert_eq!(sent.len(), 2, "fresh enough: answered");
    assert!(
        sim.node(b)
            .hostmap()
            .session_by_vpn(sim.nodes[a].vpn)
            .is_none()
    );
    let hb = sim.node(b).hostmap().host_list(sim.nodes[a].vpn)[0];
    {
        let s = sim.node(b).hostmap().get(hb).unwrap();
        assert!(!s.rx_seen() && !s.usable());
    }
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
    assert!(sim.node(b).hostmap().by_index(hb).is_some());
    assert!(
        sim.node(b)
            .hostmap()
            .session_by_vpn(sim.nodes[a].vpn)
            .is_none()
    );
    sim.advance(super::conn_state::REJECT_AFTER_TIME, secs(5));
    assert!(sim.node(b).hostmap().by_index(hb).is_none());
    assert!(sim.ping_pong(a, b, 3, 4));

    sim.advance(MAX_CLOCK_SKEW, secs(5));
    sim.restart(b);
    let now = sim.now;
    let sent = inject_all(&mut sim, b, &m1, None, now);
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
            if d.dst == b_addr && is_message_1_part(&d.data) {
                h.borrow_mut().push(d.clone());
                return true;
            }
            false
        }));
        sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
        let m1 = held.borrow()[..2].to_vec();
        let mut now = sim.now;
        now.unix_nanos = (now.unix_nanos as i64 + ahead * 1_000_000_000) as u64;
        let sent = inject_all(&mut sim, b, &m1, None, now);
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
    let a_cred = sim.node(a).pki.credential.clone();
    let b_key = *sim.node(b).pki.credential.keys.public();
    let a_key = *a_cred.keys.public();
    let replay_before = sim.node(b).read(|c| c.hs.replay.last(&a_key));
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
        let (_, head, tail) = Initiator::new(
            &forged,
            forged.psks.primary(),
            &b_key,
            0x1234,
            (future, crate::node::path::RolePreference::Either, 0),
            &[],
            Pad::Random,
        )
        .unwrap();
        for src in [attacker, sim.nodes[a].addr] {
            for pkt in [&head, &tail] {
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
    }
    assert_eq!(sim.node(b).tunnels_by_index().len(), sessions);
    assert!((primary(&sim, b, a)).local_index == (old_b).local_index);
    assert_eq!(old_b.remote().addr(), Some(sim.nodes[a].addr));
    assert_eq!(
        sim.node(b).read(|c| c.hs.replay.last(&a_key)),
        replay_before
    );
    assert_eq!(stat(&sim, b, |s| &s.handshakes_completed), 1);
    assert!(sim.ping_pong(a, b, 3, 4));

    let (lost, switches) = traffic(&mut sim, a, b, 150, (true, true));
    assert_eq!(lost, 0);
    assert_eq!(switches.len(), 1);
    let (na, nb) = (primary(&sim, a, b), primary(&sim, b, a));
    assert_eq!(nb.remote_index, na.local_index);
    let last = sim.node(b).read(|c| c.hs.replay.last(&a_key));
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
    let a_key = *sim.node(a).pki.credential.keys.public();

    // Small backward step (up to and including MAX_CLOCK_SKEW) stays strictly monotonic;
    // stepping past MAX_CLOCK_SKEW resets to `now`.
    let t1 = {
        let now = sim.now;
        super::handshake_mgr::next_handshake_time(&mut sim.node_mut(a).ctl.hs.time, now)
    };
    let skew_ns = MAX_CLOCK_SKEW.as_nanos() as u64;
    let at_skew = crate::time::Now {
        mono: sim.now.mono,
        unix_nanos: t1 - skew_ns,
    };
    let t2 = {
        let now = at_skew;
        super::handshake_mgr::next_handshake_time(&mut sim.node_mut(a).ctl.hs.time, now)
    };
    assert_eq!(t2, t1 + 1, "jump equal to MAX_CLOCK_SKEW stays monotonic");
    let past_skew = crate::time::Now {
        mono: sim.now.mono,
        unix_nanos: t2 - skew_ns - 1,
    };
    let t3 = {
        let now = past_skew;
        super::handshake_mgr::next_handshake_time(&mut sim.node_mut(a).ctl.hs.time, now)
    };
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
    let replay_before = sim.node(b).read(|c| c.hs.replay.last(&a_key));

    // Generate msg1 with a's wrong future clock and deliver it to b at real_now.
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 3, 4, b"skewed");
    let mut buf = vec![0u8; super::HEADROOM + p.len() + super::TAILROOM];
    buf[super::HEADROOM..super::HEADROOM + p.len()].copy_from_slice(&p);
    let na = &mut sim.nodes[a];
    na.out.udp.clear();
    na.node
        .handle_tun(a_future, &mut buf, super::HEADROOM, p.len(), &mut na.out);
    // Its message 1, built with the control lock released, at that clock.
    let at = std::mem::replace(&mut sim.now, a_future);
    sim.finish_released(a);
    sim.now = at;
    let na = &mut sim.nodes[a];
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
        sim.node(b).read(|c| c.hs.replay.last(&a_key)),
        replay_before,
        "rejected future-skew msg1 must not record a timestamp in ReplayTable"
    );

    // NTP steps a's clock backward by >MAX_CLOCK_SKEW to real_now; hs_time resets
    // cleanly and the next handshake completes.
    sim.advance(secs(7), ms(100));
    assert!(sim.ping_pong(a, b, 5, 6));
}

/// Holds `a`'s first message 1 (head and tail) to `b`, then lets traffic
/// flow again.
fn held_message_1(sim: &mut Sim, a: usize, b: usize) -> Vec<Datagram> {
    let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let h = held.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1_part(&d.data) {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
    sim.drop_fn = None;
    let m1 = held.borrow()[..2].to_vec();
    assert!(is_message_1(&m1[0].data));
    m1
}

fn registry_ok(sim: &Sim, i: usize) -> (usize, usize) {
    sim.node(i).read(|c| {
        c.hs.by_index.check().unwrap();
        c.hs.by_index.halves()
    })
}

#[test]
fn only_exact_tail_copies_get_p2_again() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    let first = inject_all(&mut sim, b, &m1, None, now);
    assert_eq!(first.len(), 2);
    assert_eq!(registry_ok(&sim, b), (0, 1), "one answered message 1");
    let p2 = &first[1].1;
    let tail = &m1[1];
    // Not the tail: truncated, extended, or altered (same length, another
    // SHA-256). None amplifies or changes anything.
    let mut probes = vec![tail.data[..tail.data.len() - 1].to_vec()];
    let mut v = tail.data.clone();
    v.push(0);
    probes.push(v);
    for pos in [4, 100, tail.data.len() - 1] {
        let mut v = tail.data.clone();
        v[pos] ^= 1;
        probes.push(v);
    }
    for data in probes {
        let d = Datagram {
            data,
            ..tail.clone()
        };
        assert!(inject(&mut sim, b, &d, now).is_empty());
    }
    assert_eq!(stat(&sim, b, |s| &s.handshakes_resent), 0);
    // An exact copy gets the same `p2`, at most `MAX_RESENDS` times in all.
    let other: SocketAddr = "203.0.113.9:4242".parse().unwrap();
    let mut resent = Vec::new();
    for _ in 0..20 {
        resent.extend(inject_all(&mut sim, b, &m1[1..], Some(other), now));
    }
    let cap = usize::from(super::session::Reply::MAX_RESENDS);
    assert_eq!(resent.len(), cap);
    assert!(resent.iter().all(|r| *r == (other, p2.clone())));
    assert_eq!(stat(&sim, b, |s| &s.handshakes_resent), cap as u64);
    assert_eq!(sim.node(b).tunnels_by_index().len(), 1);
    // The initiator completes; confirmation deregisters the tail id.
    let src = sim.nodes[b].addr;
    for (dst, data) in first {
        sim.queue.push_back(Datagram { src, dst, data });
    }
    sim.run();
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4));
    assert_eq!(registry_ok(&sim, b), (0, 0));
    let now = sim.now;
    assert!(inject(&mut sim, b, tail, now).is_empty());
}

#[test]
fn a_head_waits_for_its_tail_only_so_long() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    // A head alone gets nothing and changes no replay state.
    let key = *sim.node(a).pki.credential.keys.public();
    assert!(inject(&mut sim, b, &m1[0], now).is_empty());
    assert_eq!(registry_ok(&sim, b), (1, 0));
    assert_eq!(sim.node(b).read(|c| c.hs.replay.last(&key)), None);
    // Copies of it along other paths are recorded, not answered.
    for port in [1, 2, 3, 4, 5] {
        let src = SocketAddr::new(ip("203.0.113.9"), port);
        let d = Datagram {
            src,
            ..m1[0].clone()
        };
        assert!(inject(&mut sim, b, &d, now).is_empty());
    }
    assert_eq!(registry_ok(&sim, b), (1, 0));
    // A tail after the head expired gets nothing.
    sim.drop_fn = Some(Box::new(|_| true));
    sim.advance(super::handshake_mgr::HALF_TTL + ms(100), ms(100));
    sim.drop_fn = None;
    assert_eq!(registry_ok(&sim, b), (0, 0));
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1[1], now).is_empty());
    assert!(sim.node(b).tunnels_by_index().is_empty());
    assert_eq!(sim.node(b).read(|c| c.hs.replay.last(&key)), None);
}

#[test]
fn head_copies_get_p1_on_every_path() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    let paths: Vec<SocketAddr> = (1..=6)
        .map(|p| SocketAddr::new(ip("203.0.113.9"), p))
        .collect();
    assert!(inject(&mut sim, b, &m1[0], now).is_empty());
    for &src in &paths {
        let d = Datagram {
            src,
            ..m1[0].clone()
        };
        assert!(inject(&mut sim, b, &d, now).is_empty());
    }
    let sent = inject(&mut sim, b, &m1[1], now);
    // `p1` on the first head's path and three more (four in all), `p2` on
    // the tail's.
    let a_addr = sim.nodes[a].addr;
    let mut want: Vec<SocketAddr> = vec![a_addr];
    want.extend(&paths[..super::halves::MAX_HEAD_VIAS - 1]);
    want.push(a_addr);
    assert_eq!(sent.iter().map(|s| s.0).collect::<Vec<_>>(), want);
    assert!(
        sent[..4].windows(2).all(|w| w[0].1 == w[1].1),
        "the same p1"
    );
    assert_ne!(sent[0].1, sent[4].1);
}

#[test]
fn halves_of_two_replies_recover() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    let first = inject_all(&mut sim, b, &m1, None, now);
    sim.restart(b);
    let now = sim.now;
    let second = inject_all(&mut sim, b, &m1, None, now);
    assert_eq!((first.len(), second.len()), (2, 2));
    assert_ne!(first[1].1, second[1].1);
    let src = sim.nodes[b].addr;
    let deliver = |sim: &mut Sim, data: &[u8]| {
        let d = Datagram {
            src,
            dst: sim.nodes[a].addr,
            data: data.to_vec(),
        };
        let now = sim.now;
        inject(sim, a, &d, now)
    };
    // The old reply's `p1`, then the new reply's `p2`: they do not open
    // together, so the newer half waits for its partner.
    deliver(&mut sim, &first[0].1);
    deliver(&mut sim, &second[1].1);
    assert!(!sim.tunnel(a, b));
    let rejected = stat(&sim, a, |s| &s.handshakes_msg2_rejected);
    assert_eq!(rejected, 1);
    deliver(&mut sim, &second[0].1);
    sim.run();
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4));
    assert_eq!(
        primary(&sim, a, b).remote_index,
        primary(&sim, b, a).local_index
    );
}

#[test]
fn a_tail_that_overtakes_its_head_is_answered() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1[1], now).is_empty(), "a tail alone");
    assert_eq!(sim.node(b).orphan_tails().len(), 1);
    let sent = inject(&mut sim, b, &m1[0], now);
    assert_eq!(sent.len(), 2, "p1 and p2 once the head comes");
    assert_eq!(sim.node(b).orphan_tails().len(), 0);
    assert_eq!(registry_ok(&sim, b), (0, 1));
    let src = sim.nodes[b].addr;
    for (dst, data) in sent {
        sim.queue.push_back(Datagram { src, dst, data });
    }
    sim.run();
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4));
    // Held no longer than a head waits.
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1[1], now).is_empty());
    sim.drop_fn = Some(Box::new(|_| true));
    sim.advance(super::handshake_mgr::HALF_TTL + ms(100), ms(100));
    sim.drop_fn = None;
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1[0], now).is_empty());
}

/// `a`'s message 1 rounds to `b` (head, tail), held from `b` until `n`
/// rounds went out.
fn held_rounds(sim: &mut Sim, a: usize, b: usize, n: usize) -> Vec<Vec<Datagram>> {
    let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let h = held.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1_part(&d.data) {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x"));
    for _ in 0..200 {
        if held.borrow().len() >= 2 * n {
            break;
        }
        sim.advance(ms(100), ms(100));
    }
    sim.drop_fn = None;
    let rounds: Vec<Vec<Datagram>> = held.borrow()[..2 * n]
        .chunks(2)
        .map(|c| c.to_vec())
        .collect();
    assert!(
        rounds
            .iter()
            .all(|r| is_message_1(&r[0].data) && !is_message_1(&r[1].data))
    );
    rounds
}

/// `a`'s next message 1 to `b` (a rekey of their tunnel), held from `b`.
fn held_rekey(sim: &mut Sim, a: usize, b: usize) -> Vec<Datagram> {
    let held: Rc<RefCell<Vec<Datagram>>> = Rc::default();
    let h = held.clone();
    let b_addr = sim.nodes[b].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == b_addr && is_message_1_part(&d.data) {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    let hi = primary(sim, a, b);
    assert!(hi.initiator);
    sim.with_node(a, |n, now, _| {
        let (e, c) = n.parts();
        e.request_rekey(c, now, hi.local_index)
    });
    for _ in 0..50 {
        if held.borrow().len() >= 2 {
            break;
        }
        sim.advance(ms(100), ms(100));
    }
    sim.drop_fn = None;
    let m1 = held.borrow()[..2].to_vec();
    assert!(is_message_1(&m1[0].data) && !is_message_1(&m1[1].data));
    m1
}

/// A datagram like `d` with other bytes.
fn with_data(d: &Datagram, data: Vec<u8>) -> Datagram {
    Datagram { data, ..d.clone() }
}

#[test]
fn an_invalid_ml_kem_key_is_refused_at_the_node() {
    use crate::handshake::{Fixed, Initiator, Pad};
    let (mut sim, a, b) = pair("");
    let a_cred = sim.node(a).pki.credential.clone();
    let b_key = *sim.node(b).pki.credential.keys.public();
    let a_key = *a_cred.keys.public();
    let fixed = Fixed {
        bad_ek: true,
        ..Default::default()
    };
    let hello = (
        sim.now.unix_nanos,
        crate::node::path::RolePreference::Either,
        0,
    );
    let (_, head, tail) = Initiator::new_with(
        &a_cred,
        a_cred.psks.primary(),
        &b_key,
        0x77,
        hello,
        &[],
        Pad::Random,
        fixed,
    )
    .unwrap();
    let src = sim.nodes[a].addr;
    let dst = sim.nodes[b].addr;
    let now = sim.now;
    for data in [head, tail.clone()] {
        assert!(inject(&mut sim, b, &Datagram { src, dst, data }, now).is_empty());
    }
    assert_eq!(stat(&sim, b, |s| &s.handshakes_bad_kem_key), 1);
    assert!(sim.node(b).tunnels_by_index().is_empty());
    assert_eq!(sim.node(b).read(|c| c.hs.replay.last(&a_key)), None);
    // The head is taken; its tail id is absorbed, so copies change nothing.
    assert_eq!(registry_ok(&sim, b), (0, 0));
    assert!(
        inject(
            &mut sim,
            b,
            &Datagram {
                src,
                dst,
                data: tail
            },
            now
        )
        .is_empty()
    );
    assert_eq!(stat(&sim, b, |s| &s.handshakes_bad_kem_key), 1);
    // An honest round still gets through.
    assert!(sim.ping_pong(a, b, 1, 2));
}

#[test]
fn forged_tails_leave_the_head_waiting() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1[0], now).is_empty());
    for i in 0..8 {
        let mut t = m1[1].data.clone();
        t[100 + i] ^= 1;
        assert!(inject(&mut sim, b, &with_data(&m1[1], t), now).is_empty());
        assert_eq!(registry_ok(&sim, b), (1, 0), "{i}");
    }
    // Witness: the real tail is still answered.
    assert_eq!(inject(&mut sim, b, &m1[1], now).len(), 2);
    assert_eq!(registry_ok(&sim, b), (0, 1));
}

#[test]
fn a_newer_round_absorbs_the_older_heads_tail() {
    let (mut sim, a, b) = pair("");
    let rounds = held_rounds(&mut sim, a, b, 2);
    let now = sim.now;
    assert!(inject(&mut sim, b, &rounds[0][0], now).is_empty());
    assert!(inject(&mut sim, b, &rounds[1][0], now).is_empty());
    assert_eq!(registry_ok(&sim, b), (1, 0));
    // The older head again is no copy of anything waiting: refused as older.
    assert!(inject(&mut sim, b, &rounds[0][0], now).is_empty());
    assert_eq!(registry_ok(&sim, b), (1, 0));
    // Its tail matches nothing waiting: not answered.
    assert!(inject(&mut sim, b, &rounds[0][1], now).is_empty());
    assert_eq!(registry_ok(&sim, b), (1, 0));
    assert_eq!(inject(&mut sim, b, &rounds[1][1], now).len(), 2);
    assert_eq!(registry_ok(&sim, b), (0, 1));
}

/// `head` re-signed (valid `mac1`, same `e`) after `edit`.
fn forge_head(sim: &Sim, a: usize, b: usize, head: &[u8], edit: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    let cred = sim.node(a).pki.credential.clone();
    let b_key = *sim.node(b).pki.credential.keys.public();
    let mac = crate::crypto::noise::MAC_LEN;
    let mut body = head[..head.len() - mac].to_vec();
    edit(&mut body);
    let m = cred.psks.primary().keys().mac1(&b_key, &body);
    body.extend_from_slice(&m);
    let e = crate::handshake::head_ephemeral(&cred_of(sim, b), head);
    assert!(e.is_some() && crate::handshake::head_ephemeral(&cred_of(sim, b), &body) == e);
    body
}

fn cred_of(sim: &Sim, i: usize) -> crate::handshake::Credential {
    (*sim.node(i).pki.credential).clone()
}

#[test]
fn only_exact_head_copies_get_p1() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let head = &m1[0];
    let len = head.data.len();
    let floor = crate::wire::HS_FLOOR;
    let forged: Vec<Vec<u8>> = vec![
        // Same length, another SHA-256.
        forge_head(&sim, a, b, &head.data, |body| body[200] ^= 1),
        // One byte shorter or longer, still of message 1 length.
        forge_head(&sim, a, b, &head.data, |body| {
            if len > floor {
                body.pop();
            } else {
                body.push(0);
            }
        }),
    ];
    let liar: SocketAddr = "203.0.113.66:1".parse().unwrap();
    let copier: SocketAddr = "203.0.113.67:1".parse().unwrap();
    let now = sim.now;
    // While the head waits: only the exact copy's path is recorded.
    assert!(inject(&mut sim, b, head, now).is_empty());
    for f in &forged {
        let d = Datagram {
            src: liar,
            ..with_data(head, f.clone())
        };
        assert!(inject(&mut sim, b, &d, now).is_empty());
    }
    let copy = Datagram {
        src: copier,
        ..head.clone()
    };
    assert!(inject(&mut sim, b, &copy, now).is_empty());
    let sent = inject(&mut sim, b, &m1[1], now);
    let a_addr = sim.nodes[a].addr;
    let to: Vec<SocketAddr> = sent.iter().map(|s| s.0).collect();
    assert_eq!(to, vec![a_addr, copier, a_addr], "p1, p1, p2");
    // Once answered: a forgery gets nothing, an exact copy the cached `p1`.
    for f in &forged {
        let d = Datagram {
            src: liar,
            ..with_data(head, f.clone())
        };
        assert!(inject(&mut sim, b, &d, now).is_empty());
    }
    assert_eq!(stat(&sim, b, |s| &s.handshakes_resent), 0);
    let again = inject(&mut sim, b, &copy, now);
    assert_eq!(again, vec![(copier, sent[0].1.clone())]);
    assert_eq!(stat(&sim, b, |s| &s.handshakes_resent), 1);
    assert_eq!(registry_ok(&sim, b), (0, 1));
}

#[test]
fn an_answered_tail_id_goes_with_its_waiting_session() {
    // Expiry: the initiator never hears back.
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    assert_eq!(inject_all(&mut sim, b, &m1, None, now).len(), 2);
    assert_eq!(registry_ok(&sim, b), (0, 1));
    let b_addr = sim.nodes[b].addr;
    let a_addr = sim.nodes[a].addr;
    sim.drop_fn = Some(Box::new(move |d| d.dst == b_addr || d.dst == a_addr));
    sim.advance(REJECT_AFTER_TIME - secs(5), secs(1));
    assert_eq!(registry_ok(&sim, b), (0, 1), "still waiting");
    sim.advance(secs(10), secs(1));
    sim.drop_fn = None;
    assert!(sim.node(b).tunnels_by_index().is_empty(), "expired");
    assert_eq!(registry_ok(&sim, b), (0, 0));
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1[1], now).is_empty());

    // Eviction: a newer message 1 answered replaces the waiting session.
    let (mut sim, a, b) = pair("");
    let rounds = held_rounds(&mut sim, a, b, 2);
    let now = sim.now;
    assert_eq!(inject_all(&mut sim, b, &rounds[0], None, now).len(), 2);
    assert_eq!(inject_all(&mut sim, b, &rounds[1], None, now).len(), 2);
    assert_eq!(registry_ok(&sim, b), (0, 1), "only the newer reply");
    let old_id = crate::wire::index(&rounds[0][1].data).unwrap();
    let new_id = crate::wire::index(&rounds[1][1].data).unwrap();
    let reg = &sim.node(b).ctl.hs.by_index;
    assert!(reg.kind(old_id).is_none());
    assert!(matches!(
        reg.kind(new_id),
        Some(super::halves::PendingKind::Reply(_))
    ));
    assert!(inject(&mut sim, b, &rounds[0][1], now).is_empty());

    // Crossing: both open at once; whichever reply loses goes too.
    let (mut sim, a, b) = pair("");
    let pa = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"a");
    let pb = udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 2, 1, b"b");
    let mut held = hold_tun(&mut sim, a, &pa);
    held.extend(hold_tun(&mut sim, b, &pb));
    sim.queue.extend(held);
    sim.run();
    assert!(sim.ping_pong(a, b, 5, 6));
    assert_eq!(
        stat(&sim, a, |s| &s.handshakes_crossed) + stat(&sim, b, |s| &s.handshakes_crossed),
        1
    );
    sim.advance(super::handshake_mgr::HALF_TTL + ms(100), ms(100));
    assert_eq!(registry_ok(&sim, a), (0, 0));
    assert_eq!(registry_ok(&sim, b), (0, 0));
}

/// Holds `bytes` in `i`'s orphan buffer as if it came along `via`.
fn hold_orphan(sim: &mut Sim, i: usize, bytes: &[u8], via: super::halves::OrphanVia) {
    let now = sim.now.mono;
    sim.node_mut(i)
        .ctl
        .hs
        .orphan_tails
        .hold(bytes, via, now)
        .unwrap();
}

#[test]
fn orphans_on_refused_paths_never_open() {
    use super::halves::OrphanVia;
    let denied: SocketAddr = "198.51.100.7:4242".parse().unwrap();
    let (mut sim, a, b) = pair("[lighthouse.remote_allow_list]\n\"198.51.100.7/32\" = false\n");
    assert!(sim.ping_pong(a, b, 1, 2));
    let hop = primary(&sim, b, a);
    // A fresh round under the live tunnel.
    let m1 = held_rekey(&mut sim, a, b);
    let gone = OrphanVia::Relayed {
        addr: denied,
        hop: 0xdead,
        hop_vpn: ip("10.0.0.1"),
        stamp: ip("10.0.0.1"),
        own: true,
    };
    let unaccepted = OrphanVia::Relayed {
        addr: sim.nodes[a].addr,
        hop: hop.local_index,
        hop_vpn: hop.vpn_addrs[0],
        stamp: ip("10.0.0.1"),
        own: false,
    };
    for via in [OrphanVia::Direct(denied), gone, unaccepted] {
        hold_orphan(&mut sim, b, &m1[1].data, via);
    }
    let now = sim.now;
    let sent = inject(&mut sim, b, &m1[0], now);
    assert!(sent.is_empty(), "no refused path opens the tail: {sent:?}");
    assert_eq!(sim.node(b).orphan_tails().len(), 0, "all taken");
    assert_eq!(registry_ok(&sim, b).0, 1, "the head still waits");
    // The real tail on an allowed path still opens it.
    assert_eq!(inject(&mut sim, b, &m1[1], now).len(), 2);
}

#[test]
fn a_forged_orphan_does_not_shadow_the_real_tail() {
    use super::halves::OrphanVia;
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let spoofed: Vec<SocketAddr> = (1..=3)
        .map(|i| SocketAddr::new(ip(&format!("203.0.113.{i}")), 7))
        .collect();
    // Forgeries under the real tail id from other sources: eight before
    // the real tail, and two more after it.
    let before = 8;
    let forged: Vec<Vec<u8>> = (0..before + 2)
        .map(|i| {
            let mut t = m1[1].data.clone();
            t[50 + i] ^= 0x80;
            t
        })
        .collect();
    let forger = |i: usize| SocketAddr::new(ip(&format!("192.0.2.{i}")), 9);
    for (i, t) in forged[..before].iter().enumerate() {
        hold_orphan(&mut sim, b, t, OrphanVia::Direct(forger(i)));
    }
    let now = sim.now;
    assert!(
        inject(&mut sim, b, &m1[1], now).is_empty(),
        "the real tail, early"
    );
    for (i, t) in forged.iter().enumerate().skip(before) {
        let d = Datagram {
            src: forger(i),
            ..with_data(&m1[1], t.clone())
        };
        assert!(inject(&mut sim, b, &d, now).is_empty());
    }
    // Byte-identical copies of the real tail along other paths.
    for &src in &spoofed {
        let d = Datagram {
            src,
            ..m1[1].clone()
        };
        assert!(inject(&mut sim, b, &d, now).is_empty());
    }
    assert_eq!(
        sim.node(b).orphan_tails().len(),
        forged.len() + 1 + spoofed.len()
    );
    sim.node(b).orphan_tails().check().unwrap();
    let sent = inject(&mut sim, b, &m1[0], now);
    let a_addr = sim.nodes[a].addr;
    // `p1` on the head's path and `p2` on the real tail's, then `p2` again
    // for each exact copy (and nothing for any forgery).
    let to: Vec<SocketAddr> = sent.iter().map(|s| s.0).collect();
    let mut want = vec![a_addr, a_addr];
    want.extend(&spoofed);
    assert_eq!(to, want);
    assert!(
        sent[1..].windows(2).all(|w| w[0].1 == w[1].1),
        "the same p2"
    );
    assert_eq!(sim.node(b).orphan_tails().len(), 0);
    assert_eq!(registry_ok(&sim, b), (0, 1));
    let src = sim.nodes[b].addr;
    for (dst, data) in sent.into_iter().take(2) {
        sim.queue.push_back(Datagram { src, dst, data });
    }
    sim.run();
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4));
}

#[test]
fn a_tail_held_as_its_head_is_stored_is_picked_up() {
    let (mut sim, a, b) = pair("");
    let m1 = held_message_1(&mut sim, a, b);
    let now = sim.now;
    assert!(inject(&mut sim, b, &m1[0], now).is_empty());
    assert_eq!(registry_ok(&sim, b), (1, 0));
    // The tail's worker classified it before the head was stored (so it is
    // unmatched) and holds it after the head's worker took the orphans.
    let via = super::relay::Via::direct(m1[1].src);
    let pki = Arc::clone(&sim.node(b).pki);
    let n = &mut sim.nodes[b];
    let (e, c) = n.node.parts();
    e.unopened(c, now, via, &pki, &m1[1].data, true, &mut n.out);
    // Its answer, built with the control lock released.
    sim.finish_released(b);
    let sent = std::mem::take(&mut sim.nodes[b].out.udp);
    assert_eq!(sent.len(), 2, "p1 and p2");
    assert_eq!(sim.node(b).orphan_tails().len(), 0);
    assert_eq!(registry_ok(&sim, b), (0, 1));
}

#[test]
fn orphans_are_capped_and_purged_by_the_timer() {
    let (mut sim, _a, b) = pair("");
    let now = sim.now;
    let dst = sim.nodes[b].addr;
    let junk = |id: u32| {
        let mut t = vec![0x5a; 1000];
        t[..4].copy_from_slice(&id.to_be_bytes());
        t
    };
    // One flooder keeps only its share.
    let flooder: SocketAddr = "198.51.100.1:1".parse().unwrap();
    for id in 0..20 {
        let d = Datagram {
            src: flooder,
            dst,
            data: junk(0x1000 + id),
        };
        inject(&mut sim, b, &d, now);
    }
    let held = sim.node(b).orphan_tails().len();
    assert!(
        held <= super::halves::MAX_ORPHANS_PER_SOURCE && held > 0,
        "{held}"
    );
    // Many sources: capped in all.
    for i in 0..400u32 {
        let src = SocketAddr::new(std::net::Ipv4Addr::from(0xc633_0000 + i).into(), 1);
        inject(
            &mut sim,
            b,
            &Datagram {
                src,
                dst,
                data: junk(0x2000 + i),
            },
            now,
        );
    }
    assert_eq!(
        sim.node(b).orphan_tails().len(),
        super::halves::MAX_ORPHAN_TAILS
    );
    sim.node(b).orphan_tails().check().unwrap();
    // Idle: the timer purges them.
    assert!(
        sim.node(b)
            .poll_timeout()
            .is_some_and(|t| t <= now.mono + super::handshake_mgr::HALF_TTL)
    );
    sim.advance(super::handshake_mgr::HALF_TTL + ms(100), ms(500));
    assert_eq!(sim.node(b).orphan_tails().len(), 0);
}
