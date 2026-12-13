//! TUN segmentation: TSO/USO
//! superpackets from the TUN.

use std::net::IpAddr;
use std::time::Duration;

use super::sim::{Ca, Sim, node_cfg};
use crate::packet::gso::{GsoProto, Segmenter, Superpacket};
use crate::packet::{IP_PROTOCOL_TCP, IP_PROTOCOL_UDP, checksum, set_transport_checksum};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn pair(fw_b: &str) -> (Sim, usize, usize) {
    pair_of("", fw_b)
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

/// Builds a 10.0.0.1 -> 10.0.0.2 superpacket with an intentionally invalid L4
/// checksum to mimic kernel partial-checksum GSO input.
fn superpacket(proto: GsoProto, pay: usize, gso_size: usize, dport: u16) -> (Vec<u8>, Superpacket) {
    let l4 = if proto == GsoProto::Tcp { 20 } else { 8 };
    let mut p = vec![0u8; 20 + l4 + pay];
    let total = p.len() as u16;
    p[0] = 0x45;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[4..6].copy_from_slice(&77u16.to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = if proto == GsoProto::Tcp {
        IP_PROTOCOL_TCP
    } else {
        IP_PROTOCOL_UDP
    };
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    if proto == GsoProto::Tcp {
        p[24..28].copy_from_slice(&1u32.to_be_bytes());
        p[28..32].copy_from_slice(&1u32.to_be_bytes());
        p[32] = 0x50;
        p[33] = 0x18;
        p[34..36].copy_from_slice(&1000u16.to_be_bytes());
        p[36] = 0xab;
    } else {
        p[24..26].copy_from_slice(&((8 + pay) as u16).to_be_bytes());
        p[26] = 0xab;
    }
    for (i, b) in p[20 + l4..].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let sp = Superpacket {
        proto,
        csum_start: 20,
        hdr_len: 20 + l4,
        gso_size,
    };
    (p, sp)
}

fn expected(p: &[u8], sp: Superpacket) -> Vec<Vec<u8>> {
    let s = Segmenter::new(p, sp).unwrap();
    (0..s.count())
        .map(|i| {
            let mut v = vec![0u8; s.segment_len(i)];
            s.write(i, &mut v).unwrap();
            assert_eq!(!checksum(&v[..20], 0), 0, "ip checksum");
            let mut naive = v.clone();
            naive[if sp.proto == GsoProto::Tcp { 36 } else { 26 }] ^= 0xff;
            set_transport_checksum(&mut naive);
            assert_eq!(naive, v, "l4 checksum");
            v
        })
        .collect()
}

fn establish(sim: &mut Sim, a: usize, b: usize) {
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.nodes[b].take_tun();
}

/// Whether the sink lends its buffers: segments sealed into them, or
/// through the lane's scratch.
const MODES: [bool; 2] = [false, true];

#[test]
fn superpacket_segments_arrive_in_order() {
    for lend in MODES {
        for (proto, pay, size) in [
            (GsoProto::Tcp, 20_000, 1260),
            (GsoProto::Udp, 5000, 1200),
            (GsoProto::Tcp, 10, 1260),
        ] {
            let (mut sim, a, b) = pair("");
            establish(&mut sim, a, b);
            if lend {
                sim.nodes[a].out.lend = Some(vec![0u8; 2000]);
            }
            let (p, sp) = superpacket(proto, pay, size, 80);
            let before = sim.node(a).tunnel(ip("10.0.0.2")).unwrap().message_counter;
            sim.send_tun_segments(a, &p, sp);
            let want = expected(&p, sp);
            assert_eq!(sim.nodes[b].take_tun(), want, "{proto:?} {pay} lend={lend}");
            let after = sim.node(a).tunnel(ip("10.0.0.2")).unwrap().message_counter;
            assert_eq!(after - before, want.len() as u64, "one counter per segment");
            assert_eq!(sim.nodes[a].out.lent, if lend { want.len() } else { 0 });
        }
    }
}

#[test]
fn padded_segments_stay_of_one_size() {
    for lend in MODES {
        let (mut sim, a, b) = pair_of("[obfuscation]\npad_data = [50, 400]\n", "");
        establish(&mut sim, a, b);
        if lend {
            sim.nodes[a].out.lend = Some(vec![0u8; 2000]);
        }
        let sizes: std::rc::Rc<std::cell::RefCell<Vec<usize>>> = Default::default();
        let (s, to) = (sizes.clone(), sim.nodes[b].addr);
        sim.drop_fn = Some(Box::new(move |d| {
            if d.dst == to {
                s.borrow_mut().push(d.data.len());
            }
            false
        }));
        let (p, sp) = superpacket(GsoProto::Tcp, 3070, 300, 80);
        sim.send_tun_segments(a, &p, sp);
        let want = expected(&p, sp);
        assert_eq!(sim.nodes[b].take_tun(), want, "lend={lend}");
        let sizes = sizes.borrow();
        let (last, full) = sizes.split_last().unwrap();
        assert_eq!(full.len(), 10);
        let bare = 16 + 340 + 16;
        assert!((bare + 50..=bare + 400).contains(&full[0]), "{sizes:?}");
        assert!(full.iter().all(|n| *n == full[0]), "{sizes:?}");
        assert_eq!(*last, full[0] - 230, "the last segment's 70 bytes");
    }
}

#[test]
fn decrypted_packets_carry_sort_keys() {
    let (mut sim, a, b) = pair("");
    establish(&mut sim, a, b);
    sim.nodes[b].out.keys.clear();
    let (p, sp) = superpacket(GsoProto::Tcp, 5000, 1000, 80);
    sim.send_tun_segments(a, &p, sp);
    let keys = std::mem::take(&mut sim.nodes[b].out.keys);
    assert_eq!(keys.len(), 5);
    assert!(
        keys.windows(2)
            .all(|w| w[0].epoch == w[1].epoch && w[1].counter == w[0].counter + 1)
    );
    let old = keys[0].epoch;
    sim.restart(b);
    let now = sim.now;
    sim.node_mut(a)
        .close_tunnel(now, ip("10.0.0.2"), &mut super::sim::Sink::default());
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(sim.nodes[b].out.keys.iter().all(|k| k.epoch > old));
}

#[test]
fn lent_buffer_too_small_falls_back() {
    let (mut sim, a, b) = pair("");
    establish(&mut sim, a, b);
    sim.nodes[a].out.lend = Some(vec![0u8; 100]);
    let (p, sp) = superpacket(GsoProto::Tcp, 3000, 1000, 80);
    sim.send_tun_segments(a, &p, sp);
    assert_eq!(sim.nodes[b].take_tun(), expected(&p, sp));
    assert_eq!(sim.nodes[a].out.lent, 0);
}

#[test]
fn superpacket_before_handshake_caches_every_segment() {
    let (mut sim, a, b) = pair("");
    let (p, sp) = superpacket(GsoProto::Tcp, 4000, 1000, 80);
    sim.drop_fn = Some(Box::new(|_| true));
    sim.send_tun_segments(a, &p, sp);
    assert!(!sim.tunnel(a, b));
    sim.drop_fn = None;
    sim.advance(Duration::from_millis(300), Duration::from_millis(100));
    assert!(sim.tunnel(a, b));
    assert_eq!(sim.nodes[b].take_tun(), expected(&p, sp));
    assert_eq!(sim.node(a).stats().cached_packets_sent, 4);
}

#[test]
fn superpacket_firewall_runs_once() {
    let fw = "[firewall]\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = 80, proto = \"tcp\", host = \"any\" }, { port = \"any\", proto = \"udp\", host = \"any\" }]\n";
    let (mut sim, a, b) = pair(fw);
    establish(&mut sim, a, b);
    let (p, sp) = superpacket(GsoProto::Tcp, 5000, 1000, 81);
    sim.send_tun_segments(a, &p, sp);
    assert!(sim.nodes[b].take_tun().is_empty());
    assert_eq!(sim.node(b).stats().fw_drops_in, 5);

    let fw_a = "[firewall]\noutbound = [{ port = 80, proto = \"tcp\", host = \"any\" }, { port = \"any\", proto = \"udp\", host = \"any\" }]\ninbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\n";
    let (mut sim, a, b) = pair("");
    let cfg = node_cfg(&[(ip("10.0.0.2"), sim.nodes[b].addr)], &[], fw_a);
    let m = sim.nodes[a].material.clone();
    sim.rebuild(a, &cfg, m).unwrap();
    establish(&mut sim, a, b);
    sim.send_tun_segments(a, &p, sp);
    assert!(sim.nodes[b].take_tun().is_empty());
    assert_eq!(sim.node(a).stats().fw_drops_out, 1);
}

/// A superpacket planned while the session's counter runs out reserves (and
/// seals) only the segments that still have one.
#[test]
fn a_superpacket_reserves_only_the_counters_left() {
    let (mut sim, a, b) = pair("");
    establish(&mut sim, a, b);
    let limit = super::conn_state::REJECT_AFTER;
    let hid = sim.node(a).tunnel(ip("10.0.0.2")).unwrap().local_index;
    sim.node_mut(a)
        .hostmap_mut()
        .get_mut(hid)
        .unwrap()
        .cs
        .set_message_counter(limit - 3);
    let (p, sp) = superpacket(GsoProto::Tcp, 5000, 1000, 80);
    sim.send_tun_segments(a, &p, sp);
    let want = expected(&p, sp);
    assert_eq!(want.len(), 5);
    assert_eq!(sim.nodes[b].take_tun(), want[..2].to_vec());
    assert_eq!(sim.node(a).stats().tx_exhausted, 1);
}
