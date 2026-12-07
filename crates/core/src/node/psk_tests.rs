//! Simulator tests for pre-shared keys, fallback handshakes, and key rotation reloads.

use std::cell::Cell;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::sim::{Ca, Sim, merged, node_cfg, udp_packet};
use super::{Node, NodeError};
use crate::crypto::{Psk, PskId};
use crate::pki::PkiError;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn key(b: u8) -> String {
    Psk::new([b; 32]).to_base64().to_string()
}

fn id(b: u8) -> PskId {
    Psk::new([b; 32]).id()
}

fn psk_toml(keys: &[u8]) -> String {
    let list: Vec<String> = keys.iter().map(|&b| format!("\"{}\"", key(b))).collect();
    format!("[psk]\nkeys = [{}]\n", list.join(", "))
}

fn mesh(extra: &str, keys: &[&[u8]]) -> Sim {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let addrs: Vec<_> = keys.iter().map(|_| sim.alloc_addr()).collect();
    let vpns: Vec<IpAddr> = (1..=keys.len())
        .map(|i| ip(&format!("10.0.0.{i}")))
        .collect();
    let materials: Vec<_> = (0..keys.len())
        .map(|i| {
            ca.host(&format!("n{i}"), &[&format!("{}/24", vpns[i])], &[], &[])
                .0
        })
        .collect();
    for ((i, k), m) in keys.iter().enumerate().zip(materials) {
        let statics: Vec<_> = (0..keys.len())
            .filter(|&j| j != i)
            .map(|j| (vpns[j], addrs[j]))
            .collect();
        let cfg = node_cfg(&statics, &[], &format!("{extra}{}", psk_toml(k)));
        sim.add_node_at(&format!("n{i}"), &cfg, m, addrs[i]);
    }
    sim
}

fn reload_keys(sim: &mut Sim, i: usize, keys: &[u8]) {
    let cfg = merged(&sim.nodes[i].cfg, &psk_toml(keys));
    let material = sim.nodes[i].material.clone();
    sim.rebuild(i, &cfg, material).unwrap();
}

fn reconnect(sim: &mut Sim, i: usize) {
    for j in 0..sim.nodes.len() {
        if j != i {
            let p = udp_packet(sim.nodes[i].vpn, sim.nodes[j].vpn, 9, 9, b"hi");
            sim.send_tun(i, &p);
        }
    }
    sim.advance(secs(3), Duration::from_millis(50));
}

fn tunnel_key(sim: &Sim, a: usize, b: usize) -> Option<PskId> {
    sim.node(a).tunnel(sim.nodes[b].vpn).expect("tunnel").psk_id
}

fn local_index(sim: &Sim, a: usize, b: usize) -> u32 {
    sim.node(a)
        .tunnel(sim.nodes[b].vpn)
        .expect("tunnel")
        .local_index
}

fn count_sent_by(sim: &mut Sim, i: usize) -> Rc<Cell<usize>> {
    let from = sim.nodes[i].addr;
    let n = Rc::new(Cell::new(0));
    let c = n.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        if d.src == from {
            c.set(c.get() + 1);
        }
        false
    }));
    n
}

fn traffic(sim: &mut Sim, total: u64) {
    let n = sim.nodes.len();
    for t in 0..total {
        for a in 0..n {
            for b in a + 1..n {
                let (sa, sb) = (1000 + a as u16, 2000 + b as u16);
                assert!(sim.ping_pong(a, b, sa, sb), "lost {a}<->{b} at {t}s");
            }
        }
        sim.advance(secs(1), Duration::from_millis(250));
    }
}

fn all_tunnels_use(sim: &Sim, k: Option<PskId>) -> bool {
    let n = sim.nodes.len();
    (0..n).all(|a| {
        (0..n)
            .filter(|&b| b != a)
            .all(|b| tunnel_key(sim, a, b) == k)
    })
}

#[test]
fn psk_handshake() {
    let mut sim = mesh("", &[&[1], &[1]]);
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"hello");
    sim.send_tun(0, &pkt);
    assert!(sim.tunnel(0, 1) && sim.tunnel(1, 0));
    assert_eq!(sim.nodes[1].take_tun(), vec![pkt]);
    assert!(sim.ping_pong(0, 1, 3, 4));
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(1)));
    assert_eq!(tunnel_key(&sim, 1, 0), Some(id(1)));
}

#[test]
fn handshake_lengths() {
    use crate::wiretap::Sent;
    let mut sim = mesh("", &[&[1], &[1]]);
    let seen: Rc<std::cell::RefCell<Vec<(Sent, usize)>>> = Default::default();
    let s2 = seen.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        if let Some(k @ (Sent::Msg1 | Sent::Msg1Tail | Sent::Msg2 | Sent::Msg2Tail)) =
            crate::wiretap::kind(&d.data)
        {
            s2.borrow_mut().push((k, d.data.len()));
        }
        false
    }));
    for round in 0..40u16 {
        let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, round, b"x");
        sim.send_tun(0, &pkt);
        assert!(sim.tunnel(0, 1));
        assert!(sim.with_node(0, |n, now, out| n.close_tunnel(now, ip("10.0.0.2"), out)));
    }
    let seen = seen.borrow();
    let (mut heads, mut tails) = (Vec::new(), Vec::new());
    let floor = crate::wire::HS_FLOOR..=crate::wire::HS_MAX;
    for w in seen.chunks(4) {
        let [
            (Sent::Msg1, h),
            (Sent::Msg1Tail, t),
            (Sent::Msg2, p1),
            (Sent::Msg2Tail, p2),
        ] = w
        else {
            panic!("{w:?}");
        };
        assert!(floor.contains(h) && floor.contains(t), "{h} {t}");
        assert!(h + t >= crate::handshake::MSG1_PAIR_MIN, "{h} + {t}");
        assert!(p1 <= h, "p1 of {p1} for a head of {h}");
        assert!(p2 <= t, "p2 of {p2} for a tail of {t}");
        heads.push(*h);
        tails.push(*t);
    }
    assert_eq!(heads.len(), 40);
    for lens in [&mut heads, &mut tails] {
        lens.sort();
        lens.dedup();
        assert!(lens.len() > 25, "lengths vary: {lens:?}");
    }
}

#[test]
fn mismatched_psk_gets_no_tunnel_and_no_reply() {
    for (ka, kb) in [(&[2u8][..], &[1u8][..]), (&[2, 3], &[1])] {
        let mut sim = mesh("", &[ka, kb]);
        let sent_by_b = count_sent_by(&mut sim, 1);
        let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"hello");
        sim.send_tun(0, &pkt);
        sim.advance(secs(15), Duration::from_millis(100));
        assert!(!sim.tunnel(0, 1) && !sim.tunnel(1, 0), "{ka:?}/{kb:?}");
        assert!(sim.nodes[1].take_tun().is_empty());
        assert_eq!(sent_by_b.get(), 0, "{ka:?}/{kb:?}: b answered");
        assert!(sim.node(1).pending_handshakes().is_empty());
        assert!(
            sim.node(0)
                .stats
                .handshakes_timed_out
                .load(Ordering::Relaxed)
                >= 1
        );
        assert!(
            sim.node(1)
                .stats
                .handshakes_psk_rejected
                .load(Ordering::Relaxed)
                >= 2,
            "every retry is rejected"
        );
        assert_ne!(sim.node(0).network_id(), sim.node(1).network_id());
    }
}

#[test]
fn initiator_with_a_secondary_key_is_accepted() {
    let mut sim = mesh("", &[&[2], &[1, 2]]);
    assert!(sim.ping_pong(0, 1, 1, 2));
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(2)));
    assert_eq!(tunnel_key(&sim, 1, 0), Some(id(2)));
    let idx = local_index(&sim, 1, 0);
    traffic(&mut sim, 20);
    assert_eq!(local_index(&sim, 1, 0), idx);
    assert_eq!(tunnel_key(&sim, 1, 0), Some(id(2)));
}

#[test]
fn three_step_rotation_keeps_traffic_flowing() {
    let mut sim = mesh("", &[&[1], &[1], &[1]]);
    traffic(&mut sim, 2);
    assert!(all_tunnels_use(&sim, Some(id(1))));

    for i in 0..3 {
        reload_keys(&mut sim, i, &[1, 2]);
        traffic(&mut sim, 3);
    }
    assert!(all_tunnels_use(&sim, Some(id(1))), "nothing to migrate yet");

    for i in 0..3 {
        reload_keys(&mut sim, i, &[2, 1]);
        traffic(&mut sim, 3);
    }
    traffic(&mut sim, 15);
    assert!(all_tunnels_use(&sim, Some(id(2))), "migrated to key 2");

    for i in 0..3 {
        reload_keys(&mut sim, i, &[2]);
        traffic(&mut sim, 3);
    }
    assert!(all_tunnels_use(&sim, Some(id(2))));

    for i in 0..3 {
        sim.restart(i);
    }
    traffic(&mut sim, 2);
    assert!(all_tunnels_use(&sim, Some(id(2))));
}

#[test]
fn removing_a_key_remakes_the_tunnels_that_used_it() {
    let mut sim = mesh("", &[&[1, 2], &[1, 2]]);
    assert!(sim.ping_pong(0, 1, 1, 2));
    assert_eq!(tunnel_key(&sim, 1, 0), Some(id(1)));

    reload_keys(&mut sim, 1, &[2]);
    assert!(sim.ping_pong(1, 0, 3, 4));
    assert_eq!(tunnel_key(&sim, 1, 0), Some(id(2)));
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(2)));
    let idx = local_index(&sim, 0, 1);
    traffic(&mut sim, 12);
    assert_eq!(local_index(&sim, 0, 1), idx);
}

#[test]
fn node_without_psk_is_rejected() {
    let sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (m, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let empty = node_cfg(&[], &[], "[psk]\nkeys = []\n");
    let mut missing = node_cfg(&[], &[], "");
    missing.psk = Default::default();
    for cfg in [empty, missing] {
        assert!(cfg.psk.keys.is_empty() && cfg.psk.key_files.is_empty());
        let Err(e) = Node::new(&cfg, &m, sim.now) else {
            panic!("a node without a key started");
        };
        assert!(matches!(e, NodeError::Pki(PkiError::NoPsk)), "{e}");
        let msg = e.to_string();
        assert!(msg.contains("no pre-shared key configured"), "{msg}");
        assert!(msg.contains("clawbula-cert psk --out net.psk"), "{msg}");
    }
}

#[test]
fn replacing_the_key_on_a_running_network() {
    let mut sim = mesh("", &[&[4], &[4]]);
    assert!(sim.ping_pong(0, 1, 1, 2));
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(4)));
    reload_keys(&mut sim, 0, &[5]);
    reload_keys(&mut sim, 1, &[5]);
    sim.advance(Duration::from_secs(1), Duration::from_millis(100));
    assert!(sim.ping_pong(0, 1, 3, 4));
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(5)));
    assert_eq!(tunnel_key(&sim, 1, 0), Some(id(5)));
    traffic(&mut sim, 3);
}

#[test]
fn reload_without_keys_keeps_the_old_node() {
    let mut sim = mesh("", &[&[1], &[1]]);
    assert!(sim.ping_pong(0, 1, 1, 2));
    let idx = local_index(&sim, 0, 1);
    let cfg = merged(&sim.nodes[0].cfg, &psk_toml(&[]));
    assert!(cfg.psk.keys.is_empty());
    let material = sim.nodes[0].material.clone();
    let e = sim.rebuild(0, &cfg, material).unwrap_err().to_string();
    assert!(e.contains("no pre-shared key configured"), "{e}");
    traffic(&mut sim, 12);
    assert_eq!(local_index(&sim, 0, 1), idx);
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(1)));
    assert_eq!(
        sim.node(1)
            .stats
            .handshakes_psk_rejected
            .load(Ordering::Relaxed),
        0
    );
}

#[test]
fn two_key_fallback() {
    let mut sim = mesh("", &[&[2, 1], &[1]]);
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
    sim.send_tun(0, &pkt);
    assert!(!sim.tunnel(0, 1), "the first attempt uses the new key");
    sim.advance(secs(2), Duration::from_millis(50));
    assert!(sim.tunnel(0, 1));
    assert_eq!(sim.nodes[1].take_tun(), vec![pkt]);
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(1)));
    assert_eq!(
        sim.node(1)
            .stats
            .handshakes_psk_rejected
            .load(Ordering::Relaxed),
        // Initial cert requests on primary key + one message 1 (head and
        // tail) on primary after cert reply.
        crate::crypto::FALLBACK_AFTER as u64 + 2
    );
    let mut sim = mesh("", &[&[2, 1], &[1]]);
    assert!(sim.ping_pong(1, 0, 1, 2));
    assert_eq!(tunnel_key(&sim, 1, 0), Some(id(1)));
    let mut sim = mesh("", &[&[2, 1], &[2, 1]]);
    assert!(sim.ping_pong(0, 1, 1, 2));
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(2)));

    for order in [[0, 1, 2], [2, 0, 1]] {
        let mut sim = mesh("", &[&[1], &[1], &[1]]);
        traffic(&mut sim, 2);
        for i in order {
            reload_keys(&mut sim, i, &[2, 1]);
            reconnect(&mut sim, i);
            traffic(&mut sim, 40);
        }
        traffic(&mut sim, 40);
        assert!(all_tunnels_use(&sim, Some(id(2))), "{order:?}");
    }
}

#[test]
fn initiator_hint_after_silent_retries() {
    let mut sim = mesh("", &[&[1], &[2]]);
    let pkt = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"x");
    sim.send_tun(0, &pkt);
    let hinted = |sim: &Sim| {
        sim.node(0)
            .with_control(|c| c.tunnels.pending(ip("10.0.0.2"), |p| p.hinted))
    };
    sim.advance(Duration::from_millis(900), Duration::from_millis(50));
    assert_eq!(hinted(&sim), Some(false));
    sim.advance(secs(2), Duration::from_millis(50));
    assert_eq!(hinted(&sim), Some(true));
}

#[test]
fn bad_key_on_reload_keeps_the_old_node() {
    let mut sim = mesh("", &[&[1], &[1]]);
    assert!(sim.ping_pong(0, 1, 1, 2));
    let mut cfg = merged(
        &sim.nodes[0].cfg,
        "[psk]\nkeys = []\nkey_files = [\"/k\"]\n",
    );
    cfg.psk.keys.clear();
    let mut material = sim.nodes[0].material.clone();
    material.psk_files = vec![b"not a key".to_vec()];
    let idx = local_index(&sim, 0, 1);
    let e = sim
        .rebuild(0, &cfg, material.clone())
        .unwrap_err()
        .to_string();
    assert!(e.contains("psk.key_files (/k)"), "{e}");
    assert!(!e.contains("not a key"), "{e}");
    traffic(&mut sim, 12);
    assert_eq!(local_index(&sim, 0, 1), idx);
    material.psk_files = vec![format!("{}\n", key(1)).into_bytes()];
    sim.rebuild(0, &cfg, material).unwrap();
    assert!(sim.ping_pong(0, 1, 3, 4));
    assert_eq!(tunnel_key(&sim, 0, 1), Some(id(1)));
}
