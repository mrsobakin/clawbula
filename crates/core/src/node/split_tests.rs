//! The seams of a driver that keeps the node behind one lock: datagrams
//! classified (and opened) against a published [`KeyTable`] that may lag
//! the node by any number of steps before [`Node::handle_opened`] sees them
//! (see [`super::keys`]), and data packets planned under the node and
//! sealed after the step ([`Node::plan_tun`]).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::datapath::{self, Lane};
use super::keys::Classified;
use super::sim::Direct;
use super::sim::{Ca, Datagram, Sim, node_cfg, udp_packet};
use super::{HEADROOM, KeyTable, Node, TAILROOM};
use crate::wire::HEADER_LEN;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn pair() -> (Sim, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_a = sim.alloc_addr();
    let addr_b = sim.alloc_addr();
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));
    (sim, a, b)
}

/// The data packet node `i` plans and seals for `packet`, held back.
fn hold(sim: &mut Sim, i: usize, packet: &[u8]) -> Datagram {
    let mut buf = vec![0u8; HEADROOM + packet.len() + TAILROOM];
    buf[HEADROOM..HEADROOM + packet.len()].copy_from_slice(packet);
    let now = sim.now;
    let n = &mut sim.nodes[i];
    let job = n
        .node
        .plan_tun(now, &mut buf, HEADROOM, packet.len(), &mut n.out)
        .expect("a direct data packet");
    assert!(n.out.udp.is_empty(), "nothing else to send");
    let dst = job.dst();
    let data = job.seal().expect("sealed").to_vec();
    Datagram {
        src: n.addr,
        dst,
        data,
    }
}

/// Node `i`'s current key table.
fn table(sim: &mut Sim, i: usize) -> Arc<KeyTable> {
    sim.node_mut(i).key_table().load_full()
}

/// A datagram `d` as a worker classified it against table `t` (classified
/// again, identically, at delivery: the table is immutable).
struct Opened {
    d: Datagram,
    t: Arc<KeyTable>,
    local_index: u32,
    session: u64,
    header: super::OpenedHeader,
}

fn open(t: &Arc<KeyTable>, d: &Datagram) -> Opened {
    let mut data = d.data.clone();
    match t.classify(d.src, &mut data) {
        Classified::Opened(o) => Opened {
            d: d.clone(),
            t: t.clone(),
            local_index: o.local_index(),
            session: o.session(),
            header: o.header(),
        },
        v => panic!("not opened: {v:?}"),
    }
}

/// How a test delivers an opened packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Via {
    /// As the driver does ([`datapath::udp`]): committed on the peer's
    /// cell, else to the node.
    Data,
    /// Straight to the node (the control side's own check).
    Node,
}

/// Hands `o` to node `i` and returns what it wrote to its TUN.
fn deliver(sim: &mut Sim, i: usize, o: Opened) -> Vec<Vec<u8>> {
    deliver_via(sim, i, o, Via::Data)
}

fn deliver_via(sim: &mut Sim, i: usize, mut o: Opened, via: Via) -> Vec<Vec<u8>> {
    let now = sim.now;
    let n = &mut sim.nodes[i];
    let mut lane = Lane::detached(&o.t);
    match via {
        Via::Data => {
            let dgrams = vec![(o.d.src, &mut o.d.data[..])];
            let reach = Direct::new(&mut n.node, o.t.clone());
            datapath::udp(reach, &mut lane, now, dgrams, &mut n.out);
        }
        Via::Node => {
            n.node.release_cells();
            let Classified::Opened(tok) = o.t.classify(o.d.src, &mut o.d.data) else {
                panic!("not opened");
            };
            n.node.handle_opened(now, tok, &mut n.out);
        }
    }
    n.node.add_stats(&lane.stats);
    std::mem::take(&mut n.out.tun)
}

fn stats(n: &Node) -> (u64, u64) {
    (n.stats().rx_junk, n.stats().rx_auth_failed)
}

#[test]
fn a_counter_is_accepted_once_across_copies() {
    let (mut sim, a, b) = pair();
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"once");
    let d = hold(&mut sim, a, &p);
    let t = table(&mut sim, b);
    // Two workers open copies of one datagram against one table.
    let (o1, o2) = (open(&t, &d), open(&t, &d));
    assert_eq!(o1.header, o2.header);
    let (_, failed) = stats(sim.node(b));
    assert_eq!(deliver(&mut sim, b, o1), vec![p]);
    assert!(deliver(&mut sim, b, o2).is_empty(), "a replay");
    assert_eq!(stats(sim.node(b)).1, failed + 1);
    // Nor does the node's own (raw) path take it again.
    let mut raw = d.clone();
    let now = sim.now;
    let n = &mut sim.nodes[b];
    n.node.handle_udp(now, raw.src, &mut raw.data, &mut n.out);
    assert!(n.out.tun.is_empty());
    assert_eq!(stats(sim.node(b)).1, failed + 2);
}

#[test]
fn a_session_removed_after_classification_drops_its_packets() {
    let (mut sim, a, b) = pair();
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"late");
    let d = hold(&mut sim, a, &p);
    let o = open(&table(&mut sim, b), &d);
    let now = sim.now;
    let n = &mut sim.nodes[b];
    assert!(n.node.close_tunnel(now, ip("10.0.0.1"), &mut n.out));
    assert!(sim.node(b).hostmap().by_index(o.local_index).is_none());
    let (junk, _) = stats(sim.node(b));
    assert!(deliver(&mut sim, b, o).is_empty());
    assert_eq!(stats(sim.node(b)).0, junk + 1, "dropped as removed");
}

#[test]
fn a_rekey_between_classification_and_delivery() {
    let (mut sim, a, b) = pair();
    sim.advance(Duration::from_secs(139), Duration::from_secs(1));
    let old = sim
        .node(b)
        .hostmap()
        .session_by_vpn(ip("10.0.0.1"))
        .unwrap()
        .local_index;
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"old session");
    let d = hold(&mut sim, a, &p);
    let t0 = table(&mut sim, b);
    let early = open(&t0, &d);
    assert_eq!(early.local_index, old);
    // The rekey completes before the worker gets the node.
    sim.advance(ms(100), ms(100));
    assert_eq!(sim.node(a).stats().rekeys_started, 1);
    assert!(sim.ping_pong(a, b, 3, 4));
    let new = sim
        .node(b)
        .hostmap()
        .session_by_vpn(ip("10.0.0.1"))
        .unwrap()
        .local_index;
    assert_ne!(new, old);
    // The old session lives on as the previous one: its packet counts once.
    assert!(sim.node(b).hostmap().by_index(old).is_some());
    assert_eq!(deliver(&mut sim, b, early), vec![p.clone()]);
    assert!(deliver(&mut sim, b, open(&t0, &d)).is_empty(), "a replay");
    // A packet of the new session is junk to the stale table.
    let q = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"new session");
    let mut dn = hold(&mut sim, a, &q);
    assert!(matches!(
        t0.classify(dn.src, &mut dn.data),
        Classified::Junk(_)
    ));
    // Once the old session is gone, its packets are dropped.
    sim.advance(super::REJECT_AFTER_TIME, ms(500));
    assert!(sim.node(b).hostmap().by_index(old).is_none());
    let (junk, _) = stats(sim.node(b));
    assert!(deliver(&mut sim, b, open(&t0, &d)).is_empty());
    assert_eq!(stats(sim.node(b)).0, junk + 1);
    assert!(sim.ping_pong(a, b, 5, 6));
}

#[test]
fn a_new_session_keeps_its_own_replay_window() {
    let (mut sim, a, b) = pair();
    // Push the old session's counter well past what a new one starts at.
    for i in 0..20u8 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &[i]);
        sim.send_tun(a, &p);
    }
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"before the restart");
    let d = hold(&mut sim, a, &p);
    let t = table(&mut sim, b);
    let o = open(&t, &d);
    assert!(o.header.counter > 20);
    // a restarts and handshakes again: b installs a new session.
    sim.restart(a);
    let (_, failed) = stats(sim.node(b));
    let mut up = false;
    for _ in 0..40 {
        if sim.ping_pong(a, b, 3, 4) {
            up = true;
            break;
        }
        sim.advance(Duration::from_secs(1), ms(250));
    }
    assert!(up, "a new session");
    let new = sim
        .node(b)
        .hostmap()
        .session_by_vpn(ip("10.0.0.1"))
        .unwrap()
        .local_index;
    assert_ne!(new, o.local_index);
    // The old session lives on beside the new one: the stale packet is
    // judged by its own session's window, never by the new session's.
    assert!(sim.node(b).hostmap().by_index(o.local_index).is_some());
    let again = open(&t, &d);
    assert_eq!(deliver(&mut sim, b, o), vec![p.clone()]);
    assert!(deliver(&mut sim, b, again).is_empty(), "a replay");
    assert_eq!(stats(sim.node(b)).1, failed + 1);
    for i in 0..5u8 {
        let q = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &[b'n', i]);
        sim.nodes[b].tun_rx.clear();
        sim.send_tun(a, &q);
        assert_eq!(
            sim.nodes[b].take_tun(),
            vec![q],
            "the new session's low counters"
        );
    }
}

#[test]
fn a_reloaded_node_drops_packets_opened_for_its_predecessor() {
    let (mut sim, a, b) = pair();
    let shared = sim.node_mut(b).key_table();
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"for the old node");
    let d = hold(&mut sim, a, &p);
    let o = open(&shared.load(), &d);
    let (cfg, m) = (sim.nodes[b].cfg.clone(), sim.nodes[b].material.clone());
    // Keep the new node from handshaking before the stale packet lands.
    sim.drop_fn = Some(Box::new(|_| true));
    sim.rebuild(b, &cfg, m).unwrap();
    assert!(
        Arc::ptr_eq(&shared, &sim.node_mut(b).key_table()),
        "the table is handed over"
    );
    assert!(shared.load().keys(o.local_index).is_none());
    let (junk, _) = stats(sim.node(b));
    assert!(deliver(&mut sim, b, o).is_empty());
    assert_eq!(stats(sim.node(b)).0, junk + 1);
    sim.drop_fn = None;
    sim.advance(Duration::from_secs(1), ms(100));
    assert!(sim.ping_pong(a, b, 3, 4));
}

/// A worker that keeps classifying against one old table through a rekey
/// (the most any lag can do): packets are lost, never accepted twice, and
/// nothing panics; traffic recovers once it catches up.
#[test]
fn a_lagging_snapshot_through_a_rekey() {
    let (mut sim, a, b) = pair();
    sim.advance(Duration::from_secs(139), Duration::from_secs(1));
    let t0 = table(&mut sim, b);
    sim.stale = Some((b, t0));
    sim.nodes[b].take_tun();
    let mut sent = Vec::new();
    for i in 0..40u16 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &i.to_be_bytes());
        // Send every packet twice: a duplicate on the wire.
        let d = hold(&mut sim, a, &p);
        sim.queue.push_back(d.clone());
        sim.queue.push_back(d);
        sent.push(p);
        sim.advance(ms(100), ms(100));
    }
    assert_eq!(sim.node(a).stats().rekeys_started, 1, "a rekey happened");
    let got = sim.nodes[b].take_tun();
    let mut uniq = got.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), got.len(), "every packet at most once");
    assert!(got.iter().all(|p| sent.contains(p)), "{got:?}\n{sent:?}");
    // Both outcomes of the lag were reached.
    assert!(
        !got.is_empty() && got.len() < sent.len(),
        "{} of {}",
        got.len(),
        sent.len()
    );
    assert!(sim.opened > 0 && sim.junked > 0);
    sim.stale = None;
    assert!(sim.ping_pong(a, b, 3, 4));
}

/// A planned packet's counter is spent at once: a job dropped unsealed
/// leaves a gap, and the next job never reuses its counter.
#[test]
fn planned_counters_are_spent_once() {
    let (mut sim, a, b) = pair();
    let before = sim.node(a).tunnel(ip("10.0.0.2")).unwrap().message_counter;
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"dropped");
    let mut buf = vec![0u8; HEADROOM + p.len() + TAILROOM];
    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
    let now = sim.now;
    {
        let n = &mut sim.nodes[a];
        let job = n
            .node
            .plan_tun(now, &mut buf, HEADROOM, p.len(), &mut n.out);
        drop(job.expect("planned"));
    }
    let q = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"sent");
    let d = hold(&mut sim, a, &q);
    assert_eq!(
        sim.node(a).tunnel(ip("10.0.0.2")).unwrap().message_counter,
        before + 2
    );
    let o = open(&table(&mut sim, b), &d);
    assert_eq!(o.header.counter, before + 2);
    assert!(d.data.len() > HEADER_LEN);
    assert_eq!(deliver(&mut sim, b, o), vec![q]);
}

/// An index that names another session by the time the packet arrives (a
/// removed session's index reallocated): the packet, authentic under the
/// old session's keys, is dropped instead of taken for the new session's.
#[test]
fn a_reused_index_drops_packets_opened_for_its_old_session() {
    for via in [Via::Data, Via::Node] {
        let (mut sim, a, b) = pair();
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"for the old session");
        let d = hold(&mut sim, a, &p);
        let t = table(&mut sim, b);
        let o = open(&t, &d);
        // Another session takes the index: same peer, other keys and ordinal.
        let hid = o.local_index;
        sim.node_mut(b).with_control(|_, ctl| {
            let s = ctl.hostmap.get_mut(hid).unwrap();
            let cs = super::conn_state::ConnectionState::with_keys(
                &[7; 32],
                &[9; 32],
                s.cs.my_cert.clone(),
                s.cs.peer_cert.clone(),
                s.cs.peer_networks.clone(),
                s.cs.initiator,
            );
            s.cs = cs;
        });
        // The control record follows the session (as a real install does).
        sim.node_mut(b).with_control(|_, ctl| {
            let keys = ctl.hostmap.get(hid).unwrap().cs.keys().clone();
            ctl.hostmap.set_keys(hid, keys);
        });
        let now_epoch = sim
            .node(b)
            .hostmap()
            .by_index(hid)
            .unwrap()
            .cs
            .keys()
            .epoch();
        assert_ne!(now_epoch, o.session);
        let (junk, _) = stats(sim.node(b));
        assert!(
            deliver_via(&mut sim, b, o, via).is_empty(),
            "taken for the new session ({via:?})"
        );
        assert_eq!(stats(sim.node(b)).0, junk + 1, "{via:?}");
    }
}

/// An index that names a session of another peer by the time the packet
/// arrives: the token names the first peer's cell, and the control side
/// drops it (the data side finds no such session in that cell).
#[test]
fn an_index_reused_by_another_peer_drops_the_packet() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (mc, _) = ca.host("c", &["10.0.0.3/24"], &[], &[]);
    let (aa, ab, ac) = (sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(&[(ip("10.0.0.2"), ab)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), aa), (ip("10.0.0.3"), ac)], &[], "");
    let yc = node_cfg(&[(ip("10.0.0.2"), ab)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, aa);
    let b = sim.add_node_at("b", &yb, mb, ab);
    let c = sim.add_node_at("c", &yc, mc, ac);
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(sim.ping_pong(c, b, 1, 2));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"from a");
    let d = hold(&mut sim, a, &p);
    let t = table(&mut sim, b);
    let mut data = d.data.clone();
    let Classified::Opened(mut tok) = t.classify(d.src, &mut data) else {
        panic!("not opened");
    };
    // The index (and ordinal) now name c's session: a's cell no longer
    // holds it.
    let c_hid = sim.node(b).hostmap().by_vpn_addr(ip("10.0.0.3")).unwrap();
    tok.local_index = c_hid;
    tok.session = sim.node(b).hostmap().get(c_hid).unwrap().cs.keys().epoch();
    let now = sim.now;
    let n = &mut sim.nodes[b];
    n.node.release_cells();
    let junk = n.node.stats().rx_junk;
    n.node.handle_opened(now, tok, &mut n.out);
    assert!(std::mem::take(&mut n.out.tun).is_empty(), "taken for c");
    assert_eq!(n.node.stats().rx_junk, junk + 1);
    // And on the data side: a's cell does not hold c's session.
    let mut data2 = d.data.clone();
    let Classified::Opened(mut tok) = t.classify(d.src, &mut data2) else {
        panic!("not opened");
    };
    tok.local_index = c_hid;
    tok.session = n.node.hostmap().get(c_hid).unwrap().cs.keys().epoch();
    n.node.release_cells();
    let mut lane = Lane::detached(&t);
    let mut g = tok.cell.lock();
    let done = datapath::commit(&t, &mut g, &mut lane, now, tok, &mut n.out);
    assert!(matches!(done, datapath::Committed::Done));
    assert_eq!(lane.stats.rx_junk, 1);
    assert!(n.out.tun.is_empty());
}

/// The batched classification (one multi-block AES call for every index)
/// gives each datagram the verdict, and the bytes, of the one-by-one path.
#[test]
fn batched_classification_matches_one_by_one() {
    let (mut sim, a, b) = pair();
    let mut ds = Vec::new();
    for i in 0..6u8 {
        let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, &[i; 40]);
        ds.push(hold(&mut sim, a, &p));
    }
    let src = ds[0].src;
    // Short, index-only, message-1-sized and session-sized junk, and a
    // session packet with a flipped byte, among the real ones.
    let junk = |len: usize, seed: u8| Datagram {
        src,
        dst: ds[0].dst,
        data: (0..len)
            .map(|k| (k as u8).wrapping_mul(31) ^ seed)
            .collect(),
    };
    let extra = [junk(3, 1), junk(4, 2), junk(1000, 3), junk(90, 4)];
    let mut forged = ds[2].clone();
    forged.data[40] ^= 1;
    ds.insert(1, extra[0].clone());
    ds.insert(3, extra[1].clone());
    ds.insert(5, extra[2].clone());
    ds.push(extra[3].clone());
    ds.push(forged);
    let t = table(&mut sim, b);
    let mut one: Vec<Datagram> = ds.clone();
    let want: Vec<String> = one
        .iter_mut()
        .map(|d| format!("{:?}", t.classify(d.src, &mut d.data)))
        .collect();
    let mut many: Vec<Datagram> = ds.clone();
    let mut got = Vec::new();
    let mut scratch = crate::wire::IndexBatch::default();
    let items = many.iter_mut().map(|d| (d.src, &mut d.data[..])).collect();
    t.classify_batch(&mut scratch, items, &mut got);
    let got: Vec<String> = got.iter().map(|v| format!("{v:?}")).collect();
    assert_eq!(got, want);
    assert_eq!(
        many.iter().map(|d| &d.data).collect::<Vec<_>>(),
        one.iter().map(|d| &d.data).collect::<Vec<_>>()
    );
    // Every kind of verdict was reached.
    let n = |p: &str| want.iter().filter(|v| v.starts_with(p)).count();
    assert_eq!(n("Opened"), 6);
    assert!(n("Raw") >= 1);
    assert!(n("Junk") >= 3);
}

/// Path work a step queues for the next timer pass, finished by the driver
/// at the end of its steps ([`Node::handle_queued`]), needs no timer wake.
#[test]
fn queued_path_work_finished_in_the_step_needs_no_wake() {
    let (mut sim, a, b) = pair();
    sim.tick();
    let now = sim.now;
    let n = sim.node_mut(a);
    n.arm_timeout();
    let hid = n.hostmap().by_vpn_addr(ip("10.0.0.2")).unwrap();
    n.with_control(|env, ctl| env.queue_path(ctl, now, hid));
    assert!(n.timer_wake_pending(), "queued work wakes the timer");
    assert!(n.read(|ctl| !ctl.work.promotes().is_empty()));
    let mut out = super::sim::Sink::default();
    n.handle_queued(now, &mut out);
    assert!(n.read(|ctl| ctl.work.promotes().is_empty()), "the work ran");
    assert!(!n.take_timer_wake(), "and needs no wake");
    let _ = b;
}

/// A hint names its session by index and ordinal; the control side takes
/// it only if that session still holds the index.
#[test]
fn a_stale_hint_is_ignored() {
    let (mut sim, _a, b) = pair();
    let now = sim.now;
    let n = sim.node_mut(b);
    let hid = n.hostmap().by_vpn_addr(ip("10.0.0.1")).unwrap();
    let session = n.hostmap().get(hid).unwrap().cs.keys().epoch();
    let rekeys = |n: &mut Node| n.read(|c| c.work.rekeys().to_vec());
    for stale in [
        super::Hint::Rekey {
            hid,
            session: session + 1,
        },
        super::Hint::Rekey {
            hid: hid ^ 1,
            session,
        },
        super::Hint::Path {
            hid,
            session: session + 1,
        },
    ] {
        n.apply_hints(now, &mut vec![stale]);
        assert!(rekeys(n).is_empty(), "{stale:?} ignored");
        assert!(
            n.read(|c| c.work.promotes().is_empty()),
            "{stale:?} ignored"
        );
    }
    // Witness: the same hints with the live ordinal are taken.
    n.apply_hints(now, &mut vec![super::Hint::Rekey { hid, session }]);
    assert_eq!(rekeys(n), vec![(hid, session, super::tunnel::Why::Age)]);
    n.apply_hints(now, &mut vec![super::Hint::Path { hid, session }]);
    assert!(n.read(|c| !c.work.promotes().is_empty()));
}

/// What node `i`'s peer `vpn` wants of its machines now: a promotion check,
/// and a punch for traffic resuming after silence.
fn wants(sim: &mut Sim, i: usize, vpn: IpAddr) -> (bool, bool) {
    let now = sim.now;
    let n = sim.node_mut(i);
    let hid = n.hostmap().by_vpn_addr(vpn).unwrap();
    let w = n.with_control(|_, ctl| {
        let sh = ctl.shared_of_mut(hid).unwrap();
        let snap = sh.path.load();
        let idle = super::punch::IDLE_PUNCH_AFTER;
        (
            sh.path.is_check_due(&snap, now.mono),
            sh.timers.idle_resume_due(now.mono, idle),
        )
    });
    n.release_cells();
    w
}

/// A data packet that finds its peer's step due goes to the node, which
/// takes it: the cell's decision is the node's own predicate. Inbound and
/// outbound, for a promotion check (due after a few seconds), traffic
/// resuming after silence (a punch), and both.
#[test]
fn a_due_peer_step_is_taken_by_the_node() {
    let idle = super::punch::IDLE_PUNCH_AFTER;
    for (gap, check) in [(ms(8_000), true), (ms(40_000), true), (ms(40_000), false)] {
        let (mut sim, a, b) = pair();
        let (va, vb) = (sim.nodes[a].vpn, sim.nodes[b].vpn);
        // The clock moves with no timer run: nothing else takes the steps.
        sim.now = sim.now.advance(gap);
        if !check {
            // a's check taken already: only the punch is due.
            let now = sim.now;
            let n = sim.node_mut(a);
            let hid = n.hostmap().by_vpn_addr(vb).unwrap();
            n.with_control(|_, ctl| {
                let sh = ctl.shared_of_mut(hid).unwrap();
                let snap = sh.path.load();
                assert!(sh.path.check_due(&snap, now.mono));
            });
            n.release_cells();
        }
        let case = format!("{gap:?}, check {check}");
        assert_eq!(wants(&mut sim, a, vb), (check, gap > idle), "due ({case})");
        assert_eq!(wants(&mut sim, b, va), (true, gap > idle), "due ({case})");
        let handed = sim.handed;
        // Outbound on a; its packet reaches b (inbound) through the cells.
        let p = udp_packet(va, vb, 1, 2, b"after a gap");
        sim.send_tun(a, &p);
        assert!(sim.nodes[b].take_tun().contains(&p));
        assert!(sim.handed >= handed + 2, "handed both ways ({case})");
        // (A punch moves the path to a new snapshot, whose check may be
        // due again.)
        let (promote, idle) = wants(&mut sim, a, vb);
        assert!(!idle && !(check && promote), "a took them ({case})");
        assert!(!wants(&mut sim, b, va).0, "b took its check ({case})");
    }
}

/// Starting a handshake publishes new pending indexes while sharing the
/// unchanged session and primary maps with the preceding snapshot.
#[test]
fn a_handshake_republishes_only_the_pending_indexes() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b, nowhere) = (sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(
        &[(ip("10.0.0.2"), addr_b), (ip("10.0.0.9"), nowhere)],
        &[],
        "",
    );
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));
    let before = table(&mut sim, a);
    let pending = |sim: &Sim| -> Vec<u32> { sim.node(a).ctl.hs.by_index.indexes().collect() };
    let known = pending(&sim);
    sim.with_node(a, |n, now, out| n.create_tunnel(now, ip("10.0.0.9"), out));
    let new: Vec<u32> = pending(&sim)
        .into_iter()
        .filter(|i| !known.contains(i))
        .collect();
    assert!(!new.is_empty(), "a handshake started");
    let after = table(&mut sim, a);
    assert!(
        before.shares_indexes(&after),
        "established indexes were copied"
    );
    assert!(
        new.iter().all(|i| !before.is_pending(*i)),
        "old snapshot changed"
    );
    assert!(
        new.iter().all(|i| after.is_pending(*i)),
        "its index is published"
    );
}

/// With `inbound_action = reject`, data still stays on the peer's cell, and
/// so does a reject: planned there and sealed after every lock.
#[test]
fn rejects_stay_on_the_cell() {
    let fw_b = "[firewall]\ninbound_action = \"reject\"\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = 2000, proto = \"udp\", host = \"any\" }]\n";
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], fw_b);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    assert!(sim.ping_pong(a, b, 1000, 2000));
    sim.nodes[a].take_tun();
    sim.nodes[b].take_tun();
    let handed = |sim: &Sim| sim.handed_in.get(&b).copied().unwrap_or(0);
    let before = handed(&sim);
    let ok = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000, 2000, b"ok");
    let bad = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1000, 2001, b"bad");
    sim.send_tun(a, &ok);
    sim.send_tun(a, &bad);
    assert_eq!(
        sim.nodes[b].take_tun(),
        vec![ok],
        "delivered, and one dropped"
    );
    let rejects = sim.nodes[a].take_tun();
    assert_eq!(rejects.len(), 1, "rejected");
    assert_eq!(rejects[0][9], 1, "icmp");
    assert_eq!(handed(&sim), before, "neither took b's control lock");
}

#[test]
fn worker_drops_cached_flows_when_firewall_changes() {
    let (mut sim, a, b) = pair();
    let (mut cfg, m) = (sim.nodes[b].cfg.clone(), sim.nodes[b].material.clone());
    cfg.firewall.conntrack.routine_cache_timeout = Some(Duration::from_secs(60));
    sim.rebuild(b, &cfg, m.clone()).unwrap();
    assert!(sim.ping_pong(b, a, 2, 1));
    let mut lane = Lane::detached(&table(&mut sim, b));
    let p = udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"cached");
    let mut receive = |sim: &mut Sim| {
        let mut d = hold(sim, a, &p);
        let t = table(sim, b);
        let n = &mut sim.nodes[b];
        let reach = Direct::new(&mut n.node, t);
        datapath::udp(
            reach,
            &mut lane,
            sim.now,
            vec![(d.src, &mut d.data)],
            &mut n.out,
        );
        std::mem::take(&mut n.out.tun)
    };
    assert_eq!(receive(&mut sim), vec![p.clone()]);
    cfg.firewall.inbound.clear();
    sim.rebuild(b, &cfg, m).unwrap();
    // Establish the replacement tunnel using a different flow.
    assert!(sim.ping_pong(b, a, 4, 3));
    assert!(receive(&mut sim).is_empty(), "old flow bypassed new rules");
}

/// A rekey accepted by control may still be in the queue when its session
/// goes away. Reuse its index before the timer gets the lock.
#[test]
fn queued_rekey_belongs_to_the_original_session() {
    let (mut sim, a, b) = pair();
    let vpn = sim.nodes[b].vpn;
    let now = sim.now.advance(ms(2));
    let n = &mut sim.nodes[a];
    let hid = n.node.hostmap().by_vpn_addr(vpn).unwrap();
    let session = n.node.hostmap().entry(hid).unwrap().keys.epoch();
    n.node
        .apply_hints(now, &mut vec![super::Hint::Rekey { hid, session }]);
    assert_eq!(n.node.ctl.work.rekeys().len(), 1);
    crate::random::index_space(Some(16));
    assert!(n.node.close_tunnel(now, vpn, &mut n.out));
    sim.restart(b);
    sim.now = now.advance(ms(5));
    assert!(sim.ping_pong(a, b, 13, 16));
    crate::random::index_space(None);
    let n = &mut sim.nodes[a];
    assert_eq!(n.node.hostmap().by_vpn_addr(vpn), Some(hid));
    let replacement = n.node.hostmap().entry(hid).unwrap().keys.epoch();
    assert_ne!(replacement, session);
    n.node.timer_step(sim.now, &mut n.out);
    assert_eq!(n.node.stats().rekeys_started, 0, "the old request expired");
    n.node.apply_hints(
        sim.now,
        &mut vec![super::Hint::Rekey {
            hid,
            session: replacement,
        }],
    );
    n.node.timer_step(sim.now, &mut n.out);
    assert_eq!(n.node.stats().rekeys_started, 1, "the live request ran");
}

#[test]
fn status_includes_the_last_batch_of_idle_lanes() {
    let (mut sim, a, b) = pair();
    let src = sim.nodes[b].addr;
    let lock = super::ControlLock::new(sim.nodes.swap_remove(a).node);
    let now = sim.now;
    let junk = || {
        lock.lock()
            .status(now)
            .stats
            .into_iter()
            .find(|(name, _)| *name == "rx_junk")
            .unwrap()
            .1
    };
    let before = junk();
    let mut lanes = [Lane::new(&lock), Lane::new(&lock)];
    let mut out = super::sim::Sink::default();
    for lane in &mut lanes {
        lock.udp(lane, now, vec![(src, &mut [1])], &mut out);
    }
    assert!(out.tun.is_empty() && out.udp.is_empty());
    assert_eq!(junk(), before + 2);
    drop(lanes);
    let mut next = Lane::new(&lock);
    lock.udp(&mut next, now, vec![(src, &mut [1])], &mut out);
    assert!(out.tun.is_empty() && out.udp.is_empty());
    assert_eq!(junk(), before + 3);
}

#[test]
fn shutdown_publishes_retired_table_and_blocks_close_tunnel() {
    let (mut sim, a, b) = pair();
    let vpn = sim.nodes[b].vpn;
    let now = sim.now;
    let mut node = sim.nodes.swap_remove(a).node;
    let table = node.key_table();
    assert!(!table.load().retired);
    assert_eq!(node.shutdown(), 1);
    assert!(table.load().retired, "shutdown publishes table.retired");
    let mut out = super::sim::Sink::default();
    assert!(
        !node.close_tunnel(now, vpn, &mut out),
        "close_tunnel is a no-op after shutdown"
    );
    assert!(out.udp.is_empty() && out.tun.is_empty());
}

#[test]
fn hostmap_remove_clears_published_primary_on_cell() {
    let (mut sim, a, b) = pair();
    let vpn = sim.nodes[b].vpn;
    let now = sim.now.mono;
    let n = sim.node_mut(a);
    let cell = n.key_table().load().peer(vpn).unwrap().clone();
    let id = n.hostmap().by_vpn_addr(vpn).unwrap();
    assert_eq!(n.snap(vpn).unwrap().sending(now), Some(id));
    assert!(n.hostmap_mut().remove(id));
    n.release_cells();
    let g = cell.lock();
    let snap = g.shared.as_ref().unwrap().path.load();
    assert_eq!(
        snap.sending(now),
        None,
        "HostMap::remove clears published primary without waiting for caller republish"
    );
    assert_eq!(snap.hop(now), None);
}
