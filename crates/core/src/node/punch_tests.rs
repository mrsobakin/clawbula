//! Simulator tests for NAT hole-punching, idle silence, and socket recovery.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::path::{MAX_PUNCHES, PUNCH_WINDOW};
use super::punch::PunchReason;
use super::sim::{Ca, Sim, node_cfg, udp_packet};
use super::tunnel::DEAD_PEER_TIMEOUT;
use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const NAT_TIMEOUT: Duration = Duration::from_secs(30);
const PUNCH_DELAY: Duration = Duration::from_secs(1);
const LH: &str = "10.0.0.100";

fn no_rounds(sim: &Sim, x: usize, off: bool) {
    let mut s = (**sim.node(x).settings.load()).clone();
    s.no_rounds = off;
    sim.node(x).settings.store(std::sync::Arc::new(s));
}

fn nat_net(extra: &str) -> (Sim, usize, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &[&format!("{LH}/24")], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip(LH);
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let y = node_cfg(&[(lh, addr_l)], &[lh], extra);
    let a = sim.add_node_at("a", &y, ma, "10.200.1.2:4242".parse().unwrap());
    let b = sim.add_node_at("b", &y, mb, "10.200.2.2:4242".parse().unwrap());
    sim.add_nat(a, NAT_TIMEOUT);
    sim.add_nat(b, NAT_TIMEOUT);
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
    (sim, l, a, b)
}

fn resume_time(sim: &mut Sim, a: usize, b: usize, limit: Duration) -> Option<Duration> {
    let p = udp_packet(sim.nodes[a].vpn, sim.nodes[b].vpn, 9, 9, b"resume");
    sim.nodes[b].tun_rx.clear();
    let start = sim.now.mono;
    while sim.now.mono - start < limit {
        sim.send_tun(a, &p);
        if sim.nodes[b].tun_rx.contains(&p) {
            return Some(sim.now.mono - start);
        }
        sim.advance(ms(100), ms(100));
    }
    None
}

fn stat(sim: &Sim, i: usize, f: fn(&Stats) -> &std::sync::atomic::AtomicU64) -> u64 {
    f(&sim.node(i).stats).load(Ordering::Relaxed)
}

fn handshakes(sim: &Sim, i: usize) -> u64 {
    stat(sim, i, |s| &s.handshakes_completed)
}

fn punch_requests(sim: &Sim, i: usize) -> u64 {
    stat(sim, i, |s| &s.punch_requests)
}

fn connect(sim: &mut Sim, a: usize, b: usize) {
    assert!(resume_time(sim, a, b, Duration::from_secs(15)).is_some());
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.ping_pong(b, a, 4, 3));
    for i in 0..10 {
        assert!(sim.ping_pong(a, b, 5 + i, 6));
        sim.advance(ms(200), ms(100));
    }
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

fn watch(sim: &mut Sim) -> std::rc::Rc<std::cell::RefCell<Vec<super::sim::Datagram>>> {
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let s = seen.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        s.borrow_mut().push(d.clone());
        false
    }));
    seen
}

fn assert_probe_first(seen: &[super::sim::Datagram], from: SocketAddr, to: SocketAddr) {
    let first = seen
        .iter()
        .find(|d| d.src == from && d.dst == to)
        .expect("a datagram to the peer");
    assert!(
        first.data.len() <= crate::obfs::FIRST_MAX_LEN,
        "{}",
        first.data.len()
    );
}

#[test]
fn network_change_gets_the_peer_punching() {
    let (mut sim, _l, a, b) = nat_net("");
    connect(&mut sim, a, b);
    let (hs_a, hs_b) = (handshakes(&sim, a), handshakes(&sim, b));
    let local_index = sim.node(a).tunnel(sim.nodes[b].vpn).unwrap().local_index;
    sim.advance(Duration::from_secs(2), ms(100));

    let new_pub = sim.move_nat(a);
    let req = punch_requests(&sim, a);
    let dropped = sim.nat_dropped;
    let seen = watch(&mut sim);
    sim.with_node(a, |n, now, out| n.rebind(now, out));
    let asked = punch_requests(&sim, a) - req;
    assert!((1..=2).contains(&asked), "{asked} requests for b");

    let t = resume_time(&mut sim, a, b, DEAD_PEER_TIMEOUT).expect("traffic resumes");
    assert!(t <= PUNCH_DELAY, "resumed after a punch: {t:?}");
    sim.drop_fn = None;
    assert_probe_first(&seen.borrow(), sim.public_addr(b), new_pub);
    assert_probe_first(&seen.borrow(), new_pub, sim.public_addr(b));
    assert!(
        sim.nat_dropped > dropped,
        "b's NAT filtered a's new address first"
    );
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.ping_pong(b, a, 4, 3));
    let hb = sim.node(b).tunnel(sim.nodes[a].vpn).unwrap();
    assert_eq!(
        hb.current_remote,
        Some(new_pub),
        "b roamed to a's new address"
    );
    assert_eq!(
        sim.node(a).tunnel(sim.nodes[b].vpn).unwrap().local_index,
        local_index,
        "same session"
    );
    assert_eq!((handshakes(&sim, a), handshakes(&sim, b)), (hs_a, hs_b));
}

#[test]
fn network_change_of_the_quiet_side() {
    let (mut sim, _l, a, b) = nat_net("");
    connect(&mut sim, a, b);
    let (hs_a, hs_b) = (handshakes(&sim, a), handshakes(&sim, b));
    sim.advance(Duration::from_secs(2), ms(100));

    let new_pub = sim.move_nat(a);
    let seen = watch(&mut sim);
    sim.with_node(a, |n, now, out| n.rebind(now, out));
    let t = resume_time(&mut sim, b, a, DEAD_PEER_TIMEOUT).expect("traffic resumes");
    assert!(t <= PUNCH_DELAY, "resumed after b's probe: {t:?}");
    sim.drop_fn = None;
    assert_probe_first(&seen.borrow(), sim.public_addr(b), new_pub);
    let hb = sim.node(b).tunnel(sim.nodes[a].vpn).unwrap();
    assert_eq!(
        hb.current_remote,
        Some(new_pub),
        "b roamed to a's new address"
    );
    assert!(sim.ping_pong(b, a, 4, 3));
    assert!(sim.ping_pong(a, b, 3, 4));
    assert_eq!((handshakes(&sim, a), handshakes(&sim, b)), (hs_a, hs_b));
}

#[test]
fn network_change_of_the_quiet_side_lost_punch() {
    let (mut sim, _l, a, b) = nat_net("");
    connect(&mut sim, a, b);
    let (hs_a, hs_b) = (handshakes(&sim, a), handshakes(&sim, b));
    sim.advance(Duration::from_secs(2), ms(100));

    let new_pub = sim.move_nat(a);
    let pb = sim.public_addr(b);
    let lost = std::rc::Rc::new(std::cell::Cell::new(false));
    let l = lost.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        let drop = d.src == pb && d.dst == new_pub && !l.get();
        l.set(l.get() || drop);
        drop
    }));
    sim.with_node(a, |n, now, out| n.rebind(now, out));
    let t = resume_time(&mut sim, b, a, DEAD_PEER_TIMEOUT).expect("traffic resumes");
    assert!(lost.get(), "b's probe was lost");
    assert!(
        t <= PUNCH_DELAY + ms(500),
        "resumed after a's next probe: {t:?}"
    );
    sim.drop_fn = None;
    assert!(sim.ping_pong(b, a, 4, 3));
    assert!(sim.ping_pong(a, b, 3, 4));
    assert_eq!((handshakes(&sim, a), handshakes(&sim, b)), (hs_a, hs_b));
}

#[test]
fn resume_after_idle_gets_the_peer_punching() {
    let (mut sim, _l, a, b) = nat_net("");
    connect(&mut sim, a, b);
    let (hs_a, hs_b) = (handshakes(&sim, a), handshakes(&sim, b));
    let local_index = sim.node(a).tunnel(sim.nodes[b].vpn).unwrap().local_index;

    sim.advance(NAT_TIMEOUT * 2, Duration::from_secs(1));
    let req = punch_requests(&sim, a);
    let seen = watch(&mut sim);
    let t = resume_time(&mut sim, a, b, DEAD_PEER_TIMEOUT).expect("traffic resumes");
    assert!(t <= PUNCH_DELAY, "resumed after a punch: {t:?}");
    sim.drop_fn = None;
    assert_probe_first(&seen.borrow(), sim.public_addr(b), sim.public_addr(a));
    assert_eq!(punch_requests(&sim, a), req + 1, "one request per resume");
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.ping_pong(b, a, 4, 3));
    for i in 0..30 {
        assert!(sim.ping_pong(a, b, 10 + i, 20));
        sim.advance(Duration::from_secs(1), ms(100));
    }
    assert_eq!(punch_requests(&sim, a), req + 2, "and the recovery's");
    assert_eq!(
        sim.node(a).tunnel(sim.nodes[b].vpn).unwrap().local_index,
        local_index,
        "same session"
    );
    assert_eq!((handshakes(&sim, a), handshakes(&sim, b)), (hs_a, hs_b));
}

#[test]
fn idle_tunnels_stay_silent() {
    let (mut sim, l, a, b) = nat_net("");
    connect(&mut sim, a, b);
    sim.advance(Duration::from_secs(15), Duration::from_secs(1));
    let between = count_between(&mut sim, a, b);
    let (ra, rb) = (punch_requests(&sim, a), punch_requests(&sim, b));
    sim.advance(Duration::from_secs(150), Duration::from_secs(1));
    assert_eq!(between.get(), 0, "nothing between the idle peers");
    assert_eq!((punch_requests(&sim, a), punch_requests(&sim, b)), (ra, rb));
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
    assert_eq!(stat(&sim, l, |s| &s.punch_requests), 0);
}

#[test]
fn repeated_network_changes_are_limited_by_the_peer() {
    let (mut sim, _l, a, b) = nat_net("");
    connect(&mut sim, a, b);
    for _ in 0..10 {
        sim.move_nat(a);
        sim.with_node(a, |n, now, out| n.rebind(now, out));
        sim.advance(ms(100), ms(100));
    }
    let vpn = sim.nodes[a].vpn;
    let hb = sim.node(b).hostmap.by_vpn_addr(vpn).unwrap();
    assert!(hb.with_path(|m| m.punches_taken(sim.now.mono)).unwrap() <= MAX_PUNCHES);
    sim.advance(PUNCH_WINDOW, ms(100));
    let t = resume_time(&mut sim, a, b, DEAD_PEER_TIMEOUT).expect("traffic resumes");
    assert!(t <= DEAD_PEER_TIMEOUT, "{t:?}");
}

#[test]
fn a_network_change_reaches_every_peer() {
    const PEERS: usize = 24;
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &[&format!("{LH}/16")], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip(LH);
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    sim.add_node_at("lh", &yl, ml, addr_l);
    let y = node_cfg(&[(lh, addr_l)], &[lh], "");
    let (ma, _) = ca.host("a", &["10.0.1.1/16"], &[], &[]);
    let a = sim.add_node("a", &y, ma);
    let peers: Vec<usize> = (0..PEERS)
        .map(|i| {
            let (m, _) = ca.host(
                &format!("p{i}"),
                &[&format!("10.0.2.{}/16", i + 1)],
                &[],
                &[],
            );
            sim.add_node(&format!("p{i}"), &y, m)
        })
        .collect();
    sim.tick();
    for (i, &p) in peers.iter().enumerate() {
        assert!(
            resume_time(&mut sim, a, p, Duration::from_secs(10)).is_some(),
            "peer {i}"
        );
    }
    let req = punch_requests(&sim, a);
    sim.with_node(a, |n, now, out| n.rebind(now, out));
    sim.advance(ms(500), ms(50));
    assert!(punch_requests(&sim, a) - req >= PEERS as u64, "every peer");
}

#[test]
fn unanswered_punch_probes_are_no_dead_peer() {
    let (mut sim, _l, a, b) = nat_net("");
    no_rounds(&sim, a, true);
    no_rounds(&sim, b, true);
    let (pa, pb) = (sim.public_addr(a), sim.public_addr(b));
    let from_b = std::rc::Rc::new(std::cell::Cell::new(0));
    let n = from_b.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        if d.src == pb && d.dst == pa {
            n.set(n.get() + 1);
        }
        (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa)
    }));
    connect(&mut sim, a, b);
    sim.advance(Duration::from_secs(15), ms(500));
    let idx = sim.node(b).tunnel(sim.nodes[a].vpn).unwrap().local_index;
    let vb = sim.nodes[b].vpn;
    from_b.set(0);
    sim.with_node(a, |n, now, _| {
        n.queue_punch(now, vb, PunchReason::IdleResume)
    });
    sim.advance(Duration::from_secs(60), ms(500));
    assert!(from_b.get() >= 1, "b probed");
    assert_eq!(
        sim.node(b).tunnel(sim.nodes[a].vpn).unwrap().local_index,
        idx
    );
}

#[test]
fn promotion_to_external_asks_for_a_punch() {
    let (mut sim, r, a, b) = nat_net("");
    no_rounds(&sim, a, true);
    no_rounds(&sim, b, true);
    let (pa, pb) = (sim.public_addr(a), sim.public_addr(b));
    sim.drop_fn = Some(Box::new(move |d| {
        (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa)
    }));
    connect(&mut sim, a, b);
    let (a, b) = if sim.leads(a, b) { (a, b) } else { (b, a) };
    let relayed = |sim: &Sim| {
        sim.node(a)
            .tunnel(sim.nodes[b].vpn)
            .unwrap()
            .current_remote
            .is_none()
    };
    assert!(relayed(&sim));
    sim.drop_fn = None;
    let p = udp_packet(sim.nodes[a].vpn, sim.nodes[b].vpn, 5, 5, b"relayed");
    for _ in 0..(NAT_TIMEOUT.as_secs() + 10) {
        sim.send_tun(a, &p);
        sim.advance(Duration::from_secs(1), ms(100));
    }
    assert!(relayed(&sim));
    let hs = handshakes(&sim, a);
    let req = punch_requests(&sim, a);
    let forwarded = stat(&sim, r, |s| &s.relay_forwarded);
    assert!(forwarded > 0);

    no_rounds(&sim, a, false);
    let start = sim.now.mono;
    while relayed(&sim) && sim.now.mono - start < Duration::from_secs(15) {
        sim.send_tun(a, &p);
        sim.advance(ms(100), ms(100));
    }
    assert!(!relayed(&sim), "a went direct");
    let took = sim.now.mono - start;
    assert!(
        took <= Duration::from_millis(7500) + Duration::from_secs(3),
        "within the first round: {took:?}"
    );
    assert_eq!(
        sim.node(a).tunnel(sim.nodes[b].vpn).unwrap().current_remote,
        Some(sim.public_addr(b))
    );
    assert!(punch_requests(&sim, a) > req, "the round asked for a punch");
    assert_eq!(handshakes(&sim, a), hs, "same session");
    let forwarded = stat(&sim, r, |s| &s.relay_forwarded);
    for i in 0..5 {
        assert!(sim.ping_pong(a, b, 30 + i, 40));
        sim.advance(ms(200), ms(100));
    }
    assert_eq!(
        stat(&sim, r, |s| &s.relay_forwarded),
        forwarded,
        "no longer relayed"
    );
}

#[test]
fn a_hub_that_relays_two_a_second() {
    // Two: message 1 is a head and a tail, sent back to back.
    let (mut sim, l, a, b) = nat_net("");
    let mut s = (**sim.node(l).settings.load()).clone();
    s.relay_pps = 2;
    sim.node(l).settings.store(std::sync::Arc::new(s));
    let got = resume_time(&mut sim, a, b, Duration::from_secs(300));
    assert!(got.is_some(), "a's data never reached b");
}

#[test]
fn per_destination_routers_stay_on_the_relay() {
    type Set = fn(&mut Sim, usize);
    let kinds: [(&str, Set); 3] = [
        ("cone", |_, _| {}),
        ("symmetric", |sim, x| sim.set_symmetric(x)),
        ("loose", |sim, x| sim.set_loose(x)),
    ];
    for (ka, kb) in [(1, 1), (2, 2), (0, 2), (2, 1)] {
        for leader in [false, true] {
            let (mut sim, _, a, b) = nat_net("");
            kinds[ka].1(&mut sim, a);
            kinds[kb].1(&mut sim, b);
            let (va, vb) = (sim.nodes[a].vpn, sim.nodes[b].vpn);
            let mut got = [0u32; 2];
            for n in 0..1500u16 {
                if n == 300 {
                    let a_leads = sim.leads(a, b);
                    sim.rebind_nat(if a_leads == leader { a } else { b });
                    got = [0; 2];
                }
                sim.nodes[a].tun_rx.clear();
                sim.nodes[b].tun_rx.clear();
                sim.send_tun(a, &udp_packet(va, vb, 1, n, &[7; 200]));
                sim.send_tun(b, &udp_packet(vb, va, n, 1, &[7; 200]));
                sim.advance(ms(100), ms(10));
                got[0] += u32::from(!sim.nodes[b].tun_rx.is_empty());
                got[1] += u32::from(!sim.nodes[a].tun_rx.is_empty());
            }
            let what = format!("{} and {}, leader={leader}", kinds[ka].0, kinds[kb].0);
            assert!(got.iter().all(|g| *g >= 1199), "{what}: {got:?} of 1200");
            let direct = |x: usize, y: usize| {
                let t = sim.node(x).tunnel(sim.nodes[y].vpn);
                t.and_then(|h| h.current_remote).is_some()
            };
            assert!(!direct(a, b) && !direct(b, a), "{what}");
        }
    }
}

#[test]
fn a_node_that_slept_is_back_with_its_first_packet() {
    for moved in [false, true] {
        let (mut sim, l, a, _b) = nat_net("");
        connect(&mut sim, a, l);
        let hs = handshakes(&sim, a);
        let up = udp_packet(sim.nodes[a].vpn, sim.nodes[l].vpn, 9, 9, b"up");
        let down = udp_packet(sim.nodes[l].vpn, sim.nodes[a].vpn, 9, 9, b"down");
        for _ in 0..400 {
            sim.send_tun(l, &down);
            sim.sleep(a, Duration::from_secs(1), ms(100));
        }
        if moved {
            sim.move_nat(a);
            sim.with_node(a, |n, now, out| n.rebind(now, out));
        }
        sim.nodes[l].tun_rx.clear();
        sim.send_tun(a, &up);
        assert!(sim.nodes[l].tun_rx.contains(&up), "moved: {moved}");
        assert_eq!(handshakes(&sim, a), hs + 1);
        assert!(sim.ping_pong(l, a, 4, 3));
    }
}

#[test]
fn a_deaf_socket_is_told_and_a_new_port_heals() {
    let (mut sim, l, a, _b) = nat_net("");
    connect(&mut sim, a, l);
    sim.advance(Duration::from_secs(30), ms(100));
    assert!(!sim.node(a).take_deaf());

    let dead = sim.move_nat(a);
    sim.with_node(a, |n, now, out| n.rebind(now, out));
    sim.drop_fn = Some(Box::new(move |d| d.dst == dead));
    let up = udp_packet(sim.nodes[a].vpn, sim.nodes[l].vpn, 9, 9, b"up");
    let start = sim.now.mono;
    while !sim.node(a).take_deaf() {
        assert!(sim.now.mono - start < Duration::from_secs(60));
        sim.send_tun(a, &up);
        sim.advance(ms(100), ms(100));
    }

    assert_ne!(sim.rebind_nat(a), dead);
    sim.with_node(a, |n, now, out| n.rebind(now, out));
    let t = resume_time(&mut sim, a, l, DEAD_PEER_TIMEOUT).expect("traffic resumes");
    assert!(t <= Duration::from_secs(2), "{t:?}");
    assert!(sim.ping_pong(l, a, 4, 3));
    assert!(!sim.node(a).take_deaf());
}
