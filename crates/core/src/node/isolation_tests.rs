//! Simulator tests for per-peer `[[isolation]]` rules.

use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use super::sim::{Ca, Sim, node_cfg, udp_packet};

const LH: &str = "10.0.0.100";
const A: &str = "10.0.0.1";
const B: &str = "10.0.0.2";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

struct Net {
    sim: Sim,
    a: usize,
    b: usize,
    direct: Rc<Cell<usize>>,
}

fn net_knowing(rules: &str, b_knows_a: bool, a_knows_b: bool) -> Net {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &[&format!("{LH}/24")], &[], &[]);
    let (ma, _) = ca.host("a", &[&format!("{A}/24")], &[], &[]);
    let (mb, _) = ca.host("b", &[&format!("{B}/24")], &[], &["guest"]);
    let (addr_l, addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr());
    let lh = ip(LH);
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let mut statics_a = vec![(lh, addr_l)];
    if a_knows_b {
        statics_a.push((ip(B), addr_b));
    }
    let ya = node_cfg(&statics_a, &[lh], rules);
    let mut statics_b = vec![(lh, addr_l)];
    if b_knows_a {
        statics_b.push((ip(A), addr_a));
    }
    let yb = node_cfg(&statics_b, &[lh], "");
    sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    let direct = Rc::new(Cell::new(0));
    let d = direct.clone();
    sim.drop_fn = Some(Box::new(move |dg| {
        let pair = |x: SocketAddr, y: SocketAddr| dg.src == x && dg.dst == y;
        if pair(addr_a, addr_b) || pair(addr_b, addr_a) {
            d.set(d.get() + 1);
        }
        false
    }));
    sim.tick();
    Net { sim, a, b, direct }
}

fn net(rules: &str, b_knows_a: bool) -> Net {
    net_knowing(rules, b_knows_a, false)
}

const RELAY: &str = "[[isolation]]\ngroups = [\"guest\"]\nlevel = \"relay\"\n";
const NONE: &str = "[[isolation]]\nhost = \"b\"\nlevel = \"none\"\n";

fn traffic(n: &mut Net, secs: u64) -> bool {
    let mut ok = true;
    for i in 0..secs as u16 * 2 {
        ok &= n.sim.ping_pong(n.a, n.b, 100 + i, 200);
        n.sim.advance(ms(500), ms(100));
    }
    ok
}

#[test]
fn relay_keeps_the_tunnel_on_the_lighthouse() {
    for a_starts in [true, false] {
        let mut n = net(RELAY, false);
        let (from, to) = if a_starts { (n.a, n.b) } else { (n.b, n.a) };
        let p = udp_packet(n.sim.nodes[from].vpn, n.sim.nodes[to].vpn, 1, 2, b"x");
        n.sim.send_tun(from, &p);
        n.sim.advance(Duration::from_secs(2), ms(100));
        assert!(traffic(&mut n, 20), "a_starts={a_starts}");
        let ta = n.sim.node(n.a).tunnel(ip(B)).unwrap();
        let tb = n.sim.node(n.b).tunnel(ip(A)).unwrap();
        assert_eq!(ta.current_remote, None, "a is on the lighthouse");
        assert_eq!(tb.current_remote, None, "b is on the lighthouse");
        assert_eq!(n.direct.get(), 0, "nothing straight between a and b");
    }
}

#[test]
fn an_unknown_peer_learns_nothing_of_where_we_are() {
    let mut n = net_knowing(RELAY, false, true);
    let p = udp_packet(ip(A), ip(B), 1, 2, b"x");
    n.sim.send_tun(n.a, &p);
    n.sim.advance(Duration::from_secs(2), ms(100));
    assert!(traffic(&mut n, 10));
    assert_eq!(n.direct.get(), 0, "nothing straight between a and b");
}

#[test]
fn relay_refuses_the_direct_way() {
    let mut n = net(RELAY, true);
    let p = udp_packet(ip(B), ip(A), 1, 2, b"x");
    n.sim.send_tun(n.b, &p);
    n.sim.advance(Duration::from_secs(2), ms(100));
    assert!(traffic(&mut n, 10));
    let ta = n.sim.node(n.a).tunnel(ip(B)).unwrap();
    assert_eq!(ta.current_remote, None, "a is on the lighthouse");
    let a_addr = n.sim.nodes[n.a].addr;
    let b_addr = n.sim.nodes[n.b].addr;
    let sent = Rc::new(Cell::new(0));
    let s = sent.clone();
    n.sim.drop_fn = Some(Box::new(move |dg| {
        if dg.src == a_addr && dg.dst == b_addr {
            s.set(s.get() + 1);
        }
        false
    }));
    assert!(traffic(&mut n, 10));
    assert_eq!(sent.get(), 0);
}

#[test]
fn none_makes_no_tunnel() {
    let mut n = net(NONE, false);
    let p = udp_packet(ip(B), ip(A), 1, 2, b"x");
    n.sim.send_tun(n.b, &p);
    n.sim.advance(Duration::from_secs(8), ms(100));
    assert!(!n.sim.tunnel(n.a, n.b) && !n.sim.tunnel(n.b, n.a));
    assert!(n.sim.nodes[n.a].take_tun().is_empty());
    let p = udp_packet(ip(A), ip(B), 1, 2, b"x");
    n.sim.send_tun(n.a, &p);
    n.sim.advance(Duration::from_secs(8), ms(100));
    assert!(!n.sim.tunnel(n.a, n.b) && !n.sim.tunnel(n.b, n.a));
    assert!(n.sim.nodes[n.b].take_tun().is_empty());
}

#[test]
fn no_rule_is_direct() {
    let mut n = net("", false);
    let p = udp_packet(ip(A), ip(B), 1, 2, b"x");
    n.sim.send_tun(n.a, &p);
    n.sim.advance(Duration::from_secs(2), ms(100));
    assert!(traffic(&mut n, 5));
    let ta = n.sim.node(n.a).tunnel(ip(B)).unwrap();
    assert!(ta.current_remote.is_some(), "direct");
}

/// A tail that overtook its head on a path the peer's isolation refuses
/// (direct, for a peer kept on the lighthouse) is taken with the head and
/// refused; the relayed tail still completes the handshake.
#[test]
fn an_orphan_on_an_isolated_path_never_opens() {
    use std::cell::RefCell;
    let mut n = net(RELAY, true);
    let p = udp_packet(ip(B), ip(A), 1, 2, b"x");
    n.sim.send_tun(n.b, &p);
    n.sim.advance(Duration::from_secs(2), ms(100));
    assert!(traffic(&mut n, 2));
    let hi = n.sim.node(n.b).hostmap().session_by_vpn(ip(A)).unwrap();
    // b's own round got through: its direct head, refused for its path,
    // did not absorb the tail id its relayed copy needs.
    assert!(hi.cs.initiator, "b opened");
    let hi = hi.local_index;
    // Hold everything for a while b rekeys.
    let a_addr = n.sim.nodes[n.a].addr;
    let b_addr = n.sim.nodes[n.b].addr;
    let held: Rc<RefCell<Vec<super::sim::Datagram>>> = Rc::default();
    let h = held.clone();
    n.sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == a_addr {
            h.borrow_mut().push(d.clone());
            return true;
        }
        false
    }));
    let hid = hi;
    n.sim.with_node(n.b, |node, now, _| {
        let (e, c) = node.parts();
        e.request_rekey(c, now, hid)
    });
    n.sim.advance(ms(300), ms(100));
    n.sim.drop_fn = None;
    let held = held.take();
    let direct = |kind| {
        held.iter()
            .position(|d| d.src == b_addr && crate::wiretap::kind(&d.data) == Some(kind))
            .expect("sent direct too")
    };
    let (head, tail) = (
        direct(crate::wiretap::Sent::Msg1),
        direct(crate::wiretap::Sent::Msg1Tail),
    );
    // The direct tail first (held as an orphan), then everything else but
    // the direct head (relayed head and tail), then the direct head.
    let replies_before = n.sim.node(n.a).tunnels_by_index().len();
    n.sim.queue.push_back(held[tail].clone());
    n.sim.run();
    assert_eq!(n.sim.node(n.a).orphan_tails().len(), 1);
    let sent = Rc::new(Cell::new(0));
    let s = sent.clone();
    n.sim.drop_fn = Some(Box::new(move |d| {
        if d.src == a_addr && d.dst == b_addr {
            s.set(s.get() + 1);
        }
        false
    }));
    for (i, d) in held.iter().enumerate() {
        if i != head && i != tail {
            n.sim.queue.push_back(d.clone());
        }
    }
    n.sim.queue.push_back(held[head].clone());
    n.sim.run();
    assert_eq!(
        n.sim.node(n.a).orphan_tails().len(),
        0,
        "taken with the head"
    );
    assert_eq!(sent.get(), 0, "nothing straight to b");
    assert!(
        n.sim.node(n.a).tunnels_by_index().len() > replies_before,
        "answered via the lighthouse"
    );
    assert!(traffic(&mut n, 4));
    let ta = n.sim.node(n.a).tunnel(ip(B)).unwrap();
    assert_eq!(ta.current_remote, None, "a is on the lighthouse");
}
