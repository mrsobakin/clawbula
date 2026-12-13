//! Relay tests on the simulator.

use std::net::IpAddr;
use std::time::Duration;

use super::sim::{Ca, Sim, node_cfg, udp_packet, udp6_packet};
use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const R: &str = "10.0.0.50";
const A: &str = "10.0.0.1";
const B: &str = "10.0.0.2";

struct Net {
    sim: Sim,
    ca: Ca,

    r: usize,
    a: usize,
    b: usize,
}

#[derive(Default)]
struct Opts {
    extra_a: &'static str,
    extra_b: &'static str,
    common: &'static str,
}

fn relay_net(o: Opts) -> Net {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mr, _) = ca.host("r", &[&format!("{R}/24")], &[], &[]);
    let (ma, _) = ca.host("a", &[&format!("{A}/24")], &[], &[]);
    let (mb, _) = ca.host("b", &[&format!("{B}/24")], &[], &[]);
    let addr_r = sim.alloc_addr();
    let statics = [(ip(R), addr_r)];
    let c = o.common;
    let yr = node_cfg(
        &[],
        &[],
        &format!("[lighthouse]\nam_lighthouse = true\n{c}"),
    );
    let ya = node_cfg(&statics, &[ip(R)], &format!("{}{c}", o.extra_a));
    let yb = node_cfg(&statics, &[ip(R)], &format!("{}{c}", o.extra_b));
    let r = sim.add_node_at("r", &yr, mr, addr_r);
    let a = sim.add_node("a", &ya, ma);
    let b = sim.add_node("b", &yb, mb);
    cut_direct(&mut sim, a, b);
    sim.tick();
    Net { sim, ca, r, a, b }
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn cut_direct(sim: &mut Sim, a: usize, b: usize) {
    let (pa, pb) = (sim.nodes[a].addr, sim.nodes[b].addr);
    sim.drop_fn = Some(Box::new(move |d| {
        (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa)
    }));
}

fn handshakes(sim: &Sim, i: usize) -> u64 {
    sim.node(i).stats().handshakes_completed
}

fn fall_back(sim: &mut Sim, a: usize, b: usize) {
    let relayed = |sim: &Sim| relayed_via(sim, a, b).is_some() && relayed_via(sim, b, a).is_some();
    for i in 0..200u16 {
        sim.send_tun(a, &udp_packet(ip(A), ip(B), 30, i, b"a->b"));
        sim.send_tun(b, &udp_packet(ip(B), ip(A), i, 30, b"b->a"));
        sim.advance(ms(100), ms(100));
        if relayed(sim) {
            break;
        }
    }
    assert!(relayed(sim), "both on the relay");
}

fn kick(sim: &mut Sim, from: usize, to: usize, secs: u64) {
    let p = udp_packet(sim.nodes[from].vpn, sim.nodes[to].vpn, 7, 7, b"kick");
    sim.send_tun(from, &p);
    sim.advance(Duration::from_secs(secs), ms(100));
}

/// The relay `from`'s tunnel to `to` takes, if relayed through a usable hop.
fn relayed_via(sim: &Sim, from: usize, to: usize) -> Option<Vec<IpAddr>> {
    let h = sim.node(from).tunnel(sim.nodes[to].vpn)?;
    let relay = h.current_relay?;
    let n = sim.node(from);
    let usable = n.env.relay_hop(&n.ctl, relay, sim.now.mono).is_some();
    usable.then_some(vec![relay])
}

#[test]
fn relayed_tunnel_with_psk() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts {
        common: "[psk]\nkeys = [\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"]\n",
        ..Opts::default()
    });
    kick(&mut sim, a, b, 5);
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a), "relayed tunnel up");
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(sim.ping_pong(b, a, 3, 4));
    let key = crate::crypto::Psk::new([1; 32]).id();
    for (x, y) in [(a, b), (b, a), (a, r), (r, b)] {
        let h = sim.node(x).tunnel(sim.nodes[y].vpn).unwrap();
        assert_eq!(h.psk_id, Some(key));
    }
}

#[test]
fn relayed_tunnel_initiated_by_a() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    let p = udp_packet(ip(A), ip(B), 1000, 2000, b"through the relay");
    sim.send_tun(a, &p);
    sim.advance(Duration::from_secs(5), ms(100));
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a), "relayed tunnel up");
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    assert_eq!(relayed_via(&sim, b, a), Some(vec![ip(R)]));
    assert!(sim.nodes[b].take_tun().contains(&p));
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(sim.ping_pong(b, a, 3, 4));
    assert!(sim.node(r).stats().relay_forwarded >= 4);
    let hr = sim.node(r).tunnel(ip(A)).unwrap();
    assert_eq!(hr.current_relays_through_me, vec![ip(B)]);
    assert!(sim.dropped > 0);
}

#[test]
fn status_of_a_relayed_tunnel() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    let st = {
        let now = sim.now;
        sim.node_mut(a).status(now)
    };
    let peer = |name: &str| st.peers.iter().find(|p| p.name == name).unwrap().clone();
    let pb = peer("b");
    assert_eq!((pb.remote, pb.relay), (None, Some(ip(R))));
    assert_eq!(pb.path, "relay");
    assert!(pb.tx_bytes > 0 && pb.rx_bytes > 0);
    let pr = peer("r");
    assert!(pr.lighthouse);
    assert!(
        pr.tx_bytes > pb.tx_bytes,
        "the hop carries b's packets and more"
    );
    let sr = {
        let now = sim.now;
        sim.node_mut(r).status(now)
    };
    let ra = sr.peers.iter().find(|p| p.name == "a").unwrap();
    assert_eq!(ra.relaying_for, vec![ip(B)]);
    assert!(sr.am_lighthouse);
}

#[test]
fn relayed_tunnel_initiated_by_b() {
    let Net { mut sim, a, b, .. } = relay_net(Opts::default());
    kick(&mut sim, b, a, 5);
    assert!(sim.tunnel(a, b) && sim.tunnel(b, a));
    assert_eq!(relayed_via(&sim, b, a), Some(vec![ip(R)]));
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(sim.ping_pong(b, a, 3, 4));
}

#[test]
fn relayed_tunnel_survives_connection_manager() {
    let Net { mut sim, a, b, .. } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    for i in 0..30u16 {
        assert!(sim.ping_pong(a, b, 100 + i, 200), "round {i}");
        sim.advance(Duration::from_secs(1), ms(500));
    }
    let idx = sim.node(a).tunnel(ip(B)).unwrap().local_index;
    sim.advance(Duration::from_secs(60), ms(500));
    assert_eq!(sim.node(a).tunnel(ip(B)).unwrap().local_index, idx);
    assert!(sim.ping_pong(a, b, 1, 2));
}

#[test]
fn relay_tunnel_teardown_and_recovery() {
    let Net {
        mut sim, a, b, r, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    let old = sim.node(a).tunnel(ip(B)).unwrap().local_index;

    assert!(sim.with_node(r, |n, now, out| n.close_tunnel(now, ip(B), out)));
    assert!(!sim.tunnel(r, b));

    let mut ok = false;
    for i in 0..60u16 {
        let p = udp_packet(ip(A), ip(B), 10 + i, 20, b"retry");
        sim.send_tun(a, &p);
        sim.advance(Duration::from_secs(1), ms(100));
        if sim.ping_pong(a, b, 1000 + i, 2000) {
            ok = true;
            break;
        }
    }
    assert!(ok, "relayed tunnel recovered");
    assert!(sim.tunnel(r, b));
    assert_ne!(sim.node(a).tunnel(ip(B)).unwrap().local_index, old);
    assert!(sim.ping_pong(b, a, 5, 6));
}

fn relayed_then_direct() -> Net {
    let mut net = relay_net(Opts::default());
    let (a, b) = (net.a, net.b);
    let sim = &mut net.sim;
    kick(sim, a, b, 5);
    assert!(relayed_via(sim, a, b).is_some());
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.drop_fn = None;
    let started = sim.now.mono;
    let direct = |sim: &Sim, x: usize, y: usize| {
        sim.node(x).tunnel(sim.nodes[y].vpn).unwrap().current_remote == Some(sim.nodes[y].addr)
    };
    for i in 0..600u16 {
        sim.ping_pong(a, b, 10 + i, 20);
        sim.advance(ms(100), ms(100));
        if direct(sim, a, b) && direct(sim, b, a) {
            break;
        }
    }
    assert!(direct(sim, a, b), "a went direct");
    assert!(direct(sim, b, a), "b went direct");
    assert!(
        sim.now.mono - started <= Duration::from_secs(30),
        "within a backoff or two: {:?}",
        sim.now.mono - started
    );
    sim.advance(Duration::from_secs(1), ms(100));
    let stat = |i: usize, f: fn(&Stats) -> &u64| *f(sim.node(i).stats());
    let (sw_a, sw_b) = (stat(a, |s| &s.path_switches), stat(b, |s| &s.path_switches));
    assert!(
        sw_a >= 1 && sw_b >= 1,
        "both sides proved the direct path: switches {sw_a}/{sw_b}"
    );
    net
}

#[test]
fn relayed_tunnel_goes_direct_when_a_path_appears() {
    let Net {
        mut sim, a, b, r, ..
    } = relayed_then_direct();
    assert_eq!(handshakes(&sim, a), 2);
    let forwarded = sim.node(r).stats().relay_forwarded;
    assert!(sim.ping_pong(a, b, 1, 2));
    assert_eq!(
        sim.node(r).stats().relay_forwarded,
        forwarded,
        "no longer relayed"
    );
}

#[test]
fn dead_direct_path_falls_back_to_the_relay() {
    let Net {
        mut sim, a, b, r, ..
    } = relayed_then_direct();
    let hs = handshakes(&sim, a);
    cut_direct(&mut sim, a, b);
    let died = sim.now.mono;
    fall_back(&mut sim, a, b);
    let took = sim.now.mono - died;
    assert!(
        took <= super::path::SUSPECT.1 + super::path::DEATH.1 + Duration::from_secs(2),
        "fell back in {took:?}"
    );
    let forwarded = sim.node(r).stats().relay_forwarded;
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(sim.ping_pong(b, a, 3, 4));
    assert!(sim.node(r).stats().relay_forwarded > forwarded);
    assert!(sim.node(a).stats().relay_fallbacks + sim.node(b).stats().relay_fallbacks >= 1);
    assert_eq!(handshakes(&sim, a), hs);
}

/// With two relays, the death of the one carrying a relayed tunnel fails
/// it over to the other (proven at full size during the challenge), with
/// no new session with the peer.
#[test]
fn a_dead_relay_fails_over_to_the_other() {
    const R2: &str = "10.0.0.51";
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mr, _) = ca.host("r", &[&format!("{R}/24")], &[], &[]);
    let (mr2, _) = ca.host("r2", &[&format!("{R2}/24")], &[], &[]);
    let (ma, _) = ca.host("a", &[&format!("{A}/24")], &[], &[]);
    let (mb, _) = ca.host("b", &[&format!("{B}/24")], &[], &[]);
    let (addr_r, addr_r2) = (sim.alloc_addr(), sim.alloc_addr());
    let statics = [(ip(R), addr_r), (ip(R2), addr_r2)];
    let yr = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let y = node_cfg(&statics, &[ip(R), ip(R2)], "");
    sim.add_node_at("r", &yr, mr, addr_r);
    sim.add_node_at("r2", &yr, mr2, addr_r2);
    let a = sim.add_node("a", &y, ma);
    let b = sim.add_node("b", &y, mb);
    cut_direct(&mut sim, a, b);
    sim.tick();
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    let first = relayed_via(&sim, a, b).expect("relayed")[0];
    assert_eq!(relayed_via(&sim, b, a), Some(vec![first]));
    let (dead, other) = if first == ip(R) {
        (addr_r, ip(R2))
    } else {
        (addr_r2, ip(R))
    };
    let session = |sim: &Sim| sim.node(a).tunnel(ip(B)).map(|t| t.local_index);
    let before = session(&sim);
    let (pa, pb) = (sim.nodes[a].addr, sim.nodes[b].addr);
    sim.drop_fn = Some(Box::new(move |d| {
        d.src == dead
            || d.dst == dead
            || (d.src == pa && d.dst == pb)
            || (d.src == pb && d.dst == pa)
    }));
    let died = sim.now.mono;
    let moved = |sim: &Sim| {
        relayed_via(sim, a, b) == Some(vec![other]) && relayed_via(sim, b, a) == Some(vec![other])
    };
    for i in 0..200u16 {
        sim.send_tun(a, &udp_packet(ip(A), ip(B), 30, i, b"a->b"));
        sim.send_tun(b, &udp_packet(ip(B), ip(A), i, 30, b"b->a"));
        sim.advance(ms(100), ms(100));
        if moved(&sim) {
            break;
        }
    }
    assert!(moved(&sim), "both on the other relay");
    let took = sim.now.mono - died;
    assert!(
        took <= super::path::SUSPECT.1 + super::path::DEATH.1 + Duration::from_secs(2),
        "failed over in {took:?}"
    );
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.ping_pong(b, a, 5, 6));
    assert_eq!(session(&sim), before, "the same session");
}

#[test]
fn tunnel_to_the_relay_closed_and_made_again() {
    let Net {
        mut sim, a, b, r, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    let hs = handshakes(&sim, a);
    let old = sim.node(a).tunnel(ip(R)).unwrap().local_index;
    sim.with_node(a, |n, now, out| n.close_tunnel(now, ip(R), out));
    assert!(sim.node(a).tunnel(ip(R)).is_none());
    assert!(recover(&mut sim, a, b, 30).is_some(), "relayed again");
    assert_ne!(sim.node(a).tunnel(ip(R)).unwrap().local_index, old);
    assert!(sim.tunnel(a, r));
    let made = handshakes(&sim, a) - hs;
    assert!(made >= 1, "a new tunnel to R");
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
}

fn recover(sim: &mut Sim, a: usize, b: usize, secs: u16) -> Option<Duration> {
    let start = sim.now.mono;
    for i in 0..secs {
        if sim.ping_pong(a, b, 5000 + i, 6000) {
            return Some(sim.now.mono - start);
        }
        sim.advance(Duration::from_secs(1), ms(100));
    }
    None
}

#[test]
fn restarts_through_the_relay() {
    for restarted in ["r", "b"] {
        let Net {
            mut sim, a, b, r, ..
        } = relay_net(Opts::default());
        kick(&mut sim, a, b, 5);
        assert!(sim.ping_pong(a, b, 1, 2));
        sim.restart(if restarted == "r" { r } else { b });
        let took = recover(&mut sim, a, b, 60).expect("relayed tunnel recovered");
        assert!(sim.ping_pong(b, a, 3, 4), "{restarted}");
        assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]), "{restarted}");
        assert!(took <= Duration::from_secs(40), "{restarted} took {took:?}");
    }
}

#[test]
fn direct_tunnel_falls_back_without_a_handshake() {
    let Net {
        mut sim, a, b, r, ..
    } = relay_net(Opts::default());
    sim.drop_fn = None;
    kick(&mut sim, a, b, 2);
    let pb = sim.nodes[b].addr;
    assert_eq!(sim.node(a).tunnel(ip(B)).unwrap().current_remote, Some(pb));
    let hs = handshakes(&sim, a);
    cut_direct(&mut sim, a, b);
    fall_back(&mut sim, a, b);
    assert!(recover(&mut sim, a, b, 3).is_some());
    assert!(sim.node(r).stats().relay_forwarded > 0);
    // A late relay list may trigger up to one rehandshake through R.
    let made = handshakes(&sim, a) - hs;
    assert!(made <= 2, "{made} handshakes");
}

/// A relay that cannot reach the destination drops the packet and sends
/// nothing back (it keeps no state and makes no tunnels); the sender's path
/// machine finds the dead path by itself and leaves the relay, and the
/// tunnel recovers once the relay reaches the destination again.
#[test]
fn an_unreachable_destination_is_dropped_silently() {
    let Net {
        mut sim, a, b, r, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    // Drop B->R so B does not immediately re-establish its tunnel to R.
    let (pa, pb, pr) = (sim.nodes[a].addr, sim.nodes[b].addr, sim.nodes[r].addr);
    sim.with_node(r, |n, now, out| n.close_tunnel(now, ip(B), out));
    let r_to_a = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let seen = r_to_a.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        if d.src == pr && d.dst == pa {
            seen.set(seen.get() + 1);
        }
        (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa) || (d.src == pb && d.dst == pr)
    }));
    let p = udp_packet(ip(A), ip(B), 1, 2, b"into the void");
    let dropped = sim.node(r).stats().relay_drops;
    sim.send_tun(a, &p);
    sim.advance(ms(100), ms(10));
    assert!(sim.node(r).stats().relay_drops > dropped);
    assert_eq!(r_to_a.get(), 0, "nothing back to the sender");
    assert!(
        sim.node(r).pending_handshake(ip(B)).is_none(),
        "no tunnel made towards the destination"
    );
    assert_eq!(
        sim.node(a).tunnel(ip(B)).unwrap().current_relay,
        Some(ip(R)),
        "a stays on R until its path machine moves"
    );
    // With data unanswered, a's path machine leaves R by itself.
    let mut left = false;
    for i in 0..300u16 {
        sim.send_tun(a, &udp_packet(ip(A), ip(B), 1, 3 + i, b"into the void"));
        sim.advance(ms(100), ms(100));
        if sim
            .node(a)
            .tunnel(ip(B))
            .is_none_or(|t| t.current_relay != Some(ip(R)))
        {
            left = true;
            break;
        }
    }
    assert!(left, "a left R on its own");
    cut_direct(&mut sim, a, b);
    assert!(recover(&mut sim, a, b, 60).is_some(), "relayed again");
}

#[test]
fn relayed_tunnel_after_rebuild() {
    let mut net = relay_net(Opts::default());
    let (a, b) = (net.a, net.b);
    let sim = &mut net.sim;
    kick(sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    assert!(relayed_via(sim, a, b).is_some());
    let old_r = sim.node(a).tunnel(ip(R)).unwrap().local_index;

    let renewed = net
        .ca
        .reissue(&sim.nodes[a].material, sim.now.unix_secs() + 90 * 86400);
    let cfg = sim.nodes[a].cfg.clone();
    sim.rebuild(a, &cfg, renewed).unwrap();

    kick(sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 3, 4));
    assert!(sim.ping_pong(b, a, 5, 6));
    assert!(relayed_via(sim, a, b).is_some());
    let new_r = sim.node(a).tunnel(ip(R)).unwrap().local_index;
    assert_ne!(new_r, old_r, "a new tunnel to the relay");
}

#[test]
fn relayed_traffic_flows_across_rekeys() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts {
        common: "[psk]\nkeys = [\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"]\n",
        ..Opts::default()
    });
    kick(&mut sim, a, b, 5);
    // Baseline after initial handshake drops while R opens its tunnel to B.
    let drops = sim.node(r).stats().relay_drops;
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    let idx =
        |sim: &Sim, x: usize, y: usize| sim.node(x).tunnel(sim.nodes[y].vpn).unwrap().local_index;
    let start = [idx(&sim, a, b), idx(&sim, a, r), idx(&sim, b, r)];
    let mut changes = [0; 3];
    let mut last = start;
    for t in 0..600u16 {
        assert!(
            sim.ping_pong(a, b, 1000 + t % 7, 2000),
            "lost a<->b at {t}s"
        );
        assert!(
            sim.ping_pong(b, a, 3000, 4000 + t % 5),
            "lost b<->a at {t}s"
        );
        sim.advance(Duration::from_secs(1), ms(250));
        let now = [idx(&sim, a, b), idx(&sim, a, r), idx(&sim, b, r)];
        for i in 0..3 {
            if now[i] != last[i] {
                changes[i] += 1;
            }
        }
        last = now;
    }
    for (i, c) in changes.iter().enumerate() {
        assert!(*c >= 4, "tunnel {i} rekeyed {c} times");
    }
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    assert_eq!(sim.node(r).stats().relay_drops, drops);
}

#[test]
fn start_relays_tracks_last_relays() {
    let Net { mut sim, a, .. } = relay_net(Opts::default());
    let ghost = ip("10.0.0.77");
    sim.with_node(a, |n, now, out| n.create_tunnel(now, ghost, out));
    sim.advance(Duration::from_secs(1), ms(100));
    let last = sim.node(a).read(|c| {
        c.tunnels
            .get(ghost)
            .and_then(|st| st.payload())
            .map(|p| p.last_relays.clone())
    });
    assert_eq!(last, Some(vec![ip(R)]));
}

fn open(sim: &Sim, i: usize, pkt: &[u8]) -> (u64, Vec<u8>) {
    let mut buf = pkt.to_vec();
    let idx = sim.node(i).unmask_index(&mut buf);
    let hi = sim.node(i).hostmap().by_index(idx).expect("session");
    let (c, plain) = hi.cs.peek(&mut buf).expect("authentic");
    (c, plain.to_vec())
}

fn seal(sim: &mut Sim, from: usize, to_vpn: IpAddr, plain: &[u8]) -> Vec<u8> {
    let hi = sim.node_mut(from).session_mut(to_vpn).unwrap();
    let c = hi.cs.next_message_counter().unwrap();
    let mut buf = vec![0u8; crate::wire::HEADER_LEN + plain.len() + 16];
    buf[crate::wire::HEADER_LEN..crate::wire::HEADER_LEN + plain.len()].copy_from_slice(plain);
    let n = hi
        .cs
        .keys()
        .seal(
            hi.remote_index,
            c,
            0,
            Default::default(),
            &mut buf,
            plain.len(),
        )
        .unwrap();
    buf.truncate(n);
    buf
}

fn prefix(a: IpAddr) -> Vec<u8> {
    let mut v = vec![0u8; crate::wire::RELAY_PREFIX];
    assert!(crate::wire::put_relay_prefix(&mut v, a));
    v
}

#[test]
fn relay_forward_layout() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    let (pa, pb, pr) = (sim.nodes[a].addr, sim.nodes[b].addr, sim.nodes[r].addr);
    let seen: std::rc::Rc<std::cell::RefCell<Vec<super::sim::Datagram>>> = Default::default();
    let s2 = seen.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        if (d.src == pa && d.dst == pr) || (d.src == pr && d.dst == pb) {
            s2.borrow_mut().push(d.clone());
        }
        (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa)
    }));
    let p = udp_packet(ip(A), ip(B), 1, 2, &[0x55; 200]);
    sim.send_tun(a, &p);
    assert!(sim.nodes[b].take_tun().contains(&p));
    let seen = seen.borrow().clone();
    let hop1 = seen.iter().find(|d| d.src == pa).unwrap().data.clone();
    let hop2 = seen.iter().find(|d| d.src == pr).unwrap().data.clone();
    assert_eq!(hop1.len(), hop2.len());
    assert_eq!(hop1.len(), p.len() + 2 * 32 + 17, "one prefix length");
    for w in hop1.windows(16) {
        assert!(!hop2.windows(16).any(|x| x == w), "hops share bytes");
    }
    let (_, in1) = open(&sim, r, &hop1);
    let (_, in2) = open(&sim, b, &hop2);
    assert_eq!(in1[0], 0x04);
    assert_eq!(in2[0], 0x04);
    assert_eq!(in1[..17], prefix(ip(B)), "to B");
    assert_eq!(in2[..17], prefix(ip(A)), "from A, stamped by R");
    assert_eq!(in1[17..], in2[17..], "the same inner packet");
    let b_for_a = sim.node(b).hostmap().session_by_vpn(ip(A)).unwrap();
    let idx = sim.node(b).unmask_index(&mut in1[17..].to_vec());
    assert_eq!(idx, b_for_a.local_index);
}

#[test]
fn tampered_and_malformed_relay_forwards() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    let (pr, pb) = (sim.nodes[r].addr, sim.nodes[b].addr);
    let seen: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>> = Default::default();
    let s2 = seen.clone();
    let pa = sim.nodes[a].addr;
    sim.drop_fn = Some(Box::new(move |d| {
        if d.src == pr && d.dst == pb {
            s2.borrow_mut().push(d.data.clone());
        }
        (d.src == pa && d.dst == pb) || (d.src == pb && d.dst == pa)
    }));
    let p = udp_packet(ip(A), ip(B), 1, 2, b"original");
    sim.send_tun(a, &p);
    assert!(sim.nodes[b].take_tun().contains(&p));
    let hop = seen.borrow().last().unwrap().clone();
    let (_, plain) = open(&sim, b, &hop);
    let stats = |sim: &Sim| {
        let s = &sim.node(b).stats();
        (s.rx_auth_failed, s.relay_drops, s.rx_invalid)
    };
    // Allow replies to peer A itself (authenticated traffic may trigger roaming).
    let deliver = |sim: &mut Sim, from: SocketAddr, data: Vec<u8>| {
        sim.receive(b, from, &mut data.clone());
        let n = &mut sim.nodes[b];
        assert!(n.out.udp.iter().all(|(d, _)| *d == pa), "no answer");
        n.out.udp.clear();
        assert!(n.out.tun.is_empty(), "nothing delivered");
    };

    let before = stats(&sim);
    let mut t = plain.clone();
    // Flip a byte past the index-mask sample so B still locates the session.
    t[17 + 40] ^= 1;
    let forged = seal(&mut sim, r, ip(B), &t);
    deliver(&mut sim, pr, forged);
    assert_eq!(stats(&sim).0, before.0 + 1);

    let before = stats(&sim);
    let fresh = |sim: &mut Sim, from: usize| {
        let vpn = sim.nodes[from].vpn;
        seal(sim, from, ip(B), &udp_packet(vpn, ip(B), 9, 9, b"fresh"))
    };
    let mut t = prefix(ip("10.0.0.100"));
    t.extend_from_slice(&fresh(&mut sim, a));
    let forged = seal(&mut sim, r, ip(B), &t);
    deliver(&mut sim, pr, forged);
    assert_eq!(stats(&sim).1, before.1 + 1);

    let before = stats(&sim);
    let inner = seal(
        &mut sim,
        a,
        ip(B),
        &[prefix(ip(B)), (1..=10).collect()].concat(),
    );
    let mut t = plain[..17].to_vec();
    t.extend_from_slice(&inner);
    let forged = seal(&mut sim, r, ip(B), &t);
    deliver(&mut sim, pr, forged);
    assert_eq!(stats(&sim).2, before.2 + 1);

    let before = stats(&sim);
    let mut t = prefix(ip(A));
    t.extend_from_slice(&fresh(&mut sim, a));
    let forged = seal(&mut sim, a, ip(B), &t);
    deliver(&mut sim, pa, forged);
    assert_eq!(stats(&sim).1, before.1 + 1);

    // A's spoofed relay packet may roam B onto the blocked direct path; let B recover.
    for i in 0..60u16 {
        sim.ping_pong(a, b, 30 + i, 4);
        sim.advance(ms(250), ms(50));
    }
    assert!(sim.ping_pong(a, b, 3, 4));
}

#[test]
fn relay_budget() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    sim.node_mut(r).tweaks.set_relay_pps(5);
    kick(&mut sim, a, b, 5);
    let before = sim.node(r).stats().relay_forwarded;
    let handed = |sim: &Sim| sim.handed_in.get(&r).copied().unwrap_or(0);
    let handed_before = handed(&sim);
    for i in 0..20u16 {
        sim.send_tun(a, &udp_packet(ip(A), ip(B), 1, i, b"flood"));
    }
    let forwarded = sim.node(r).stats().relay_forwarded - before;
    assert!(forwarded <= 5, "forwarded {forwarded}");
    assert!(sim.node(r).stats().relay_drops >= 15);
    // The relay's cells forward what the budget lets through and drop the
    // rest: none of it takes the relay's control lock.
    let to_node = handed(&sim) - handed_before;
    assert_eq!(to_node, 0, "handed to the relay's node");
    assert!(forwarded > 0, "forwarded on the cells");
}

/// Relayed one-way throughput A -> R -> B on one thread. Run with
/// `cargo test -p clawbula-core --release --lib -- --ignored --nocapture bench_`.
#[test]
#[ignore]
fn bench_relayed() {
    use super::tests::Bounce;
    use crate::time::Instant;
    let Net {
        mut sim, a, b, r, ..
    } = relay_net(Opts::default());
    let iters = 200_000usize;
    // The entire timed loop and the last warmup ping share one simulated
    // second. Leave room for every packet. relay_budget tests the limit.
    sim.node_mut(r).tweaks.set_relay_pps(2 * iters as u64);
    kick(&mut sim, a, b, 5);
    assert!(sim.ping_pong(a, b, 1, 2));
    let (addr_a, addr_r) = (sim.nodes[a].addr, sim.nodes[r].addr);
    let now = sim.now;
    let [wa, wr, wb] = sim.nodes.get_disjoint_mut([a, r, b]).expect("three nodes");
    let (wa, wr, wb) = (&mut wa.node, &mut wr.node, &mut wb.node);
    let payload = vec![0xabu8; 1400 - 28];
    let pkt = udp_packet(ip(A), ip(B), 1000, 2000, &payload);
    let mut buf = vec![0u8; HEADROOM + pkt.len() + TAILROOM];
    let mut out = Bounce::new();
    let start = Instant::now();
    for _ in 0..iters {
        buf[HEADROOM..HEADROOM + pkt.len()].copy_from_slice(&pkt);
        wa.handle_tun(now, &mut buf, HEADROOM, pkt.len(), &mut out);
        assert_eq!(out.dst, Some(addr_r));
        let mut d = std::mem::take(&mut out.datagram);
        wr.handle_udp(now, addr_a, &mut d, &mut out);
        let mut d2 = std::mem::take(&mut out.datagram);
        wb.handle_udp(now, addr_r, &mut d2, &mut out);
        out.datagram = d;
    }
    let elapsed = start.elapsed().as_secs_f64();
    assert_eq!(out.tun_bytes, iters * pkt.len(), "every packet delivered");
    println!(
        "relayed aes 1 thread: {:>10.0} pkt/s, {:.2} GB/s plaintext",
        iters as f64 / elapsed,
        out.tun_bytes as f64 / elapsed / 1e9
    );
}

#[test]
fn mixed_family_relaying() {
    // v6 traffic between the derived aliases of v4 hosts relays via their v4 identities.
    let mut sim = Sim::new();
    let ca = Ca::with_derived(sim.now, Some("fc00:a::/96"));
    let (mr, _) = ca.host("r", &[&format!("{R}/24")], &[], &[]);
    let (ma, _) = ca.host("a", &[&format!("{A}/24")], &[], &[]);
    let (mb, _) = ca.host("b", &[&format!("{B}/24")], &[], &[]);
    let addr_r = sim.alloc_addr();
    let yr = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let ya = node_cfg(&[(ip(R), addr_r)], &[ip(R)], "");
    let yb = node_cfg(&[(ip(R), addr_r)], &[ip(R)], "");
    let r = sim.add_node_at("r", &yr, mr, addr_r);
    let a = sim.add_node("a", &ya, ma);
    let b = sim.add_node("b", &yb, mb);
    cut_direct(&mut sim, a, b);
    sim.tick();
    assert_eq!(sim.nodes[a].vpn, ip(A));
    assert_eq!(sim.nodes[b].vpn, ip(B));
    let (a6, b6) = (ip("fc00:a::a00:1"), ip("fc00:a::a00:2"));
    sim.send_tun(a, &udp6_packet(a6, b6, 1, 2, b"a->b"));
    sim.advance(Duration::from_secs(5), ms(100));
    let mut ok = false;
    for i in 0..10u16 {
        let ab = udp6_packet(a6, b6, 1, 100 + i, b"a->b");
        let ba = udp6_packet(b6, a6, 100 + i, 1, b"b->a");
        sim.nodes[a].tun_rx.clear();
        sim.nodes[b].tun_rx.clear();
        sim.send_tun(a, &ab);
        sim.send_tun(b, &ba);
        if sim.nodes[b].tun_rx.contains(&ab) && sim.nodes[a].tun_rx.contains(&ba) {
            ok = true;
            break;
        }
        sim.advance(Duration::from_secs(1), ms(100));
    }
    assert!(ok, "both ways through the relay");
    assert!(relayed_via(&sim, a, b).is_some());
    assert!(sim.node(r).stats().relay_forwarded >= 2);
}

#[test]
fn a_follow_the_peer_never_hears_is_found() {
    // Fixed seed keeps timer jitter deterministic (whether b rehandshakes before a's relayed keepalive).
    crate::random::seed(Some(49));
    let mut net = relay_net(Opts::default());
    let (a, b) = (net.a, net.b);
    let sim = &mut net.sim;
    sim.drop_fn = None;
    sim.add_nat(b, Duration::from_secs(30));
    for (x, l) in [(a, true), (b, false)] {
        sim.node_mut(x).tweaks.set_leads(l);
    }
    let remote = |sim: &Sim, x: usize, y: usize| {
        sim.node(x)
            .tunnel(sim.nodes[y].vpn)
            .and_then(|t| t.current_remote)
    };
    for i in 0..300u16 {
        sim.ping_pong(a, b, 10 + i, 20);
        sim.advance(ms(100), ms(100));
    }
    assert_eq!(remote(sim, a, b), Some(sim.public_addr(b)));
    let moved = sim.move_nat(b);
    for i in 0..20u16 {
        sim.send_tun(b, &udp_packet(ip(B), ip(A), i, 30, b"b->a"));
        sim.advance(ms(100), ms(100));
    }
    assert_eq!(remote(sim, a, b), Some(moved), "a followed b");
    let pa = sim.nodes[a].addr;
    sim.drop_fn = Some(Box::new(move |d| d.src == pa && d.dst == moved));
    let session = |sim: &Sim| sim.node(b).tunnel(sim.nodes[a].vpn).map(|t| t.local_index);
    let (mut last, mut new) = (session(sim), 0);
    sim.send_tun(b, &udp_packet(ip(B), ip(A), 7, 8, b"once"));
    for _ in 0..1200 {
        sim.advance(ms(100), ms(100));
        new += usize::from(session(sim) != last);
        last = session(sim);
    }
    crate::random::seed(None);
    assert!(new <= 1, "{new} new sessions");
    assert_eq!(remote(sim, a, b), None, "a on the relay");
    assert!(relayed_via(sim, a, b).is_some());
}

/// Epoch sync: when a pathless initiator with a newer epoch rehandshakes, the
/// responder adopts and echoes that epoch so the two agree and the responder
/// follows the initiator's new address on its first packet (`Roam0RTT`).
#[test]
fn a_pathless_initiator_is_followed_on_its_first_packet() {
    crate::random::seed(Some(7));
    let Net {
        mut sim, a, b, r, ..
    } = relay_net(Opts::default());
    sim.drop_fn = None;
    kick(&mut sim, a, b, 5);
    let (pa, pb, pr) = (sim.nodes[a].addr, sim.nodes[b].addr, sim.nodes[r].addr);
    assert_eq!(sim.node(a).tunnel(ip(B)).unwrap().current_remote, Some(pb));
    assert_eq!(sim.node(b).tunnel(ip(A)).unwrap().current_remote, Some(pa));
    let epoch = |sim: &Sim, x: usize, peer: &str| {
        sim.node(x)
            .hostmap()
            .by_vpn_addr(ip(peer))
            .and_then(|h| sim.node(x).snap_of(h))
            .map(|s| s.tag().epoch)
    };
    let e0 = epoch(&sim, b, A);
    assert_eq!(epoch(&sim, a, B), e0);
    // Drop A's non-handshake direct packets to B, then all packets to B and
    // the relay once A moves to it, so A mints an unheard epoch and goes pathless.
    let relayed = std::rc::Rc::new(std::cell::Cell::new(false));
    let was = relayed.clone();
    sim.drop_node_fn = Some((
        a,
        Box::new(move |na, d| {
            if na.tunnel(ip(B)).is_some_and(|t| t.current_relay.is_some()) {
                was.set(true);
            }
            let to = d.dst == pb || (d.dst == pr && was.get());
            d.src == pa && to && (was.get() || !crate::wiretap::is_handshake(&d.data))
        }),
    ));
    let (mut minted, mut pathless) = (None, false);
    for i in 0..600u16 {
        sim.send_tun(a, &udp_packet(ip(A), ip(B), 30, i, b"a->b"));
        sim.advance(ms(100), ms(100));
        let t = sim.node(a).tunnel(ip(B));
        if minted.is_none() && t.as_ref().is_some_and(|t| t.current_relay.is_some()) {
            minted = epoch(&sim, a, B);
        }
        if minted.is_some()
            && t.is_some_and(|t| t.current_remote.is_none() && t.current_relay.is_none())
        {
            pathless = true;
            break;
        }
    }
    assert!(pathless, "A failed over to the relay, then had no path");
    let e1 = minted.unwrap();
    assert_ne!(Some(e1), e0, "A minted an epoch");
    assert_eq!(epoch(&sim, b, A), e0, "unheard by B");
    // A rebinds and rehandshakes from its new address.
    let y: std::net::SocketAddr = "192.0.2.77:5000".parse().unwrap();
    sim.nodes[a].addr = y;
    sim.drop_fn = None;
    sim.drop_node_fn = None;
    let hs = handshakes(&sim, a);
    let mut done = false;
    for i in 0..300u16 {
        sim.advance(ms(100), ms(100));
        if handshakes(&sim, a) > hs {
            // A's first packet on the new session.
            sim.send_tun(a, &udp_packet(ip(A), ip(B), 31, i, b"first"));
            done = true;
            break;
        }
        sim.send_tun(a, &udp_packet(ip(A), ip(B), 30, i, b"a->b"));
    }
    crate::random::seed(None);
    assert!(done, "A rehandshook");
    assert_eq!(epoch(&sim, a, B), Some(e1), "A kept its epoch");
    assert_eq!(epoch(&sim, b, A), Some(e1), "B adopted it");
    let ta = sim.node(a).tunnel(ip(B)).unwrap();
    let tb = sim.node(b).tunnel(ip(A)).unwrap();
    match ta.current_relay {
        Some(relay) => assert_eq!(tb.current_relay, Some(relay), "B followed A at once"),
        None => assert_eq!(tb.current_remote, Some(y), "B followed A at once"),
    }
}

#[test]
fn a_stale_remote_answered_by_the_peers_probes() {
    let Net {
        mut sim, a, b, r, ..
    } = relayed_then_direct();
    sim.advance(Duration::from_secs(40), ms(100));
    let y: std::net::SocketAddr = "192.0.2.77:5000".parse().unwrap();
    sim.nodes[a].addr = y;
    sim.advance(Duration::from_secs(70), ms(100));
    assert_eq!(sim.node(r).tunnel(ip(A)).unwrap().current_remote, Some(y));
    let got = |sim: &mut Sim, i: usize, tag: &[u8]| {
        sim.nodes[i]
            .take_tun()
            .iter()
            .filter(|p| p.ends_with(tag))
            .count()
    };
    got(&mut sim, a, b"b->a");
    let remote = |sim: &Sim, i: usize, j: usize| {
        sim.node(i)
            .tunnel(sim.nodes[j].vpn)
            .map(|h| h.current_remote)
    };
    let hs = handshakes(&sim, b);
    let dead = remote(&sim, b, a).flatten();
    sim.send_tun(b, &udp_packet(ip(B), ip(A), 1, 30, b"b->a"));
    let (mut first_ok, mut left) = (None, None);
    for i in 0..300u16 {
        if i >= 100 {
            sim.send_tun(b, &udp_packet(ip(B), ip(A), i, 30, b"b->a"));
        }
        sim.advance(ms(100), ms(100));
        if got(&mut sim, a, b"b->a") > 0 && first_ok.is_none() {
            first_ok = Some(i);
        }
        if remote(&sim, b, a).flatten() != dead && left.is_none() {
            left = Some(i);
        }
    }
    eprintln!(
        "B left the dead remote at step {left:?}, B->A first delivered at step {first_ok:?} (100 ms steps, B silent before 100); B's handshakes {}",
        handshakes(&sim, b) - hs
    );
    assert!(
        left.is_some_and(|i| i < 100),
        "B kept its dead remote until its next data: left at step {left:?}"
    );
    assert_eq!(first_ok, Some(100), "B's next data gets through at once");
}

/// Book messages (`0x08..=0x0B`) with the largest body stay within the
/// on-wire bounds [`crate::codec::book::MAX_BOOK_BODY`] documents: 1,089 B
/// direct and 1,138 B relayed, padding included.
#[test]
fn book_messages_stay_within_their_wire_bounds() {
    use crate::codec::book::MAX_BOOK_BODY;
    use crate::node::send::Msg;
    use crate::wire::Inner;

    let mut net = relay_net(Opts::default());
    let (r, a, b) = (net.r, net.a, net.b);
    let sim = &mut net.sim;
    kick(sim, a, b, 2);
    assert_eq!(relayed_via(sim, a, b), Some(vec![ip(R)]));
    let addr_r = sim.nodes[r].addr;
    let body = [0xA5u8; MAX_BOOK_BODY];
    for kind in [
        Inner::BookList,
        Inner::BookSummary,
        Inner::BookGet,
        Inner::BookCerts,
    ] {
        // (peer, bound, whether the datagram goes to the relay)
        for (to, bound, via_relay) in [(ip(R), 1089, false), (ip(B), 1138, true)] {
            let sizes = sim.with_node(a, |n, now, out| {
                let hi = n.hostmap().by_vpn_addr(to).unwrap();
                let snap = n.snap_of(hi).unwrap();
                let mut sizes = Vec::new();
                for _ in 0..1500 {
                    out.udp.clear();
                    let msg = Msg::new(kind, &body);
                    let mut buf = vec![0u8; msg.buf_len()];
                    let (e, c) = n.parts();
                    assert!(e.send_to(c, now, hi, &snap, None, msg, &mut buf, out));
                    assert_eq!(out.udp.len(), 1);
                    assert_eq!(out.udp[0].0 == addr_r, via_relay || to == ip(R));
                    sizes.push(out.udp[0].1.len());
                }
                out.udp.clear();
                sizes
            });
            let (min, max) = (sizes.iter().min().unwrap(), sizes.iter().max().unwrap());
            assert!(*max <= bound, "{kind:?} to {to}: {max} > {bound}");
            // Witness: the padding reached the top of its range, so the
            // bound is tight.
            assert_eq!(*max, bound, "{kind:?} to {to}: {min}..={max}");
        }
    }
}

/// Relayed traffic across two peers through the data path: a relayed
/// packet is never a peer's alone (its hop is another peer's session), so
/// every one goes to the node, and both directions flow.
#[test]
fn relayed_traffic_through_the_split_data_path() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    let (opened, handed) = (sim.opened, sim.handed);
    for t in 0..20u16 {
        assert!(sim.ping_pong(a, b, 1000 + t, 2000), "a<->b at {t}");
        assert!(sim.ping_pong(b, a, 3000, 4000 + t), "b<->a at {t}");
    }
    assert!(sim.node(r).stats().relay_forwarded >= 80);
    // Witnesses: the data path saw the packets and handed them on.
    assert!(sim.opened >= opened + 80, "{} {}", sim.opened, opened);
    assert!(sim.handed >= handed + 80, "{} {}", sim.handed, handed);
}

/// A packet from a to b, relayed by r, with `at_seam` run on r between
/// the sender's cell and the destination's ([`Sim::at_relay_seam`]):
/// whether b got it, and what the seams saw.
fn across_the_seam(
    sim: &mut Sim,
    a: usize,
    b: usize,
    at_seam: Box<dyn FnOnce(&mut Sim)>,
) -> (bool, crate::wiretap::Seams) {
    fall_back(sim, a, b);
    crate::wiretap::journal(true);
    sim.nodes[b].tun_rx.clear();
    sim.hold_relays = true;
    sim.at_relay_seam = Some(at_seam);
    let p = udp_packet(ip(A), ip(B), 9, 9, b"across the seam");
    sim.send_tun(a, &p);
    sim.run();
    sim.hold_relays = false;
    assert!(sim.at_relay_seam.is_none(), "the relay held the packet");
    let got = sim.nodes[b].tun_rx.contains(&p);
    let seams = crate::wiretap::take_seams();
    crate::wiretap::journal(false);
    (got, seams)
}

fn dropped_as(seams: &crate::wiretap::Seams, why: &str) {
    assert_eq!(seams.dropped.get(why), Some(&1), "{seams:?}");
    assert!(seams.broken.is_empty(), "{seams:?}");
}

#[test]
fn a_relay_held_as_the_relay_reloads_is_dropped() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    let (got, seams) = across_the_seam(
        &mut sim,
        a,
        b,
        Box::new(move |sim| {
            let n = &sim.nodes[r];
            let (cfg, m) = (n.cfg.clone(), n.material.clone());
            sim.rebuild(r, &cfg, m).unwrap();
        }),
    );
    assert!(!got, "relayed from the retired node's cell");
    dropped_as(&seams, "relay destination retired");
}

#[test]
fn a_relay_held_as_the_destination_closes_is_dropped() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    let (got, seams) = across_the_seam(
        &mut sim,
        a,
        b,
        Box::new(move |sim| {
            let now = sim.now;
            let n = &mut sim.nodes[r];
            assert!(n.node.close_tunnel(now, ip(B), &mut n.out));
        }),
    );
    assert!(!got, "relayed over a closed tunnel");
    dropped_as(&seams, "relay destination gone");
}

#[test]
fn a_relay_held_as_the_destination_expires_is_dropped() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    let drops = move |sim: &Sim| sim.node(r).stats().relay_drops;
    let before = std::rc::Rc::new(std::cell::Cell::new(0));
    let at = before.clone();
    let (got, seams) = across_the_seam(
        &mut sim,
        a,
        b,
        Box::new(move |sim| {
            // The clock passes the destination's session expiry between
            // the two cells (a thread delayed that long).
            let snap = sim.node(r).snap(ip(B));
            let expiry = snap.and_then(|s| s.primary).and_then(|p| p.reject_at);
            let expiry = expiry.expect("the destination's primary expires");
            at.set(drops(sim));
            sim.now = sim.now.advance(expiry - sim.now.mono);
        }),
    );
    assert!(!got, "relayed over an expired session");
    dropped_as(&seams, "relay destination does not hop");
    assert_eq!(drops(&sim), before.get() + 1, "counted as a relay drop");
}

#[test]
fn a_relay_whose_hop_names_a_session_not_live_is_dropped() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    let (got, seams) = across_the_seam(
        &mut sim,
        a,
        b,
        Box::new(move |sim| {
            // Not reachable from the protocol (a step removing the session
            // republishes the path under the same cell): the guard alone.
            let n = &mut sim.nodes[r].node;
            n.session_mut(ip(B)).expect("the hop's session").live = false;
        }),
    );
    assert!(!got, "relayed on a session not live");
    assert_eq!(
        seams.dropped.get("relay destination session gone"),
        Some(&1),
        "{seams:?}"
    );
}

#[test]
fn rate_limited_relay_connects_let_the_timer_sleep() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let relays: Vec<_> = (0..=relay::CONNECTS_PER_SEC)
        .map(|i| ip(&format!("10.0.0.{}", 10 + i)))
        .collect();
    let hosts: Vec<_> = relays.iter().map(|&v| (v, sim.alloc_addr())).collect();
    let a = sim.add_node("a", &node_cfg(&hosts, &relays, ""), ma);
    let now = sim.now;
    let n = &mut sim.nodes[a];
    n.node
        .with_control(|env, ctl| env.relay_refresh(ctl, now, &[ip(B)]));
    let queued = |node: &Node| {
        node.deadlines()
            .into_iter()
            .find(|(name, _)| *name == "queued")
            .unwrap()
            .1
    };
    assert_eq!(queued(&n.node), Some(now.mono));
    let step = n.node.timer_step(now, &mut n.out);
    assert!(step.next.is_some_and(|d| d > now.mono), "timer would spin");
    let retry = now.advance(ms(1000));
    assert_eq!(queued(&n.node), Some(retry.mono));
    n.node.timer_step(now.advance(ms(999)), &mut n.out);
    assert_eq!(queued(&n.node), Some(retry.mono));
    n.node.timer_step(retry, &mut n.out);
    assert_eq!(queued(&n.node), None);
    assert!(
        relays
            .iter()
            .all(|&host| n.node.ctl.tunnels.attempting(host))
    );
}

#[test]
fn an_unreachable_hop_does_not_spend_the_senders_allowance() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    sim.now = sim.now.advance(ms(1001));
    sim.node_mut(r).tweaks.set_relay_pps(1);
    sim.node_mut(r).publish();
    let snap = sim.node(r).snap(ip(B)).unwrap();
    assert!(snap.hop(sim.now.mono).is_some());
    let mut down = snap;
    down.gates.remote = path::Remote::None;
    let publish = |sim: &mut Sim, snap| {
        let n = sim.node_mut(r);
        n.ctl.hostmap.shared_mut(ip(B)).unwrap().path.publish(snap);
        n.release_cells();
    };
    publish(&mut sim, down);
    let before = sim.node(r).stats().clone();
    let handed = sim.handed_in.get(&r).copied();
    let packet = |i| udp_packet(ip(A), ip(B), 9, i, b"relay");
    sim.send_tun(a, &packet(10));
    assert_eq!(sim.node(r).stats().relay_drops, before.relay_drops + 1);
    assert_eq!(
        sim.handed_in.get(&r).copied(),
        handed,
        "handled by the cells"
    );
    publish(&mut sim, snap);
    sim.send_tun(a, &packet(11));
    sim.send_tun(a, &packet(12));
    let received = &sim.nodes[b].tun_rx;
    assert!(!received.contains(&packet(10)));
    assert!(
        received.contains(&packet(11)),
        "first reachable hop gets the allowance"
    );
    assert!(!received.contains(&packet(12)), "budget enforced");
    assert_eq!(
        sim.node(r).stats().relay_forwarded,
        before.relay_forwarded + 1
    );
    assert_eq!(sim.node(r).stats().relay_drops, before.relay_drops + 2);
}

#[test]
fn an_expired_hop_does_not_spend_the_senders_allowance() {
    let Net {
        mut sim, r, a, b, ..
    } = relay_net(Opts::default());
    kick(&mut sim, a, b, 5);
    assert_eq!(relayed_via(&sim, a, b), Some(vec![ip(R)]));
    sim.now = sim.now.advance(ms(1001));
    sim.node_mut(r).tweaks.set_relay_pps(1);
    sim.node_mut(r).publish();
    // Expire B's hop session on R without touching A's session or R's snapshot.
    let now = sim.now.mono;
    let old_reject = {
        let n = sim.node_mut(r);
        let h = n.session_mut(ip(B)).unwrap();
        let prev = h.reject_at();
        h.set_reject_at(Some(now));
        n.release_cells();
        prev
    };
    let before = sim.node(r).stats().clone();
    let packet = |i| udp_packet(ip(A), ip(B), 9, i, b"relay");
    sim.send_tun(a, &packet(20));
    assert_eq!(sim.node(r).stats().relay_drops, before.relay_drops + 1);
    assert_eq!(sim.node(r).stats().relay_forwarded, before.relay_forwarded);
    // Restore B's hop expiry: the sender's single-packet allowance is still intact.
    {
        let n = sim.node_mut(r);
        n.session_mut(ip(B)).unwrap().set_reject_at(old_reject);
        n.release_cells();
    }
    sim.send_tun(a, &packet(21));
    assert!(
        sim.nodes[b].tun_rx.contains(&packet(21)),
        "allowance preserved after expired-hop drop"
    );
    assert_eq!(
        sim.node(r).stats().relay_forwarded,
        before.relay_forwarded + 1
    );
}
