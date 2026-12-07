//! Path probing, promotion, and roaming tests on the simulator.

use std::cell::{Cell, RefCell};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::sim::{Datagram, Sim, merged, node_cfg, udp_packet};
use super::*;
use crate::wiretap::{self, Sent};

const A: &str = "10.0.0.1";
const B: &str = "10.0.0.2";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn pub_addr(i: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4([192, 0, 2, i].into()), 4242)
}

fn lan_addr(i: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4([172, 16, 0, i].into()), 4242)
}

fn is_lan(a: SocketAddr) -> bool {
    matches!(a.ip(), IpAddr::V4(v) if v.octets()[..3] == [172, 16, 0])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Deliver,
    Drop,
    /// Delay delivery by this many 10 ms steps.
    Delay(usize),
}

type Policy = Rc<RefCell<Box<dyn FnMut(&Datagram) -> Fate>>>;

struct Net {
    sim: Sim,
    a: usize,
    b: usize,
    policy: Policy,
    delayed: Rc<RefCell<std::collections::VecDeque<Vec<Datagram>>>>,
    released: Rc<RefCell<std::collections::HashSet<Vec<u8>>>>,
    changes: [usize; 2],
    last: [Option<SocketAddr>; 2],
}

fn lan_net(extra_a: &str, extra_b: &str) -> Net {
    lan_net_with(extra_a, extra_b, 32)
}

/// Prefix length 32 simulates a routed private path; 24 simulates an on-link LAN.
fn lan_net_with(extra_a: &str, extra_b: &str, lan_prefix: u8) -> Net {
    let mut sim = Sim::new();
    let ca = super::sim::Ca::new(sim.now);
    let (ma, _) = ca.host("a", &[&format!("{A}/24")], &[], &[]);
    let (mb, _) = ca.host("b", &[&format!("{B}/24")], &[], &[]);
    let statics = |vpn: &str, i: u8| {
        format!(
            "[static_host_map]\n\"{vpn}\" = [\"{}\", \"{}\"]\n",
            pub_addr(i),
            lan_addr(i)
        )
    };
    let cfg = |extra: &str, vpn: &str, i: u8| {
        let base = node_cfg(&[], &[], &statics(vpn, i));
        merged(&base, extra)
    };
    let a = sim.add_node_at("a", &cfg(extra_a, B, 2), ma, pub_addr(1));
    let b = sim.add_node_at("b", &cfg(extra_b, A, 1), mb, pub_addr(2));
    sim.add_alias(a, lan_addr(1), lan_prefix);
    sim.add_alias(b, lan_addr(2), lan_prefix);
    let lan_up = Rc::new(Cell::new(false));
    let l = lan_up.clone();
    let policy: Policy = Rc::new(RefCell::new(Box::new(move |d: &Datagram| {
        if is_lan(d.dst) && !l.get() {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    })));
    let delayed = Rc::new(RefCell::new(std::collections::VecDeque::new()));
    let released = Rc::new(RefCell::new(std::collections::HashSet::new()));
    let (p, dl, rl) = (policy.clone(), delayed.clone(), released.clone());
    sim.drop_fn = Some(Box::new(move |d| {
        if rl.borrow_mut().remove(&d.data) {
            return false;
        }
        match (p.borrow_mut())(d) {
            Fate::Deliver => false,
            Fate::Drop => true,
            Fate::Delay(steps) => {
                let mut dl = dl.borrow_mut();
                while dl.len() < steps {
                    dl.push_back(Vec::new());
                }
                dl[steps - 1].push(d.clone());
                true
            }
        }
    }));
    Net {
        sim,
        a,
        b,
        policy,
        delayed,
        released,
        changes: [0, 0],
        last: [None, None],
    }
}

impl Net {
    fn remote(&self, x: usize) -> Option<SocketAddr> {
        let peer = if x == self.a { self.b } else { self.a };
        self.sim
            .node(x)
            .tunnel(self.sim.nodes[peer].vpn)
            .and_then(|h| h.current_remote)
    }

    fn set_policy(&self, f: impl FnMut(&Datagram) -> Fate + 'static) {
        *self.policy.borrow_mut() = Box::new(f);
    }

    fn up(&mut self) {
        let p = udp_packet(ip(A), ip(B), 1, 2, b"up");
        self.sim.send_tun(self.a, &p);
        self.sim.advance(ms(200), ms(100));
        assert!(self.sim.ping_pong(self.a, self.b, 1, 2));
        assert_eq!(self.remote(self.a), Some(pub_addr(2)));
        assert_eq!(self.remote(self.b), Some(pub_addr(1)));
        self.last = [self.remote(self.a), self.remote(self.b)];
    }

    fn track(&mut self) {
        for (k, x) in [self.a, self.b].into_iter().enumerate() {
            let r = self.remote(x);
            if r != self.last[k] {
                self.changes[k] += 1;
                self.last[k] = r;
            }
        }
    }

    fn step(&mut self, n: u16) {
        let late: Vec<Datagram> = self.delayed.borrow_mut().pop_front().unwrap_or_default();
        let pa = udp_packet(ip(A), ip(B), 100, n, b"a->b");
        let pb = udp_packet(ip(B), ip(A), n, 100, b"b->a");
        self.sim.send_tun(self.a, &pa);
        self.track();
        self.sim.send_tun(self.b, &pb);
        self.track();
        for d in late {
            self.released.borrow_mut().insert(d.data.clone());
            self.sim.queue.push_back(d);
        }
        self.sim.run();
        self.track();
        self.sim.advance(ms(10), ms(10));
        self.track();
    }

    fn run_until_lan(&mut self, max: Duration) -> bool {
        let end = self.sim.now.mono + max;
        let mut n = 0u16;
        while self.sim.now.mono < end {
            self.step(n);
            n = n.wrapping_add(1);
            if self.remote(self.a).is_some_and(is_lan) && self.remote(self.b).is_some_and(is_lan) {
                return true;
            }
        }
        false
    }

    fn run_for(&mut self, d: Duration) {
        let end = self.sim.now.mono + d;
        let mut n = 0u16;
        while self.sim.now.mono < end {
            self.step(n);
            n = n.wrapping_add(1);
        }
    }

    fn answered(&self, x: usize, vpn: IpAddr) -> bool {
        let hi = self.sim.node(x).hostmap.by_vpn_addr(vpn);
        hi.is_some_and(|hi| hi.timers.dead_since().is_none())
    }

    fn stat(&self, x: usize, f: impl Fn(&Stats) -> &std::sync::atomic::AtomicU64) -> u64 {
        f(&self.sim.node(x).stats).load(Ordering::Relaxed)
    }
}

fn promotion_sticks(lan: usize, public: usize, prefix: u8) -> Net {
    let mut net = lan_net_with("", "", prefix);
    net.up();
    net.changes = [0, 0];
    net.set_policy(move |d| {
        if is_lan(d.dst) {
            Fate::Delay(lan)
        } else {
            Fate::Delay(public)
        }
    });
    assert!(
        net.run_until_lan(Duration::from_secs(40)),
        "promoted to the LAN"
    );
    assert_eq!(net.remote(net.a), Some(lan_addr(2)));
    assert_eq!(net.remote(net.b), Some(lan_addr(1)));
    net.run_for(Duration::from_secs(10));
    assert_eq!(net.remote(net.a), Some(lan_addr(2)));
    assert_eq!(net.remote(net.b), Some(lan_addr(1)));
    assert_eq!(
        net.changes,
        [1, 1],
        "one remote change per side, no flapping"
    );
    net
}

#[test]
fn promotion_to_a_private_lan() {
    for (lan, public) in [(1, 4), (1, 1), (2, 1), (3, 1)] {
        let net = promotion_sticks(lan, public, 32);
        let switches =
            net.stat(net.a, |s| &s.path_switches) + net.stat(net.b, |s| &s.path_switches);
        assert_eq!(switches, 2, "lan {lan} public {public}");
    }
}

#[test]
fn promotion_to_an_on_link_lan() {
    for (lan, public) in [(1, 4), (1, 1), (2, 1)] {
        promotion_sticks(lan, public, 24);
    }
}

#[test]
fn promotion_right_after_the_handshake() {
    let mut net = lan_net("", "");
    let lan_up = Rc::new(Cell::new(false));
    let l = lan_up.clone();
    net.set_policy(move |d| {
        if is_lan(d.dst) && !l.get() {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    net.up();
    lan_up.set(true);
    assert!(net.run_until_lan(Duration::from_secs(30)));
}

#[test]
fn path_probes_open_flows_small() {
    let mut net = lan_net("", "");
    net.up();
    let probes = Rc::new(RefCell::new(Vec::new()));
    let s = probes.clone();
    net.set_policy(move |d| {
        if wiretap::kind(&d.data) == Some(Sent::PathProbe) {
            s.borrow_mut().push((d.dst, d.data.len()));
        }
        Fate::Deliver
    });
    assert!(net.run_until_lan(Duration::from_secs(30)));
    let probes = probes.borrow();
    // A path's first probe may open a flow: small. Only a path that answered
    // one is probed at full size (the promotion's proof).
    let mut opened = Vec::new();
    for &(to, n) in probes.iter() {
        if !opened.contains(&to) {
            assert!(n <= crate::obfs::FIRST_MAX_LEN, "{to}: {probes:?}");
            opened.push(to);
        }
    }
    // Full size: the largest packet the tunnel sent recently.
    assert!(
        probes.iter().any(|&(_, n)| n > crate::obfs::FIRST_MAX_LEN),
        "a full-size proof: {probes:?}"
    );
}

#[test]
fn lost_probes_and_replies_delay_promotion() {
    let mut net = lan_net("", "");
    net.up();
    let lost = Rc::new(Cell::new(0));
    let l = lost.clone();
    net.set_policy(move |d| {
        let k = wiretap::kind(&d.data);
        if matches!(k, Some(Sent::PathProbe | Sent::PathProbeReply)) && is_lan(d.dst) && l.get() < 5
        {
            l.set(l.get() + 1);
            return Fate::Drop;
        }
        Fate::Deliver
    });
    assert!(net.run_until_lan(Duration::from_secs(90)));
    assert_eq!(lost.get(), 5);
    assert_eq!(net.remote(net.a), Some(lan_addr(2)));
}

#[test]
fn probe_reply_from_another_address_does_not_move() {
    let mut net = lan_net("", "");
    net.up();
    let rewritten = Rc::new(RefCell::new(Vec::new()));
    let r = rewritten.clone();
    net.set_policy(move |d| {
        if wiretap::kind(&d.data) == Some(Sent::PathProbeReply) && is_lan(d.src) {
            r.borrow_mut().push(d.clone());
            return Fate::Drop;
        }
        Fate::Deliver
    });
    let end = net.sim.now.mono + Duration::from_secs(40);
    let mut n = 0u16;
    while net.sim.now.mono < end {
        net.step(n);
        n = n.wrapping_add(1);
        for mut d in std::mem::take(&mut *rewritten.borrow_mut()) {
            d.src = if d.src == lan_addr(2) {
                pub_addr(2)
            } else {
                pub_addr(1)
            };
            net.sim.queue.push_back(d);
        }
        net.sim.run();
    }
    assert!(net.stat(net.a, |s| &s.path_probe_rounds) >= 1);
    assert_eq!(net.stat(net.a, |s| &s.path_switches), 0);
    assert_eq!(net.remote(net.a), Some(pub_addr(2)));
    assert_eq!(net.changes, [0, 0]);
}

#[test]
fn a_challenges_reply_from_elsewhere_answers() {
    let mut net = plain_pair("");
    net.sim.advance(Duration::from_secs(30), ms(100));
    let elsewhere = sa("192.0.2.19:4242");
    let (losing, lost) = (Rc::new(Cell::new(true)), Rc::new(Cell::new(0)));
    let probes = Rc::new(Cell::new(0));
    let rewritten = Rc::new(RefCell::new(Vec::new()));
    let (ls, l, p, r) = (
        losing.clone(),
        lost.clone(),
        probes.clone(),
        rewritten.clone(),
    );
    net.set_policy(move |d| {
        let kind = wiretap::kind(&d.data);
        if is_lan(d.dst) {
            return Fate::Drop;
        }
        if d.src == pub_addr(1) && kind.is_none() && ls.get() {
            l.set(l.get() + 1);
            return Fate::Drop;
        }
        if d.src == pub_addr(1) && kind == Some(Sent::PathProbe) {
            p.set(p.get() + 1);
        }
        if d.src == pub_addr(2) && kind == Some(Sent::PathProbeReply) {
            r.borrow_mut().push(d.clone());
            return Fate::Drop;
        }
        Fate::Deliver
    });
    let hs = net.stat(net.a, |s| &s.handshakes_completed);
    let start = net.sim.now.mono;
    net.sim
        .send_tun(net.a, &udp_packet(ip(A), ip(B), 1, 2, b"lost"));
    while net.sim.now.mono < start + Duration::from_secs(30) {
        net.sim.advance(ms(10), ms(10));
        losing.set(net.sim.now.mono < start + Duration::from_secs(2));
        for mut d in std::mem::take(&mut *rewritten.borrow_mut()) {
            d.src = elsewhere;
            net.sim.queue.push_back(d);
        }
        net.sim.run();
    }
    assert!(lost.get() >= 1);
    let again = net.stat(net.a, |s| &s.handshakes_completed) - hs;
    assert!(probes.get() >= 1, "A challenged B");
    assert_eq!(
        (again, probes.get()),
        (0, 1),
        "A's handshakes and probes of B after the loss"
    );
    assert_eq!(net.remote(net.a), Some(pub_addr(2)));
}

#[test]
fn a_follow_never_heard_is_answered_by_the_challenge() {
    let (answered, probes, again) = follow_never_heard(None);
    assert_eq!(
        (again, probes),
        (0, 1),
        "the follower's handshakes and probes"
    );
    let found = super::path::CHECK_INTERVAL.mul_f64(1.2) + super::path::SUSPECT.1;
    assert!(answered.is_some_and(|t| t < found), "{answered:?}");
}

fn follow_never_heard(next: Option<Duration>) -> (Option<Duration>, usize, u64) {
    let (mut net, u) = unheard_follow();
    let (f, f_ip, l_ip) = (u.f, u.f_ip, u.l_ip);
    let probes = Rc::new(Cell::new(0));
    let p = probes.clone();
    let from = [u.f_lan, u.f_pub];
    net.set_policy(move |d| {
        if wiretap::kind(&d.data) == Some(Sent::PathProbe) && from.contains(&d.src) {
            p.set(p.get() + 1);
        }
        Fate::Deliver
    });
    let hs = net.stat(f, |s| &s.handshakes_completed);
    let sent = net.sim.now.mono;
    let mut answered = None;
    let mut again = next;
    while net.sim.now.mono < sent + Duration::from_secs(40) {
        if again.is_some_and(|d| net.sim.now.mono >= sent + d) {
            again = None;
            net.sim.send_tun(f, &udp_packet(f_ip, l_ip, 2, 1, b"f->l"));
        }
        net.sim.run();
        net.sim.advance(ms(10), ms(10));
        if answered.is_none() && net.answered(f, l_ip) {
            answered = Some(net.sim.now.mono - sent);
        }
    }
    let again = net.stat(f, |s| &s.handshakes_completed) - hs;
    eprintln!(
        "next data {next:?}: the lost packet answered after {answered:?}, the follower's probes {}, its handshakes {again}",
        probes.get()
    );
    (answered, probes.get(), again)
}

struct Unheard {
    l_ip: IpAddr,
    l_lan: SocketAddr,
    f: usize,
    f_ip: IpAddr,
    f_lan: SocketAddr,
    f_pub: SocketAddr,
}

/// Sets up an idle tunnel where the leader promotes to LAN, and the follower's reply
/// and first data packet are dropped.
fn unheard_follow() -> (Net, Unheard) {
    let mut net = lan_net_with("", "", 24);
    net.up();
    net.sim.advance(Duration::from_secs(30), ms(100));
    let ((l, l_ip, li), (f, f_ip, fi)) = if net.sim.leads(net.a, net.b) {
        ((net.a, ip(A), 1), (net.b, ip(B), 2))
    } else {
        ((net.b, ip(B), 2), (net.a, ip(A), 1))
    };
    let (l_lan, f_lan) = (lan_addr(li), lan_addr(fi));
    let lost = Rc::new(Cell::new(0));
    let lo = lost.clone();
    net.set_policy(move |d| {
        let kind = wiretap::kind(&d.data);
        if d.src == f_lan && d.dst == l_lan && kind.is_none() && lo.get() < 2 {
            lo.set(lo.get() + 1);
            return Fate::Drop;
        }
        Fate::Deliver
    });
    let start = net.sim.now.mono;
    let mut n = 0u16;
    while net.remote(l) != Some(f_lan) {
        let late = net.sim.now.mono >= start + Duration::from_secs(60);
        assert!(!late, "the leader promoted");
        if n.is_multiple_of(50) {
            net.sim.send_tun(l, &udp_packet(l_ip, f_ip, 1, 2, b"l->f"));
        }
        net.sim.run();
        net.sim.advance(ms(10), ms(10));
        n = n.wrapping_add(1);
    }
    assert_eq!(net.remote(f), Some(l_lan), "the follower followed");
    assert_eq!(lost.get(), 1, "the follower's answer on the LAN lost");
    net.sim.advance(Duration::from_secs(1), ms(10));
    net.sim.send_tun(f, &udp_packet(f_ip, l_ip, 2, 1, b"f->l"));
    net.sim.run();
    assert_eq!(lost.get(), 2, "the follower's data lost");
    net.set_policy(|_| Fate::Deliver);
    let u = Unheard {
        l_ip,
        l_lan,
        f,
        f_ip,
        f_lan,
        f_pub: pub_addr(fi),
    };
    (net, u)
}

#[test]
fn a_reply_that_ends_the_challenge_answers() {
    let (mut net, u) = unheard_follow();
    let (f, f_lan, l_lan) = (u.f, u.f_lan, u.l_lan);
    let (held, probes) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(0)));
    let (h, p) = (held.clone(), probes.clone());
    net.set_policy(move |d| {
        if d.src != f_lan || d.dst != l_lan {
            return Fate::Deliver;
        }
        match wiretap::kind(&d.data) {
            None => Fate::Drop,
            Some(Sent::PathProbe) => {
                p.set(p.get() + 1);
                if p.get() == 1 {
                    h.borrow_mut().push(d.clone());
                    return Fate::Drop;
                }
                Fate::Deliver
            }
            Some(_) => Fate::Deliver,
        }
    });
    let hs = net.stat(f, |s| &s.handshakes_completed);
    let sent = net.sim.now.mono;
    let (mut rebound, mut released) = (None, false);
    let mut answered = None;
    while net.sim.now.mono < sent + Duration::from_secs(40) {
        if rebound.is_none() && !held.borrow().is_empty() {
            assert!(!net.answered(f, u.l_ip), "the challenge began unanswered");
            net.sim.with_node(f, |n, now, out| n.rebind(now, out));
            rebound = Some(net.sim.now.mono);
        }
        if !released && rebound.is_some_and(|t| net.sim.now.mono >= t + ms(100)) {
            released = true;
            for d in held.borrow_mut().drain(..) {
                net.released.borrow_mut().insert(d.data.clone());
                net.sim.queue.push_back(d);
            }
        }
        net.sim.run();
        net.sim.advance(ms(10), ms(10));
        if answered.is_none() && net.answered(f, u.l_ip) {
            answered = Some((net.sim.now.mono - sent, released));
        }
    }
    assert!(
        released,
        "the follower challenged, then its network changed"
    );
    let again = net.stat(f, |s| &s.handshakes_completed) - hs;
    eprintln!(
        "answered after {answered:?} (s, the challenge's reply released), the follower's handshakes {again}, its probes of the remote {}",
        probes.get()
    );
    assert_eq!(
        (again, probes.get()),
        (0, 2),
        "the follower's handshakes, and its probes of the remote: the challenge's and the network change's"
    );
    let found = super::path::CHECK_INTERVAL.mul_f64(1.2) + super::path::SUSPECT.1;
    assert!(
        answered.is_some_and(|(t, released)| t < found && !released),
        "{answered:?}"
    );
}

fn plain_pair(extra_a: &str) -> Net {
    let mut net = lan_net(extra_a, "");
    net.up();
    net
}

fn b_datagram(net: &mut Net, payload: &[u8]) -> Datagram {
    let p = udp_packet(ip(B), ip(A), 2, 1, payload);
    let mut buf = vec![0u8; HEADROOM + p.len() + TAILROOM];
    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
    let now = net.sim.now;
    let n = &mut net.sim.nodes[net.b];
    n.worker
        .handle_tun(now, &mut buf, HEADROOM, p.len(), &mut n.out);
    let (dst, data) = n.out.udp.pop().unwrap();
    Datagram {
        src: pub_addr(2),
        dst,
        data,
    }
}

#[test]
fn a_raced_copy_moves_the_remote_until_the_peers_next_packet() {
    let mut net = plain_pair("");
    let attacker = sa("198.51.100.66:31337");
    let a = net.a;
    for (x, leads) in [(net.a, false), (net.b, true)] {
        net.sim.node(x).tweaks.set_leads(leads);
    }

    let d = b_datagram(&mut net, b"fresh");
    let mut copy = d.clone();
    copy.src = attacker;
    net.sim.nodes[a].tun_rx.clear();
    net.sim.queue.push_back(copy);
    net.sim.queue.push_back(d.clone());
    net.sim.run();
    assert_eq!(net.sim.nodes[a].tun_rx.len(), 1, "delivered once");
    assert_eq!(net.remote(a), Some(attacker));
    let next = b_datagram(&mut net, b"next");
    net.sim.queue.push_back(next);
    net.sim.run();
    assert_eq!(net.remote(a), Some(pub_addr(2)));

    let old = b_datagram(&mut net, b"older");
    let newer = b_datagram(&mut net, b"newer");
    net.sim.queue.push_back(newer);
    net.sim.run();
    let mut late = old;
    late.src = attacker;
    net.sim.nodes[a].tun_rx.clear();
    net.sim.queue.push_back(late);
    net.sim.run();
    assert_eq!(
        net.sim.nodes[a].tun_rx.len(),
        1,
        "the late packet is delivered"
    );
    net.sim.advance(Duration::from_secs(5), ms(100));
    assert_eq!(net.remote(a), Some(pub_addr(2)));
}

/// Unconfirmed remotes receive no firewall rejects (an ICMP reject can exceed
/// `UNCONFIRMED_MAX`): raced copies holding `a` on the racer drop denied
/// packets silently; rejects resume once the remote is confirmed again.
#[test]
fn no_firewall_reject_reaches_an_unconfirmed_remote() {
    let fw = "[firewall]\ninbound_action = \"reject\"\noutbound = [{ port = \"any\", proto = \"any\", host = \"any\" }]\ninbound = [{ port = 1, proto = \"udp\", host = \"any\" }]\n";
    let mut net = plain_pair("");
    let attacker = sa("198.51.100.67:31337");
    let a = net.a;
    // a's firewall replaced (a merge would keep the allow-all rules).
    let mut t = crate::config::parse_table(&net.sim.nodes[a].cfg.to_toml_string()).unwrap();
    t.remove("firewall");
    crate::config::merge_tables(&mut t, crate::config::parse_table(fw).unwrap());
    let cfg = crate::config::Config::from_table(t).unwrap();
    let material = net.sim.nodes[a].material.clone();
    net.sim.rebuild(a, &cfg, material).unwrap();
    let to_attacker = Rc::new(RefCell::new(Vec::new()));
    let mut drop = net.sim.drop_fn.take().unwrap();
    let log = to_attacker.clone();
    net.sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == attacker {
            log.borrow_mut().push(d.data.len());
        }
        drop(d)
    }));
    // A datagram of b's to a's UDP port `port`.
    let datagram = |net: &mut Net, port: u16| {
        let p = udp_packet(ip(B), ip(A), 7, port, b"to a");
        let mut buf = vec![0u8; HEADROOM + p.len() + TAILROOM];
        buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
        let now = net.sim.now;
        let n = &mut net.sim.nodes[net.b];
        n.worker
            .handle_tun(now, &mut buf, HEADROOM, p.len(), &mut n.out);
        let (dst, data) = n.out.udp.pop().unwrap();
        Datagram {
            src: pub_addr(2),
            dst,
            data,
        }
    };
    let race = |net: &mut Net, d: Datagram| {
        let mut copy = d.clone();
        copy.src = attacker;
        net.sim.queue.push_back(copy);
        net.sim.queue.push_back(d);
        net.sim.run();
    };
    let drops = |net: &Net| net.sim.node(a).stats.fw_drops_in.load(Ordering::Relaxed);
    let confirmed = |net: &Net| {
        let hi = net.sim.node(a).hostmap.by_vpn_addr(ip(B)).unwrap();
        hi.path.load().gates.confirmed
    };
    // Confirmed, a denied packet is rejected back to b.
    let (before, d) = (drops(&net), datagram(&mut net, 2001));
    net.sim.nodes[net.b].tun_rx.clear();
    net.sim.queue.push_back(d);
    net.sim.run();
    assert_eq!(drops(&net), before + 1);
    let rejects = net.sim.nodes[net.b].take_tun();
    assert_eq!(rejects.len(), 1, "a reject to a confirmed remote");
    assert_eq!(rejects[0][9], 1, "icmp");
    // Raced: the first copy moves a to the racer, the second (denied) holds
    // it there and is dropped without a reject.
    let d = datagram(&mut net, 1);
    race(&mut net, d);
    assert_eq!(net.remote(a), Some(attacker));
    assert!(!confirmed(&net));
    let (before, d) = (drops(&net), datagram(&mut net, 2001));
    race(&mut net, d);
    assert_eq!(net.remote(a), Some(attacker));
    assert_eq!(drops(&net), before + 1, "non-vacuous: denied on the racer");
    let small = super::path::UNCONFIRMED_MAX;
    let sent = to_attacker.borrow().clone();
    assert!(sent.iter().all(|&n| n <= small), "{sent:?}");
}

#[test]
fn moves_follow_the_peer() {
    let mut net = plain_pair("");
    let (a, b) = (net.a, net.b);
    for to in [sa("192.0.2.77:5000"), pub_addr(2)] {
        net.sim.nodes[b].addr = to;
        let end = net.sim.now.mono + Duration::from_secs(15);
        let mut n = 0u16;
        while net.sim.now.mono < end && net.remote(a) != Some(to) {
            net.step(n);
            n = n.wrapping_add(1);
        }
        assert_eq!(net.remote(a), Some(to));
        assert!(net.sim.ping_pong(a, b, 1, 2));
        assert!(net.sim.ping_pong(b, a, 2, 1));
    }
}

#[test]
fn remote_allow_list_blocks_moves() {
    let mut net = plain_pair("[lighthouse.remote_allow_list]\n\"192.0.2.77/32\" = false\n");
    let (a, b) = (net.a, net.b);
    net.sim.nodes[b].addr = sa("192.0.2.77:5000");
    let p = udp_packet(ip(B), ip(A), 2, 1, b"from a denied address");
    net.sim.nodes[a].tun_rx.clear();
    net.sim.send_tun(b, &p);
    assert_eq!(net.sim.nodes[a].take_tun(), vec![p], "still delivered");
    net.run_for(Duration::from_secs(15));
    assert_ne!(net.remote(a), Some(sa("192.0.2.77:5000")), "never there");
}

struct Classes {
    sim: Sim,
    a: usize,
    b: usize,
    open: Rc<RefCell<Vec<IpAddr>>>,
    /// When true, closed addresses drop only handshake messages.
    handshakes_only: Rc<Cell<bool>>,
}

const LHV: &str = "10.0.0.100";

fn routed(i: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4([10, 99, 0, i].into()), 4242)
}

fn classes_net() -> Classes {
    let mut sim = Sim::new();
    let ca = super::sim::Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &[&format!("{LHV}/24")], &[], &[]);
    let (ma, _) = ca.host("a", &[&format!("{A}/24")], &[], &[]);
    let (mb, _) = ca.host("b", &[&format!("{B}/24")], &[], &[]);
    let lh_addr = sa("192.0.2.100:4242");
    let lh = ip(LHV);
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    // Put b's private and LAN addrs in a's static_host_map (the lighthouse only shares local addrs within a site).
    let ya = node_cfg(
        &[
            (lh, lh_addr),
            (ip(B), routed(2)),
            (ip(B), sa("172.20.0.2:4242")),
        ],
        &[lh],
        "",
    );
    let yb = node_cfg(&[(lh, lh_addr)], &[lh], "");
    sim.add_node_at("lh", &yl, ml, lh_addr);
    let a = sim.add_node_at("a", &ya, ma, pub_addr(1));
    let b = sim.add_node_at("b", &yb, mb, pub_addr(2));
    sim.add_alias(a, sa("172.20.0.1:4242"), 24);
    sim.add_alias(a, routed(1), 32);
    sim.add_alias(b, sa("172.20.0.2:4242"), 24);
    sim.add_alias(b, routed(2), 32);
    let open: Rc<RefCell<Vec<IpAddr>>> = Rc::new(RefCell::new(Vec::new()));
    let o = open.clone();
    let handshakes_only = Rc::new(Cell::new(false));
    let hs = handshakes_only.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        let closed = |a: SocketAddr| {
            (a.ip() == ip("172.20.0.2")
                || a.ip() == routed(2).ip()
                || a.ip() == ip("172.20.0.1")
                || a.ip() == routed(1).ip())
                && !o.borrow().contains(&a.ip())
        };
        closed(d.dst) && (!hs.get() || wiretap::is_handshake(&d.data))
    }));
    sim.tick();
    Classes {
        sim,
        a,
        b,
        open,
        handshakes_only,
    }
}

impl Classes {
    fn remote(&self) -> Option<SocketAddr> {
        self.sim
            .node(self.a)
            .tunnel(ip(B))
            .and_then(|h| h.current_remote)
    }

    fn class(&self) -> String {
        let hi = self.sim.node(self.a).hostmap.by_vpn_addr(ip(B)).unwrap();
        self.sim.node(self.a).current_class(&hi)
    }

    fn run_until(&mut self, want: SocketAddr, max: Duration) -> Vec<SocketAddr> {
        let mut seen: Vec<SocketAddr> = self.remote().into_iter().collect();
        let end = self.sim.now.mono + max;
        let mut n = 0u16;
        while self.sim.now.mono < end {
            let pa = udp_packet(ip(A), ip(B), 100, n, b"a->b");
            let pb = udp_packet(ip(B), ip(A), n, 100, b"b->a");
            self.sim.send_tun(self.a, &pa);
            self.sim.send_tun(self.b, &pb);
            self.sim.advance(ms(20), ms(20));
            n = n.wrapping_add(1);
            if let Some(r) = self.remote()
                && seen.last() != Some(&r)
            {
                seen.push(r);
            }
            if self.remote() == Some(want) {
                break;
            }
        }
        seen
    }
}

#[test]
fn class_order_on_link_beats_private_beats_public() {
    let mut t = classes_net();
    let p = udp_packet(ip(A), ip(B), 1, 2, b"up");
    t.sim.send_tun(t.a, &p);
    t.sim.advance(Duration::from_secs(2), ms(100));
    assert!(t.sim.ping_pong(t.a, t.b, 1, 2));
    assert_eq!(t.remote(), Some(pub_addr(2)), "public first");
    assert_eq!(t.class(), "public");

    t.open.borrow_mut().extend([routed(2).ip(), routed(1).ip()]);
    let seen = t.run_until(routed(2), Duration::from_secs(60));
    assert_eq!(seen, vec![pub_addr(2), routed(2)], "public -> private");
    assert_eq!(t.class(), "private");

    t.open
        .borrow_mut()
        .extend([ip("172.20.0.2"), ip("172.20.0.1")]);
    let seen = t.run_until(sa("172.20.0.2:4242"), Duration::from_secs(60));
    assert_eq!(
        seen,
        vec![routed(2), sa("172.20.0.2:4242")],
        "private -> on-link"
    );
    assert_eq!(t.class(), "on-link");
    let seen = t.run_until(pub_addr(2), Duration::from_secs(30));
    assert_eq!(seen, vec![sa("172.20.0.2:4242")]);
}

/// With every direct class reachable for probes while handshakes to the
/// private and LAN addresses are dropped, the session starts on the lighthouse
/// relay and the first direct remote seen at any 20 ms tick boundary is
/// already the LAN, never parked on the public or private path.
#[test]
fn one_round_picks_the_best_class() {
    let mut t = classes_net();
    t.handshakes_only.set(true);
    let p = udp_packet(ip(A), ip(B), 1, 2, b"up");
    t.sim.send_tun(t.a, &p);
    let lan = sa("172.20.0.2:4242");
    let seen = t.run_until(lan, Duration::from_secs(10));
    assert_eq!(seen, vec![lan], "straight to the LAN");
}

/// An on-path racer's copy may move the lighthouse (`Roam0RTT`), but the real
/// source's next packet reclaims it at once (0 RTT). Meanwhile, the unconfirmed
/// racer receives only small datagrams (`<= UNCONFIRMED_MAX`), no book
/// answers, and is never remembered as a path.
#[test]
fn raced_copies_never_keep_the_lighthouse() {
    let mut t = classes_net();
    let (a, lhn) = (t.a, 0usize);
    let attacker = sa("203.0.113.66:31337");
    let to_attacker = Rc::new(RefCell::new(Vec::new()));
    let lost = Rc::new(Cell::new(false));
    let mut drop = t.sim.drop_fn.take().unwrap();
    let (log, losing) = (to_attacker.clone(), lost.clone());
    t.sim.drop_fn = Some(Box::new(move |d| {
        if d.dst == attacker {
            log.borrow_mut().push(d.data.len());
        }
        (losing.get() && d.dst == pub_addr(1)) || drop(d)
    }));
    let remote = |t: &Classes| t.sim.node(lhn).tunnel(ip(A)).unwrap().current_remote;
    // The lighthouse answering a `BookList` from A (as if it came on its
    // current remote); returns whether its rate limit or the unconfirmed
    // remote refused it.
    let ask_book = |t: &mut Classes| {
        let limited = |t: &Classes| {
            t.sim
                .node(lhn)
                .stats
                .replies_limited
                .load(Ordering::Relaxed)
        };
        let before = limited(t);
        t.sim.with_node(lhn, |n, now, out| {
            let hi = n.hostmap.by_vpn_addr(ip(A)).unwrap();
            let ca_id = n.advert.load().cas[0].id;
            let mut body = Vec::new();
            crate::codec::book::BookList {
                req_id: 1,
                ca_id,
                after: crate::book::Cursor::START,
            }
            .encode(&mut body);
            let mut buf = vec![0u8; 4096];
            n.answer_book_list(now, &hi, &body, &mut buf, out);
        });
        limited(t) > before
    };
    for i in 0..20u16 {
        // Data from the lighthouse that A never gets (so nothing of A's
        // answers it, and no answer of A's to it overtakes the race).
        lost.set(true);
        t.sim
            .send_tun(lhn, &udp_packet(ip(LHV), ip(A), 6, i, b"to a"));
        lost.set(false);
        let p = udp_packet(ip(A), ip(LHV), 5, i, b"to lh");
        let mut buf = vec![0u8; HEADROOM + p.len() + TAILROOM];
        buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
        let now = t.sim.now;
        let n = &mut t.sim.nodes[a];
        n.worker
            .handle_tun(now, &mut buf, HEADROOM, p.len(), &mut n.out);
        let (dst, data) = n.out.udp.pop().unwrap();
        // The racer's copy lands first; the real one is then a replay.
        t.sim.queue.push_back(Datagram {
            src: attacker,
            dst,
            data: data.clone(),
        });
        t.sim.queue.push_back(Datagram {
            src: pub_addr(1),
            dst,
            data,
        });
        t.sim.run();
        assert_eq!(
            remote(&t),
            Some(attacker),
            "step {i}: the raced copy moved it"
        );
        if i == 0 {
            let sent = to_attacker.borrow().len();
            assert!(ask_book(&mut t), "no book answer to an unconfirmed remote");
            assert_eq!(to_attacker.borrow().len(), sent);
        }
        // A's very next packet takes it back, with no time passing.
        let q = udp_packet(ip(A), ip(LHV), 5, i, b"next");
        t.sim.send_tun(a, &q);
        assert_eq!(remote(&t), Some(pub_addr(1)), "step {i}: back at once");
        t.sim.advance(ms(300), ms(100));
        assert_eq!(remote(&t), Some(pub_addr(1)), "step {i}: stays back");
    }
    // Once A answers there, the remote is confirmed and books are answered.
    assert!(t.sim.ping_pong(a, lhn, 7, 8));
    let hi = t.sim.node(lhn).hostmap.by_vpn_addr(ip(A)).unwrap();
    assert!(hi.path.load().gates.confirmed);
    let delivered = t.sim.delivered;
    assert!(!ask_book(&mut t), "a book answer once confirmed");
    assert!(t.sim.delivered > delivered);
    let small = super::path::UNCONFIRMED_MAX;
    let sent = to_attacker.borrow();
    assert!(
        !sent.is_empty(),
        "non-vacuous: the racer was sent something"
    );
    assert!(sent.iter().all(|&n| n <= small), "{sent:?}");
    let seen = t
        .sim
        .node(lhn)
        .hostmap
        .by_vpn_addr(ip(A))
        .unwrap()
        .with_path(|m| m.remembered());
    assert_eq!(seen, Some([Some(pub_addr(1)), None]));
}

/// Member side of a raced copy: a lighthouse keepalive (`TestRequest`) sent
/// to an unconfirmed racer omits the book block and padding so it stays
/// within `UNCONFIRMED_MAX`.
#[test]
fn a_raced_members_lighthouse_test_request_stays_small() {
    let mut t = classes_net();
    let (a, lhn) = (t.a, 0usize);
    let lh_addr = sa("192.0.2.100:4242");
    let attacker = sa("203.0.113.67:31337");
    // Every datagram a sends: (destination, size).
    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut drop = t.sim.drop_fn.take().unwrap();
    let (log, a_addr) = (sent.clone(), pub_addr(1));
    t.sim.drop_fn = Some(Box::new(move |d| {
        if d.src == a_addr {
            log.borrow_mut().push((d.dst, d.data.len()));
        }
        drop(d)
    }));
    let remote = |t: &Classes| t.sim.node(a).tunnel(ip(LHV)).unwrap().current_remote;
    let confirmed = |t: &Classes| {
        let hi = t.sim.node(a).hostmap.by_vpn_addr(ip(LHV)).unwrap();
        hi.path.load().gates.confirmed
    };
    // a's lighthouse keepalive now: the sizes of what it sent to `to`.
    let keepalive = |t: &mut Classes, to: SocketAddr| {
        sent.borrow_mut().clear();
        t.sim.with_node(a, |n, now, out| {
            let mut ctl = n.control.lock();
            n.with_lighthouse(&mut ctl, now, out, |lh, io| lh.keepalive(now, io));
        });
        t.sim.run();
        let to_lh = sent.borrow();
        to_lh
            .iter()
            .filter(|x| x.0 == to)
            .map(|x| x.1)
            .collect::<Vec<usize>>()
    };
    let small = super::path::UNCONFIRMED_MAX;
    assert!(t.sim.ping_pong(a, lhn, 1, 2));
    assert_eq!(remote(&t), Some(lh_addr));
    assert!(confirmed(&t));
    // Confirmed, the request carries the block: above the bound, so the
    // bound below is not met by accident.
    let full = keepalive(&mut t, lh_addr);
    assert!(full.iter().any(|&n| n > small), "{full:?}");
    // The lighthouse's packet, raced to a by the attacker: the copy lands
    // first, and the real one is then a replay.
    let p = udp_packet(ip(LHV), ip(A), 6, 1, b"to a");
    let mut buf = vec![0u8; HEADROOM + p.len() + TAILROOM];
    buf[HEADROOM..HEADROOM + p.len()].copy_from_slice(&p);
    let now = t.sim.now;
    let n = &mut t.sim.nodes[lhn];
    n.worker
        .handle_tun(now, &mut buf, HEADROOM, p.len(), &mut n.out);
    let (dst, data) = n.out.udp.pop().unwrap();
    t.sim.queue.push_back(Datagram {
        src: attacker,
        dst,
        data: data.clone(),
    });
    t.sim.queue.push_back(Datagram {
        src: lh_addr,
        dst,
        data,
    });
    t.sim.run();
    assert_eq!(remote(&t), Some(attacker), "the raced copy moved it");
    assert!(!confirmed(&t));
    let raced = keepalive(&mut t, attacker);
    assert!(
        !raced.is_empty(),
        "non-vacuous: the request went to the racer"
    );
    assert!(raced.iter().all(|&n| n <= small), "{raced:?}");
}

#[test]
fn path_snapshots_list_the_relays() {
    use super::path_io::PathInputs;

    let mut net = lan_net("", "");
    assert!(net.sim.ping_pong(net.a, net.b, 1234, 4321));
    let node = net.sim.node(net.a);
    let hi = node.hostmap.by_vpn_addr(ip(B)).expect("peer tunnel");
    let inputs = PathInputs::new(node, Some(&hi));
    let v = inputs.snapshot(node, &hi, crate::time::Instant::now());
    assert_eq!(v.relays, node.relays_for(&hi.vpn_addrs).as_slice());
    assert!(!v.relays.contains(&ip(B)), "a peer is never its own relay");
}

/// Leaving the LAN the tunnel is on: the path machine leaves the vanished LAN
/// at once, long before suspicion and a challenge would, with or without a
/// lighthouse, and when the peer is our lighthouse.
fn leaving_the_lan(extra_a: &str, extra_b: &str) {
    let mut net = lan_net_with(extra_a, extra_b, 24);
    net.up();
    net.set_policy(|_| Fate::Deliver);
    assert!(net.run_until_lan(Duration::from_secs(5)), "on the LAN");
    net.set_policy(|d| {
        if is_lan(d.src) || is_lan(d.dst) {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    let a = net.a;
    net.sim.remove_alias(a, lan_addr(1));
    net.run_for(Duration::from_secs(1));
    assert_eq!(
        net.remote(net.a),
        Some(pub_addr(2)),
        "a left the vanished LAN within a second"
    );
    net.run_for(Duration::from_secs(10));
    assert!(net.sim.ping_pong(net.a, net.b, 7, 8));
}

/// Leaving the LAN while the tunnel is idle sends nothing; the deferred
/// network change takes effect immediately on the next outbound packet rather
/// than waiting for suspicion and a challenge.
#[test]
fn leaving_the_lan_while_idle() {
    let mut net = lan_net_with("", "", 24);
    net.up();
    net.set_policy(|_| Fate::Deliver);
    assert!(net.run_until_lan(Duration::from_secs(5)), "on the LAN");
    net.sim.advance(Duration::from_secs(40), ms(100));
    let sent = Rc::new(Cell::new(0usize));
    let s = sent.clone();
    let (a1, la) = (pub_addr(1), lan_addr(1));
    net.set_policy(move |d| {
        if d.src == a1 || d.src == la {
            s.set(s.get() + 1);
        }
        if is_lan(d.src) || is_lan(d.dst) {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    let a = net.a;
    net.sim.remove_alias(a, lan_addr(1));
    net.sim.advance(Duration::from_secs(10), ms(100));
    assert_eq!(sent.get(), 0, "an idle tunnel sends nothing");
    assert_eq!(net.remote(net.a), Some(lan_addr(2)));
    let (va, vb) = (net.sim.nodes[a].vpn, net.sim.nodes[net.b].vpn);
    net.sim.send_tun(a, &udp_packet(va, vb, 7, 8, b"resume"));
    net.sim.advance(ms(500), ms(10));
    assert_eq!(net.remote(net.a), Some(pub_addr(2)), "left at the resume");
    net.run_for(Duration::from_secs(2));
    assert!(net.sim.ping_pong(net.a, net.b, 7, 8));
}

#[test]
fn leaving_the_lan_without_lighthouses() {
    leaving_the_lan("", "");
}

/// A hub's network change (here a lighthouse's interfaces changing
/// without a move) sends no probes into its tunnels; an ordinary
/// node's does.
#[test]
fn hubs_send_no_moved_probes() {
    for (lighthouse, want) in [(true, false), (false, true)] {
        let extra_b = if lighthouse {
            "[lighthouse]\nam_lighthouse = true\n"
        } else {
            ""
        };
        let mut net = lan_net_with("", extra_b, 24);
        net.up();
        let probes = Rc::new(Cell::new(0usize));
        let (p, b) = (probes.clone(), pub_addr(2));
        net.set_policy(move |d| {
            if d.src == b && wiretap::kind(&d.data) == Some(Sent::PathProbe) {
                p.set(p.get() + 1);
            }
            Fate::Deliver
        });
        let bi = net.b;
        net.sim.with_node(bi, |n, now, out| n.rebind(now, out));
        assert_eq!(probes.get() > 0, want, "lighthouse {lighthouse}");
    }
}

#[test]
fn leaving_the_lan_of_our_lighthouse() {
    leaving_the_lan(
        &format!("[lighthouse]\nhosts = [\"{B}\"]\n"),
        "[lighthouse]\nam_lighthouse = true\n",
    );
}

/// Only b sends, and b runs no rounds of its own: a, the leader, which only
/// receives, still finds the LAN and takes the tunnel there.
#[test]
fn a_one_way_receiver_promotes() {
    let mut net = lan_net("", "");
    net.up();
    net.sim.node(net.b).tweaks.set_no_rounds(true);
    net.sim.node(net.a).tweaks.set_leads(true);
    net.set_policy(|_| Fate::Deliver);
    let end = net.sim.now.mono + Duration::from_secs(20);
    let mut n = 0u16;
    while net.sim.now.mono < end && !net.remote(net.a).is_some_and(is_lan) {
        let p = udp_packet(ip(B), ip(A), n, 100, b"b->a");
        net.sim.send_tun(net.b, &p);
        net.sim.run();
        net.sim.advance(ms(10), ms(10));
        n = n.wrapping_add(1);
    }
    assert_eq!(net.remote(net.a), Some(lan_addr(2)));
}

/// The side with a static address of the peer leads, though its static key
/// is the greater: the leader ranks paths by its own view, and that address
/// may be a path only it sees as better.
#[test]
fn a_static_host_leads() {
    let mut sim = Sim::new();
    let ca = super::sim::Ca::new(sim.now);
    let (ma, cert_a) = ca.host("a", &[&format!("{A}/24")], &[], &[]);
    let (mb, cert_b) = ca.host("b", &[&format!("{B}/24")], &[], &[]);
    // The side whose key would lose has the other in its static_host_map.
    let configured = usize::from(cert_a.public_key() < cert_b.public_key());
    let cfg = |x: usize| {
        let (vpn, addr) = [(ip(B), pub_addr(2)), (ip(A), pub_addr(1))][x];
        let statics: &[(IpAddr, SocketAddr)] = if x == configured { &[(vpn, addr)] } else { &[] };
        node_cfg(statics, &[], "")
    };
    let a = sim.add_node_at("a", &cfg(0), ma, pub_addr(1));
    let b = sim.add_node_at("b", &cfg(1), mb, pub_addr(2));
    let (x, y) = if configured == 0 { (a, b) } else { (b, a) };
    let p = udp_packet(sim.nodes[x].vpn, sim.nodes[y].vpn, 1, 2, b"up");
    sim.send_tun(x, &p);
    sim.advance(ms(200), ms(100));
    assert!(sim.ping_pong(x, y, 1, 2));
    assert!(sim.leads(x, y), "the configured side leads");
    assert!(!sim.leads(y, x));
}

/// Both peers behind loose per-destination NATs (one open mapping per
/// destination, 30 s idle timeout) with no lighthouse: after a rebind, the
/// leader reflects and stays on a mapping the follower stops using. Once that
/// mapping closes, the follower's packets no longer acknowledge the leader's
/// sends (`node::answers`), so the leader reverts (`Why::Revert`) to the
/// follower's live source with no rehandshake; data loss per cycle is bounded
/// by suspicion plus death.
#[test]
fn a_leader_stays_on_a_reflection_whose_mapping_closes() {
    use std::collections::HashMap;
    const TIMEOUT: Duration = Duration::from_secs(30);
    let mut net = plain_pair("");
    let (l, f) = if net.sim.leads(net.a, net.b) {
        (net.a, net.b)
    } else {
        (net.b, net.a)
    };
    let (la, fa) = (net.sim.nodes[l].addr, net.sim.nodes[f].addr);
    let (l_ip, f_ip) = (net.sim.nodes[l].vpn, net.sim.nodes[f].vpn);
    // Mappings: (inside, destination) -> (outside, last sent through it).
    type Maps = HashMap<(SocketAddr, SocketAddr), (SocketAddr, Instant)>;
    let now = Rc::new(Cell::new(net.sim.now.mono));
    let maps: Rc<RefCell<Maps>> = Rc::new(RefCell::new(HashMap::new()));
    maps.borrow_mut().insert((la, fa), (la, now.get()));
    maps.borrow_mut().insert((fa, la), (fa, now.get()));
    let next = Rc::new(Cell::new(1u8));
    let out = Rc::new(RefCell::new(Vec::<Datagram>::new()));
    // When the follower last got the leader's data, and the longest wait.
    let (got, gap) = (
        Rc::new(Cell::new(now.get())),
        Rc::new(Cell::new(Duration::ZERO)),
    );
    let (mp, nw, nx, o, g, w) = (
        maps.clone(),
        now.clone(),
        next.clone(),
        out.clone(),
        got.clone(),
        gap.clone(),
    );
    net.set_policy(move |d| {
        let mut maps = mp.borrow_mut();
        let t = nw.get();
        // Out through the sender's router.
        let src = {
            let e = maps.entry((d.src, d.dst)).or_insert_with(|| {
                nx.set(nx.get() + 1);
                (SocketAddr::from(([198, 18, 0, nx.get()], 4242)), t)
            });
            e.1 = t;
            e.0
        };
        // In through the receiver's, while it is open.
        let inside = maps
            .iter()
            .find(|(_, (o, last))| *o == d.dst && t.saturating_duration_since(*last) < TIMEOUT)
            .map(|((i, _), _)| *i);
        let Some(dst) = inside else {
            return Fate::Drop;
        };
        if d.src == la && dst == fa && wiretap::kind(&d.data).is_none() && d.data.len() > 100 {
            w.set(w.get().max(t - g.get()));
            g.set(t);
        }
        o.borrow_mut().push(Datagram {
            src,
            dst,
            data: d.data.clone(),
        });
        Fate::Drop
    });
    // The follower's router rebinds: its mappings close.
    maps.borrow_mut().retain(|(i, _), _| *i != fa);
    wiretap::journal(true);
    let start = net.sim.now.mono;
    let hs = net.stat(l, |s| &s.handshakes_completed);
    let rekeys =
        |net: &Net| net.stat(l, |s| &s.rekeys_started) + net.stat(f, |s| &s.rekeys_started);
    let rk = rekeys(&net);
    let payload = [7u8; 200];
    let mut n = 0u16;
    while net.sim.now.mono < start + Duration::from_secs(120) {
        now.set(net.sim.now.mono);
        if n.is_multiple_of(10) {
            net.sim.send_tun(l, &udp_packet(l_ip, f_ip, 1, 2, &payload));
            net.sim.send_tun(f, &udp_packet(f_ip, l_ip, 2, 1, &payload));
        }
        loop {
            net.sim.run();
            let q: Vec<Datagram> = std::mem::take(&mut *out.borrow_mut());
            if q.is_empty() {
                break;
            }
            for d in q {
                net.released.borrow_mut().insert(d.data.clone());
                net.sim.queue.push_back(d);
            }
        }
        net.sim.advance(ms(10), ms(10));
        n = n.wrapping_add(1);
    }
    let gap = gap.get().max(net.sim.now.mono - got.get());
    let path = wiretap::take_path();
    let reverted = path.iter().any(|(n, _, o)| {
        *n == l
            && matches!(
                o,
                wiretap::PathObs::Moved {
                    why: super::path::Why::Revert,
                    ..
                }
            )
    });
    // Neither side is ever left without a path (which would rehandshake).
    let lost = path.iter().any(|(_, _, o)| {
        matches!(
            o,
            wiretap::PathObs::Moved {
                to: super::path::Remote::None,
                ..
            }
        )
    });
    wiretap::journal(false);
    let found = super::path::SUSPECT.1 + super::path::DEATH.1;
    assert!(
        gap < found + Duration::from_secs(1),
        "the leader's data lost for {gap:?}"
    );
    assert!(reverted, "the leader left the closed mapping");
    assert!(!lost, "a revert, never a path lost");
    // Any handshake is a rekey: the run outlasts `REKEY_AFTER_TIME`.
    let made = net.stat(l, |s| &s.handshakes_completed) - hs;
    assert!(made <= rekeys(&net) - rk, "{made} handshakes, not rekeys");
}
