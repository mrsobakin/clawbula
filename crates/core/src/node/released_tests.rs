//! The seams of handshake work run with the control lock released
//! ([`super::released`]): each commit re-checks what its work read, and a
//! test here fails without each re-check. The simulator leaves released
//! work for a node's next event ([`Sim::hold_released`]); these tests order
//! the events between the release and the commit themselves.

use std::net::IpAddr;

use super::released::witness;
use super::sim::{Ca, Datagram, Sim, node_cfg};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Two nodes that know each other's address, with released work held.
fn pair() -> (Sim, Ca, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], "");
    let yb = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at("b", &yb, mb, addr_b);
    // Each learns the other's key (its book), then the tunnels close.
    assert!(sim.ping_pong(a, b, 1, 2));
    let (va, vb) = (sim.nodes[a].vpn, sim.nodes[b].vpn);
    sim.with_node(a, |n, now, out| n.close_tunnel(now, vb, out));
    sim.with_node(b, |n, now, out| n.close_tunnel(now, va, out));
    sim.run();
    sim.queue.clear();
    sim.hold_released = true;
    (sim, ca, a, b)
}

/// Node `i`'s open round toward `vpn`.
fn open_round(sim: &Sim, i: usize, vpn: IpAddr) -> Option<u32> {
    sim.node(i).read(|c| {
        c.tunnels
            .get(vpn)
            .and_then(|st| st.peer.tunnel().open_round())
    })
}

fn reserved(sim: &Sim, i: usize) -> Vec<u32> {
    sim.node(i).read(|c| c.hs.by_index.reserved())
}

/// Whether node `i` holds a session with `vpn` (installed or answered).
fn has_session(sim: &Sim, i: usize, vpn: IpAddr) -> bool {
    sim.node(i)
        .read(|c| c.hostmap.by_vpn_addr(vpn).is_some() || c.tunnels.answered(vpn).is_some())
}

/// Delivers what is queued, and node `i`'s released work, until quiet.
fn settle(sim: &mut Sim, nodes: &[usize]) {
    for _ in 0..8 {
        sim.run();
        for &i in nodes {
            sim.run_stashed(i);
        }
    }
    sim.run();
}

/// Datagrams node `from` queued for node `to`, taken off the queue.
fn take_to(sim: &mut Sim, to: usize) -> Vec<Datagram> {
    let addr = sim.nodes[to].addr;
    let (mine, rest): (Vec<_>, Vec<_>) = sim.queue.drain(..).partition(|d| d.dst == addr);
    sim.queue.extend(rest);
    mine
}

/// Released public-key work runs with no control lock held: the witness
/// asserts it at each piece of work, and every kind ran here.
#[test]
fn handshake_public_key_work_runs_released() {
    let before = witness::ran();
    let (mut sim, _, a, b) = pair();
    sim.hold_released = false;
    assert!(sim.ping_pong(a, b, 1, 2));
    // Message 1 built, a head and a tail read, its certificate verified,
    // message 2 built and read, and its certificate verified.
    assert!(witness::ran() >= before + 7, "{}", witness::ran() - before);
}

/// Message 1 commits only to the attempt that planned it (its build
/// number): an attempt ended and started again (the same try) does not take
/// the old one's round.
#[test]
fn a_message_1_built_for_an_ended_attempt_is_dropped() {
    let (mut sim, _, a, b) = pair();
    let vb = sim.nodes[b].vpn;
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    let first = reserved(&sim, a);
    assert_eq!(first.len(), 1, "planned, built later");
    let old = sim.take_stash(a);
    // The attempt ends (b away) while its first message 1 is being built.
    sim.sleep(
        b,
        std::time::Duration::from_secs(60),
        std::time::Duration::from_millis(500),
    );
    assert_eq!(open_round(&sim, a, vb), None, "the attempt ended");
    sim.queue.clear();
    // A new attempt, at the same try.
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    let second: Vec<u32> = reserved(&sim, a)
        .into_iter()
        .filter(|i| !first.contains(i))
        .collect();
    assert_eq!(second.len(), 1, "the new attempt's");
    let new = sim.take_stash(a);
    sim.put_stash(a, old);
    sim.put_stash(a, new);
    sim.run_stashed(a);
    assert_eq!(open_round(&sim, a, vb), Some(second[0]));
    assert!(reserved(&sim, a).is_empty());
    settle(&mut sim, &[a, b]);
    assert!(sim.tunnel(a, b));
}

/// Message 2 commits only to the round it was read for: open, and the same
/// initiator, so a later round that drew the same index does not take it.
#[test]
fn a_message_2_for_a_round_since_replaced_is_dropped() {
    crate::random::index_space(Some(1));
    let (mut sim, _, a, b) = pair();
    let vb = sim.nodes[b].vpn;
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    sim.run_stashed(a);
    let first = open_round(&sim, a, vb).expect("open");
    // b answers; a reads both parts with the lock released: held.
    for _ in 0..6 {
        sim.run();
        sim.run_stashed(b);
    }
    sim.run();
    let read = sim.take_stash(a);
    assert!(!read.is_empty(), "message 2 read, not committed");
    // The attempt ends meanwhile (b away), freeing its round's index, and a
    // new attempt's round draws it, with a new initiator.
    sim.sleep(
        b,
        std::time::Duration::from_secs(60),
        std::time::Duration::from_millis(500),
    );
    assert_eq!(open_round(&sim, a, vb), None, "the attempt ended");
    sim.queue.clear();
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    sim.run_stashed(a);
    take_to(&mut sim, b);
    assert_eq!(open_round(&sim, a, vb), Some(first), "the index again");
    sim.put_stash(a, read);
    sim.run_stashed(a);
    crate::random::index_space(None);
    assert!(
        !has_session(&sim, a, vb),
        "the old round's answer installs nothing"
    );
}

/// Two copies of a tail read on two workers: the first takes the head and
/// answers, the second is answered as a copy (`p2` again along its path),
/// once message 2 exists.
#[test]
fn copies_of_a_tail_read_together_are_answered_once() {
    let (mut sim, _, a, b) = pair();
    let vb = sim.nodes[b].vpn;
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    sim.run_stashed(a);
    let m1 = take_to(&mut sim, b);
    assert_eq!(m1.len(), 2, "head and tail");
    let (head, tail) = (&m1[0], &m1[1]);
    sim.receive(b, head.src, &mut head.data.clone());
    sim.run_stashed(b);
    let copy = sim.nodes[a].addr;
    let mut other = copy;
    other.set_port(copy.port() + 1);
    sim.receive(b, tail.src, &mut tail.data.clone());
    let mut first = sim.take_stash(b);
    sim.receive(b, other, &mut tail.data.clone());
    first.extend(sim.take_stash(b));
    assert_eq!(first.len(), 2, "both tails read with the lock released");
    sim.put_stash(b, first);
    sim.run_stashed(b);
    sim.run_stashed(b);
    let from_b = sim.nodes[b].addr;
    let sent: Vec<Datagram> = sim.queue.drain(..).filter(|d| d.src == from_b).collect();
    let to: Vec<_> = sent.iter().map(|s| s.dst).collect();
    assert_eq!(to, vec![copy, copy, other], "p1, p2, and p2 for the copy");
    assert_eq!(sent[1].data, sent[2].data);
    let sessions = sim.node(b).tunnels_by_index().len() + sim.node(b).pending_handshakes().len();
    assert!(sessions <= 1, "answered once");
}

/// Message 2 is built for a certificate the book admitted; if the book
/// outranks it by the commit (a newer certificate for the address came),
/// nothing is answered.
#[test]
fn an_answer_for_a_certificate_outranked_meanwhile_is_dropped() {
    let (mut sim, ca, a, b) = pair();
    let (vb, va) = (sim.nodes[b].vpn, sim.nodes[a].vpn);
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    sim.run_stashed(a);
    let m1 = take_to(&mut sim, b);
    sim.receive(b, m1[0].src, &mut m1[0].data.clone());
    sim.run_stashed(b);
    sim.receive(b, m1[1].src, &mut m1[1].data.clone());
    let respond = sim.take_stash(b);
    assert_eq!(respond.len(), 1, "message 2 to build");
    // A newer certificate for a's address, into b's book.
    let nb = sim.now.unix_secs() - 30;
    let (_, newer) = ca.host_nb("a2", &["10.0.0.1/24"], nb);
    let now = sim.now;
    let r = sim.with_node(b, |n, _, out| {
        n.book_import(now, &[newer.marshal()], false, out)
    });
    assert!(r.is_ok(), "{r:?}");
    sim.queue.clear();
    sim.put_stash(b, respond);
    sim.run_stashed(b);
    assert!(take_to(&mut sim, a).is_empty(), "no message 2");
    assert!(!has_session(&sim, b, va));
}

/// Message 2 is built for a message 1 our own open round did not cross; if
/// our own round opened meanwhile and outranks it, nothing is answered.
#[test]
fn an_answer_crossed_by_our_own_round_meanwhile_is_dropped() {
    let (mut sim, _, a, b) = pair();
    let (vb, va) = (sim.nodes[b].vpn, sim.nodes[a].vpn);
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    sim.run_stashed(a);
    let m1 = take_to(&mut sim, b);
    sim.receive(b, m1[0].src, &mut m1[0].data.clone());
    sim.run_stashed(b);
    sim.receive(b, m1[1].src, &mut m1[1].data.clone());
    let respond = sim.take_stash(b);
    assert_eq!(respond.len(), 1, "message 2 to build");
    // b's own round toward a, later (a higher order: it wins).
    sim.now = sim.now.advance(std::time::Duration::from_millis(5));
    sim.with_node(b, |n, now, out| n.create_tunnel(now, va, out));
    sim.run_stashed(b);
    assert!(open_round(&sim, b, va).is_some());
    sim.queue.clear();
    sim.put_stash(b, respond);
    sim.run_stashed(b);
    assert!(take_to(&mut sim, a).is_empty(), "no message 2");
    assert!(
        sim.node(b).tunnels_by_index().is_empty(),
        "nothing answered"
    );
}

/// Two copies of a head read on two workers, along two paths: committed in
/// turn, the second is a copy of the first (one head waits), and its path
/// gets `p1` too.
#[test]
fn copies_of_a_head_read_together_make_one_head() {
    let (mut sim, _, a, b) = pair();
    let vb = sim.nodes[b].vpn;
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    sim.run_stashed(a);
    let m1 = take_to(&mut sim, b);
    let head = &m1[0];
    let mut other = head.src;
    other.set_port(other.port() + 1);
    sim.receive(b, head.src, &mut head.data.clone());
    let mut both = sim.take_stash(b);
    sim.receive(b, other, &mut head.data.clone());
    both.extend(sim.take_stash(b));
    assert_eq!(both.len(), 2, "both read with the lock released");
    sim.put_stash(b, both);
    sim.run_stashed(b);
    let heads = sim.node(b).read(|c| {
        c.hs.by_index.check().unwrap();
        c.hs.by_index.halves().0
    });
    assert_eq!(heads, 1);
    // The tail completes it: `p1` along both heads' paths.
    sim.receive(b, m1[1].src, &mut m1[1].data.clone());
    sim.run_stashed(b);
    sim.run_stashed(b);
    let from_b = sim.nodes[b].addr;
    let to: Vec<_> = sim
        .queue
        .iter()
        .filter(|d| d.src == from_b)
        .map(|d| d.dst)
        .collect();
    assert!(to.contains(&other), "p1 along the copy's path: {to:?}");
    settle(&mut sim, &[a, b]);
    assert!(sim.tunnel(a, b));
}

/// A round's index is reserved while its message 1 is built: another round
/// planned meanwhile does not draw it (one index here: it draws none).
#[test]
fn an_index_being_built_is_not_drawn_again() {
    crate::random::index_space(Some(1));
    let (mut sim, ca, a, b) = pair();
    let (mc, _) = ca.host("c", &["10.0.0.3/24"], &[], &[]);
    let addr_c = sim.alloc_addr();
    let addr_a = sim.nodes[a].addr;
    let yc = node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], "");
    let c = sim.add_node_at("c", &yc, mc, addr_c);
    let (va, vb, vc) = (sim.nodes[a].vpn, sim.nodes[b].vpn, sim.nodes[c].vpn);
    // a learns c's key too, and the tunnel closes.
    sim.hold_released = false;
    assert!(sim.ping_pong(c, a, 1, 2));
    sim.with_node(a, |n, now, out| n.close_tunnel(now, vc, out));
    sim.with_node(c, |n, now, out| n.close_tunnel(now, va, out));
    sim.run();
    sim.queue.clear();
    sim.hold_released = true;
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vb, out));
    sim.with_node(a, |n, now, out| n.create_tunnel(now, vc, out));
    let planned = sim.take_stash(a);
    let reserved = reserved(&sim, a);
    crate::random::index_space(None);
    assert_eq!(reserved.len(), 1);
    assert_eq!(
        planned.len(),
        1,
        "one round built: the other has no index left"
    );
}
