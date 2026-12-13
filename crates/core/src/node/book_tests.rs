//! Address book integration: merges, evictions and connection tracking,
//! handshake re-checks under `control`, persistence, reload, CA expiry, and
//! the initial sync gate.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use super::sim::{Ca, Datagram, Sim, merged, node_cfg, udp_packet};
use crate::book::store::{self, OpenError};
use crate::book::{MergeOutcome, verify_for_book};
use crate::cert::test_helpers::new_test_ca_derived;
use crate::cert::{CertError, Certificate, TbsCertificate};
use crate::config::BookLocation;
use crate::wiretap::{Sent, kind};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A certificate for `addr` under `ca` from `nb`, with static key `key`
/// (empty: a key-less revocation).
fn sign(ca: &Ca, name: &str, addr: &str, nb: u64, key: Vec<u8>) -> Certificate {
    TbsCertificate {
        name: name.into(),
        networks: vec![addr.parse().unwrap()],
        not_before: nb,
        not_after: ca.not_after,
        public_key: key,
        ..Default::default()
    }
    .sign(Some(&ca.ca.cert), &ca.ca.private_key)
    .unwrap()
}

/// [`sign`] with `groups`.
fn sign_groups(ca: &Ca, addr: &str, nb: u64, key: Vec<u8>, groups: &[&str]) -> Certificate {
    TbsCertificate {
        name: "b".into(),
        networks: vec![addr.parse().unwrap()],
        groups: groups.iter().map(|g| g.to_string()).collect(),
        not_before: nb,
        not_after: ca.not_after,
        public_key: key,
        ..Default::default()
    }
    .sign(Some(&ca.ca.cert), &ca.ca.private_key)
    .unwrap()
}

fn new_key() -> Vec<u8> {
    crate::cert::x25519_keypair().0
}

/// Merges `cert` into node `i`'s book as an offer (a certificate reply or
/// a sync answer would), acting on the outcome.
fn offer(sim: &mut Sim, i: usize, cert: &Certificate) -> MergeOutcome {
    let pki = sim.node(i).pki.clone();
    let v = verify_for_book(pki.state.ca_pool(), cert.clone()).unwrap();
    sim.with_node(i, |n, now, out| {
        n.with_control(|e, c| e.merge_offered(c, now, v, out))
    })
}

fn conntrack(sim: &Sim, i: usize) -> usize {
    sim.node(i).firewall.conntrack_len()
}

fn stat(sim: &Sim, i: usize, f: fn(&super::Stats) -> &u64) -> u64 {
    *f(sim.node(i).stats())
}

/// Two static peers `a` (10.0.0.1) and `b` (10.0.0.2) with traffic tracked
/// both ways.
fn pair() -> (Sim, Ca, usize, usize, Certificate) {
    pair_groups(&[])
}

/// [`pair`] with `b` in `groups`.
fn pair_groups(groups: &[&str]) -> (Sim, Ca, usize, usize, Certificate) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, cb) = ca.host("b", &["10.0.0.2/24"], &[], groups);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let a = sim.add_node_at(
        "a",
        &node_cfg(&[(ip("10.0.0.2"), addr_b)], &[], ""),
        ma,
        addr_a,
    );
    let b = sim.add_node_at(
        "b",
        &node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], ""),
        mb,
        addr_b,
    );
    assert!(sim.ping_pong(a, b, 1, 2) && sim.ping_pong(b, a, 3, 4));
    (sim, ca, a, b, cb)
}

#[test]
fn a_new_key_in_the_book_evicts_the_session_and_its_conntrack() {
    let (mut sim, ca, a, _, cb) = pair();
    let vb = ip("10.0.0.2");
    assert!(conntrack(&sim, a) > 0);
    // An older certificate for the address changes nothing.
    let older = sign(&ca, "b-old", "10.0.0.2/24", cb.not_before() - 5, new_key());
    assert_eq!(offer(&mut sim, a, &older), MergeOutcome::Unchanged);
    assert!(sim.node(a).hostmap().session_by_vpn(vb).is_some());
    let tracked = conntrack(&sim, a);
    let newer = sign(&ca, "b", "10.0.0.2/24", cb.not_before() + 5, new_key());
    assert_eq!(offer(&mut sim, a, &newer), MergeOutcome::Rekeyed);
    assert!(
        sim.node(a).hostmap().session_by_vpn(vb).is_none(),
        "evicted at once"
    );
    assert!(
        sim.node(a)
            .read(|c| c.tunnels.get(vb).map(|st| st.sessions().count()))
            .unwrap_or(0)
            == 0
    );
    assert_eq!(conntrack(&sim, a), 0, "{tracked} entries flushed");
    assert_eq!(stat(&sim, a, |s| &s.book_evictions), 1);
    let key: [u8; 32] = newer.public_key().try_into().unwrap();
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), Some(key));
    assert_eq!(sim.node(a).book_snapshot().len(), 2, "a's and b's newest");
}

#[test]
fn a_revocation_evicts_the_session_and_refuses_the_revoked_key() {
    let (mut sim, ca, a, b, cb) = pair();
    let vb = ip("10.0.0.2");
    let rev = sign(
        &ca,
        "revoked",
        "10.0.0.2/24",
        cb.not_before() + 5,
        Vec::new(),
    );
    assert_eq!(offer(&mut sim, a, &rev), MergeOutcome::Revoked);
    assert!(sim.node(a).hostmap().session_by_vpn(vb).is_none());
    assert_eq!(conntrack(&sim, a), 0);
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), None);
    // `b`, still on its revoked certificate, cannot come back once it notices
    // its session is gone.
    sim.nodes[a].take_tun();
    for i in 0..8 {
        sim.send_tun(b, &udp_packet(vb, ip("10.0.0.1"), 5, 6 + i, b"x"));
        sim.advance(secs(10), ms(500));
    }
    assert!(!sim.tunnel(a, b));
    assert!(stat(&sim, a, |s| &s.handshakes_superseded) > 0);
    assert!(sim.nodes[a].take_tun().is_empty());
}

#[test]
fn a_same_key_renewal_keeps_the_session_and_its_conntrack() {
    let (mut sim, ca, a, b, cb) = pair();
    let vb = ip("10.0.0.2");
    let tracked = conntrack(&sim, a);
    let index = sim.node(a).tunnel(vb).unwrap().local_index;
    // Offered (a certificate reply): the session stays, and is asked to
    // rehandshake to pick the renewal up.
    let renewed = sign(
        &ca,
        "b",
        "10.0.0.2/24",
        cb.not_before() + 5,
        cb.public_key().to_vec(),
    );
    assert_eq!(offer(&mut sim, a, &renewed), MergeOutcome::Renewed);
    assert_eq!(sim.node(a).tunnel(vb).unwrap().local_index, index);
    assert_eq!(conntrack(&sim, a), tracked);
    assert!(stat(&sim, a, |s| &s.rekeys_started) > 0);
    assert!(sim.ping_pong(a, b, 1, 2));

    // Through a handshake: `b` reloads its renewal and rehandshakes; `a`
    // keeps its connection tracking across the new session.
    let (mut sim, ca, a, b, _) = pair();
    let tracked = conntrack(&sim, a);
    let renewed = ca.reissue(&sim.nodes[b].material, sim.now.unix_secs() + 90 * 86400);
    let cfg = sim.nodes[b].cfg.clone();
    sim.rebuild(b, &cfg, renewed).unwrap();
    sim.advance(secs(2), ms(100));
    assert!(sim.ping_pong(b, a, 7, 8));
    let fp = sim.node(b).pki().certificate().fingerprint();
    assert_eq!(sim.node(a).cert_by_vpn_addr(vb).unwrap().fingerprint(), fp);
    assert!(conntrack(&sim, a) >= tracked, "kept");
    assert_eq!(stat(&sim, a, |s| &s.book_evictions), 0);
}

#[test]
fn a_same_key_renewal_that_narrows_permissions_evicts() {
    // Dropping a group: a rekey would leave the old flows in force (and a
    // peer that never rehandshakes would keep the group), so the session
    // goes with its connection tracking.
    let (mut sim, ca, a, _, cb) = pair_groups(&["g1", "g2"]);
    let vb = ip("10.0.0.2");
    assert!(conntrack(&sim, a) > 0);
    let key = cb.public_key().to_vec();
    let narrowed = sign_groups(&ca, "10.0.0.2/24", cb.not_before() + 5, key, &["g1"]);
    assert_eq!(offer(&mut sim, a, &narrowed), MergeOutcome::Renewed);
    assert!(
        sim.node(a).hostmap().session_by_vpn(vb).is_none(),
        "evicted"
    );
    assert_eq!(conntrack(&sim, a), 0, "flushed");
    assert_eq!(stat(&sim, a, |s| &s.book_evictions), 1);
    // The book keeps the renewal as the address's usable certificate.
    let k: [u8; 32] = narrowed.public_key().try_into().unwrap();
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), Some(k));

    // Adding a group: the session and its flows stay, and rehandshake.
    let (mut sim, ca, a, b, cb) = pair_groups(&["g1", "g2"]);
    let tracked = conntrack(&sim, a);
    let index = sim.node(a).tunnel(vb).unwrap().local_index;
    let key = cb.public_key().to_vec();
    let wider = sign_groups(
        &ca,
        "10.0.0.2/24",
        cb.not_before() + 5,
        key,
        &["g1", "g2", "g3"],
    );
    assert_eq!(offer(&mut sim, a, &wider), MergeOutcome::Renewed);
    assert_eq!(sim.node(a).tunnel(vb).unwrap().local_index, index);
    assert_eq!(conntrack(&sim, a), tracked, "kept");
    assert_eq!(stat(&sim, a, |s| &s.book_evictions), 0);
    assert!(stat(&sim, a, |s| &s.rekeys_started) > 0);
    assert!(sim.ping_pong(a, b, 1, 2));

    // Renaming a host with the same key changes `host:` firewall matching,
    // so it must evict and flush conntrack too.
    let (mut sim, ca, a, _, cb) = pair_groups(&["g1"]);
    let vb = ip("10.0.0.2");
    assert!(conntrack(&sim, a) > 0);
    let key = cb.public_key().to_vec();
    let renamed = sign(&ca, "other-host", "10.0.0.2/24", cb.not_before() + 5, key);
    assert_eq!(offer(&mut sim, a, &renamed), MergeOutcome::Renewed);
    assert!(
        sim.node(a).hostmap().session_by_vpn(vb).is_none(),
        "evicted"
    );
    assert_eq!(conntrack(&sim, a), 0, "flushed");
    assert_eq!(stat(&sim, a, |s| &s.book_evictions), 1);

    // Narrowing renewal arriving through a peer's own handshake (offered = false)
    // evicts the old session and flushes conntrack while completing the new one.
    let (mut sim, ca, a, b, cb) = pair_groups(&["g1", "g2"]);
    let vb = ip("10.0.0.2");
    assert!(conntrack(&sim, a) > 0);
    let b_pub = cb.public_key().to_vec();
    let narrowed_b = sign_groups(&ca, "10.0.0.2/24", cb.not_before() + 5, b_pub, &["g1"]);
    let mut b_mat = sim.nodes[b].material.clone();
    b_mat.cert_pem = narrowed_b.marshal_pem();
    let b_cfg = sim.nodes[b].cfg.clone();
    sim.rebuild(b, &b_cfg, b_mat).unwrap();
    assert!(sim.ping_pong(b, a, 3, 4));
    assert_eq!(stat(&sim, a, |s| &s.book_evictions), 1);
    assert_eq!(
        sim.node(a).cert_by_vpn_addr(vb).unwrap().groups(),
        &["g1".to_string()]
    );
}

#[test]
fn a_handshake_needs_its_ca_to_have_started() {
    let sim = Sim::new();
    let s = sim.now.unix_secs();
    let nets = ["10.0.0.0/8".parse().unwrap()];
    // A CA (and a host certificate) starting 200 s from now: within the
    // book's clock skew, so admitted, but not yet valid for a handshake.
    let future = Ca {
        ca: new_test_ca_derived(s + 200, s + 86400, &nets, &[], &[], None),
        not_before: s + 200,
        not_after: s + 3600,
    };
    let mut pool = crate::cert::CaPool::new();
    let _ = pool.add_ca(future.ca.cert.clone(), s);
    let cert = sign(&future, "f", "10.0.0.7/8", s + 200, new_key());
    assert!(verify_for_book(&pool, cert.clone()).is_ok(), "admitted");
    let r = super::book_io::verify_peer_cert_in(&pool, s, &cert.marshal(), None);
    assert!(matches!(r, Err(CertError::RootExpired)), "{r:?}");
    // Once both have started, it is accepted.
    let r = super::book_io::verify_peer_cert_in(&pool, s + 200, &cert.marshal(), None);
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn require_sync_does_not_hold_a_lighthouse_alias() {
    let mut sim = Sim::new();
    let ca = Ca::with_derived(sim.now, Some("fc00:a::/96"));
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let lh = (ip("10.0.0.100"), sim.alloc_addr());
    let ya = node_cfg(
        &[lh],
        &[lh.0],
        "[book]\nrequire_sync = true\nsync_timeout = \"1h\"\n",
    );
    let a = sim.add_node("a", &ya, ma);
    let holds = |sim: &Sim, vpn: &str| {
        let n = sim.node(a);
        n.env.sync_holds(&n.ctl, ip(vpn))
    };
    assert!(!holds(&sim, "10.0.0.100"));
    assert!(!holds(&sim, "fc00:a::a00:64"), "the lighthouse's alias");
    assert!(holds(&sim, "10.0.0.2") && holds(&sim, "fc00:a::a00:2"));
}

#[test]
fn a_reload_keeps_the_grace_period_without_a_new_ca() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let lh = (ip("10.0.0.100"), sim.alloc_addr());
    let ya = node_cfg(&[lh], &[lh.0], "[book]\nsync_timeout = \"30s\"\n");
    let a = sim.add_node("a", &ya, ma.clone());
    let id = ca.ca.cert.ca_id();
    let synced = |sim: &Sim| sim.node(a).read(|c| c.book.gate.is_synced(id));
    sim.advance(secs(20), secs(1));
    assert!(!synced(&sim));
    // A reload (`SIGHUP`) inside the grace period, with the same CAs.
    sim.rebuild(a, &ya, ma).unwrap();
    sim.advance(secs(11), secs(1));
    assert!(synced(&sim), "the grace period ran on from startup");
}

/// Datagrams `b` sends to `a` of the given kinds are held, not delivered.
fn hold(
    sim: &mut Sim,
    from: SocketAddr,
    to: SocketAddr,
    kinds: &'static [Sent],
) -> std::rc::Rc<std::cell::RefCell<Vec<Datagram>>> {
    let held: std::rc::Rc<std::cell::RefCell<Vec<Datagram>>> = Default::default();
    let h = held.clone();
    sim.drop_fn = Some(Box::new(move |d| {
        let ours = (d.src, d.dst) == (from, to);
        let wanted = kind(&d.data).is_some_and(|k| kinds.contains(&k));
        if ours && wanted {
            h.borrow_mut().push(d.clone());
        }
        ours && wanted
    }));
    held
}

fn release(sim: &mut Sim, held: &std::rc::Rc<std::cell::RefCell<Vec<Datagram>>>) {
    sim.drop_fn = None;
    for d in held.borrow_mut().drain(..) {
        sim.queue.push_back(d);
    }
    sim.run();
}

#[test]
fn a_tail_is_checked_against_the_book_under_control() {
    // The head passes; a newer certificate for the address enters the book
    // before the tail comes: the tail must not install a session.
    let (mut sim, ca, a, b, cb) = pair();
    let (addr_a, addr_b) = (sim.nodes[a].addr, sim.nodes[b].addr);
    let vb = ip("10.0.0.2");
    sim.advance(secs(200), secs(1));
    assert!(!sim.tunnel(a, b) && !sim.tunnel(b, a));
    let tails = hold(&mut sim, addr_b, addr_a, &[Sent::Msg1Tail]);
    sim.send_tun(b, &udp_packet(vb, ip("10.0.0.1"), 5, 6, b"x"));
    assert!(!tails.borrow().is_empty());
    // A racing merge, without the eviction work (nothing to evict yet).
    let newer = sign(&ca, "b", "10.0.0.2/24", cb.not_before() + 5, new_key());
    let pki = sim.node(a).pki.clone();
    let v = verify_for_book(pki.state.ca_pool(), newer).unwrap();
    sim.node_mut(a).with_control(|_, c| c.book.table.merge(v));
    let refused = stat(&sim, a, |s| &s.handshakes_superseded);
    release(&mut sim, &tails);
    assert!(sim.node(a).tunnel(vb).is_none());
    assert!(sim.node(a).read(|c| c.tunnels.answered(vb)).is_none());
    assert!(stat(&sim, a, |s| &s.handshakes_superseded) > refused);
}

#[test]
fn message_2_is_checked_against_the_book_under_control() {
    // Our round is answered; the book gains a revocation for the peer while
    // the answer's certificate is checked: the session is not installed.
    let (mut sim, ca, a, b, cb) = pair();
    let (addr_a, addr_b) = (sim.nodes[a].addr, sim.nodes[b].addr);
    let vb = ip("10.0.0.2");
    sim.advance(secs(200), secs(1));
    let answers = hold(&mut sim, addr_b, addr_a, &[Sent::Msg2, Sent::Msg2Tail]);
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 5, 6, b"x"));
    assert!(answers.borrow().len() >= 2);
    let rev = sign(
        &ca,
        "revoked",
        "10.0.0.2/24",
        cb.not_before() + 5,
        Vec::new(),
    );
    let pki = sim.node(a).pki.clone();
    let v = verify_for_book(pki.state.ca_pool(), rev).unwrap();
    sim.node_mut(a).with_control(|_, c| c.book.table.merge(v));
    let rejected = stat(&sim, a, |s| &s.handshakes_superseded);
    release(&mut sim, &answers);
    assert!(sim.node(a).tunnel(vb).is_none());
    assert!(stat(&sim, a, |s| &s.handshakes_superseded) > rejected);
}

#[test]
fn a_merge_cancels_the_round_built_for_the_old_key() {
    let (mut sim, ca, a, b, cb) = pair();
    let (addr_a, addr_b) = (sim.nodes[a].addr, sim.nodes[b].addr);
    let vb = ip("10.0.0.2");
    sim.advance(secs(200), secs(1));
    let answers = hold(&mut sim, addr_b, addr_a, &[Sent::Msg2, Sent::Msg2Tail]);
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), vb, 5, 6, b"x"));
    let round = sim.node(a).pending_handshake(vb).unwrap().local_index;
    let newer = sign(&ca, "b", "10.0.0.2/24", cb.not_before() + 5, new_key());
    assert_eq!(offer(&mut sim, a, &newer), MergeOutcome::Rekeyed);
    let now_round = sim.node(a).pending_handshake(vb).unwrap().local_index;
    assert_ne!(now_round, round, "a new round for the new key");
    assert!(sim.node(a).read(|c| c.hs.by_index.get(&round).is_none()));
    release(&mut sim, &answers);
    assert!(
        sim.node(a).tunnel(vb).is_none(),
        "the old key's answer is dropped"
    );
}

/// A pool of `ca1` (and `ca2`) for one node.
fn bundle(cas: &[&Ca]) -> Vec<u8> {
    cas.iter()
        .map(|c| c.ca.cert.marshal_pem())
        .collect::<Vec<_>>()
        .concat()
}

#[test]
fn reload_carries_the_book_and_drops_removed_cas_and_blocklisted_peers() {
    let mut sim = Sim::new();
    let ca1 = Ca::new(sim.now);
    let ca2 = Ca::new(sim.now);
    let (mut ma, _) = ca1.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, cb) = ca1.host("b", &["10.0.0.2/24"], &[], &[]);
    let (mut mc, _) = ca2.host("c", &["10.0.0.3/24"], &[], &[]);
    ma.ca_pem = bundle(&[&ca1, &ca2]);
    mc.ca_pem = bundle(&[&ca1, &ca2]);
    let addrs = [sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr()];
    let peers = |me: usize| -> Vec<(IpAddr, SocketAddr)> {
        (0..3)
            .filter(|&i| i != me)
            .map(|i| (ip(&format!("10.0.0.{}", i + 1)), addrs[i]))
            .collect()
    };
    let ya = node_cfg(&peers(0), &[], "");
    let a = sim.add_node_at("a", &ya, ma.clone(), addrs[0]);
    let b = sim.add_node_at("b", &node_cfg(&peers(1), &[], ""), mb, addrs[1]);
    let c = sim.add_node_at("c", &node_cfg(&peers(2), &[], ""), mc, addrs[2]);
    assert!(sim.ping_pong(a, b, 1, 2) && sim.ping_pong(a, c, 1, 2));
    let (vb, vc) = (ip("10.0.0.2"), ip("10.0.0.3"));
    let now = sim.now.unix_secs();
    assert!(sim.node(a).book_key(vb, now).is_some() && sim.node(a).book_key(vc, now).is_some());
    assert_eq!(sim.node(a).book_snapshot().ca_ids().count(), 2);

    // Same pool: the book carries over whole, and every tunnel comes back.
    let snap = sim.node(a).book_snapshot();
    sim.rebuild(a, &ya, ma.clone()).unwrap();
    assert_eq!(sim.node(a).book_snapshot().len(), snap.len());
    sim.advance(secs(1), ms(100));
    assert!(sim.tunnel(a, b) && sim.tunnel(a, c));

    // `ca2` leaves the pool: its partition goes, and `c` is not reconnected.
    let mut m1 = ma.clone();
    m1.ca_pem = bundle(&[&ca1]);
    sim.rebuild(a, &ya, m1.clone()).unwrap();
    sim.advance(secs(1), ms(100));
    let now = sim.now.unix_secs();
    assert_eq!(sim.node(a).book_snapshot().ca_ids().count(), 1);
    assert_eq!(sim.node(a).book_key(vc, now), None);
    assert!(sim.node(a).book_key(vb, now).is_some());
    assert!(sim.tunnel(a, b) && !sim.tunnel(a, c));

    // A blocklisted peer stays in the book (admission is policy-free) but
    // is unusable, and is not reconnected.
    let cfg = merged(
        &ya,
        &format!("[pki]\nblocklist = [\"{}\"]\n", cb.fingerprint()),
    );
    sim.rebuild(a, &cfg, m1).unwrap();
    sim.advance(secs(1), ms(100));
    assert_eq!(sim.node(a).book_key(vb, sim.now.unix_secs()), None);
    assert!(
        sim.node(a)
            .book_snapshot()
            .entries()
            .any(|e| e.addr() == vb)
    );
    assert!(!sim.tunnel(a, b));
}

#[test]
fn reload_marks_a_new_ca_unsynced() {
    let mut sim = Sim::new();
    let ca1 = Ca::new(sim.now);
    let ca2 = Ca::new(sim.now);
    let (ma, _) = ca1.host("a", &["10.0.0.1/24"], &[], &[]);
    let lh = (ip("10.0.0.100"), sim.alloc_addr());
    let ya = node_cfg(&[lh], &[lh.0], "[book]\nsync_timeout = \"30s\"\n");
    let a = sim.add_node("a", &ya, ma.clone());
    let (id1, id2) = (ca1.ca.cert.ca_id(), ca2.ca.cert.ca_id());
    let synced = |sim: &Sim, id| sim.node(a).read(|c| c.book.gate.is_synced(id));
    assert!(
        !synced(&sim, id1),
        "a node with lighthouses starts unsynced"
    );
    sim.advance(secs(31), secs(1));
    assert!(synced(&sim, id1), "synced once the grace period is over");
    let mut m = ma.clone();
    m.ca_pem = bundle(&[&ca1, &ca2]);
    sim.rebuild(a, &ya, m).unwrap();
    assert!(
        synced(&sim, id1) && !synced(&sim, id2),
        "only the new CA is unsynced"
    );
    sim.advance(secs(31), secs(1));
    assert!(synced(&sim, id2));

    // Without lighthouses, every CA is synced at once.
    let (mn, _) = ca1.host("n", &["10.0.0.9/24"], &[], &[]);
    let n = sim.add_node("n", &node_cfg(&[], &[], ""), mn);
    assert!(sim.node(n).read(|c| c.book.gate.is_synced(id1)));
}

/// No timer drops an expired CA's partition (the book is timeless); the
/// periodic session check evicts the sessions it issued, whatever
/// `disconnect_invalid` says.
#[test]
fn an_expiring_ca_keeps_its_partition_and_loses_its_sessions() {
    let mut sim = Sim::new();
    let s = sim.now.unix_secs();
    let nets = ["10.0.0.0/8".parse().unwrap()];
    let ca = Ca {
        ca: new_test_ca_derived(s - 3600, s + 120, &nets, &[], &[], None),
        not_before: s - 60,
        not_after: s + 100,
    };
    let long = Ca::new(sim.now);
    let (mut ma, _) = long.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mut mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    ma.ca_pem = bundle(&[&long, &ca]);
    mb.ca_pem = bundle(&[&long, &ca]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let ya = node_cfg(
        &[(ip("10.0.0.2"), addr_b)],
        &[],
        "[pki]\ndisconnect_invalid = false\n",
    );
    let a = sim.add_node_at("a", &ya, ma, addr_a);
    let b = sim.add_node_at(
        "b",
        &node_cfg(&[(ip("10.0.0.1"), addr_a)], &[], ""),
        mb,
        addr_b,
    );
    assert!(sim.ping_pong(a, b, 1, 2));
    assert_eq!(sim.node(a).book_snapshot().ca_ids().count(), 2);
    assert!(
        conntrack(&sim, a) > 0,
        "ping populated conntrack before CA expiry"
    );
    // Witness: `b`'s own certificate expires first (at +100), and with
    // `disconnect_invalid = false` that alone keeps the session.
    sim.advance(secs(110), secs(1));
    assert!(sim.node(a).tunnel(ip("10.0.0.2")).is_some(), "kept at +110");
    // Its issuer expires at +120: the next periodic check evicts it and
    // flushes conntrack.
    sim.advance(secs(10) + 2 * super::CHECK_INTERVAL, secs(1));
    assert!(sim.node(a).tunnel(ip("10.0.0.2")).is_none());
    assert_eq!(
        conntrack(&sim, a),
        0,
        "conntrack flushed on CA expiry eviction"
    );
    // The expired CA's partition stays (its revocations would still
    // shadow), and is still advertised.
    assert_eq!(sim.node(a).book_snapshot().ca_ids().count(), 2);
    let block = sim.node(a).read(|c| c.book.advert.block());
    assert_eq!(block[0], 2, "both CAs advertised");
    let id = ca.ca.cert.ca_id();
    assert!(
        sim.node(a)
            .book_snapshot()
            .get(id, ip("10.0.0.2"))
            .is_some()
    );
    // A reload (`SIGHUP`) past the CA's end keeps it too: only removing it
    // from `pki.ca` drops the partition.
    let m = sim.nodes[a].material.clone();
    sim.rebuild(a, &ya, m.clone()).unwrap();
    assert_eq!(sim.node(a).book_snapshot().ca_ids().count(), 2);
    let mut only_long = m;
    only_long.ca_pem = bundle(&[&long]);
    sim.rebuild(a, &ya, only_long).unwrap();
    assert_eq!(sim.node(a).book_snapshot().ca_ids().count(), 1);
}

/// `lh` (10.0.0.100), and `a` (10.0.0.1, `a_extra` config) and `b`
/// (10.0.0.2) using it.
fn lh_trio(a_extra: &str) -> (Sim, Ca, usize, usize, usize) {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let l = sim.add_node_at(
        "lh",
        &node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n"),
        ml,
        addr_l,
    );
    let a = sim.add_node("a", &node_cfg(&[(lh, addr_l)], &[lh], a_extra), ma);
    let b = sim.add_node("b", &node_cfg(&[(lh, addr_l)], &[lh], ""), mb);
    (sim, ca, l, a, b)
}

/// Drops every address book sync message, so a sync walk never finishes.
fn drop_book_sync(sim: &mut Sim) {
    sim.drop_fn = Some(Box::new(|d| {
        matches!(
            crate::wiretap::kind(&d.data),
            Some(crate::wiretap::Sent::Book(_))
        )
    }));
}

#[test]
fn require_sync_holds_peers_but_not_lighthouses() {
    let (mut sim, _, l, a, b) = lh_trio("[book]\nrequire_sync = true\nsync_timeout = \"5s\"\n");
    drop_book_sync(&mut sim);
    sim.tick();
    assert!(
        sim.tunnel(a, l) && sim.tunnel(l, a),
        "the lighthouse comes up at once"
    );
    assert!(sim.tunnel(b, l));
    // Outbound to a peer: held.
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"out"));
    sim.advance(secs(2), ms(100));
    assert!(!sim.tunnel(a, b));
    assert!(stat(&sim, a, |s| &s.handshakes_held) > 0);
    // Inbound from a peer: refused.
    let held = stat(&sim, a, |s| &s.handshakes_held);
    sim.send_tun(b, &udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 3, 4, b"in"));
    sim.advance(secs(2), ms(100));
    assert!(!sim.tunnel(b, a) && !sim.tunnel(a, b));
    assert!(stat(&sim, a, |s| &s.handshakes_held) > held);
    // The grace period ends at 5 s: the held attempt goes at once.
    sim.advance(secs(2), ms(100));
    assert!(sim.tunnel(a, b), "released at the sync deadline");
    assert!(sim.ping_pong(a, b, 5, 6) && sim.ping_pong(b, a, 7, 8));
}

#[test]
fn a_synced_book_releases_held_handshakes() {
    let (mut sim, ca, l, a, b) = lh_trio("[book]\nrequire_sync = true\nsync_timeout = \"1h\"\n");
    drop_book_sync(&mut sim);
    sim.tick();
    assert!(sim.tunnel(a, l));
    sim.send_tun(a, &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 1, 2, b"out"));
    sim.advance(secs(2), ms(100));
    assert!(!sim.tunnel(a, b));
    let id = ca.ca.cert.ca_id();
    sim.with_node(a, |n, now, out| n.mark_ca_synced(id, now, out));
    sim.run();
    sim.advance(secs(1), ms(100));
    assert!(sim.tunnel(a, b) && sim.ping_pong(a, b, 3, 4));
}

#[test]
fn without_require_sync_nothing_is_held() {
    let (mut sim, _, l, a, b) = lh_trio("[book]\nsync_timeout = \"1h\"\n");
    sim.tick();
    assert!(sim.tunnel(a, l));
    assert!(sim.ping_pong(a, b, 1, 2));
    assert_eq!(stat(&sim, a, |s| &s.handshakes_held), 0);
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("clawbula-node-book-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn opening_the_book_follows_its_location() {
    let sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, ca_cert) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let _ = ma;
    let mut pool = crate::cert::CaPool::new();
    pool.add_ca(ca.ca.cert.clone(), sim.now.unix_secs())
        .unwrap();
    let now = sim.now.unix_secs();
    let dir = tmp("open");
    // An existing book file to load.
    let file = dir.join("ok.book");
    let mut b = crate::book::Book::new();
    b.merge(verify_for_book(&pool, ca_cert.clone()).unwrap());
    store::save(&file, &b.snapshot()).unwrap();
    // A regular file where a directory should be: unwritable for anyone.
    let blocker = dir.join("not-a-dir");
    std::fs::write(&blocker, b"x").unwrap();
    let unwritable = blocker.join("x.book");

    // Default: loaded and kept; unwritable: RAM only, no error.
    let o = store::open(&BookLocation::Default(file.clone()), None, &pool, now).unwrap();
    assert_eq!((o.book.len(), o.path.as_deref()), (1, Some(file.as_path())));
    let o = store::open(&BookLocation::Default(unwritable.clone()), None, &pool, now).unwrap();
    assert_eq!((o.book.len(), o.path), (0, None));
    // A default directory is created when missing.
    let fresh = dir.join("state").join("tun0.book");
    let o = store::open(&BookLocation::Default(fresh.clone()), None, &pool, now).unwrap();
    assert_eq!(o.path.as_deref(), Some(fresh.as_path()));
    // A corrupt default file is left alone, in RAM only.
    let bad = dir.join("bad.book");
    std::fs::write(&bad, b"not a book").unwrap();
    let o = store::open(&BookLocation::Default(bad.clone()), None, &pool, now).unwrap();
    assert_eq!(o.path, None);
    assert_eq!(std::fs::read(&bad).unwrap(), b"not a book");

    // Explicit: unwritable or corrupt is a startup error.
    let e = store::open(&BookLocation::Explicit(unwritable), None, &pool, now).unwrap_err();
    assert!(
        matches!(e, OpenError::Unwritable { .. } | OpenError::Load { .. }),
        "{e}"
    );
    let e = store::open(&BookLocation::Explicit(bad), None, &pool, now).unwrap_err();
    assert!(matches!(e, OpenError::Load { .. }), "{e}");
    let o = store::open(&BookLocation::Explicit(file.clone()), None, &pool, now).unwrap();
    assert_eq!(o.book.len(), 1);

    // Disabled: no file access at all.
    let before: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    let o = store::open(&BookLocation::Disabled, None, &pool, now).unwrap();
    assert_eq!((o.book.len(), o.path), (0, None));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), before.len());

    // A seed merges into any location; a missing or malformed one is an error.
    let seed = dir.join("seed.pem");
    let (_, peer) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    std::fs::write(&seed, peer.marshal_pem()).unwrap();
    let o = store::open(
        &BookLocation::Explicit(file.clone()),
        Some(&seed),
        &pool,
        now,
    )
    .unwrap();
    assert_eq!(o.book.len(), 2);
    let o = store::open(&BookLocation::Disabled, Some(&seed), &pool, now).unwrap();
    assert_eq!((o.book.len(), o.path), (1, None));
    let e = store::open(
        &BookLocation::Disabled,
        Some(&dir.join("missing")),
        &pool,
        now,
    )
    .unwrap_err();
    assert!(matches!(e, OpenError::Seed { .. }), "{e}");
    let junk = dir.join("junk.pem");
    std::fs::write(&junk, b"garbage").unwrap();
    let e = store::open(&BookLocation::Disabled, Some(&junk), &pool, now).unwrap_err();
    assert!(matches!(e, OpenError::Seed { .. }), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn on_disk(path: &std::path::Path, sim: &Sim, i: usize) -> usize {
    let pki = sim.node(i).pki();
    store::load_from_file(path, pki.ca_pool())
        .map(|(b, _)| b.len())
        .unwrap_or(0)
}

#[test]
fn the_node_writes_its_book_throttled_and_flushes_it() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (mc, _) = ca.host("c", &["10.0.0.3/24"], &[], &[]);
    let (_, d) = ca.host("d", &["10.0.0.4/24"], &[], &[]);
    let addrs = [sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr()];
    let ya = node_cfg(
        &[(ip("10.0.0.2"), addrs[1]), (ip("10.0.0.3"), addrs[2])],
        &[],
        "",
    );
    let a = sim.add_node_at("a", &ya, ma.clone(), addrs[0]);
    let b = sim.add_node_at(
        "b",
        &node_cfg(&[(ip("10.0.0.1"), addrs[0])], &[], ""),
        mb,
        addrs[1],
    );
    let c = sim.add_node_at(
        "c",
        &node_cfg(&[(ip("10.0.0.1"), addrs[0])], &[], ""),
        mc,
        addrs[2],
    );
    let dir = tmp("throttle");
    let path = dir.join("a.book");
    let pki = sim.node(a).pki();
    let opened = store::open(
        &BookLocation::Explicit(path.clone()),
        None,
        pki.ca_pool(),
        sim.now.unix_secs(),
    )
    .unwrap();
    {
        let now = sim.now;
        sim.node_mut(a).attach_book(opened, now);
    }
    assert_eq!(sim.node(a).book_path().as_deref(), Some(path.as_path()));
    // The first write goes at once: our own certificate.
    sim.tick();
    assert_eq!(on_disk(&path, &sim, a), 1);
    // A change within the interval waits for it.
    sim.advance(secs(1), ms(100));
    assert!(sim.ping_pong(a, b, 1, 2));
    assert_eq!(sim.node(a).book_snapshot().len(), 2);
    assert_eq!(on_disk(&path, &sim, a), 1, "throttled");
    sim.advance(store::WRITE_INTERVAL, ms(100));
    assert_eq!(on_disk(&path, &sim, a), 2);

    // A reload shares the file and its throttle.
    sim.rebuild(a, &ya, ma).unwrap();
    assert_eq!(sim.node(a).book_path().as_deref(), Some(path.as_path()));
    assert!(sim.ping_pong(a, c, 3, 4));
    // A clean shutdown writes what is left at once.
    assert_eq!(offer(&mut sim, a, &d), MergeOutcome::Added);
    assert!(on_disk(&path, &sim, a) < 4);
    assert!(sim.node_mut(a).flush_book().is_some_and(|r| r.is_ok()));
    assert_eq!(on_disk(&path, &sim, a), 4);
    assert!(
        sim.node_mut(a).flush_book().is_none(),
        "nothing left to write"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_merge_wakes_the_timer_for_the_book_write() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (_, d) = ca.host("d", &["10.0.0.4/24"], &[], &[]);
    let a = sim.add_node("a", &node_cfg(&[], &[], ""), ma);
    let dir = tmp("wake");
    let path = dir.join("a.book");
    let pki = sim.node(a).pki();
    let opened = store::open(
        &BookLocation::Explicit(path.clone()),
        None,
        pki.ca_pool(),
        sim.now.unix_secs(),
    )
    .unwrap();
    {
        let now = sim.now;
        sim.node_mut(a).attach_book(opened, now);
    }
    sim.tick();
    assert_eq!(on_disk(&path, &sim, a), 1);
    sim.advance(secs(1), ms(100));
    // An idle node: nothing armed for a while.
    let armed = sim.node(a).poll_timeout();
    let limit = sim.now.mono + store::WRITE_INTERVAL;
    assert!(armed.is_none_or(|t| t > limit), "{armed:?}");
    assert_eq!(offer(&mut sim, a, &d), MergeOutcome::Added);
    let due = sim
        .node(a)
        .read(|c| c.book.store.next_write(sim.now.mono))
        .unwrap();
    assert!(due <= limit);
    assert_eq!(sim.node(a).poll_timeout(), Some(due));
    sim.advance(store::WRITE_INTERVAL, ms(100));
    assert_eq!(on_disk(&path, &sim, a), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unchanged_book_is_not_written_again() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, ca_cert) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let ya = node_cfg(&[], &[], "");
    let a = sim.add_node("a", &ya, ma.clone());
    let dir = tmp("unchanged");
    let path = dir.join("a.book");
    let pki = sim.node(a).pki();
    let mut b = crate::book::Book::new();
    b.merge(verify_for_book(pki.ca_pool(), ca_cert).unwrap());
    store::save(&path, &b.snapshot()).unwrap();
    let written = std::fs::metadata(&path).unwrap().modified().unwrap();
    // Startup: the file already holds exactly the book.
    let opened = store::open(
        &BookLocation::Explicit(path.clone()),
        None,
        pki.ca_pool(),
        sim.now.unix_secs(),
    )
    .unwrap();
    {
        let now = sim.now;
        sim.node_mut(a).attach_book(opened, now);
    }
    assert_eq!(
        sim.node(a).read(|c| c.book.store.next_write(sim.now.mono)),
        None
    );
    // A reload with the same certificate and CAs changes nothing either.
    sim.rebuild(a, &ya, ma).unwrap();
    assert_eq!(sim.node(a).book_path().as_deref(), Some(path.as_path()));
    assert_eq!(
        sim.node(a).read(|c| c.book.store.next_write(sim.now.mono)),
        None
    );
    assert!(sim.node_mut(a).flush_book().is_none());
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        written
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_boot_with_a_wrong_clock_loads_the_book_file_whole() {
    // A router without a real-time clock boots in 1970, or a clock jumps
    // past every CA: admission reads no clock, so the file, revocations
    // included, loads whole and is kept.
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, ca_cert) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let pki_now = sim.now.unix_secs();
    let mut pool = crate::cert::CaPool::new();
    pool.add_ca(ca.ca.cert.clone(), pki_now).unwrap();
    let rev = sign(&ca, "revoked", "10.0.0.9/24", pki_now, Vec::new());
    let (_, peer) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let mut b = crate::book::Book::new();
    for c in [ca_cert, rev, peer] {
        b.merge(verify_for_book(&pool, c).unwrap());
    }
    let dir = tmp("clock");
    for loc in [BookLocation::Default, BookLocation::Explicit] {
        let path = dir.join("a.book");
        store::save(&path, &b.snapshot()).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        for clock in [0, pki_now, u64::from(u32::MAX) * 4] {
            let o = store::open(&loc(path.clone()), None, &pool, clock).unwrap();
            assert_eq!(
                (o.book.len(), o.path.as_deref()),
                (3, Some(path.as_path())),
                "clock {clock}"
            );
        }
        // Attached to a node and flushed: nothing new to write, and the
        // revocation is in force.
        let o = store::open(&loc(path.clone()), None, &pool, 0).unwrap();
        let a = sim.add_node("a", &node_cfg(&[], &[], ""), ma.clone());
        {
            let now = sim.now;
            sim.node_mut(a).attach_book(o, now);
        }
        assert!(sim.node_mut(a).flush_book().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "unchanged");
        let snap = sim.node(a).book_snapshot();
        let w = snap.resolve(&pool, ip("10.0.0.9")).unwrap();
        assert!(w.is_revocation());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_read_only_default_book_is_kept_in_memory() {
    use std::os::unix::fs::PermissionsExt;
    let sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (_, ca_cert) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let now = sim.now.unix_secs();
    let mut pool = crate::cert::CaPool::new();
    pool.add_ca(ca.ca.cert.clone(), now).unwrap();
    let dir = tmp("readonly");
    let ro = dir.join("ro");
    std::fs::create_dir_all(&ro).unwrap();
    let path = ro.join("a.book");
    let mut b = crate::book::Book::new();
    b.merge(verify_for_book(&pool, ca_cert).unwrap());
    store::save(&path, &b.snapshot()).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    if store::probe_writable(&path).is_err() {
        let o = store::open(&BookLocation::Default(path.clone()), None, &pool, now).unwrap();
        assert_eq!((o.book.len(), o.path), (1, None), "loaded, not written");
    } // else: running as root, where nothing is read-only.
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_node_without_a_book_file_never_writes() {
    let (mut sim, _, a, _, _) = pair();
    assert_eq!(sim.node(a).book_path(), None);
    assert!(sim.node_mut(a).flush_book().is_none());
    sim.advance(secs(10), secs(1));
    assert!(
        sim.node(a)
            .read(|c| c.book.store.next_write(sim.now.mono))
            .is_none()
    );
}

#[test]
fn a_rekeyed_peer_reaches_a_node_that_only_has_its_old_key() {
    // The peer rekeys with a newer certificate while `a` is away; it
    // handshakes to `a` with it: `a` admits it and replaces the old entry.
    let (mut sim, mut ca, a, b, cb) = pair();
    sim.advance(secs(200), secs(1));
    ca.not_before = cb.not_before() + 5;
    let (mb2, cb2) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    sim.nodes[b].material = mb2;
    sim.restart(b);
    sim.send_tun(b, &udp_packet(ip("10.0.0.2"), ip("10.0.0.1"), 1, 2, b"x"));
    sim.advance(secs(2), ms(100));
    assert!(sim.ping_pong(b, a, 3, 4));
    let key: [u8; 32] = cb2.public_key().try_into().unwrap();
    assert_eq!(
        sim.node(a).book_key(ip("10.0.0.2"), sim.now.unix_secs()),
        Some(key)
    );
    // The book keeps only the newer one for the address.
    assert_eq!(sim.node(a).book_snapshot().len(), 2);
}
