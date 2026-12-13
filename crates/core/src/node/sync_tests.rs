//! Address book sync over the simulator: advertising, walks, early stops,
//! loss, preemption, multiple CAs, revocation gossip, admin imports, a
//! restarted lighthouse, lighthouses syncing each other, and a misbehaving
//! peer.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use super::sim::{Ca, Sim, Sink, merged, node_cfg, udp_packet};
use super::sync::{BACKOFF_MIN, BOOK_RATE, MAX_RETRIES, NO_NEWS_TTL, RETRY_AFTER};
use crate::book::{CaId, Cursor};
use crate::cert::{Certificate, TbsCertificate};
use crate::codec::book::{BookList, BookSummary, SummaryEntry, encode_certs};
use crate::wire::Inner;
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

fn new_key() -> Vec<u8> {
    crate::cert::x25519_keypair().0
}

/// A certificate for `addr` (a `/16` host) named `name` under `ca` from
/// `nb`, with static key `key` (empty: a key-less revocation).
fn sign(ca: &Ca, name: &str, addr: IpAddr, nb: u64, key: Vec<u8>) -> Certificate {
    TbsCertificate {
        name: name.into(),
        networks: vec![ipnet::IpNet::new(addr, 16).unwrap()],
        not_before: nb,
        not_after: ca.not_after,
        public_key: key,
        ..Default::default()
    }
    .sign(Some(&ca.ca.cert), &ca.ca.private_key)
    .unwrap()
}

/// `n` host certificates `10.1.x.y` (no node behind them) under `ca`, the
/// `i`th from `nb + i % 200`.
fn hosts(ca: &Ca, n: usize, nb: u64) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| {
            let addr = IpAddr::from([10, 1, (i / 250) as u8, (i % 250 + 1) as u8]);
            sign(ca, &format!("h{i}"), addr, nb + (i % 200) as u64, new_key()).marshal()
        })
        .collect()
}

fn stat(sim: &Sim, i: usize, f: fn(&super::Stats) -> &u64) -> u64 {
    *f(sim.node(i).stats())
}

fn bundle(cas: &[&Ca]) -> Vec<u8> {
    cas.iter()
        .map(|c| c.ca.cert.marshal_pem())
        .collect::<Vec<_>>()
        .concat()
}

/// Node `i` sends `peer` a `TestRequest` with its `book_block` now (the
/// peer's `TestReply` carries its digests back).
fn ask_digests(sim: &mut Sim, i: usize, peer: IpAddr) {
    sim.with_node(i, |n, now, out| {
        let hi = n
            .hostmap()
            .by_vpn_addr(peer)
            .expect("a session with the peer");
        let mut buf = vec![0u8; 9000];
        n.send_test_request(now, hi, &mut buf, out);
    });
}

/// Our digest of `ca` on node `i`.
fn digest(sim: &Sim, i: usize, ca: &Ca) -> [u8; 12] {
    sim.node(i).book_snapshot().digest_for(&ca.ca.cert)
}

/// Counts book messages by (sender, kind), optionally dropping some.
#[derive(Clone, Default)]
struct Tap {
    sent: Rc<RefCell<HashMap<(SocketAddr, Inner), usize>>>,
}

impl Tap {
    fn install(&self, sim: &mut Sim, mut drop: impl FnMut(SocketAddr, Inner) -> bool + 'static) {
        let sent = self.sent.clone();
        sim.drop_fn = Some(Box::new(move |d| {
            let Some(Sent::Book(k)) = kind(&d.data) else {
                return false;
            };
            *sent.borrow_mut().entry((d.src, k)).or_default() += 1;
            drop(d.src, k)
        }));
    }

    fn count(&self, from: SocketAddr, k: Inner) -> usize {
        self.sent.borrow().get(&(from, k)).copied().unwrap_or(0)
    }
}

/// A lighthouse `l` (10.0.0.100) and nodes using it, named and addressed
/// `10.0.0.1`, `10.0.0.2`, ... in order.
struct Net {
    sim: Sim,
    ca: Ca,
    l: usize,
    addr_l: SocketAddr,
    lh: IpAddr,
}

impl Net {
    fn new() -> Net {
        Net::with_ca(Ca::new)
    }

    fn with_ca(ca: impl FnOnce(crate::time::Now) -> Ca) -> Net {
        let mut sim = Sim::new();
        let ca = ca(sim.now);
        let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
        let addr_l = sim.alloc_addr();
        let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
        let l = sim.add_node_at("lh", &yl, ml, addr_l);
        Net {
            sim,
            ca,
            l,
            addr_l,
            lh: ip("10.0.0.100"),
        }
    }

    fn cfg(&self, extra: &str) -> crate::config::Config {
        node_cfg(&[(self.lh, self.addr_l)], &[self.lh], extra)
    }

    fn add(&mut self, name: &str, addr: &str, extra: &str) -> usize {
        let (m, _) = self.ca.host(name, &[&format!("{addr}/24")], &[], &[]);
        let cfg = self.cfg(extra);
        self.sim.add_node(name, &cfg, m)
    }

    /// Two nodes `a` (10.0.0.1) and `p` (10.0.0.2) using the lighthouse and
    /// knowing each other's underlay address, so their traffic is direct.
    fn add_pair(&mut self) -> (usize, usize) {
        let (ma, _) = self.ca.host("a", &["10.0.0.1/24"], &[], &[]);
        let (mp, _) = self.ca.host("p", &["10.0.0.2/24"], &[], &[]);
        let (addr_a, addr_p) = (self.sim.alloc_addr(), self.sim.alloc_addr());
        let lh = (self.lh, self.addr_l);
        let ya = node_cfg(&[lh, (ip("10.0.0.2"), addr_p)], &[self.lh], "");
        let yp = node_cfg(&[lh, (ip("10.0.0.1"), addr_a)], &[self.lh], "");
        let a = self.sim.add_node_at("a", &ya, ma, addr_a);
        let p = self.sim.add_node_at("p", &yp, mp, addr_p);
        (a, p)
    }

    /// Merges `cert` into node `i`'s book as an offer.
    fn offer(&mut self, i: usize, cert: &Certificate) {
        let pki = self.sim.node(i).pki.clone();
        let v = crate::book::verify_for_book(pki.state.ca_pool(), cert.clone()).unwrap();
        self.sim.with_node(i, |n, now, out| {
            n.with_control(|e, c| e.merge_offered(c, now, v, out))
        });
    }

    /// Imports `ders` on node `i`.
    fn import(&mut self, i: usize, ders: &[Vec<u8>]) -> super::ImportReport {
        self.sim
            .with_node(i, |n, now, out| n.book_import(now, ders, false, out))
            .expect("imported")
    }
}

#[test]
fn a_new_host_reaches_every_node_in_one_round() {
    let mut net = Net::new();
    let a = net.add("a", "10.0.0.1", "");
    let b = net.add("b", "10.0.0.2", "");
    net.sim.tick();
    let (l, ca) = (net.l, net.ca.ca.cert.ca_id());
    assert!(net.sim.node(a).book_synced() && net.sim.node(b).book_synced());
    // Cold boot: both learned everything the lighthouse knew.
    assert_eq!(digest(&net.sim, a, &net.ca), digest(&net.sim, l, &net.ca));
    assert_eq!(digest(&net.sim, b, &net.ca), digest(&net.sim, l, &net.ca));
    assert_eq!(net.sim.node(b).book_snapshot().listing(ca).len(), 3);

    // Steady state: one host registers; `b` pulls it with one listing and
    // one fetch.
    net.sim.advance(secs(5), secs(1));
    let tap = Tap::default();
    tap.install(&mut net.sim, |_, _| false);
    let addr_b = net.sim.nodes[b].addr;
    let _d = net.add("d", "10.0.0.4", "");
    net.sim.tick();
    for _ in 0..30 {
        if digest(&net.sim, b, &net.ca) == digest(&net.sim, l, &net.ca) {
            break;
        }
        net.sim.advance(secs(1), secs(1));
    }
    assert_eq!(digest(&net.sim, b, &net.ca), digest(&net.sim, l, &net.ca));
    assert_eq!(tap.count(addr_b, Inner::BookList), 1);
    assert_eq!(tap.count(addr_b, Inner::BookGet), 1);
    assert!(
        net.sim
            .node(b)
            .book_snapshot()
            .get(ca, ip("10.0.0.4"))
            .is_some()
    );
}

#[test]
fn a_large_book_syncs_in_paced_pages() {
    let mut net = Net::new();
    let ders = hosts(&net.ca, 1100, net.ca.not_before);
    let l = net.l;
    let r = net.import(l, &ders);
    assert!(r.entries.iter().all(|e| e.outcome == "added"));
    let tap = Tap::default();
    tap.install(&mut net.sim, |_, _| false);
    let a = net.add("a", "10.0.0.1", "");
    let addr_a = net.sim.nodes[a].addr;
    net.sim.tick();
    for _ in 0..40 {
        if net.sim.node(a).book_synced() {
            break;
        }
        net.sim.advance(ms(100), ms(100));
    }
    assert!(net.sim.node(a).book_synced());
    assert_eq!(digest(&net.sim, a, &net.ca), digest(&net.sim, l, &net.ca));
    assert_eq!(net.sim.node(a).book_snapshot().len(), 1102);
    // 1102 entries in pages of at most 46: at least 24 pages, and 8
    // addresses per fetch; paced to the responder's rate, so it never
    // refused a request.
    assert!(tap.count(addr_a, Inner::BookList) >= 24);
    assert!(tap.count(addr_a, Inner::BookGet) >= 1100 / 8);
    assert!(
        tap.count(addr_a, Inner::BookList) + tap.count(addr_a, Inner::BookGet)
            > BOOK_RATE.burst as usize,
        "pacing was needed"
    );
    assert_eq!(stat(&net.sim, l, |s| &s.replies_limited), 0);
    assert_eq!(net.sim.node(a).read_sync(|s| s.walks_failed), 0);
}

#[test]
fn a_matching_rest_stops_the_walk_after_one_page() {
    let mut net = Net::new();
    let l = net.l;
    let old = hosts(&net.ca, 200, net.ca.not_before);
    net.import(l, &old);
    let a = net.add("a", "10.0.0.1", "");
    net.sim.tick();
    assert_eq!(digest(&net.sim, a, &net.ca), digest(&net.sim, l, &net.ca));
    net.sim.advance(secs(5), secs(1));
    // A newer entry on the lighthouse sorts first: the first page's rest
    // matches ours, so the walk stops there.
    let tap = Tap::default();
    tap.install(&mut net.sim, |_, _| false);
    let newest = sign(
        &net.ca,
        "new",
        ip("10.2.0.1"),
        net.sim.now.unix_secs() + 250,
        new_key(),
    );
    net.offer(l, &newest);
    let addr_a = net.sim.nodes[a].addr;
    let lh = net.sim.nodes[l].vpn;
    ask_digests(&mut net.sim, a, lh);
    net.sim.tick();
    assert_eq!(digest(&net.sim, a, &net.ca), digest(&net.sim, l, &net.ca));
    assert_eq!(tap.count(addr_a, Inner::BookList), 1, "one page");
    assert_eq!(tap.count(addr_a, Inner::BookGet), 1);
}

#[test]
fn a_lost_request_is_retried_from_the_same_cursor() {
    let mut net = Net::new();
    let l = net.l;
    net.import(l, &hosts(&net.ca, 150, net.ca.not_before));
    let tap = Tap::default();
    let addr_l = net.addr_l;
    // The lighthouse's second listing page is lost once.
    let mut summaries = 0;
    tap.install(&mut net.sim, move |src, k| {
        if src == addr_l && k == Inner::BookSummary {
            summaries += 1;
            return summaries == 2;
        }
        false
    });
    let a = net.add("a", "10.0.0.1", "");
    let addr_a = net.sim.nodes[a].addr;
    net.sim.tick();
    assert!(!net.sim.node(a).book_synced(), "stalled on the lost page");
    let lists = tap.count(addr_a, Inner::BookList);
    net.sim.advance(RETRY_AFTER, ms(100));
    assert!(net.sim.node(a).book_synced());
    assert_eq!(digest(&net.sim, a, &net.ca), digest(&net.sim, l, &net.ca));
    // 152 entries are 4 pages: 4 listings and the one resent (not a restart
    // from the top).
    assert_eq!(lists, 2);
    assert_eq!(tap.count(addr_a, Inner::BookList), 5);
    assert_eq!(net.sim.node(a).read_sync(|s| s.walks_failed), 0);
}

#[test]
fn an_unanswered_walk_gives_up_and_backs_off() {
    let mut net = Net::new();
    let l = net.l;
    net.import(l, &hosts(&net.ca, 3, net.ca.not_before));
    let tap = Tap::default();
    let addr_l = net.addr_l;
    tap.install(&mut net.sim, move |src, _| src == addr_l);
    let a = net.add("a", "10.0.0.1", "[book]\nsync_timeout = \"1h\"\n");
    let addr_a = net.sim.nodes[a].addr;
    net.sim.tick();
    net.sim.advance(RETRY_AFTER * (MAX_RETRIES + 1), ms(100));
    assert_eq!(tap.count(addr_a, Inner::BookList), 1 + MAX_RETRIES as usize);
    assert_eq!(net.sim.node(a).read_sync(|s| s.walks_failed), 1);
    let peer = net.lh;
    let now = net.sim.now.mono;
    let backoff = net.sim.node(a).read_sync(|s| {
        s.active.is_none()
            && s.backoff
                .get(&peer, now)
                .is_some_and(|(_, d)| *d == BACKOFF_MIN)
    });
    assert!(backoff);
    assert!(!net.sim.node(a).book_synced());
}

#[test]
fn a_lighthouse_preempts_a_walk_against_a_peer() {
    let mut net = Net::new();
    let (a, p) = net.add_pair();
    net.sim.tick();
    // Sync messages are lost from now on: walks hang.
    let tap = Tap::default();
    tap.install(&mut net.sim, |_, _| true);
    assert!(net.sim.ping_pong(a, p, 1, 2));
    let id = net.ca.ca.cert.ca_id();
    let (vp, lh) = (ip("10.0.0.2"), net.lh);
    let block = |d: u8| vec![(id, [d; 12])];
    net.sim.with_node(a, |n, now, out| {
        let hp = n.hostmap().by_vpn_addr(vp).unwrap();
        n.on_book_block(now, hp, &block(1), out);
    });
    assert_eq!(
        net.sim
            .node(a)
            .read_sync(|s| s.active.as_ref().map(|w| (w.peer, w.is_lh))),
        Some((vp, false))
    );
    net.sim.with_node(a, |n, now, out| {
        let hl = n.hostmap().by_vpn_addr(lh).unwrap();
        n.on_book_block(now, hl, &block(2), out);
    });
    let (active, pending) = net.sim.node_mut(a).with_sync(|s| {
        (
            s.active.as_ref().map(|w| (w.peer, w.is_lh, w.target)),
            s.pending.iter().copied().collect::<Vec<_>>(),
        )
    });
    assert_eq!(active, Some((lh, true, [2; 12])));
    assert_eq!(pending, vec![(vp, id, [1; 12])]);
    // Another peer's mismatch while a lighthouse walks only queues.
    net.sim.with_node(a, |n, now, out| {
        let hp = n.hostmap().by_vpn_addr(vp).unwrap();
        n.on_book_block(now, hp, &block(3), out);
    });
    let (active, pending) = net.sim.node_mut(a).with_sync(|s| {
        (
            s.active.as_ref().map(|w| w.peer),
            s.pending.iter().copied().collect::<Vec<_>>(),
        )
    });
    assert_eq!(active, Some(lh));
    assert_eq!(pending, vec![(vp, id, [3; 12])], "deduplicated");
}

#[test]
fn several_cas_sync_partition_by_partition() {
    let mut sim = Sim::new();
    let old = Ca::new(sim.now);
    let new = Ca::new(sim.now);
    let both = bundle(&[&old, &new]);
    let (mut ml, _) = new.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (mut ma, _) = old.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mut mb, _) = new.host("b", &["10.0.0.2/24"], &[], &[]);
    let (mut mc, _) = new.host("c", &["10.0.0.3/24"], &[], &[]);
    for m in [&mut ml, &mut ma, &mut mb, &mut mc] {
        m.ca_pem = both.clone();
    }
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let yn = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &yn, ma);
    let b = sim.add_node("b", &yn, mb);
    sim.tick();
    let c = sim.add_node("c", &yn, mc);
    sim.tick();
    for _ in 0..30 {
        let same = |i| {
            digest(&sim, i, &old) == digest(&sim, l, &old)
                && digest(&sim, i, &new) == digest(&sim, l, &new)
        };
        if [a, b, c].into_iter().all(same) {
            break;
        }
        sim.advance(secs(1), ms(200));
    }
    for i in [a, b, c] {
        assert!(sim.node(i).book_synced(), "{i}");
        assert_eq!(digest(&sim, i, &old), digest(&sim, l, &old), "{i}");
        assert_eq!(digest(&sim, i, &new), digest(&sim, l, &new), "{i}");
    }
    // `c` came last: it has `a` under the old CA and `b` under the new one.
    let snap = sim.node(c).book_snapshot();
    assert!(snap.get(old.ca.cert.ca_id(), ip("10.0.0.1")).is_some());
    assert!(snap.get(new.ca.cert.ca_id(), ip("10.0.0.2")).is_some());

    // A revocation of `a` under the new CA (which outlives the old one)
    // gossips like any entry and wins across CAs: `c`'s tunnel to `a` goes.
    assert!(sim.ping_pong(c, a, 1, 2));
    let rev = TbsCertificate {
        name: "a".into(),
        networks: vec!["10.0.0.1/24".parse().unwrap()],
        not_before: sim.now.unix_secs(),
        not_after: new.not_after,
        public_key: Vec::new(),
        ..Default::default()
    }
    .sign(Some(&new.ca.cert), &new.ca.private_key)
    .unwrap();
    sim.with_node(l, |n, now, out| {
        n.book_import(now, &[rev.marshal()], false, out)
    })
    .unwrap();
    assert!(!sim.tunnel(l, a), "evicted on the lighthouse");
    ask_digests(&mut sim, c, lh);
    sim.tick();
    assert_eq!(digest(&sim, c, &new), digest(&sim, l, &new));
    assert!(!sim.tunnel(c, a), "evicted on c");
    let w = sim
        .node(c)
        .book_snapshot()
        .resolve(sim.node(c).pki().ca_pool(), ip("10.0.0.1"))
        .cloned()
        .unwrap();
    assert!(w.is_revocation());
}

#[test]
fn an_imported_revocation_evicts_live_sessions_everywhere() {
    let mut net = Net::new();
    let a = net.add("a", "10.0.0.1", super::sim::FW_ALLOW_ALL);
    let b = net.add("b", "10.0.0.2", super::sim::FW_ALLOW_ALL);
    let c = net.add("c", "10.0.0.3", "");
    net.sim.tick();
    assert!(net.sim.ping_pong(a, b, 1, 2) && net.sim.ping_pong(b, a, 3, 4));
    assert!(net.sim.node(b).firewall.conntrack_len() > 0);
    let cert_a = net.sim.node(a).pki().certificate().clone();
    let rev = sign(
        &net.ca,
        "a",
        ip("10.0.0.1"),
        cert_a.not_before() + 5,
        Vec::new(),
    );
    // `c` imports it: its keepalive tells the lighthouse, which walks `c`
    // and evicts `a`; `b` pulls it from the lighthouse's changed digest.
    let r = net.import(c, &[rev.marshal()]);
    assert_eq!(r.entries[0].outcome, "revoked");
    assert!(r.entries[0].revocation);
    assert!(!net.sim.tunnel(net.l, a));
    for _ in 0..60 {
        if !net.sim.tunnel(b, a) {
            break;
        }
        net.sim.advance(secs(1), ms(500));
    }
    assert!(!net.sim.tunnel(b, a), "b evicted a");
    assert_eq!(net.sim.node(b).firewall.conntrack_len(), 0, "flushed");
    assert!(stat(&net.sim, b, |s| &s.book_evictions) >= 1);
    // `a`, on its revoked certificate, cannot come back.
    for i in 0..4 {
        net.sim.send_tun(
            a,
            &udp_packet(ip("10.0.0.1"), ip("10.0.0.2"), 5, 6 + i, b"x"),
        );
        net.sim.advance(secs(5), ms(500));
    }
    assert!(!net.sim.tunnel(b, a));
    assert!(stat(&net.sim, b, |s| &s.handshakes_superseded) > 0);
}

#[test]
fn import_rejects_untrusted_and_reaches_peers_without_lighthouses() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (mc, cert_c) = ca.host("c", &["10.0.0.3/24"], &[], &[]);
    let (addr_a, addr_b, addr_c) = (sim.alloc_addr(), sim.alloc_addr(), sim.alloc_addr());
    let (va, vb, vc) = (ip("10.0.0.1"), ip("10.0.0.2"), ip("10.0.0.3"));
    let a = sim.add_node_at(
        "a",
        &node_cfg(&[(vb, addr_b), (vc, addr_c)], &[], ""),
        ma,
        addr_a,
    );
    let b = sim.add_node_at(
        "b",
        &node_cfg(&[(va, addr_a), (vc, addr_c)], &[], ""),
        mb,
        addr_b,
    );
    let c = sim.add_node_at(
        "c",
        &node_cfg(&[(va, addr_a), (vb, addr_b)], &[], ""),
        mc,
        addr_c,
    );
    assert!(sim.ping_pong(a, b, 1, 2) && sim.ping_pong(a, c, 1, 2) && sim.ping_pong(b, c, 1, 2));
    // Untrusted: refused with a reason, nothing merged.
    let other = Ca::new(sim.now);
    let foreign = sign(&other, "x", ip("10.0.0.9"), other.not_before, new_key());
    let err = sim
        .with_node(a, |n, now, out| {
            n.book_import(now, &[foreign.marshal()], false, out)
        })
        .unwrap_err();
    assert!(err.contains("certificate 1"), "{err}");
    let err = sim
        .with_node(a, |n, now, out| {
            n.book_import(now, &[b"junk".to_vec()], false, out)
        })
        .unwrap_err();
    assert!(err.contains("certificate 1"), "{err}");
    // Without lighthouses, an import's keepalive reaches every peer with a
    // session, and each walks us at once.
    let id = ca.ca.cert.ca_id();
    let x = sign(&ca, "x", ip("10.0.0.9"), ca.not_before, new_key());
    let r = sim
        .with_node(a, |n, now, out| {
            n.book_import(now, &[x.marshal()], false, out)
        })
        .unwrap();
    assert_eq!(r.entries[0].outcome, "added");
    for i in [a, b, c] {
        assert!(
            sim.node(i)
                .book_snapshot()
                .get(id, ip("10.0.0.9"))
                .is_some()
        );
    }
    // A revocation evicts at once, and reaches the peers left.
    let rev = sign(&ca, "c", vc, cert_c.not_before() + 5, Vec::new());
    let r = sim
        .with_node(a, |n, now, out| {
            n.book_import(now, &[rev.marshal()], false, out)
        })
        .unwrap();
    assert_eq!(r.entries[0].outcome, "revoked");
    assert_eq!(r.evicted, 1);
    assert!(!sim.tunnel(a, c) && !sim.tunnel(b, c));
    let d = |i| sim.node(i).book_snapshot().digest(id);
    assert_eq!(d(a), d(b));
}

/// The book is timeless, so a certificate dated ahead would outrank the
/// address's current one everywhere at once: `book import` refuses one more
/// than `MAX_CLOCK_SKEW` ahead unless forced. A revocation dated ahead is
/// accepted: it takes effect at once.
#[test]
fn import_refuses_certificates_dated_ahead_unless_forced() {
    let mut net = Net::new();
    let l = net.l;
    let now = net.sim.now.unix_secs();
    let skew = crate::book::MAX_CLOCK_SKEW as u64;
    let current = sign(&net.ca, "x", ip("10.0.0.9"), now, new_key());
    net.import(l, &[current.marshal()]);
    let import = |net: &mut Net, c: &Certificate, force: bool| {
        net.sim.with_node(l, |n, now, out| {
            n.book_import(now, &[c.marshal()], force, out)
        })
    };
    let usable = |net: &Net| {
        let n = net.sim.node(l);
        n.book_snapshot()
            .resolve_usable(n.pki().ca_pool(), ip("10.0.0.9"), net.sim.now.unix_secs())
            .map(|e| e.fingerprint().to_string())
    };
    let ahead = sign(&net.ca, "x", ip("10.0.0.9"), now + skew + 1, new_key());
    let err = import(&mut net, &ahead, false).unwrap_err();
    assert!(
        err.contains("certificate 1") && err.contains("--force"),
        "{err}"
    );
    assert_eq!(usable(&net), Some(current.fingerprint()), "nothing merged");
    // At the bound, and a revocation however far ahead, need no force.
    let near = sign(&net.ca, "y", ip("10.0.0.10"), now + skew, new_key());
    assert_eq!(
        import(&mut net, &near, false).unwrap().entries[0].outcome,
        "added"
    );
    let rev = sign(&net.ca, "z", ip("10.0.0.11"), now + 10 * skew, Vec::new());
    assert_eq!(
        import(&mut net, &rev, false).unwrap().entries[0].outcome,
        "revoked"
    );
    // Forced: it outranks the current certificate, which is unusable until
    // then (the poison pill the guard prevents by default).
    let r = import(&mut net, &ahead, true).unwrap();
    assert_eq!(r.entries[0].outcome, "rekeyed");
    assert_eq!(usable(&net), None);
}

/// A revocation under a CA that has since expired is advertised, served
/// and synced like any entry: on a node joining after the expiry too, it
/// keeps shadowing the certificate it revokes under another CA.
#[test]
fn an_expired_cas_revocation_syncs_and_keeps_shadowing() {
    let mut sim = Sim::new();
    let s = sim.now.unix_secs();
    let nets = ["10.0.0.0/8".parse().unwrap()];
    let old = Ca {
        ca: crate::cert::test_helpers::new_test_ca_derived(
            s - 3600,
            s + 120,
            &nets,
            &[],
            &[],
            None,
        ),
        not_before: s - 60,
        not_after: s + 120,
    };
    let new = Ca::new(sim.now);
    let (mut ml, _) = new.host("lh", &["10.0.0.100/24"], &[], &[]);
    let (mut mc, _) = new.host("c", &["10.0.0.3/24"], &[], &[]);
    ml.ca_pem = bundle(&[&new, &old]);
    mc.ca_pem = bundle(&[&new, &old]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let l = sim.add_node_at(
        "lh",
        &node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n"),
        ml,
        addr_l,
    );
    // A certificate under the new CA, revoked under the old one.
    let x = sign(&new, "x", ip("10.0.0.9"), s - 30, new_key());
    let rev = sign(&old, "x", ip("10.0.0.9"), s, Vec::new());
    sim.with_node(l, |n, now, out| {
        n.book_import(now, &[x.marshal(), rev.marshal()], false, out)
    })
    .unwrap();
    // The old CA expires; a node joins afterwards.
    sim.advance(Duration::from_secs(150), Duration::from_secs(1));
    assert!(old.ca.cert.expired(sim.now.unix_secs()));
    let c = sim.add_node("c", &node_cfg(&[(lh, addr_l)], &[lh], ""), mc);
    for _ in 0..60 {
        if digest(&sim, c, &old) == digest(&sim, l, &old) {
            break;
        }
        sim.advance(secs(1), ms(200));
    }
    assert!(sim.node(c).book_synced());
    assert_eq!(
        digest(&sim, c, &old),
        digest(&sim, l, &old),
        "the expired CA synced"
    );
    assert!(
        sim.node(c)
            .book_snapshot()
            .get(old.ca.cert.ca_id(), ip("10.0.0.9"))
            .is_some()
    );
    for i in [l, c] {
        let n = sim.node(i);
        let snap = n.book_snapshot();
        let pki = n.pki();
        let pool = pki.ca_pool();
        assert!(
            snap.resolve(pool, ip("10.0.0.9")).unwrap().is_revocation(),
            "{i}"
        );
        let now = sim.now.unix_secs();
        assert!(
            snap.resolve_usable(pool, ip("10.0.0.9"), now).is_none(),
            "{i}"
        );
    }
}

#[test]
fn a_restarted_lighthouse_relearns_its_book_from_peers() {
    let mut net = Net::new();
    let l = net.l;
    net.import(l, &hosts(&net.ca, 20, net.ca.not_before));
    let a = net.add("a", "10.0.0.1", "");
    net.sim.tick();
    assert_eq!(net.sim.node(a).book_snapshot().len(), 22);
    // RAM only: it comes back empty but for itself.
    net.sim.restart(l);
    assert_eq!(net.sim.node(l).book_snapshot().len(), 1);
    for _ in 0..120 {
        if net.sim.node(l).book_snapshot().len() == 22 {
            break;
        }
        net.sim.advance(secs(1), ms(500));
    }
    // `a` advertises its digest in its test requests; the lighthouse walks
    // `a` and takes everything back.
    assert_eq!(net.sim.node(l).book_snapshot().len(), 22);
    assert_eq!(digest(&net.sim, l, &net.ca), digest(&net.sim, a, &net.ca));
}

/// A node `a` with a lighthouse and a peer `p` whose sync messages are
/// lost, so the test plays `p`'s part by hand.
fn rogue() -> (Net, usize, usize, IpAddr) {
    let mut net = Net::new();
    let (a, p) = net.add_pair();
    net.sim.tick();
    assert!(net.sim.ping_pong(a, p, 1, 2));
    let tap = Tap::default();
    tap.install(&mut net.sim, |_, _| true);
    (net, a, p, ip("10.0.0.2"))
}

/// Starts a walk of `a` against `p` for a made-up digest; returns the
/// listing request `a` sent.
fn start_walk(net: &mut Net, a: usize, vp: IpAddr) -> (u32, CaId) {
    let id = net.ca.ca.cert.ca_id();
    net.sim.with_node(a, |n, now, out| {
        let hp = n.hostmap().by_vpn_addr(vp).unwrap();
        n.on_book_block(now, hp, &[(id, [7; 12])], out);
    });
    net.sim.node_mut(a).with_sync(|s| {
        let w = s.active.as_ref().expect("walking");
        assert_eq!(w.peer, vp);
        (w.req_id, w.ca_id)
    })
}

/// Hands `a` a message from `p`.
fn from_peer(net: &mut Net, a: usize, vp: IpAddr, kind: Inner, body: &[u8]) {
    net.sim.with_node(a, |n, now, out| {
        let hp = n.hostmap().by_vpn_addr(vp).unwrap();
        match kind {
            Inner::BookSummary => n.on_book_summary(now, hp, body, out),
            Inner::BookCerts => n.on_book_certs(now, hp, body, out),
            _ => unreachable!(),
        }
    });
}

fn backoff_of(net: &Net, a: usize, vp: IpAddr) -> Option<Duration> {
    let now = net.sim.now.mono;
    net.sim
        .node(a)
        .read_sync(|s| s.backoff.get(&vp, now).map(|(_, d)| *d))
}

fn summary(req_id: u32, ca_id: CaId, entries: Vec<SummaryEntry>, more: bool) -> Vec<u8> {
    let mut b = Vec::new();
    BookSummary {
        req_id,
        ca_id,
        more,
        entries,
        rest_digest: [0; 12],
    }
    .encode(&mut b);
    b
}

fn entry(addr: &str, nb: i64) -> SummaryEntry {
    SummaryEntry {
        keyless: false,
        addr: ip(addr),
        nb,
        fp8: [0xEE; 8],
    }
}

#[test]
fn a_listing_out_of_order_aborts_and_backs_off_exponentially() {
    let (mut net, a, _, vp) = rogue();
    let nb = net.ca.not_before as i64 + 100;
    let mut expect = BACKOFF_MIN;
    for _ in 0..3 {
        let (req, id) = start_walk(&mut net, a, vp);
        // Ascending: not strictly below the previous entry.
        let body = summary(
            req,
            id,
            vec![entry("10.1.0.1", nb), entry("10.1.0.2", nb + 1)],
            false,
        );
        from_peer(&mut net, a, vp, Inner::BookSummary, &body);
        assert!(net.sim.node(a).read_sync(|s| s.active.is_none()));
        assert_eq!(backoff_of(&net, a, vp), Some(expect));
        // Backed off: a mismatch from `p` starts nothing.
        let id = net.ca.ca.cert.ca_id();
        net.sim.with_node(a, |n, now, out| {
            let hp = n.hostmap().by_vpn_addr(vp).unwrap();
            n.on_book_block(now, hp, &[(id, [8; 12])], out);
        });
        assert!(net.sim.node(a).read_sync(|s| s.active.is_none()));
        net.sim.advance(expect, secs(1));
        expect *= 2;
    }
    // A stale or foreign summary (wrong request id) is ignored.
    let (req, id) = start_walk(&mut net, a, vp);
    let body = summary(req ^ 1, id, vec![], false);
    from_peer(&mut net, a, vp, Inner::BookSummary, &body);
    assert!(net.sim.node(a).read_sync(|s| s.active.is_some()));
    // An empty page that claims more is a violation too.
    let body = summary(req, id, vec![], true);
    from_peer(&mut net, a, vp, Inner::BookSummary, &body);
    assert!(net.sim.node(a).read_sync(|s| s.active.is_none()));
    assert_eq!(backoff_of(&net, a, vp), Some(expect));
}

/// Walks `a` against `p` to a `BookGet` for `addr` (an entry `a` lacks);
/// returns the get's request id.
fn walk_to_get(net: &mut Net, a: usize, vp: IpAddr, addr: &str, nb: i64) -> (u32, CaId) {
    let (req, id) = start_walk(net, a, vp);
    let body = summary(req, id, vec![entry(addr, nb)], false);
    from_peer(net, a, vp, Inner::BookSummary, &body);
    net.sim.node_mut(a).with_sync(|s| {
        let w = s.active.as_ref().expect("fetching");
        assert_eq!(w.requested().collect::<Vec<_>>(), vec![ip(addr)]);
        (w.req_id, w.ca_id)
    })
}

fn certs(req: u32, id: CaId, ders: &[&[u8]]) -> Vec<u8> {
    let mut b = Vec::new();
    encode_certs(&mut b, req, id, ders.iter().copied());
    b
}

#[test]
fn bad_certificate_answers_abort_the_walk() {
    let (mut net, a, p, vp) = rogue();
    let nb = net.ca.not_before + 50;
    let good = sign(&net.ca, "x", ip("10.1.0.1"), nb, new_key()).marshal();
    let wrong_ip = sign(&net.ca, "y", ip("10.1.0.2"), nb, new_key()).marshal();
    let other = Ca::new(net.sim.now);
    let foreign = sign(&other, "x", ip("10.1.0.1"), nb, new_key()).marshal();
    let mut forged = good.clone();
    let n = forged.len();
    forged[n - 1] ^= 1;
    let cases: [(&str, Vec<&[u8]>); 4] = [
        ("wrong address", vec![&wrong_ip]),
        ("another CA", vec![&foreign]),
        ("bad signature", vec![&forged]),
        ("more certificates than asked", vec![&good, &good]),
    ];
    let mut failed = 0;
    for (why, ders) in cases {
        net.sim.advance(secs(400), secs(10));
        assert!(net.sim.ping_pong(a, p, 1, 2));
        let (req, id) = walk_to_get(&mut net, a, vp, "10.1.0.1", nb as i64);
        from_peer(&mut net, a, vp, Inner::BookCerts, &certs(req, id, &ders));
        assert!(net.sim.node(a).read_sync(|s| s.active.is_none()), "{why}");
        failed += 1;
        assert_eq!(
            net.sim.node(a).read_sync(|s| s.walks_failed),
            failed,
            "{why}"
        );
        assert!(backoff_of(&net, a, vp).is_some(), "{why}");
        let id = net.ca.ca.cert.ca_id();
        assert!(
            net.sim
                .node(a)
                .book_snapshot()
                .get(id, ip("10.1.0.1"))
                .is_none(),
            "{why}"
        );
    }
    // Witness: the good answer is merged and finishes the walk (it changed
    // the book, which clears the backoff).
    net.sim.advance(secs(400), secs(10));
    assert!(net.sim.ping_pong(a, p, 1, 2));
    let (req, id) = walk_to_get(&mut net, a, vp, "10.1.0.1", nb as i64);
    from_peer(&mut net, a, vp, Inner::BookCerts, &certs(req, id, &[&good]));
    assert!(net.sim.node(a).read_sync(|s| s.active.is_none()));
    assert_eq!(net.sim.node(a).read_sync(|s| s.walks_failed), failed);
    assert!(
        net.sim
            .node(a)
            .book_snapshot()
            .get(id, ip("10.1.0.1"))
            .is_some()
    );
    assert_eq!(backoff_of(&net, a, vp), None);
}

#[test]
fn an_empty_answer_marks_an_address_gone() {
    let (mut net, a, _, vp) = rogue();
    let nb = net.ca.not_before as i64 + 50;
    let (req, id) = walk_to_get(&mut net, a, vp, "10.1.0.1", nb);
    from_peer(&mut net, a, vp, Inner::BookCerts, &certs(req, id, &[&[]]));
    // Nothing new: no_news for the digest.
    let now = net.sim.now.mono;
    let (active, failed, no_news) = net.sim.node(a).read_sync(|s| {
        (
            s.active.is_some(),
            s.walks_failed,
            s.no_news.get(&(vp, id), now).copied(),
        )
    });
    assert!(!active && failed == 0);
    assert_eq!(no_news, Some([7; 12]));
}

#[test]
fn no_news_suppresses_the_same_digest_until_it_expires_or_the_session_ends() {
    let (mut net, a, p, vp) = rogue();
    let id = net.ca.ca.cert.ca_id();
    // `p`'s real book equals ours: listing it finds nothing new.
    net.sim.drop_fn = None;
    let mine = digest(&net.sim, a, &net.ca);
    assert_eq!(mine, digest(&net.sim, p, &net.ca));
    let walks = |net: &Net| net.sim.node(a).read_sync(|s| s.walks_done + s.walks_failed);
    // Walks `a` against `p` for digest `d`: how many walks ran.
    let walk = |net: &mut Net, d| {
        let before = walks(net);
        net.sim.with_node(a, |n, now, out| {
            let hp = n.hostmap().by_vpn_addr(vp).unwrap();
            n.on_book_block(now, hp, &[(id, d)], out);
        });
        walks(net) - before
    };
    let suppressed = |net: &Net| {
        let now = net.sim.now.mono;
        net.sim
            .node(a)
            .read_sync(|s| s.no_news.get(&(vp, id), now).copied())
    };
    assert_eq!(walk(&mut net, [7; 12]), 1, "walked and finished");
    assert_eq!(suppressed(&net), Some([7; 12]));
    assert_eq!(walk(&mut net, [7; 12]), 0, "suppressed");
    assert_eq!(walk(&mut net, [9; 12]), 1, "another digest walks");
    assert_eq!(suppressed(&net), Some([9; 12]));
    // A reload keeps it for CAs still trusted.
    let cfg = net.sim.nodes[a].cfg.clone();
    let m = net.sim.nodes[a].material.clone();
    net.sim.rebuild(a, &cfg, m).unwrap();
    assert_eq!(suppressed(&net), Some([9; 12]));
    // It expires...
    net.sim.advance(NO_NEWS_TTL, secs(5));
    assert_eq!(suppressed(&net), None);
    assert!(net.sim.ping_pong(a, p, 1, 2));
    assert_eq!(walk(&mut net, [9; 12]), 1, "walks again once expired");
    // ...and goes with the peer's sessions.
    assert_eq!(suppressed(&net), Some([9; 12]));
    let now = net.sim.now;
    let vpn_a = net.sim.nodes[a].vpn;
    net.sim
        .with_node(p, |n, _, out| n.close_tunnel(now, vpn_a, out));
    net.sim
        .with_node(a, |n, _, out| n.close_tunnel(now, vp, out));
    assert!(!net.sim.tunnel(a, p));
    assert_eq!(suppressed(&net), None);
}

#[test]
fn requests_are_rate_limited_and_certificates_taken_only_as_answers() {
    let (mut net, a, _, vp) = rogue();
    let id = net.ca.ca.cert.ca_id();
    let mut body = Vec::new();
    BookList {
        req_id: 1,
        ca_id: id,
        after: Cursor::START,
    }
    .encode(&mut body);
    let mut sink = Sink::default();
    let now = net.sim.now;
    let node = net.sim.node_mut(a);
    let hp = node.hostmap().by_vpn_addr(vp).unwrap();
    let mut buf = vec![0u8; 2048];
    let before = node.stats().get(&node.stats().replies_limited);
    for _ in 0..200 {
        node.answer_book_list(now, hp, &body, &mut buf, &mut sink);
    }
    assert!(!sink.udp.is_empty());
    assert_eq!(
        node.stats().get(&node.stats().replies_limited) - before,
        200 - BOOK_RATE.burst
    );
    // An unknown CA id is dropped silently (and still costs a token).
    let later = now.advance(secs(10));
    let mut sink = Sink::default();
    let mut unknown = Vec::new();
    BookList {
        req_id: 1,
        ca_id: [0xAB; 4],
        after: Cursor::START,
    }
    .encode(&mut unknown);
    node.answer_book_list(later, hp, &unknown, &mut buf, &mut sink);
    assert!(sink.udp.is_empty());
    node.answer_book_list(later, hp, &body, &mut buf, &mut sink);
    assert!(!sink.udp.is_empty(), "witness: a known CA is answered");
    // `BookCerts` is taken only as the answer to the walk's in-flight
    // `BookGet`: unsolicited, it is dropped before any signature check
    // (a forged one counts nothing invalid) and merges nothing.
    let nb = net.ca.not_before;
    let invalid = |node: &super::Node| node.stats().get(&node.stats().rx_invalid);
    let good = sign(&net.ca, "z", ip("10.1.0.9"), nb + 1, new_key()).marshal();
    let mut forged = good.clone();
    let n = forged.len();
    forged[n - 1] ^= 1;
    let inv = invalid(node);
    for der in [&good, &forged] {
        for req in [0, 1, 0xFFFF_FFFF] {
            let mut push = Vec::new();
            encode_certs(&mut push, req, id, [&der[..]]);
            node.on_book_certs(later, hp, &push, &mut sink);
        }
    }
    assert_eq!(invalid(node), inv);
    assert!(node.book_snapshot().get(id, ip("10.1.0.9")).is_none());
}

#[test]
fn a_certificate_answer_is_taken_once() {
    let (mut net, a, _, vp) = rogue();
    let nb = net.ca.not_before as i64 + 50;
    // A listing of nine new entries: two `BookGet`s (eight, then one).
    let (req, id) = start_walk(&mut net, a, vp);
    // Listed descending, as a listing runs.
    let addrs: Vec<String> = (1..=9).rev().map(|i| format!("10.1.0.{i}")).collect();
    let entries = addrs.iter().map(|x| entry(x, nb)).collect();
    from_peer(
        &mut net,
        a,
        vp,
        Inner::BookSummary,
        &summary(req, id, entries, false),
    );
    let first = net.sim.node_mut(a).with_sync(|s| {
        let w = s.active.as_ref().expect("fetching");
        assert_eq!(w.requested().len(), 8);
        w.req_id
    });
    let ders: Vec<Vec<u8>> = addrs[..8]
        .iter()
        .map(|x| sign(&net.ca, "x", ip(x), nb as u64, new_key()).marshal())
        .collect();
    let refs: Vec<&[u8]> = ders.iter().map(|d| &d[..]).collect();
    let mut answer = Vec::new();
    let n = encode_certs(&mut answer, first, id, refs.iter().copied());
    assert!(n >= 1);
    from_peer(&mut net, a, vp, Inner::BookCerts, &answer);
    let (second, done) = net.sim.node_mut(a).with_sync(|s| {
        let w = s.active.as_ref().expect("still fetching");
        (w.req_id, w.want.len())
    });
    assert_ne!(second, first, "the walk moved on to a fresh request");
    // A copy of the answer already taken (and a forged one) is dropped
    // before any signature check: nothing invalid, the walk unchanged.
    let invalid = |net: &Net| {
        net.sim
            .node(a)
            .stats()
            .get(&net.sim.node(a).stats().rx_invalid)
    };
    let inv = invalid(&net);
    from_peer(&mut net, a, vp, Inner::BookCerts, &answer);
    let mut forged = answer.clone();
    let l = forged.len();
    forged[l - 1] ^= 1;
    from_peer(&mut net, a, vp, Inner::BookCerts, &forged);
    assert_eq!(invalid(&net), inv);
    net.sim.node_mut(a).with_sync(|s| {
        let w = s.active.as_ref().expect("still fetching");
        assert_eq!((w.req_id, w.want.len(), s.walks_failed), (second, done, 0));
    });
    // Witness: the answered entries merged.
    assert!(
        net.sim
            .node(a)
            .book_snapshot()
            .get(id, ip("10.1.0.9"))
            .is_some()
    );
}

#[test]
fn a_reload_keeps_the_book_synced() {
    let mut net = Net::new();
    let a = net.add("a", "10.0.0.1", "");
    net.sim.tick();
    assert!(net.sim.node(a).book_synced());
    let cfg = merged(&net.cfg(""), "[book]\nsync_timeout = \"1h\"\n");
    let m = net.sim.nodes[a].material.clone();
    net.sim.rebuild(a, &cfg, m).unwrap();
    assert!(net.sim.node(a).book_synced(), "inherited");
}

#[test]
fn a_walk_that_made_progress_ends_without_a_backoff() {
    // (made progress, how it ends): only a stuck walk backs its peer off.
    for (progress, timeout) in [(true, true), (true, false), (false, true), (false, false)] {
        let (mut net, a, p, vp) = rogue();
        net.sim.advance(secs(1), secs(1));
        assert!(net.sim.ping_pong(a, p, 1, 2));
        let nb = net.ca.not_before + 50;
        let id = net.ca.ca.cert.ca_id();
        let (req, _) = start_walk(&mut net, a, vp);
        // A first page that claims more, then (if progress) the one entry
        // it lists, fetched and merged.
        let body = summary(req, id, vec![entry("10.1.0.1", nb as i64)], true);
        from_peer(&mut net, a, vp, Inner::BookSummary, &body);
        if progress {
            let good = sign(&net.ca, "x", ip("10.1.0.1"), nb, new_key()).marshal();
            let req = net
                .sim
                .node(a)
                .read_sync(|s| s.active.as_ref().unwrap().req_id);
            from_peer(&mut net, a, vp, Inner::BookCerts, &certs(req, id, &[&good]));
        }
        let now = net.sim.now.mono;
        let changed = net.sim.node_mut(a).with_sync(|s| {
            let w = s.active.as_mut().expect("still walking");
            if timeout {
                w.deadline = now + ms(500);
            }
            // An older backoff of the peer, which progress clears.
            s.backoff
                .insert(vp, (now, BACKOFF_MIN), now + secs(600), now);
            w.changed
        });
        assert_eq!(changed, progress);
        net.sim.advance(RETRY_AFTER * (MAX_RETRIES + 1), ms(100));
        let (active, failed) = net
            .sim
            .node(a)
            .read_sync(|s| (s.active.is_some(), s.walks_failed));
        assert!(!active && failed == 1, "{progress} {timeout}");
        let expect = (!progress).then_some(BACKOFF_MIN * 2);
        assert_eq!(backoff_of(&net, a, vp), expect, "{progress} {timeout}");
    }
}

#[test]
fn backed_off_peers_do_not_hold_the_pending_queue() {
    let (mut net, a, _, vp) = rogue();
    let id = net.ca.ca.cert.ca_id();
    let lh = net.lh;
    let block = |net: &mut Net, peer: IpAddr, d: u8| {
        net.sim.with_node(a, |n, now, out| {
            let h = n.hostmap().by_vpn_addr(peer).unwrap();
            n.on_book_block(now, h, &[(id, [d; 12])], out);
        });
    };
    // A walk against the lighthouse runs; `p`'s mismatch queues.
    block(&mut net, lh, 2);
    block(&mut net, vp, 3);
    let now = net.sim.now.mono;
    let pending = net.sim.node_mut(a).with_sync(|s| {
        // Both peers back off, and a lighthouse entry waits too.
        for peer in [vp, lh] {
            s.backoff
                .insert(peer, (now + secs(60), BACKOFF_MIN), now + secs(600), now);
        }
        s.pending.push_back((lh, id, [4; 12]));
        s.pending.iter().copied().collect::<Vec<_>>()
    });
    assert_eq!(pending, vec![(vp, id, [3; 12]), (lh, id, [4; 12])]);
    // The lighthouse walk gives up: `p`'s backed-off entry is dropped, the
    // lighthouse's waits for its backoff.
    net.sim.advance(RETRY_AFTER * (MAX_RETRIES + 1), ms(100));
    let (active, pending) = net.sim.node_mut(a).with_sync(|s| {
        (
            s.active.is_some(),
            s.pending.iter().copied().collect::<Vec<_>>(),
        )
    });
    assert!(!active);
    assert_eq!(pending, vec![(lh, id, [4; 12])]);
}

#[test]
fn a_superseded_lighthouse_cannot_mark_a_ca_synced() {
    let mut net = Net::new();
    net.sim.drop_fn = Some(Box::new(|d| matches!(kind(&d.data), Some(Sent::Book(_)))));
    let a = net.add("a", "10.0.0.1", "[book]\nsync_timeout = \"1h\"\n");
    let c = net.add("c", "10.0.0.3", "[book]\nsync_timeout = \"1h\"\n");
    net.sim.tick();
    let (id, lh) = (net.ca.ca.cert.ca_id(), net.lh);
    assert!(!net.sim.node(a).book_synced() && !net.sim.node(c).book_synced());
    // On `a`, a newer certificate for the lighthouse's address (another
    // key) supersedes the one its session runs on.
    let cert_l = net.sim.node(net.l).pki().certificate().clone();
    let newer = sign(&net.ca, "lh", lh, cert_l.not_before() + 5, new_key());
    let v = crate::book::verify_for_book(net.sim.node(a).pki.state.ca_pool(), newer).unwrap();
    net.sim.with_node(a, |n, _, _| {
        n.with_control(|e, ctl| {
            assert!(ctl.book.table.merge(v).changed());
            e.publish_book(ctl);
        })
    });
    // The lighthouse advertises digests matching ours on each node.
    let confirm = |net: &mut Net, i: usize| {
        let d = digest(&net.sim, i, &net.ca);
        net.sim.with_node(i, |n, now, out| {
            let hl = n.hostmap().by_vpn_addr(lh).expect("session");
            n.on_book_block(now, hl, &[(id, d)], out);
        });
        net.sim.node(i).read(|ctl| ctl.book.gate.is_synced(id))
    };
    assert!(!confirm(&mut net, a), "superseded: not its word");
    assert!(!net.sim.node(a).book_synced());
    // Witness: the standing lighthouse's word marks `c` synced.
    assert!(confirm(&mut net, c));
    assert!(net.sim.node(c).book_synced());
}

#[test]
fn a_changed_advert_survives_a_lost_keepalive_without_lighthouses() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let (va, vb) = (ip("10.0.0.1"), ip("10.0.0.2"));
    let a = sim.add_node_at("a", &node_cfg(&[(vb, addr_b)], &[], ""), ma, addr_a);
    let b = sim.add_node_at("b", &node_cfg(&[(va, addr_a)], &[], ""), mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(secs(5), secs(1));
    let id = ca.ca.cert.ca_id();
    // `a` alone learns `x` (merged, not imported): its advert changes.
    let x = sign(&ca, "x", ip("10.0.0.9"), ca.not_before + 1, new_key());
    let v = crate::book::verify_for_book(sim.node(a).pki.state.ca_pool(), x).unwrap();
    sim.with_node(a, |n, now, out| {
        n.with_control(|e, c| e.merge_offered(c, now, v, out))
    });
    let now = sim.now;
    let node = sim.node_mut(a);
    let hb = node.hostmap().by_vpn_addr(vb).unwrap();
    // `a`'s first passive keepalive to `b` (`0x00 | book_block`, the new
    // digest) is lost.
    let mut lost = Sink::default();
    let mut buf = vec![0u8; 2048];
    node.send_keepalive(now, hb, &mut buf, &mut lost);
    assert_eq!(lost.udp.len(), 1);
    // Traffic from `b` only: `a` answers with passive keepalives, each of
    // which carries the advert; `b` walks `a` and learns `x`.
    for i in 0..20 {
        sim.send_tun(b, &udp_packet(vb, va, 9, 9 + i, b"b->a"));
        sim.advance(secs(1), ms(500));
        if sim
            .node(b)
            .book_snapshot()
            .get(id, ip("10.0.0.9"))
            .is_some()
        {
            break;
        }
    }
    assert!(
        sim.node(b)
            .book_snapshot()
            .get(id, ip("10.0.0.9"))
            .is_some()
    );
    assert_eq!(digest(&sim, a, &ca), digest(&sim, b, &ca));
}

#[test]
fn a_busy_two_way_tunnel_without_lighthouses_syncs_on_rekey() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (addr_a, addr_b) = (sim.alloc_addr(), sim.alloc_addr());
    let (va, vb) = (ip("10.0.0.1"), ip("10.0.0.2"));
    let a = sim.add_node_at("a", &node_cfg(&[(vb, addr_b)], &[], ""), ma, addr_a);
    let b = sim.add_node_at("b", &node_cfg(&[(va, addr_a)], &[], ""), mb, addr_b);
    assert!(sim.ping_pong(a, b, 1, 2));
    sim.advance(secs(5), secs(1));
    let id = ca.ca.cert.ca_id();
    // `a` alone learns `x` (merged, not imported).
    let x = sign(&ca, "x", ip("10.0.0.9"), ca.not_before + 1, new_key());
    let v = crate::book::verify_for_book(sim.node(a).pki.state.ca_pool(), x).unwrap();
    sim.with_node(a, |n, now, out| {
        n.with_control(|e, c| e.merge_offered(c, now, v, out))
    });
    // Drive continuous two-way traffic every 2 s (well under KEEPALIVE_TIMEOUT)
    // so passive keepalives never fire: `b` still learns `x` once rekey's
    // confirmation `TestRequest` exchanges `book_block` (~120 s +/- 15%).
    let mut synced_at = None;
    for step in 1..=90u16 {
        sim.send_tun(a, &udp_packet(va, vb, 10, 10 + step, b"a->b"));
        sim.send_tun(b, &udp_packet(vb, va, 20, 20 + step, b"b->a"));
        sim.advance(secs(2), ms(500));
        if step == 10 {
            // Witness: 20 s of continuous two-way traffic triggers no keepalive sync.
            assert!(
                sim.node(b)
                    .book_snapshot()
                    .get(id, ip("10.0.0.9"))
                    .is_none(),
                "no passive keepalive fired under continuous two-way traffic"
            );
        }
        if sim
            .node(b)
            .book_snapshot()
            .get(id, ip("10.0.0.9"))
            .is_some()
        {
            synced_at = Some(step * 2);
            break;
        }
    }
    assert!(
        synced_at.is_some(),
        "rekey TestRequest should sync the book on a busy two-way tunnel within 180 s"
    );
    assert_eq!(digest(&sim, a, &ca), digest(&sim, b, &ca));
}

/// Two lighthouses listing each other keep a tunnel from their keepalives
/// alone and sync their books directly, with no member bridging them: a
/// certificate imported on one and a revocation imported on the other both
/// cross. Each takes the other's reflexive report of where it is seen like
/// any member's, and neither uses the other as a relay.
#[test]
fn lighthouses_listing_each_other_sync_directly() {
    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (m1, _) = ca.host("lh1", &["10.0.0.100/24"], &[], &[]);
    let (m2, _) = ca.host("lh2", &["10.0.0.101/24"], &[], &[]);
    let (addr1, addr2) = (sim.alloc_addr(), sim.alloc_addr());
    let (v1, v2) = (ip("10.0.0.100"), ip("10.0.0.101"));
    let lh = "[lighthouse]\nam_lighthouse = true\n";
    let l1 = sim.add_node_at("lh1", &node_cfg(&[(v2, addr2)], &[v2], lh), m1, addr1);
    let l2 = sim.add_node_at("lh2", &node_cfg(&[(v1, addr1)], &[v1], lh), m2, addr2);
    for _ in 0..30 {
        if sim.tunnel(l1, l2) && sim.tunnel(l2, l1) {
            break;
        }
        sim.advance(secs(1), ms(200));
    }
    assert!(
        sim.tunnel(l1, l2) && sim.tunnel(l2, l1),
        "up from keepalives"
    );
    for i in [l1, l2] {
        assert!(
            sim.node(i).settings.relays.is_empty(),
            "no relays on a lighthouse"
        );
    }
    // Each saw the other's reflexive report (its own underlay address).
    let reflexive = |sim: &Sim, i: usize| sim.node(i).ctl.lighthouse.own_candidates();
    assert!(
        reflexive(&sim, l1).contains(&addr1),
        "{:?}",
        reflexive(&sim, l1)
    );
    assert!(
        reflexive(&sim, l2).contains(&addr2),
        "{:?}",
        reflexive(&sim, l2)
    );
    let id = ca.ca.cert.ca_id();
    let has = |sim: &Sim, i: usize, f: &dyn Fn(&crate::book::BookEntry) -> bool| {
        sim.node(i)
            .book_snapshot()
            .get(id, ip("10.0.0.9"))
            .is_some_and(f)
    };
    // A certificate imported on `l1` reaches `l2`.
    let x = sign(&ca, "x", ip("10.0.0.9"), ca.not_before + 1, new_key());
    let r = sim
        .with_node(l1, |n, now, out| {
            n.book_import(now, &[x.marshal()], false, out)
        })
        .unwrap();
    assert_eq!(r.entries[0].outcome, "added");
    for _ in 0..30 {
        if has(&sim, l2, &|e| !e.is_revocation()) {
            break;
        }
        sim.advance(secs(1), ms(200));
    }
    assert!(
        has(&sim, l2, &|e| !e.is_revocation()),
        "the certificate crossed"
    );
    // Its revocation imported on `l2` reaches `l1`.
    let rev = sign(&ca, "x", ip("10.0.0.9"), ca.not_before + 2, Vec::new());
    let r = sim
        .with_node(l2, |n, now, out| {
            n.book_import(now, &[rev.marshal()], false, out)
        })
        .unwrap();
    assert_eq!(r.entries[0].outcome, "revoked");
    for _ in 0..30 {
        if has(&sim, l1, &|e| e.is_revocation()) {
            break;
        }
        sim.advance(secs(1), ms(200));
    }
    assert!(
        has(&sim, l1, &|e| e.is_revocation()),
        "the revocation crossed"
    );
    assert_eq!(digest(&sim, l1, &ca), digest(&sim, l2, &ca));
    // The tunnel stays up on keepalives, without handshake churn.
    let hs =
        stat(&sim, l1, |s| &s.handshakes_completed) + stat(&sim, l2, |s| &s.handshakes_completed);
    sim.advance(secs(60), ms(500));
    assert!(sim.tunnel(l1, l2) && sim.tunnel(l2, l1));
    let after =
        stat(&sim, l1, |s| &s.handshakes_completed) + stat(&sim, l2, |s| &s.handshakes_completed);
    assert!(after <= hs + 2, "{hs} -> {after}");
}
