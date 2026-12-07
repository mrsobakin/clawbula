use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::time::Instant;

use ipnet::{IpNet, Ipv6Net};

use super::snapshot::{SUMMARY_OVERHEAD, chain_head, kind, summary_entry_len};
use super::store::{self, LoadStats, MAGIC, WriteThrottle};
use super::*;
use crate::cert::test_helpers::{TestCa, new_test_ca, new_test_ca_derived};
use crate::cert::{TbsCertificate, x25519_keypair};

const NOW: u64 = 1_000;
const CA_END: u64 = 100_000;

fn new_ca() -> TestCa {
    new_test_ca(0, CA_END, &[], &[], &[])
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sign(ca: &TestCa, name: &str, addr: &str, nb: u64, na: u64, key: Vec<u8>) -> Certificate {
    TbsCertificate {
        name: name.into(),
        networks: vec![net(addr)],
        unsafe_networks: vec![],
        groups: vec![],
        is_ca: false,
        not_before: nb,
        not_after: na,
        public_key: key,
        derived_v6: None,
    }
    .sign(Some(&ca.cert), &ca.private_key)
    .expect("signing")
}

fn host(ca: &TestCa, name: &str, addr: &str, nb: u64, na: u64) -> Certificate {
    sign(ca, name, addr, nb, na, x25519_keypair().0)
}

fn revocation(ca: &TestCa, addr: &str, nb: u64, na: u64) -> Certificate {
    sign(ca, "revoked", addr, nb, na, Vec::new())
}

fn pool(cas: &[&TestCa]) -> CaPool {
    let mut p = CaPool::new();
    for c in cas {
        // A CA outside its window at `NOW` is added too (with an error).
        let _ = p.add_ca(c.cert.clone(), NOW);
        assert!(p.cas().contains_key(&c.cert.fingerprint()));
    }
    p
}

fn admit(book: &mut Book, pool: &CaPool, c: &Certificate) -> MergeOutcome {
    book.merge(verify_for_book(pool, c.clone()).expect("admissible"))
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("clawbula-book-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn admission_is_timeless_and_policy_free() {
    let ca = new_ca();
    let mut pool = pool(&[&ca]);
    let cert = host(&ca, "a", "10.0.0.5/8", 10, 20);
    // Expired and blocklisted, but admissible: those apply at use time.
    pool.blocklist_fingerprint(cert.fingerprint());
    let v = verify_for_book(&pool, cert.clone()).unwrap();
    assert_eq!(v.addr(), ip("10.0.0.5"));
    assert_eq!(v.ca_id(), ca.cert.ca_id());
    assert_eq!(v.entry().der(), &cert.marshal()[..]);
    assert!(!v.entry().usable(NOW));
    // A revocation is admitted.
    let rev = revocation(&ca, "10.0.0.5/8", NOW, CA_END);
    let v = verify_for_book(&pool, rev).unwrap();
    assert!(v.entry().is_revocation() && v.entry().public_key().is_empty());

    // Timeless: any `nb` inside the CA's window, however far ahead of any
    // clock, is admitted (origins warn or refuse; see `signed_ahead`).
    let skew = MAX_CLOCK_SKEW as u64;
    let near = verify_for_book(&pool, host(&ca, "f", "10.0.0.6/8", NOW + skew, CA_END)).unwrap();
    assert!(!near.entry().signed_ahead(NOW));
    let far = verify_for_book(&pool, host(&ca, "f", "10.0.0.6/8", CA_END - 1, CA_END)).unwrap();
    assert!(far.entry().signed_ahead(NOW) && !far.entry().signed_ahead(CA_END - 1 - skew));
    // A CA not valid yet, or expired, admits too: the CA's window bounds
    // the entry's, and only use reads a clock.
    let later = new_test_ca(5_000, CA_END, &[], &[], &[]);
    let lp = self::pool(&[&later]);
    let v = verify_for_book(&lp, host(&later, "l", "10.0.0.7/8", 5_000, 6_000)).unwrap();
    assert!(!v.entry().usable(NOW) && v.entry().usable(5_000));
}

#[test]
fn admission_rejects() {
    let ca = new_ca();
    let other = new_ca();
    let pool = pool(&[&ca]);
    let cert = host(&ca, "a", "10.0.0.5/8", 10, 2_000);
    assert_eq!(
        verify_for_book(&pool, ca.cert.clone()),
        Err(CertError::NotHost)
    );
    assert_eq!(
        verify_for_book(&pool, host(&other, "a", "10.0.0.5/8", 10, 20)),
        Err(CertError::CaNotFound)
    );
    let mut sig = cert.signature().to_vec();
    sig[0] ^= 1;
    assert_eq!(
        verify_for_book(&pool, cert.with_signature(sig).unwrap()),
        Err(CertError::SignatureMismatch)
    );
    let outside = TbsCertificate {
        name: "o".into(),
        networks: vec![net("192.168.0.1/24")],
        not_before: 10,
        not_after: 20,
        public_key: x25519_keypair().0,
        ..Default::default()
    }
    .sign_unconstrained(&ca.cert, &ca.private_key)
    .unwrap();
    assert!(matches!(
        verify_for_book(&pool, outside),
        Err(CertError::NetworkOutsideSigner(_))
    ));
    // The kernel bounds the entry's window by the CA's, whatever signed it.
    let ca_late = new_test_ca(500, 1_500, &[], &[], &[]);
    let lp = self::pool(&[&ca_late]);
    let outside_window = |nb, na| {
        TbsCertificate {
            name: "w".into(),
            networks: vec![net("10.0.0.9/8")],
            not_before: nb,
            not_after: na,
            public_key: x25519_keypair().0,
            ..Default::default()
        }
        .sign_unconstrained(&ca_late.cert, &ca_late.private_key)
        .unwrap()
    };
    assert!(verify_for_book(&lp, outside_window(500, 1_500)).is_ok());
    assert!(verify_for_book(&lp, outside_window(499, 1_000)).is_err());
    assert!(verify_for_book(&lp, outside_window(600, 1_501)).is_err());
    // Oversized certificates cannot even be built or parsed (admission
    // checks again, as defense in depth).
    let big = TbsCertificate {
        name: "b".repeat(200),
        networks: vec![net("10.0.0.7/8")],
        groups: (0..20)
            .map(|i| format!("group-{i:02}-{}", "g".repeat(20)))
            .collect(),
        not_before: 10,
        not_after: 20,
        public_key: x25519_keypair().0,
        ..Default::default()
    }
    .sign(Some(&ca.cert), &ca.private_key);
    assert!(matches!(big, Err(CertError::TooLarge(n)) if n > MAX_CERT_DER));
}

#[test]
fn revocations_outrank_certificates_at_equal_nb() {
    let ca = new_ca();
    let pool = pool(&[&ca]);
    let mut book = Book::new();
    let key = x25519_keypair().0;
    let a = sign(&ca, "a", "10.0.0.5/8", 100, 2_000, key.clone());
    assert_eq!(admit(&mut book, &pool, &a), MergeOutcome::Added);
    // Merging is idempotent.
    assert_eq!(admit(&mut book, &pool, &a), MergeOutcome::Unchanged);
    // Same key, newer: a renewal.
    let a2 = sign(&ca, "a", "10.0.0.5/8", 200, 3_000, key);
    assert_eq!(admit(&mut book, &pool, &a2), MergeOutcome::Renewed);
    // Older entries never win back the slot.
    assert_eq!(admit(&mut book, &pool, &a), MergeOutcome::Unchanged);
    // Another key: a rekey.
    let b = host(&ca, "b", "10.0.0.5/8", 300, 3_000);
    assert_eq!(admit(&mut book, &pool, &b), MergeOutcome::Rekeyed);
    // A revocation with the same nb outranks it, whatever the fingerprints.
    let rev = revocation(&ca, "10.0.0.5/8", 300, CA_END);
    assert_eq!(admit(&mut book, &pool, &rev), MergeOutcome::Revoked);
    assert_eq!(admit(&mut book, &pool, &b), MergeOutcome::Unchanged);
    let e = book.resolve(&pool, ip("10.0.0.5")).unwrap();
    assert!(e.is_revocation());
    assert!(book.resolve_usable(&pool, ip("10.0.0.5"), NOW).is_none());
    // A later certificate supersedes the revocation.
    let c = host(&ca, "c", "10.0.0.5/8", 400, 3_000);
    assert_eq!(admit(&mut book, &pool, &c), MergeOutcome::Added);
    assert_eq!(
        book.resolve_usable(&pool, ip("10.0.0.5"), NOW)
            .unwrap()
            .cert()
            .as_ref(),
        &c
    );
    assert_eq!(book.len(), 1);

    let outcomes = [
        MergeOutcome::Unchanged,
        MergeOutcome::Shadowed,
        MergeOutcome::Added,
        MergeOutcome::Renewed,
        MergeOutcome::Rekeyed,
        MergeOutcome::Revoked,
    ];
    let evicting: Vec<_> = outcomes.iter().filter(|o| o.evicts()).collect();
    assert_eq!(evicting, [&MergeOutcome::Rekeyed, &MergeOutcome::Revoked]);
    assert!(!MergeOutcome::Unchanged.changed() && MergeOutcome::Shadowed.changed());
    assert!(!MergeOutcome::Shadowed.resolve_changed() && MergeOutcome::Renewed.resolve_changed());
}

#[test]
fn equal_nb_certificates_tie_break_by_fingerprint() {
    let ca = new_ca();
    let pool = pool(&[&ca]);
    let a = host(&ca, "a", "10.0.0.5/8", 100, 2_000);
    let b = host(&ca, "b", "10.0.0.5/8", 100, 2_000);
    let (hi, lo) = if a.fingerprint_bytes() > b.fingerprint_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    for order in [[&hi, &lo], [&lo, &hi]] {
        let mut book = Book::new();
        for c in order {
            admit(&mut book, &pool, c);
        }
        assert_eq!(
            book.resolve(&pool, ip("10.0.0.5")).unwrap().cert().as_ref(),
            &hi
        );
    }
}

#[test]
fn merge_is_order_independent() {
    let (c1, c2) = (new_ca(), new_ca());
    let pool = pool(&[&c1, &c2]);
    let certs = [
        host(&c1, "a", "10.0.0.1/8", 100, 2_000),
        host(&c1, "b", "10.0.0.1/8", 150, 2_000),
        revocation(&c1, "10.0.0.1/8", 150, CA_END),
        host(&c1, "c", "10.0.0.2/8", 120, 2_000),
        host(&c2, "d", "10.0.0.1/8", 200, 2_000),
        host(&c2, "e", "fd00::7/8", 10, 2_000),
    ];
    let digests = |order: &[usize]| {
        let mut book = Book::new();
        for &i in order {
            admit(&mut book, &pool, &certs[i]);
        }
        let s = book.snapshot();
        let d: Vec<_> = s.ca_ids().map(|id| s.digest(id).unwrap()).collect();
        let r = s
            .resolve(&pool, ip("10.0.0.1"))
            .map(|e| e.fingerprint().to_string());
        (d, r, store::encode(&s))
    };
    let base = digests(&[0, 1, 2, 3, 4, 5]);
    for order in [[5, 4, 3, 2, 1, 0], [2, 0, 4, 1, 5, 3], [3, 1, 5, 0, 2, 4]] {
        assert_eq!(digests(&order), base);
    }
    // Repetition changes nothing either.
    assert_eq!(digests(&[0, 1, 2, 3, 4, 5, 2, 0, 4, 1]), base);
    // The newest entry for 10.0.0.1 wins across CAs.
    assert_eq!(base.1.as_deref(), Some(certs[4].fingerprint().as_str()));
}

#[test]
fn shadowed_merges_keep_the_resolution() {
    let (c1, c2) = (new_ca(), new_ca());
    let pool = pool(&[&c1, &c2]);
    let mut book = Book::new();
    admit(
        &mut book,
        &pool,
        &host(&c2, "new", "10.0.0.1/8", 500, 2_000),
    );
    let old = host(&c1, "old", "10.0.0.1/8", 100, 2_000);
    assert_eq!(admit(&mut book, &pool, &old), MergeOutcome::Shadowed);
    assert_eq!(
        book.get(c1.cert.ca_id(), ip("10.0.0.1"))
            .unwrap()
            .cert()
            .as_ref(),
        &old
    );
}

#[test]
fn only_removal_drops_partitions() {
    let short = new_test_ca(0, 5_000, &[], &[], &[]);
    let long = new_ca();
    let pool2 = pool(&[&short, &long]);
    let mut book = Book::new();
    let old = host(&short, "a", "10.0.0.1/8", 100, 4_000);
    admit(&mut book, &pool2, &old);
    // A newer revocation under the longer-lived CA.
    admit(
        &mut book,
        &pool2,
        &revocation(&long, "10.0.0.1/8", 200, CA_END),
    );
    admit(
        &mut book,
        &pool2,
        &host(&long, "b", "10.0.0.2/8", 100, 4_000),
    );
    // No clock: entries outlive their own expiry and their CA's while the
    // CA is in the pool.
    let r = book.reconcile_pool(&pool2);
    assert_eq!(r, Reconciled::default());
    assert_eq!(book.len(), 3);
    assert!(short.cert.expired(5_000));
    assert!(
        book.resolve(&pool2, ip("10.0.0.1"))
            .unwrap()
            .is_revocation()
    );
    // A CA leaving the pool drops its partition. The revocation it held
    // shadowed `old`, so dropping it lifts the revocation.
    let short_only = pool(&[&short]);
    let r = book.reconcile_pool(&short_only);
    assert_eq!(r.dropped_cas, [long.cert.ca_id()]);
    assert_eq!(r.dropped_entries, 2);
    assert_eq!(r.unrevoked, [ip("10.0.0.1")]);
    assert_eq!(
        book.resolve(&short_only, ip("10.0.0.1"))
            .unwrap()
            .cert()
            .as_ref(),
        &old
    );
    let r = book.reconcile_pool(&CaPool::new());
    assert_eq!(r.dropped_cas, [short.cert.ca_id()]);
    assert!(r.unrevoked.is_empty() && book.is_empty());
}

/// A revocation under a CA that has since expired keeps shadowing a
/// certificate under another CA: the expired CA's partition is kept,
/// advertised and ranked for as long as the CA is in the pool.
#[test]
fn an_expired_cas_revocation_keeps_shadowing() {
    let (old_ca, new_ca) = (new_test_ca(0, 5_000, &[], &[], &[]), new_ca());
    let both = pool(&[&old_ca, &new_ca]);
    let mut book = Book::new();
    let cert = host(&new_ca, "a", "10.0.0.1/8", 100, 90_000);
    admit(&mut book, &both, &cert);
    admit(
        &mut book,
        &both,
        &revocation(&old_ca, "10.0.0.1/8", 200, 5_000),
    );
    for now in [NOW, 4_999, 5_000, 50_000] {
        // Startup or reload at any clock keeps the partition.
        assert_eq!(book.reconcile_pool(&both), Reconciled::default());
        let snap = book.snapshot();
        assert!(
            snap.resolve(&both, ip("10.0.0.1")).unwrap().is_revocation(),
            "{now}"
        );
        assert!(snap.resolve_usable(&both, ip("10.0.0.1"), now).is_none());
    }
    // Removing the expired CA from pki.ca lifts the revocation, with a
    // warning.
    let only_new = pool(&[&new_ca]);
    let r = book.reconcile_pool(&only_new);
    assert_eq!(r.unrevoked, [ip("10.0.0.1")]);
    assert_eq!(
        book.resolve_usable(&only_new, ip("10.0.0.1"), 50_000)
            .unwrap()
            .cert()
            .as_ref(),
        &cert
    );
}

#[test]
fn resolve_ignores_untrusted_cas_and_ranks_expired_ones() {
    let (c1, c2) = (new_ca(), new_test_ca(0, 5_000, &[], &[], &[]));
    let both = pool(&[&c1, &c2]);
    let mut book = Book::new();
    let a = host(&c1, "a", "10.0.0.1/8", 100, 90_000);
    let b = host(&c2, "b", "10.0.0.1/8", 200, 4_000);
    admit(&mut book, &both, &a);
    admit(&mut book, &both, &b);
    assert_eq!(
        book.resolve(&both, ip("10.0.0.1")).unwrap().cert().as_ref(),
        &b
    );
    // Without c2 in the pool, c1's entry resolves.
    let only = pool(&[&c1]);
    assert_eq!(
        book.resolve(&only, ip("10.0.0.1")).unwrap().cert().as_ref(),
        &a
    );
    // At 4_500, c2 is still active and its entry expired: nothing usable,
    // c1's older entry stays shadowed.
    let snap = book.snapshot();
    assert!(snap.resolve_usable(&both, ip("10.0.0.1"), 4_500).is_none());
    // Once c2 expires, its entry still outranks c1's: no resurrection.
    assert!(snap.resolve_usable(&both, ip("10.0.0.1"), 5_000).is_none());
    assert_eq!(
        snap.resolve(&both, ip("10.0.0.1")).unwrap().cert().as_ref(),
        &b
    );
    // A blocklisted winner is unusable.
    let mut blocked = both.clone();
    blocked.blocklist_fingerprint(b.fingerprint());
    assert!(snap.resolve_usable(&blocked, ip("10.0.0.1"), NOW).is_none());
    assert!(snap.resolve_usable(&both, ip("10.0.0.1"), NOW).is_some());
}

fn derived(s: &str) -> Option<Ipv6Net> {
    Some(s.parse().unwrap())
}

#[test]
fn derived_v6_aliases_resolve_to_their_owner() {
    let v4 = [net("10.0.0.0/8")];
    let old = new_test_ca_derived(0, CA_END, &v4, &[], &[], derived("fd42::/96"));
    let new = new_test_ca_derived(0, CA_END, &v4, &[], &[], derived("fd42::/96"));
    let plain = new_test_ca(0, CA_END, &v4, &[], &[]);
    let pool = pool(&[&old, &new, &plain]);
    let mut book = Book::new();
    admit(&mut book, &pool, &host(&old, "a", "10.0.0.5/8", 100, 2_000));
    let b = host(&new, "b", "10.0.0.5/8", 200, 2_000);
    admit(&mut book, &pool, &b);
    let alias = ip("fd42::a00:5");
    let e = book.resolve(&pool, alias).unwrap();
    assert_eq!(e.cert().as_ref(), &b);
    assert!(e.owns(alias) && e.owns(ip("10.0.0.5")));
    assert_eq!(e.alias(), Some("fd42::a00:5".parse().unwrap()));
    assert_eq!(
        book.resolve(&pool, ip("10.0.0.5")).unwrap().cert().as_ref(),
        &b
    );
    assert!(book.resolve(&pool, ip("fd42::a00:6")).is_none());
    // A newer winner under a CA without derivedV6 owns only its IPv4
    // address.
    let c = host(&plain, "c", "10.0.0.5/8", 300, 2_000);
    admit(&mut book, &pool, &c);
    assert_eq!(
        book.resolve(&pool, ip("10.0.0.5")).unwrap().cert().as_ref(),
        &c
    );
    assert!(book.resolve(&pool, alias).is_none());
    assert!(book.snapshot().resolve_usable(&pool, alias, NOW).is_none());
}

/// `R[0..=n]` computed directly from the specification.
fn chain_of(ca: &Certificate, listing: &[BookEntry]) -> Vec<[u8; 32]> {
    let mut r = vec![chain_head(&ca.fingerprint_bytes())];
    for e in listing.iter().rev() {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(r.last().unwrap());
        ctx.update(&[kind(e.is_revocation(), e.addr())]);
        match e.addr() {
            IpAddr::V4(a) => ctx.update(&a.octets()),
            IpAddr::V6(a) => ctx.update(&a.octets()),
        }
        ctx.update(&e.meta().nb.to_be_bytes());
        ctx.update(&e.meta().fp32);
        r.push(ctx.finish().as_ref().try_into().unwrap());
    }
    r.reverse();
    r
}

fn listing_book(ca: &TestCa, pool: &CaPool, n: u64) -> Book {
    let mut book = Book::new();
    for i in 0..n {
        let nb = 100 + i % 7;
        let c = if i % 5 == 0 {
            revocation(
                ca,
                &format!("10.0.{}.{}/8", i / 200, i % 200 + 1),
                nb,
                CA_END,
            )
        } else if i % 3 == 0 {
            host(ca, "h", &format!("fd00::{:x}/8", i + 1), nb, 2_000)
        } else {
            host(
                ca,
                "h",
                &format!("10.0.{}.{}/8", i / 200, i % 200 + 1),
                nb,
                2_000,
            )
        };
        admit(&mut book, pool, &c);
    }
    book
}

#[test]
fn listing_order_and_backward_chain() {
    let ca = new_ca();
    let pool = pool(&[&ca]);
    let id = ca.cert.ca_id();
    let mut book = listing_book(&ca, &pool, 60);
    let snap = book.snapshot();
    let listing = snap.listing(id);
    assert_eq!(listing.len(), 60);
    // Strictly descending by (nb, keyless, fp8, fam, addr).
    for w in listing.windows(2) {
        assert!(Cursor::of(&w[0]) > Cursor::of(&w[1]));
        let k = |e: &BookEntry| {
            let fp8: [u8; 8] = e.meta().fp32[..8].try_into().unwrap();
            (e.meta().nb, e.is_revocation(), fp8)
        };
        assert!(k(&w[0]) >= k(&w[1]));
    }
    assert!(Cursor::START > Cursor::of(&listing[0]));
    let r = chain_of(&ca.cert, listing);
    assert_eq!(snap.digest(id).unwrap(), r[0][..12]);
    assert_eq!(snap.digest_for(&ca.cert), r[0][..12]);
    assert_eq!(snap.suffix_digest(id, &Cursor::START).unwrap(), r[0][..12]);
    for (i, e) in listing.iter().enumerate() {
        assert_eq!(
            snap.suffix_digest(id, &Cursor::of(e)).unwrap(),
            r[i + 1][..12]
        );
    }
    // A cursor between entries (an absent address) lands on the next one.
    let mut c = Cursor::of(&listing[10]);
    c.addr = Some(ip("255.255.255.255"));
    if c.kind & 0x7F == 4 {
        assert_eq!(snap.suffix_digest(id, &c).unwrap(), r[10][..12]);
    }
    // A CA without entries has the empty chain's digest.
    let other = new_ca();
    assert_eq!(
        snap.digest_for(&other.cert),
        chain_head(&other.cert.fingerprint_bytes())[..12]
    );
    assert_eq!(snap.digest(other.cert.ca_id()), None);
}

#[test]
fn pages_walk_the_listing() {
    let ca = new_ca();
    let pool = pool(&[&ca]);
    let id = ca.cert.ca_id();
    let mut book = listing_book(&ca, &pool, 300);
    let snap = book.snapshot();
    let listing = snap.listing(id);
    for max_body in [990, 200, 22 + 34] {
        let mut cursor = Cursor::START;
        let mut seen = 0;
        loop {
            let p = snap.page(id, &cursor, max_body).unwrap();
            assert!(!p.entries.is_empty());
            let body: usize = SUMMARY_OVERHEAD
                + p.entries
                    .iter()
                    .map(|e| summary_entry_len(e.addr()))
                    .sum::<usize>();
            assert!(body <= max_body && p.entries.len() <= 255);
            assert_eq!(p.entries, &listing[seen..seen + p.entries.len()]);
            seen += p.entries.len();
            cursor = Cursor::of(p.entries.last().unwrap());
            // rest_digest is the suffix digest after the page.
            assert_eq!(p.rest_digest, snap.suffix_digest(id, &cursor).unwrap());
            if !p.more {
                assert_eq!(
                    p.rest_digest,
                    chain_head(&ca.cert.fingerprint_bytes())[..12]
                );
                break;
            }
        }
        assert_eq!(seen, listing.len());
    }
    // A 990 B page holds up to 44 IPv4 entries (22 B each).
    assert!(snap.page(id, &Cursor::START, 990).unwrap().entries.len() <= 44);
    assert!(
        snap.page(id, &Cursor::START, 21)
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(snap.page([0; 4], &Cursor::START, 990).is_none());
}

#[test]
fn snapshots_are_reused_until_their_partition_changes() {
    let (c1, c2) = (new_ca(), new_ca());
    let pool = pool(&[&c1, &c2]);
    let mut book = Book::new();
    admit(&mut book, &pool, &host(&c1, "a", "10.0.0.1/8", 100, 2_000));
    admit(&mut book, &pool, &host(&c2, "b", "10.0.0.2/8", 100, 2_000));
    let s1 = book.snapshot();
    admit(&mut book, &pool, &host(&c2, "c", "10.0.0.3/8", 100, 2_000));
    let s2 = book.snapshot();
    assert_eq!(s1.digest(c1.cert.ca_id()), s2.digest(c1.cert.ca_id()));
    assert_ne!(s1.digest(c2.cert.ca_id()), s2.digest(c2.cert.ca_id()));
    assert_eq!((s1.len(), s2.len()), (2, 3));
    // The new snapshot matches one built from scratch.
    let mut fresh = book.clone();
    fresh.snaps.clear();
    assert_eq!(store::encode(&fresh.snapshot()), store::encode(&s2));
}

#[test]
fn names_resolve_to_the_newest_usable_claimant() {
    let ca = new_ca();
    let mut pool = pool(&[&ca]);
    let mut book = Book::new();
    let a = host(&ca, "Web.Example", "10.0.0.1/8", 100, 2_000);
    let b = host(&ca, "web.example", "10.0.0.2/8", 200, 2_000);
    let c = host(&ca, "web.example", "10.0.0.3/8", 200, 2_000);
    for x in [&a, &b, &c] {
        admit(&mut book, &pool, x);
    }
    let newest = if b.fingerprint_bytes() > c.fingerprint_bytes() {
        &b
    } else {
        &c
    };
    let snap = book.snapshot();
    let got = |pool: &CaPool, snap: &BookSnapshot| {
        snap.resolve_name(pool, "web.example", NOW)
            .map(|e| e.cert().as_ref().clone())
    };
    assert_eq!(got(&pool, &snap).as_ref(), Some(newest));
    assert!(snap.resolve_name(&pool, "Web.Example", NOW).is_none());
    // A revoked, blocklisted, or expired claimant drops out.
    admit(
        &mut book,
        &pool,
        &revocation(&ca, "10.0.0.2/8", 300, CA_END),
    );
    admit(
        &mut book,
        &pool,
        &revocation(&ca, "10.0.0.3/8", 300, CA_END),
    );
    let snap = book.snapshot();
    assert_eq!(got(&pool, &snap).as_ref(), Some(&a));
    pool.blocklist_fingerprint(a.fingerprint());
    assert_eq!(got(&pool, &snap), None);
    assert_eq!(snap.resolve_name(&CaPool::new(), "web.example", NOW), None);
    let pool = self::pool(&[&ca]);
    assert_eq!(snap.resolve_name(&pool, "web.example", 2_000), None);
}

#[test]
fn save_and_load_round_trip() {
    let (c1, c2) = (new_ca(), new_ca());
    let pool = pool(&[&c1, &c2]);
    let mut book = listing_book(&c1, &pool, 40);
    admit(&mut book, &pool, &host(&c2, "x", "10.9.0.1/8", 100, 2_000));
    let snap = book.snapshot();
    let dir = tmp("roundtrip");
    let path = dir.join("node.book");
    store::save(&path, &snap).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A stale temporary file (a crash mid-write) with a looser mode does
    // not lend the book its mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stale = dir.join(format!(".node.book.tmp{}", std::process::id()));
        std::fs::write(&stale, b"stale").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
        store::save(&path, &snap).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(!stale.exists());
    }
    // Only the book is left behind.
    let files: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(files.len(), 1);
    let (mut loaded, stats) = store::load_from_file(&path, &pool).unwrap();
    assert_eq!(
        stats,
        LoadStats {
            admitted: 41,
            ..LoadStats::default()
        }
    );
    let again = loaded.snapshot();
    assert_eq!(store::encode(&again), store::encode(&snap));
    for id in snap.ca_ids() {
        assert_eq!(again.digest(id), snap.digest(id));
    }
    // Rewriting replaces the file.
    store::save(&path, &BookSnapshot::default()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), MAGIC);
    // A missing file is an empty book.
    let (b, stats) = store::load_from_file(&dir.join("none"), &pool).unwrap();
    assert!(b.is_empty() && stats == LoadStats::default());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn loading_skips_untrusted_and_corrupt_entries() {
    let (c1, c2) = (new_ca(), new_ca());
    let both = pool(&[&c1, &c2]);
    let mut book = Book::new();
    let good = host(&c1, "a", "10.0.0.1/8", 100, 2_000);
    admit(&mut book, &both, &good);
    admit(&mut book, &both, &host(&c2, "b", "10.0.0.2/8", 100, 2_000));
    let mut bytes = store::encode(&book.snapshot());
    // A garbage record, then a valid one, then a truncated tail.
    bytes.extend_from_slice(&3u16.to_be_bytes());
    bytes.extend_from_slice(b"bad");
    let third = host(&c1, "c", "10.0.0.3/8", 100, 2_000).marshal();
    bytes.extend_from_slice(&(third.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&third);
    bytes.extend_from_slice(&50u16.to_be_bytes());
    bytes.extend_from_slice(&[0; 10]);
    let dir = tmp("corrupt");
    let path = dir.join("b.book");
    std::fs::write(&path, &bytes).unwrap();
    // c2 is no longer trusted: its entry is skipped quietly.
    let only = pool(&[&c1]);
    let (loaded, stats) = store::load_from_file(&path, &only).unwrap();
    assert_eq!(
        stats,
        LoadStats {
            admitted: 2,
            untrusted: 1,
            rejected: 2,
            ..LoadStats::default()
        }
    );
    assert_eq!(loaded.len(), 2);
    assert_eq!(
        loaded
            .resolve(&only, ip("10.0.0.1"))
            .unwrap()
            .cert()
            .as_ref(),
        &good
    );
    // No clock: with both CAs trusted, every valid record is admitted,
    // whatever time it is (the CAs' expiry included).
    let (loaded, stats) = store::load_from_file(&path, &both).unwrap();
    assert_eq!((loaded.len(), stats.admitted, stats.untrusted), (3, 3, 0));
    // Not a book at all.
    std::fs::write(&path, b"CLAWBOOK1\n").unwrap();
    assert!(store::load_from_file(&path, &both).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn seeds_are_books_or_pem_bundles() {
    let ca = new_ca();
    let pool = pool(&[&ca]);
    let a = host(&ca, "a", "10.0.0.1/8", 100, 2_000);
    let rev = revocation(&ca, "10.0.0.2/8", 100, CA_END);
    let dir = tmp("seed");
    let pem_path = dir.join("seed.pem");
    let mut pem = b"# a comment\n".to_vec();
    pem.extend(a.marshal_pem());
    pem.extend(crate::cert::pem_encode(
        "CLAWBULA X25519 PUBLIC KEY",
        &[0; 32],
    ));
    pem.extend(rev.marshal_pem());
    std::fs::write(&pem_path, &pem).unwrap();
    let (mut book, stats) = store::load_seed(&pem_path, &pool, NOW).unwrap();
    assert_eq!((stats.admitted, stats.rejected), (2, 1));
    assert!(book.resolve(&pool, ip("10.0.0.2")).unwrap().is_revocation());

    let bin_path = dir.join("seed.book");
    store::save(&bin_path, &book.snapshot()).unwrap();
    let (from_bin, stats) = store::load_seed(&bin_path, &pool, NOW).unwrap();
    assert_eq!((stats.admitted, stats.ahead), (2, 0));
    assert_eq!(from_bin.len(), 2);
    // A seed record signed far ahead of now is admitted, and counted (each
    // one warned about); a revocation too.
    let ahead_path = dir.join("ahead.pem");
    let skew = MAX_CLOCK_SKEW as u64;
    let mut ahead = host(&ca, "f", "10.0.0.3/8", NOW + skew + 1, CA_END).marshal_pem();
    ahead.extend(revocation(&ca, "10.0.0.4/8", NOW + skew + 1, CA_END).marshal_pem());
    ahead.extend(host(&ca, "g", "10.0.0.5/8", NOW + skew, CA_END).marshal_pem());
    std::fs::write(&ahead_path, &ahead).unwrap();
    let (b, stats) = store::load_seed(&ahead_path, &pool, NOW).unwrap();
    assert_eq!((b.len(), stats.admitted, stats.ahead), (3, 3, 2));
    // The book file itself counts nothing: only the operator's seed warns.
    let ahead_book = dir.join("ahead.book");
    let mut b = b;
    store::save(&ahead_book, &b.snapshot()).unwrap();
    let (_, stats) = store::load_from_file(&ahead_book, &pool).unwrap();
    assert_eq!((stats.admitted, stats.ahead), (3, 0));
    // A seed merges into an existing book.
    let mut b = Book::new();
    admit(&mut b, &pool, &host(&ca, "z", "10.0.0.9/8", 100, 2_000));
    store::load_seed_into(&mut b, &bin_path, &pool, NOW).unwrap();
    assert_eq!(b.len(), 3);

    std::fs::write(&pem_path, b"garbage").unwrap();
    assert!(store::load_seed(&pem_path, &pool, NOW).is_err());
    assert!(store::load_seed(&dir.join("missing"), &pool, NOW).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn write_throttle() {
    let t0 = Instant::now();
    let s = |n| t0 + Duration::from_secs(n);
    let mut w = WriteThrottle::new(Duration::from_secs(5));
    assert!(!w.is_dirty() && !w.due(t0) && w.next_write(t0).is_none());
    w.mark_dirty();
    assert!(w.due(t0) && w.next_write(t0) == Some(t0));
    let token = w.begin();
    // A change during the write stays pending.
    w.mark_dirty();
    w.wrote(token, t0);
    assert!(w.is_dirty() && !w.due(s(4)) && w.due(s(5)));
    assert_eq!(w.next_write(s(1)), Some(s(5)));
    w.failed(s(5));
    assert!(!w.due(s(9)) && w.due(s(10)));
    let token = w.begin();
    w.wrote(token, s(10));
    assert!(!w.is_dirty() && !w.due(s(100)));
}

#[test]
fn snapshot_checked_accessors_verify_ca_fingerprint() {
    let ca1 = new_ca();
    let ca2 = new_ca();
    let p = pool(&[&ca1, &ca2]);
    let mut b = Book::new();
    admit(&mut b, &p, &host(&ca1, "a", "10.0.0.1/8", 100, 2_000));
    let snap = b.snapshot();
    let page = snap.page_for(&ca1.cert, &Cursor::START, 990);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(
        snap.suffix_digest_for(&ca1.cert, &Cursor::START),
        snap.digest_for(&ca1.cert)
    );
    // An empty partition for ca2 returns 0 entries and matches ca2's empty chain digest.
    let page2 = snap.page_for(&ca2.cert, &Cursor::START, 990);
    assert!(page2.entries.is_empty() && !page2.more);
    assert_eq!(
        snap.suffix_digest_for(&ca2.cert, &Cursor::START),
        snap.digest_for(&ca2.cert)
    );
}
