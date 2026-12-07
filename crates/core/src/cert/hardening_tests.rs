//! Tests for the v2 encoding and validity rules: key-less revocations,
//! canonical DER, the trailing details walk, `derivedV6`, size and time
//! limits, and the CA pool's limits and alias conflicts.

use super::pem::{CERTIFICATE_BANNER, pem_encode};
use super::test_helpers::{new_test_ca, new_test_ca_derived, new_test_cert};
use super::*;

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

const V4: &[u8] = &[10, 0, 0, 1, 8];

/// Details with one network, `is_ca`, times, and `extra` raw bytes appended
/// at the end of the details SEQUENCE.
fn details(nets: &[&[u8]], is_ca: bool, times: (i64, i64), extra: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.add_asn1(TAG_CERT_DETAILS, |b| {
        b.add_element(TAG_DETAILS_NAME, b"n");
        b.add_asn1(TAG_DETAILS_NETWORKS, |b| {
            for n in nets {
                b.add_element(TAG_OCTET_STRING, n);
            }
        });
        if is_ca {
            b.add_element(TAG_DETAILS_IS_CA, &[0xff]);
        }
        b.add_int64_with_tag(times.0, TAG_DETAILS_NOT_BEFORE);
        b.add_int64_with_tag(times.1, TAG_DETAILS_NOT_AFTER);
        b.add_bytes(extra);
    });
    w.into_bytes()
}

/// A full certificate from raw details, an optional key element, and a
/// dummy signature (parsing never checks it).
fn cert_der(raw_details: &[u8], key: Option<&[u8]>, tail: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.add_asn1(TAG_SEQUENCE, |b| {
        b.add_bytes(raw_details);
        if let Some(k) = key {
            b.add_element(TAG_CERT_PUBLIC_KEY, k);
        }
        b.add_element(TAG_CERT_SIGNATURE, &[2; 64]);
        b.add_bytes(tail);
    });
    w.into_bytes()
}

fn host(extra: &[u8]) -> Result<Certificate, CertError> {
    Certificate::unmarshal(&cert_der(
        &details(&[V4], false, (1, 2), extra),
        Some(&[1; 32]),
        &[],
    ))
}

fn ca(nets: &[&[u8]], extra: &[u8]) -> Result<Certificate, CertError> {
    Certificate::unmarshal(&cert_der(
        &details(nets, true, (1, 2), extra),
        Some(&[1; 32]),
        &[],
    ))
}

fn msg(r: Result<Certificate, CertError>) -> String {
    r.unwrap_err().to_string()
}

#[test]
fn keyless_revocation_has_one_encoding() {
    let ca = new_test_ca(0, 4_000_000_000, &[], &[], &[]);
    let tbs = TbsCertificate {
        name: "gone".into(),
        networks: vec![net("10.1.2.3/16")],
        not_before: 10,
        not_after: 20,
        ..Default::default()
    };
    let r = tbs.sign(Some(&ca.cert), &ca.private_key).unwrap();
    assert!(r.is_keyless());
    assert!(r.check_signature(ca.cert.public_key()));
    let der = r.marshal();
    // SEQUENCE { details, signature }: no publicKey element at all.
    let back = Certificate::unmarshal(&der).unwrap();
    assert!(back.is_keyless());
    assert_eq!(back.marshal(), der);
    assert_eq!(back.fingerprint(), r.fingerprint());
    assert_eq!(back.der_len(), der.len());
    // `81 00` would be a second encoding of the same certificate.
    let empty_key = cert_der(r.raw_details(), Some(&[]), &[]);
    assert_eq!(
        Certificate::unmarshal(&empty_key).unwrap_err(),
        CertError::BadFormat
    );
    // A keyed host still marshals its key and round-trips.
    let h = new_test_cert(&ca, "h", 10, 20, &[net("10.1.2.4/16")], &[], &[]).cert;
    assert!(!h.is_keyless());
    assert_eq!(Certificate::unmarshal(&h.marshal()).unwrap(), h);
    // Verification refuses a revocation as a peer certificate.
    let mut pool = CaPool::new();
    pool.add_ca(ca.cert.clone(), 15).unwrap();
    assert_eq!(
        pool.verify_certificate(15, r).unwrap_err(),
        CertError::EmptyPublicKey
    );
    assert!(pool.verify_certificate(15, h).is_ok());
}

#[test]
fn trailing_bytes_are_rejected() {
    let good = cert_der(&details(&[V4], false, (1, 2), &[]), Some(&[1; 32]), &[]);
    assert!(Certificate::unmarshal(&good).is_ok());
    let mut after_outer = good.clone();
    after_outer.push(0);
    assert_eq!(
        Certificate::unmarshal(&after_outer).unwrap_err(),
        CertError::BadFormat
    );
    let after_sig = cert_der(
        &details(&[V4], false, (1, 2), &[]),
        Some(&[1; 32]),
        &[0x83, 0x00],
    );
    assert_eq!(
        Certificate::unmarshal(&after_sig).unwrap_err(),
        CertError::BadFormat
    );
}

#[test]
fn trailing_details_walk() {
    // Unknown fields with higher tags are skipped, in ascending order.
    assert!(host(&[0x8a, 0x00]).is_ok());
    assert!(host(&[0x8a, 0x00, 0xab, 0x00, 0x9f, 0x1f, 0x00]).is_ok());
    assert!(host(&[0x9f, 0x81, 0x00, 0x00]).is_ok(), "tag 128");
    // The constructed context tag 8 is the critical field.
    assert_eq!(host(&[0xa8, 0x00]).unwrap_err(), CertError::UnknownCritical);
    assert_eq!(
        host(&[0xa8, 0x02, 0x04, 0x00]).unwrap_err(),
        CertError::UnknownCritical
    );
    for bad in [
        // Any other form of tag 8.
        &[0x88, 0x00][..],
        &[0x08, 0x00],
        &[0xc8, 0x00],
        &[0xe8, 0x00],
        // Tag 8 in the (non-minimal) high-tag-number form.
        &[0xbf, 0x08, 0x00],
        &[0x9f, 0x08, 0x00],
        // Non-minimal high tag numbers.
        &[0x9f, 0x80, 0x1f, 0x00],
        &[0x9f, 0x1e, 0x00],
        // Out of order or repeated.
        &[0x8b, 0x00, 0x8a, 0x00],
        &[0x8a, 0x00, 0x8a, 0x00],
        &[0x8a, 0x00, 0xa8, 0x00],
        // Tags below issuer (an empty issuer `87 00` is still the issuer).
        &[0x80, 0x01, 0x6e],
        &[0x86, 0x01, 0x00],
        // Truncated.
        &[0x8a, 0x05, 0x00],
        &[0x9f],
    ] {
        assert_eq!(host(bad).unwrap_err(), CertError::BadFormat, "{bad:02x?}");
    }
}

#[test]
fn derived_v6_rules() {
    let prefix = |p: [u8; 12]| {
        let mut e = vec![0x89, 12];
        e.extend_from_slice(&p);
        e
    };
    let fd42: [u8; 12] = [0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let c = ca(&[V4], &prefix(fd42)).unwrap();
    assert_eq!(c.derived_v6(), Some(fd42));
    assert_eq!(c.derived_v6_net(), Some("fd42::/96".parse().unwrap()));
    assert!(c.to_json().contains("\"derived_v6\":\"fd42::/96\""));
    // Wrong lengths, a constructed form, and a repeat.
    for bad in [
        vec![0x89, 11, 0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0x89, 0],
        vec![0xa9, 0],
        [prefix(fd42), prefix(fd42)].concat(),
    ] {
        assert_eq!(
            ca(&[V4], &bad).unwrap_err(),
            CertError::BadFormat,
            "{bad:02x?}"
        );
    }
    // Unknown fields may follow it.
    assert!(ca(&[V4], &[prefix(fd42), vec![0x8a, 0x00]].concat()).is_ok());
    // CA only, needs an IPv4 network, and stays out of the CA's networks.
    assert_eq!(
        msg(host(&prefix(fd42))),
        "derivedV6 is only allowed on CA certificates"
    );
    let v6: &[u8] = &[0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64];
    assert_eq!(
        msg(ca(
            &[v6],
            &prefix([0xfd, 0x43, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        )),
        "derivedV6 requires an IPv4 network on the CA"
    );
    assert_eq!(
        msg(ca(&[V4, v6], &prefix(fd42))),
        "derivedV6 fd42::/96 overlaps the CA network fd42::/64"
    );
    // Signing applies the same rules and wants a bare /96.
    let tbs = |nets: &[&str], d: &str| TbsCertificate {
        name: "ca".into(),
        networks: nets.iter().map(|n| net(n)).collect(),
        is_ca: true,
        not_after: 10,
        public_key: vec![1; 32],
        derived_v6: Some(d.parse().unwrap()),
        ..Default::default()
    };
    let (_, key) = ed25519_keypair();
    for (nets, d) in [
        (&["10.0.0.0/8"][..], "fd42::/64"),
        (&["10.0.0.0/8"], "fd42::1/96"),
        (&["fd00::/8"], "fc00::/96"),
        (&["10.0.0.0/8", "fd00::/8"], "fd42::/96"),
    ] {
        assert!(tbs(nets, d).sign(None, &key).is_err(), "{nets:?} {d}");
    }
}

#[test]
fn derive_and_underive() {
    let p: [u8; 12] = [0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(derived_v6_net(&p).to_string(), "fd42::/96");
    let a = derive_v6(&p, "10.1.2.3/16".parse().unwrap());
    assert_eq!(a.to_string(), "fd42::a01:203/112");
    assert_eq!(underive_v6(&p, a.addr()), Some("10.1.2.3".parse().unwrap()));
    assert_eq!(underive_v6(&p, "fd43::a01:203".parse().unwrap()), None);
    assert_eq!(underive_v6(&p, "fd42::1:a01:203".parse().unwrap()), None);
}

#[test]
fn time_rules() {
    let t = |nb, na| {
        Certificate::unmarshal(&cert_der(
            &details(&[V4], false, (nb, na), &[]),
            Some(&[1; 32]),
            &[],
        ))
    };
    assert!(t(0, 1).is_ok());
    assert!(matches!(t(-1, 1), Err(CertError::InvalidProperties(_))));
    assert!(matches!(t(5, 5), Err(CertError::InvalidProperties(_))));
    assert!(matches!(t(5, 4), Err(CertError::InvalidProperties(_))));
    // Valid for [not_before, not_after).
    let c = t(100, 200).unwrap();
    assert!(c.expired(99));
    assert!(!c.expired(100));
    assert!(!c.expired(199));
    assert!(c.expired(200));
}

#[test]
fn key_lengths() {
    let d = details(&[V4], false, (1, 2), &[]);
    let dca = details(&[V4], true, (1, 2), &[]);
    let parse = |d: &[u8], k: Option<&[u8]>| Certificate::unmarshal(&cert_der(d, k, &[]));
    assert!(parse(&d, Some(&[1; 32])).is_ok());
    assert!(parse(&d, None).unwrap().is_keyless());
    for n in [1, 31, 33, 64] {
        assert_eq!(
            parse(&d, Some(&vec![1; n])).unwrap_err(),
            CertError::InvalidPublicKey,
            "host key {n}"
        );
        assert_eq!(
            parse(&dca, Some(&vec![1; n])).unwrap_err(),
            CertError::UnsupportedCaKey(n),
            "CA key {n}"
        );
    }
    assert_eq!(parse(&dca, None).unwrap_err(), CertError::InvalidPublicKey);
}

/// A host certificate whose groups bring it to `target` DER bytes, if
/// group lengths can hit it exactly.
fn sized_host(ca: &test_helpers::TestCa, target: usize) -> Result<Certificate, CertError> {
    let base = new_test_cert(ca, "h", 1, 2, &[net("10.1.2.3/16")], &[], &[]).cert;
    // One group of length g costs g + 2 (or + 3 past 127) plus the
    // SEQUENCE header, and longer content may grow the outer lengths.
    for g in 1..=target {
        let group = "g".repeat(g);
        let tbs = TbsCertificate {
            name: "h".into(),
            networks: vec![net("10.1.2.3/16")],
            groups: vec![group],
            not_before: 1,
            not_after: 2,
            public_key: base.public_key().to_vec(),
            ..Default::default()
        };
        let c = tbs.sign_with(Some(&ca.cert), |_| Ok(vec![0; 64]));
        match c {
            Ok(c) if c.der_len() == target => return Ok(c),
            Ok(c) if c.der_len() > target => break,
            Err(CertError::TooLarge(n)) if n == target => return Err(CertError::TooLarge(n)),
            Err(CertError::TooLarge(n)) if n > target => break,
            _ => {}
        }
    }
    panic!("no group length gives {target} bytes");
}

#[test]
fn host_size_limit() {
    let ca = new_test_ca(0, 10, &[], &[], &[]);
    let at = sized_host(&ca, MAX_CERT_DER).unwrap();
    assert_eq!(at.der_len(), MAX_CERT_DER);
    assert_eq!(at.marshal().len(), MAX_CERT_DER);
    assert!(Certificate::unmarshal(&at.marshal()).is_ok());
    assert_eq!(
        sized_host(&ca, MAX_CERT_DER + 1).unwrap_err(),
        CertError::TooLarge(MAX_CERT_DER + 1)
    );
    // Parsing enforces it too, regardless of who signed.
    let d = Details {
        name: "h".into(),
        networks: vec![net("10.1.2.3/16")],
        unsafe_networks: vec![],
        groups: (0..40)
            .map(|i| format!("group-name-{i:02}-padding"))
            .collect(),
        is_ca: false,
        not_before: 1,
        not_after: 2,
        issuer: String::new(),
        derived_v6: None,
    };
    let big = cert_der(&d.marshal().unwrap(), Some(&[1; 32]), &[]);
    assert_eq!(
        Certificate::unmarshal(&big).unwrap_err(),
        CertError::TooLarge(big.len())
    );
    // CAs are exempt.
    let groups: Vec<String> = (0..40)
        .map(|i| format!("group-name-{i:02}-padding"))
        .collect();
    let refs: Vec<&str> = groups.iter().map(String::as_str).collect();
    let ca2 = new_test_ca(0, 10, &[], &[], &refs);
    assert!(ca2.cert.der_len() > MAX_CERT_DER);
    assert!(Certificate::unmarshal(&ca2.cert.marshal()).is_ok());
}

#[test]
fn ring_rejects_non_canonical_s() {
    let ca = new_test_ca(0, 10, &[], &[], &[]);
    let h = new_test_cert(&ca, "h", 1, 2, &[net("10.1.2.3/16")], &[], &[]).cert;
    // Witness: the canonical signature verifies.
    assert!(h.check_signature(ca.cert.public_key()));
    // L, the group order, little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let s: [u8; 32] = h.signature()[32..].try_into().unwrap();
    // S' = S + L mod 2^256, little-endian with carry.
    let mut s2 = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(s[i]) + u16::from(L[i]) + carry;
        s2[i] = v as u8;
        carry = v >> 8;
    }
    // S < L < 2^253, so the sum cannot wrap: S' is exactly S + L.
    assert_eq!(carry, 0);
    let le_ge = |a: &[u8; 32], b: &[u8; 32]| a.iter().rev().cmp(b.iter().rev()).is_ge();
    assert!(!le_ge(&s, &L), "a canonical S is below L");
    assert_ne!(s2, s);
    assert!(le_ge(&s2, &L), "S' is not canonical");
    // S' is congruent to S, so only the canonical-S check can reject it.
    let mut sig = h.signature().to_vec();
    sig[32..].copy_from_slice(&s2);
    let forged = h.with_signature(sig).unwrap();
    assert_ne!(forged.fingerprint(), h.fingerprint());
    assert!(!forged.check_signature(ca.cert.public_key()));
}

#[test]
fn signature_length_is_fixed() {
    let d = details(&[V4], false, (1, 2), &[]);
    let with_sig = |key: Option<&[u8]>, sig: &[u8]| {
        let mut w = Writer::new();
        w.add_asn1(TAG_SEQUENCE, |b| {
            b.add_bytes(&d);
            if let Some(k) = key {
                b.add_element(TAG_CERT_PUBLIC_KEY, k);
            }
            b.add_element(TAG_CERT_SIGNATURE, sig);
        });
        Certificate::unmarshal(&w.into_bytes())
    };
    let keyed = with_sig(Some(&[1; 32]), &[2; 64]).unwrap();
    assert!(with_sig(None, &[2; 64]).unwrap().is_keyless());
    for n in [1, 32, 63, 65, 96] {
        assert_eq!(
            with_sig(None, &vec![2; n]).unwrap_err(),
            CertError::BadFormat,
            "signature {n}"
        );
    }
    // The fingerprint preimage of a key-less certificate whose "signature"
    // is key || sig would equal the keyed one's; a fixed length rules it
    // out.
    let spliced = [&[1u8; 32][..], &[2; 64]].concat();
    assert_eq!(with_sig(None, &spliced).unwrap_err(), CertError::BadFormat);
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(&d);
    ctx.update(&spliced);
    assert_eq!(ctx.finish().as_ref(), keyed.fingerprint_bytes());
    // Signing enforces it too.
    let tbs = TbsCertificate {
        name: "ca".into(),
        networks: vec![net("10.0.0.0/8")],
        is_ca: true,
        not_after: 10,
        public_key: vec![1; 32],
        ..Default::default()
    };
    assert!(matches!(
        tbs.sign_with(None, |_| Ok(vec![0; 63])).unwrap_err(),
        CertError::Signer(_)
    ));
    assert!(tbs.sign_with(None, |_| Ok(vec![0; 64])).is_ok());
}

#[test]
fn fingerprint_and_ca_id_agree() {
    use sha2::Digest as _;
    let ca = new_test_ca(0, 10, &[], &[], &[]).cert;
    let h: [u8; 32] = sha2::Sha256::new()
        .chain_update(ca.raw_details())
        .chain_update(ca.public_key())
        .chain_update(ca.signature())
        .finalize()
        .into();
    assert_eq!(ca.fingerprint_bytes(), h);
    assert_eq!(ca.fingerprint(), hex::encode(h));
    assert_eq!(ca.ca_id(), h[..4]);
    // Not the hash of the DER (which also covers the outer headers).
    let der: [u8; 32] = sha2::Sha256::digest(ca.marshal()).into();
    assert_ne!(der, h);
}

#[test]
fn vpn_addr_is_the_host_network_address() {
    let ca = new_test_ca(0, 10, &[], &[], &[]);
    let h = new_test_cert(&ca, "h", 1, 2, &[net("10.1.2.3/16")], &[], &[]).cert;
    assert_eq!(h.vpn_addr(), Some("10.1.2.3".parse().unwrap()));
    assert_eq!(ca.cert.vpn_addr(), None);
}

/// A certificate signed by `ca` that claims `isCA`: signing refuses it, so
/// build it by hand.
#[test]
fn verify_rejects_ca_signed_ca() {
    let ca = new_test_ca(0, 4_000_000_000, &[], &[], &[]);
    let (pk, _) = x25519_keypair();
    let details = Details {
        name: "sub".into(),
        networks: vec![net("10.1.2.3/16")],
        unsafe_networks: vec![],
        groups: vec![],
        is_ca: true,
        not_before: 1,
        not_after: 2_000_000_000,
        issuer: ca.cert.fingerprint(),
        derived_v6: None,
    };
    let raw_details = details.marshal().unwrap();
    let mut c = Certificate {
        details,
        raw_details,
        public_key: pk,
        signature: vec![],
    };
    let kp: &[u8; 64] = ca.private_key.as_slice().try_into().unwrap();
    let sk = ed25519_dalek::SigningKey::from_keypair_bytes(kp).unwrap();
    c.signature = ed25519_dalek::Signer::sign(&sk, &c.signed_bytes())
        .to_bytes()
        .to_vec();
    let c = Certificate::unmarshal(&c.marshal()).unwrap();
    assert!(c.is_ca() && c.check_signature(ca.cert.public_key()));
    let mut pool = CaPool::new();
    pool.add_ca(ca.cert.clone(), 5).unwrap();
    assert_eq!(
        pool.verify_certificate(5, c).unwrap_err(),
        CertError::NotHost
    );
    // Witness: the same host without isCA verifies.
    let h = new_test_cert(
        &ca,
        "sub",
        1,
        2_000_000_000,
        &[net("10.1.2.3/16")],
        &[],
        &[],
    );
    assert!(pool.verify_certificate(5, h.cert).is_ok());
}

#[test]
fn derived_v6_rejects_reserved_ranges() {
    let (_, key) = ed25519_keypair();
    let tbs = |d: &str| TbsCertificate {
        name: "ca".into(),
        networks: vec![net("10.0.0.0/8")],
        is_ca: true,
        not_after: 10,
        public_key: vec![1; 32],
        derived_v6: Some(d.parse().unwrap()),
        ..Default::default()
    };
    for (d, range) in [
        ("::/96", "unspecified, loopback and IPv4-compatible"),
        ("::ffff:0:0/96", "IPv4-mapped"),
        ("64:ff9b::/96", "NAT64 well-known"),
        ("64:ff9b:1::/96", "NAT64 local-use"),
        ("64:ff9b:1:ffff:ffff:ffff::/96", "NAT64 local-use"),
        ("fe80::/96", "link-local"),
        ("febf:ffff:ffff:ffff:ffff:ffff::/96", "link-local"),
        ("ff00::/96", "multicast"),
        ("ff02::/96", "multicast"),
    ] {
        let p: Ipv6Net = d.parse().unwrap();
        let e = tbs(d).sign(None, &key).unwrap_err();
        assert_eq!(
            e,
            CertError::InvalidProperties(format!("derivedV6 {p} lies in the {range} range")),
        );
        // Parsing applies the same rule.
        let mut el = vec![0x89, 12];
        el.extend_from_slice(&p.addr().octets()[..12]);
        assert!(
            matches!(ca(&[V4], &el), Err(CertError::InvalidProperties(m)) if m.contains(range)),
            "{d}"
        );
    }
    // Neighbours of the reserved ranges are fine.
    for d in [
        "0:0:0:0:0:1::/96",
        "::fffe:0:0/96",
        "64:ff9a::/96",
        "64:ff9b:0:0:0:1::/96",
        "64:ff9b:2::/96",
        "fec0::/96",
        "fe7f::/96",
        "fd42::/96",
        "2001:db8::/96",
    ] {
        assert!(tbs(d).sign(None, &key).is_ok(), "{d}");
    }
}

fn pem_of(certs: &[&Certificate]) -> Vec<u8> {
    certs.iter().flat_map(|c| c.marshal_pem()).collect()
}

#[test]
fn pool_limits_and_dedup() {
    let cas: Vec<_> = (0..=MAX_CAS)
        .map(|_| new_test_ca(0, 4_000_000_000, &[], &[], &[]))
        .collect();
    let mut pool = CaPool::new();
    for c in &cas[..MAX_CAS] {
        pool.add_ca(c.cert.clone(), 5).unwrap();
    }
    // Re-adding a known CA is not a new one.
    pool.add_ca(cas[0].cert.clone(), 5).unwrap();
    assert_eq!(pool.cas().len(), MAX_CAS);
    let e = pool.add_ca(cas[MAX_CAS].cert.clone(), 5).unwrap_err();
    assert_eq!(*e.root(), CertError::TooManyCas);

    let first = &cas[0].cert;
    let load = CaPool::from_pem(&pem_of(&[first, first]), 5).unwrap();
    assert_eq!(load.pool.cas().len(), 1);
    let all: Vec<&Certificate> = cas.iter().map(|c| &c.cert).collect();
    assert_eq!(
        *CaPool::from_pem(&pem_of(&all), 5).unwrap_err().root(),
        CertError::TooManyCas
    );

    // ca_id is the first 4 bytes of the fingerprint.
    assert_eq!(first.ca_id(), first.fingerprint_bytes()[..4]);
}

#[test]
fn pool_skips_unusable_cas() {
    let good = new_test_ca(0, 4_000_000_000, &[], &[], &[]);
    let critical = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(
            &details(&[V4], true, (1, 2), &[0xa8, 0x00]),
            Some(&[1; 32]),
            &[],
        ),
    );
    let long_key = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(&details(&[V4], true, (1, 2), &[]), Some(&[1; 57]), &[]),
    );
    let bundle = [critical.clone(), good.cert.marshal_pem(), long_key.clone()].concat();
    let load = CaPool::from_pem(&bundle, 5).unwrap();
    assert_eq!(load.pool.cas().len(), 1);
    let skipped: Vec<_> = load
        .skipped
        .iter()
        .map(|s| (s.index, s.error.clone()))
        .collect();
    assert_eq!(
        skipped,
        [
            (0, CertError::UnknownCritical),
            (2, CertError::UnsupportedCaKey(57))
        ]
    );
    // Nothing usable left is an error; other parse errors are not skipped.
    let only = [critical, long_key].concat();
    assert_eq!(CaPool::from_pem(&only, 5).unwrap_err(), CertError::NoCa);
    let broken = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(
            &details(&[V4], true, (1, 2), &[0x88, 0x00]),
            Some(&[1; 32]),
            &[],
        ),
    );
    let bundle = [good.cert.marshal_pem(), broken].concat();
    assert_eq!(
        CaPool::from_pem(&bundle, 5).unwrap_err(),
        CertError::BadFormat
    );
    // A host certificate with a critical field is not a skippable CA.
    let host_critical = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(
            &details(&[V4], false, (1, 2), &[0xa8, 0x00]),
            Some(&[1; 32]),
            &[],
        ),
    );
    assert_eq!(host(&[0xa8, 0x00]).unwrap_err(), CertError::UnknownCritical);
    let bundle = [good.cert.marshal_pem(), host_critical].concat();
    assert_eq!(
        *CaPool::from_pem(&bundle, 5).unwrap_err().root(),
        CertError::NotCa
    );
    // A future PQ CA (non-32-byte key AND non-64-byte signature) is skipped.
    let mut pq_w = Writer::new();
    let pq_d = details(&[V4], true, (1, 2), &[]);
    pq_w.add_asn1(TAG_SEQUENCE, |b| {
        b.add_bytes(&pq_d);
        b.add_element(TAG_CERT_PUBLIC_KEY, &[1; 1952]);
        b.add_element(TAG_CERT_SIGNATURE, &[2; 128]);
    });
    let pq_ca = pem_encode(CERTIFICATE_BANNER, &pq_w.into_bytes());
    let bundle = [good.cert.marshal_pem(), pq_ca].concat();
    let load = CaPool::from_pem(&bundle, 5).unwrap();
    assert_eq!(load.pool.cas().len(), 1);
    assert_eq!(load.skipped.len(), 1);
    assert_eq!(load.skipped[0].error, CertError::UnsupportedCaKey(1952));

    // A future CA (unknown key or critical extension) is skipped only if the
    // rest is well formed: bad times, bad networks, or empty networks stay fatal.
    let bad_times = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(&details(&[V4], true, (2, 2), &[]), Some(&[1; 57]), &[]),
    );
    let bundle = [good.cert.marshal_pem(), bad_times].concat();
    assert!(matches!(
        CaPool::from_pem(&bundle, 5).unwrap_err(),
        CertError::InvalidProperties(_)
    ));
    let bad_net = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(
            &details(&[&[0, 0, 0, 0, 0]], true, (1, 2), &[]),
            Some(&[1; 57]),
            &[],
        ),
    );
    let bundle = [good.cert.marshal_pem(), bad_net].concat();
    assert!(matches!(
        CaPool::from_pem(&bundle, 5).unwrap_err(),
        CertError::InvalidProperties(_)
    ));
    let no_nets_pq = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(&details(&[], true, (1, 2), &[]), Some(&[1; 57]), &[]),
    );
    let bundle = [good.cert.marshal_pem(), no_nets_pq].concat();
    assert_eq!(
        *CaPool::from_pem(&bundle, 5).unwrap_err().root(),
        CertError::CaWithoutNetworks
    );
    let crit_bad_times = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(
            &details(&[V4], true, (2, 2), &[0xa8, 0x00]),
            Some(&[1; 32]),
            &[],
        ),
    );
    let bundle = [good.cert.marshal_pem(), crit_bad_times].concat();
    assert!(matches!(
        CaPool::from_pem(&bundle, 5).unwrap_err(),
        CertError::InvalidProperties(_)
    ));
    let crit_no_nets = pem_encode(
        CERTIFICATE_BANNER,
        &cert_der(
            &details(&[], true, (1, 2), &[0xa8, 0x00]),
            Some(&[1; 32]),
            &[],
        ),
    );
    let bundle = [good.cert.marshal_pem(), crit_no_nets].concat();
    assert_eq!(
        *CaPool::from_pem(&bundle, 5).unwrap_err().root(),
        CertError::CaWithoutNetworks
    );
}

#[test]
fn pool_derived_v6_conflicts_and_aliases() {
    let ca = |nets: &[&str], d: Option<&str>| {
        let nets: Vec<IpNet> = nets.iter().map(|n| net(n)).collect();
        new_test_ca_derived(
            0,
            4_000_000_000,
            &nets,
            &[],
            &[],
            d.map(|d| d.parse().unwrap()),
        )
        .cert
    };
    let a = ca(&["10.0.0.0/8"], Some("fd42::/96"));
    let pool_with = |cas: &[&Certificate]| {
        let mut p = CaPool::new();
        for c in cas {
            p.add_ca((*c).clone(), 5)?;
        }
        Ok::<_, CertError>(p)
    };
    let root = |r: Result<CaPool, CertError>| r.err().map(|e| e.root().clone());
    let conflict = |r| matches!(root(r), Some(CertError::DerivedV6Conflict(_)));

    // A's derivedV6 inside another CA's networks, in either order.
    let inside = ca(&["fd42::/64"], None);
    assert!(conflict(pool_with(&[&a, &inside])));
    assert!(conflict(pool_with(&[&inside, &a])));
    // Overlapping IPv4 networks with different prefixes.
    let other = ca(&["10.1.0.0/16"], Some("fd43::/96"));
    assert!(conflict(pool_with(&[&a, &other])));
    assert!(conflict(pool_with(&[&other, &a])));
    // Disjoint IPv4 networks may use different prefixes; overlapping ones
    // may share one, or go without (as while adding derivedV6 to a network).
    let disjoint = ca(&["172.16.0.0/12"], Some("fd43::/96"));
    let same = ca(&["10.2.0.0/16"], Some("fd42::/96"));
    let plain = ca(&["10.0.0.0/8"], None);
    let p = pool_with(&[&a, &disjoint, &same, &plain]).unwrap();

    let al = p.aliases();
    let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
    assert_eq!(
        al.alias("10.2.3.4".parse().unwrap()),
        Some("fd42::a02:304".parse().unwrap())
    );
    assert_eq!(
        al.alias("172.16.0.9".parse().unwrap()),
        Some("fd43::ac10:9".parse().unwrap())
    );
    assert_eq!(al.alias("192.168.0.1".parse().unwrap()), None);
    assert_eq!(al.canonical(ip("fd42::a02:304")), ip("10.2.3.4"));
    assert_eq!(al.canonical(ip("fd43::ac10:9")), ip("172.16.0.9"));
    // Outside the IPv4 networks a prefix covers, an address is its own.
    assert_eq!(al.canonical(ip("fd43::a00:1")), ip("fd43::a00:1"));
    assert_eq!(al.canonical(ip("fd42::c0a8:1")), ip("fd42::c0a8:1"));
    assert_eq!(al.canonical(ip("10.2.3.4")), ip("10.2.3.4"));
    assert_eq!(
        al.alias_net(&net("10.2.3.4/16")),
        Some("fd42::a02:304/112".parse().unwrap())
    );
    assert_eq!(al.alias_net(&net("fd00::1/64")), None);

    let o = p.overlay();
    for a in ["fd42::a02:304", "fd43::ac10:9", "fd42::1", "10.9.9.9"] {
        assert!(o.contains(ip(a)), "{a}");
    }
    assert!(!o.contains(ip("fd44::1")));
    assert!(CaPool::new().aliases().is_empty());
}
