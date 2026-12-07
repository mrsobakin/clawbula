//! Tests for certificate encoding, validation, signing and the CA pool.

use super::test_helpers::{new_test_ca, new_test_cert, try_new_test_cert};
use super::*;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn sample(networks: &[&str], unsafe_networks: &[&str]) -> Certificate {
    let n = now() as i64;
    let details = Details {
        name: "testing".into(),
        networks: networks.iter().map(|s| net(s)).collect(),
        unsafe_networks: unsafe_networks.iter().map(|s| net(s)).collect(),
        groups: vec![
            "test-group1".into(),
            "test-group2".into(),
            "test-group3".into(),
        ],
        is_ca: false,
        not_before: n - 60,
        not_after: n + 60,
        issuer: "1234567890abcdef1234567890abcdef".into(),
        derived_v6: None,
    };
    let raw_details = details.marshal().unwrap();
    Certificate {
        details,
        raw_details,
        public_key: b"1234567890abcedfghij1234567890ab".to_vec(),
        signature: b"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_vec(),
    }
}

#[test]
fn marshal_unmarshal() {
    let nc = sample(&["10.1.1.2/16"], &["9.1.1.3/16", "9.1.1.2/24"]);
    let b = nc.marshal();
    let nc2 = Certificate::unmarshal(&b).unwrap();

    assert_eq!(nc.signature(), nc2.signature());
    assert_eq!(nc.name(), nc2.name());
    assert_eq!(nc.not_before(), nc2.not_before());
    assert_eq!(nc.not_after(), nc2.not_after());
    assert_eq!(nc.public_key(), nc2.public_key());
    assert_eq!(nc.is_ca(), nc2.is_ca());
    assert_eq!(nc.issuer(), nc2.issuer());
    assert_eq!(nc.groups(), nc2.groups());
    assert_eq!(nc.fingerprint(), nc2.fingerprint());

    // unmarshalling sorts the unsafe networks
    assert_ne!(nc.unsafe_networks(), nc2.unsafe_networks());
    let mut sorted = nc.unsafe_networks().to_vec();
    sorted.sort_by(cmp_prefix);
    assert_eq!(sorted, nc2.unsafe_networks());
    assert_eq!(nc2.unsafe_networks()[0].to_string(), "9.1.1.2/24");
    // host bits are kept
    assert_eq!(nc2.networks()[0].to_string(), "10.1.1.2/16");
    assert_eq!(nc2.der_len(), b.len());
}

#[test]
fn unmarshal_handshake_form() {
    let nc = sample(&["10.1.1.2/16"], &[]);
    let with_pub = nc.marshal();
    let without_pub = nc.marshal_for_handshakes();
    let pk = nc.public_key().to_vec();

    assert_eq!(
        Certificate::recombine(&with_pub, &pk).unwrap_err(),
        CertError::CertPubkeyPresent
    );
    // Without its key it reads as a revocation, with another signed message
    // (details alone) and so another fingerprint.
    let keyless = Certificate::unmarshal(&without_pub).unwrap();
    assert!(keyless.is_keyless() && !nc.is_keyless());
    assert_ne!(keyless.fingerprint(), nc.fingerprint());
    assert_eq!(keyless.marshal(), without_pub);
    let nc2 = Certificate::recombine(&without_pub, &pk).unwrap();
    assert_eq!(nc2.public_key(), &pk[..]);
    assert_eq!(nc2.fingerprint(), nc.fingerprint());

    assert_eq!(
        Certificate::recombine(&without_pub, &[]).unwrap_err(),
        CertError::EmptyPublicKey
    );
    assert_eq!(
        Certificate::recombine(&[], &pk).unwrap_err(),
        CertError::NoPayload
    );
}

#[test]
fn public_key_pem() {
    let mut nc = sample(&["10.1.1.2/16"], &[]);
    assert_eq!(
        std::str::from_utf8(&nc.marshal_public_key_pem()).unwrap(),
        "-----BEGIN CLAWBULA X25519 PUBLIC KEY-----\nMTIzNDU2Nzg5MGFiY2VkZmdoaWoxMjM0NTY3ODkwYWI=\n-----END CLAWBULA X25519 PUBLIC KEY-----\n"
    );
    nc.details.is_ca = true;
    assert_eq!(
        std::str::from_utf8(&nc.marshal_public_key_pem()).unwrap(),
        "-----BEGIN CLAWBULA ED25519 PUBLIC KEY-----\nMTIzNDU2Nzg5MGFiY2VkZmdoaWoxMjM0NTY3ODkwYWI=\n-----END CLAWBULA ED25519 PUBLIC KEY-----\n"
    );
}

#[test]
fn expired() {
    let nc = sample(&["10.1.1.2/16"], &[]);
    assert!(nc.expired(now() + 3600));
    assert!(nc.expired(now() - 3600));
    assert!(!nc.expired(now()));
}

/// Unix seconds for a proleptic Gregorian UTC date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[test]
fn marshal_json_empty_lists_and_escaping() {
    assert_eq!(
        json_str("a\"b\\c\n<&>\u{1}é"),
        "\"a\\\"b\\\\c\\n<&>\\u0001é\""
    );
    let n = now();
    let ca = new_test_ca(n, n + 60, &[], &[], &[]);
    let j = ca.cert.to_json();
    assert!(j.contains("\"groups\":[]"), "{j}");
    assert!(j.contains("\"unsafe_networks\":[]"), "{j}");
    assert!(j.contains("\"is_ca\":true"), "{j}");
}

#[test]
fn marshal_json() {
    // Year 0, November 30th, 01:00 UTC.
    let t0 = days_from_civil(0, 11, 30) * 86400;
    let details = Details {
        name: "testing".into(),
        networks: vec![net("10.1.1.1/24"), net("10.1.1.2/16")],
        unsafe_networks: vec![net("9.1.1.2/24"), net("9.1.1.3/16")],
        groups: vec![
            "test-group1".into(),
            "test-group2".into(),
            "test-group3".into(),
        ],
        is_ca: false,
        not_before: t0 + 3600,
        not_after: t0 + 7200,
        issuer: "1234567890abcedf1234567890abcedf".into(),
        derived_v6: None,
    };
    let raw_details = details.marshal().unwrap();
    let nc = Certificate {
        details,
        raw_details,
        public_key: b"1234567890abcedf1234567890abcedf".to_vec(),
        signature: b"1234567890abcedf1234567890abcedf1234567890abcedf1234567890abcedf".to_vec(),
    };
    assert_eq!(
        nc.to_json(),
        "{\"details\":{\"name\":\"testing\",\"networks\":[\"10.1.1.1/24\",\"10.1.1.2/16\"],\"unsafe_networks\":[\"9.1.1.2/24\",\"9.1.1.3/16\"],\"groups\":[\"test-group1\",\"test-group2\",\"test-group3\"],\"is_ca\":false,\"not_before\":\"0000-11-30T01:00:00Z\",\"not_after\":\"0000-11-30T02:00:00Z\",\"issuer\":\"1234567890abcedf1234567890abcedf\"},\"fingerprint\":\"f8c20697c810c12c467f475d78a8a367a0314f11f6d16a8e1e8f1ad50091ada7\",\"public_key\":\"3132333435363738393061626365646631323334353637383930616263656466\",\"signature\":\"31323334353637383930616263656466313233343536373839306162636564663132333435363738393061626365646631323334353637383930616263656466\"}"
    );
}

#[test]
fn marshal_for_signing_stability() {
    // 1996-05-05T00:00:00Z
    let before = days_from_civil(1996, 5, 5) * 86400;
    assert_eq!(before, 831_254_400);
    let details = Details {
        name: "testing".into(),
        networks: vec![net("10.1.1.2/16"), net("10.1.1.1/24")],
        unsafe_networks: vec![net("9.1.1.3/16"), net("9.1.1.2/24")],
        groups: vec![
            "test-group1".into(),
            "test-group2".into(),
            "test-group3".into(),
        ],
        is_ca: false,
        not_before: before,
        not_after: before + 60,
        issuer: "1234567890abcdef1234567890abcdef".into(),
        derived_v6: None,
    };
    let expected = "a070800774657374696e67a10e04050a0101021004050a01010118a20e0405090101031004050901010218a3270c0b746573742d67726f7570310c0b746573742d67726f7570320c0b746573742d67726f7570338504318bef808604318befbc87101234567890abcdef1234567890abcdef";
    let raw_details = details.marshal().unwrap();
    assert_eq!(hex::encode(&raw_details), expected);
    let c = Certificate {
        details,
        raw_details,
        public_key: b"1234567890abcedfghij1234567890ab".to_vec(),
        signature: vec![1],
    };
    assert_eq!(
        hex::encode(c.signed_bytes()),
        format!("{expected}313233343536373839306162636564666768696a313233343536373839306162")
    );
}

#[test]
fn unmarshal_garbage() {
    assert_eq!(
        Certificate::unmarshal(b"\x98\x00\x00")
            .unwrap_err()
            .to_string(),
        "bad wire format"
    );
    assert_eq!(
        Certificate::unmarshal(b"").unwrap_err(),
        CertError::BadFormat
    );
    assert_eq!(
        Certificate::unmarshal(&vec![0x30; MAX_CERTIFICATE_SIZE + 1]).unwrap_err(),
        CertError::BadFormat
    );
}

/// Rebuilds a certificate from hand-written details bytes (no signature
/// check involved in parsing).
fn with_raw_details(raw_details: &[u8]) -> Result<Certificate, CertError> {
    let mut w = Writer::new();
    w.add_asn1(TAG_SEQUENCE, |b| {
        b.add_bytes(raw_details);
        b.add_element(TAG_CERT_PUBLIC_KEY, &[1; 32]);
        b.add_element(TAG_CERT_SIGNATURE, &[2; 64]);
    });
    Certificate::unmarshal(&w.into_bytes())
}

fn details_bytes(f: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::new();
    w.add_asn1(TAG_CERT_DETAILS, f);
    w.into_bytes()
}

#[test]
fn strict_parsing() {
    let base = |nets: &[&[u8]], is_ca: Option<&[u8]>| {
        details_bytes(|b| {
            b.add_element(TAG_DETAILS_NAME, b"n");
            if !nets.is_empty() {
                b.add_asn1(TAG_DETAILS_NETWORKS, |b| {
                    for n in nets {
                        b.add_element(TAG_OCTET_STRING, n);
                    }
                });
            }
            if let Some(v) = is_ca {
                b.add_element(TAG_DETAILS_IS_CA, v);
            }
            b.add_int64_with_tag(1, TAG_DETAILS_NOT_BEFORE);
            b.add_int64_with_tag(2, TAG_DETAILS_NOT_AFTER);
        })
    };
    let v4: &[u8] = &[10, 0, 0, 1, 8];
    assert!(with_raw_details(&base(&[v4], None)).is_ok());
    assert_eq!(
        with_raw_details(&base(&[&[10, 0, 0, 1, 33]], None))
            .unwrap_err()
            .to_string(),
        "invalid network: malformed prefix"
    );
    assert_eq!(
        with_raw_details(&base(&[&[7]], None))
            .unwrap_err()
            .to_string(),
        "invalid network: malformed prefix"
    );
    assert_eq!(
        with_raw_details(&base(&[&[1, 2, 3, 8]], None)).unwrap_err(),
        CertError::BadFormat
    );
    assert_eq!(
        with_raw_details(&base(&[&[0, 0, 0, 0, 8]], None))
            .unwrap_err()
            .to_string(),
        "non-CA certificates must not use the zero address as a network: 0.0.0.0/8"
    );
    let mut mapped = vec![0u8; 10];
    mapped.extend_from_slice(&[0xff, 0xff, 10, 0, 0, 1, 104]);
    assert_eq!(
        with_raw_details(&base(&[&mapped], None))
            .unwrap_err()
            .to_string(),
        "4in6 networks are not allowed: ::ffff:10.0.0.1/104"
    );
    assert_eq!(
        with_raw_details(&base(&[v4, v4], Some(&[0xff])))
            .unwrap_err()
            .to_string(),
        "duplicate network detected: 10.0.0.1/8"
    );
    assert_eq!(
        with_raw_details(&base(&[], None)).unwrap_err().to_string(),
        "non-CA certificate must contain exactly 1 network, has 0"
    );
    let v6: &[u8] = &[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 64];
    assert_eq!(
        with_raw_details(&base(&[v4, v6], None))
            .unwrap_err()
            .to_string(),
        "non-CA certificate must contain exactly 1 network, has 2"
    );
    // A CA may have several.
    assert!(with_raw_details(&base(&[v4, v6], Some(&[0xff]))).is_ok());
    // isCA: strict DER BOOLEAN (omitted for false, single 0xff byte for true)
    assert!(with_raw_details(&base(&[], Some(&[0xff]))).unwrap().is_ca());
    for bad_bool in [&[0u8][..], &[1], &[0xff, 0xff]] {
        assert_eq!(
            with_raw_details(&base(&[v4], Some(bad_bool))).unwrap_err(),
            CertError::BadFormat
        );
    }

    // unknown trailing fields in details are ignored (forward compatibility)
    let mut d = base(&[v4], None);
    let inner_len = d[1] as usize;
    d.extend_from_slice(&[0x8a, 0x01, 0x00]);
    d[1] = (inner_len + 3) as u8;
    let c = with_raw_details(&d).unwrap();
    assert_eq!(c.raw_details(), &d[..]);
    // ... but for the critical one, whatever it holds
    for critical in [&[0xa8, 0x00][..], &[0xa8, 0x03, 0x80, 0x01, 0x00]] {
        let mut d = base(&[v4], None);
        let inner_len = d[1] as usize;
        d.extend_from_slice(critical);
        d[1] = (inner_len + critical.len()) as u8;
        assert_eq!(
            with_raw_details(&d).unwrap_err(),
            CertError::UnknownCritical
        );
    }

    let d = details_bytes(|b| {
        b.add_int64_with_tag(1, TAG_DETAILS_NOT_BEFORE);
        b.add_element(TAG_DETAILS_NAME, b"n");
        b.add_int64_with_tag(2, TAG_DETAILS_NOT_AFTER);
    });
    assert_eq!(with_raw_details(&d).unwrap_err(), CertError::BadFormat);

    let named = |name: &[u8]| {
        details_bytes(|b| {
            b.add_element(TAG_DETAILS_NAME, name);
            b.add_asn1(TAG_DETAILS_NETWORKS, |b| {
                b.add_element(TAG_OCTET_STRING, v4)
            });
            b.add_int64_with_tag(1, TAG_DETAILS_NOT_BEFORE);
            b.add_int64_with_tag(2, TAG_DETAILS_NOT_AFTER);
        })
    };
    assert_eq!(
        with_raw_details(&named(b"")).unwrap_err(),
        CertError::BadFormat
    );
    assert!(with_raw_details(&named(&[b'a'; 253])).is_ok());
    assert_eq!(
        with_raw_details(&named(&[b'a'; 254])).unwrap_err(),
        CertError::BadFormat
    );
}

#[test]
fn unsafe_network_family_rules() {
    let any = [net("0.0.0.0/0"), net("::/0")];
    let ca = new_test_ca(now() - 10, now() + 600, &[], &any, &[]);
    let e = try_new_test_cert(
        &ca,
        "h",
        now() - 5,
        now() + 300,
        &[net("10.0.0.1/8")],
        &[net("fd00::/64")],
        &[],
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "IPv6 unsafe networks require an IPv6 address assignment or a CA with derivedV6: fd00::/64"
    );
    let e = try_new_test_cert(
        &ca,
        "h",
        now() - 5,
        now() + 300,
        &[net("fd00::1/64")],
        &[net("10.0.0.0/8")],
        &[],
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "IPv4 unsafe networks require an IPv4 address assignment: 10.0.0.0/8"
    );
    let h = new_test_cert(
        &ca,
        "h",
        now() - 5,
        now() + 300,
        &[net("fd00::1/64")],
        &[net("fd01::/64")],
        &[],
    );
    assert_eq!(h.cert.unsafe_networks(), &[net("fd01::/64")]);
    // An IPv4 host under a CA with derivedV6 has an IPv6 alias, so it may
    // route IPv6 too.
    let derived = test_helpers::new_test_ca_derived(
        now() - 10,
        now() + 600,
        &[net("10.0.0.0/8")],
        &any,
        &[],
        Some("fd42::/96".parse().unwrap()),
    );
    let h = new_test_cert(
        &derived,
        "h",
        now() - 5,
        now() + 300,
        &[net("10.0.0.1/8")],
        &[net("fd01::/64"), net("10.0.0.0/8")],
        &[],
    );
    // v4 sorts before v6
    assert_eq!(
        h.cert.unsafe_networks(),
        &[net("10.0.0.0/8"), net("fd01::/64")]
    );
    pool_with(&derived)
        .verify_certificate(now(), h.cert)
        .unwrap();
    // The rule is checked on verification too, not only when signing: the
    // same host under a CA without derivedV6 (another key, so the signature
    // matches only with the derived CA's) is refused.
    let mut plain = derived.clone();
    plain.cert = TbsCertificate {
        name: "test ca".into(),
        networks: vec![net("10.0.0.0/8")],
        unsafe_networks: any.to_vec(),
        is_ca: true,
        not_before: now() - 10,
        not_after: now() + 600,
        public_key: derived.public_key.clone(),
        ..Default::default()
    }
    .sign(None, &derived.private_key)
    .unwrap();
    let forged = h_with_issuer(&derived, &plain.cert);
    let e = pool_with(&plain)
        .verify_certificate(now(), forged)
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        "IPv6 unsafe networks require an IPv6 address assignment or a CA with derivedV6: fd01::/64"
    );
}

/// An IPv4 host with IPv6 unsafe networks signed by `signer` (whose key is
/// `key_ca`'s) under `signer`'s fingerprint, bypassing the signing checks.
fn h_with_issuer(key_ca: &test_helpers::TestCa, signer: &Certificate) -> Certificate {
    let details = Details {
        name: "h".into(),
        networks: vec![net("10.0.0.1/8")],
        unsafe_networks: vec![net("fd01::/64")],
        not_before: signer.not_before_raw(),
        not_after: signer.not_after_raw(),
        issuer: signer.fingerprint(),
        ..Details::default()
    };
    let raw_details = details.marshal().unwrap();
    let mut c = Certificate {
        details,
        raw_details,
        public_key: x25519_keypair().0,
        signature: vec![],
    };
    let sk = ed25519_dalek::SigningKey::from_keypair_bytes(
        key_ca.private_key.as_slice().try_into().unwrap(),
    )
    .unwrap();
    c.signature = ed25519_dalek::Signer::sign(&sk, &c.signed_bytes())
        .to_bytes()
        .to_vec();
    Certificate::unmarshal(&c.marshal()).unwrap()
}

#[test]
fn verify_private_key_25519() {
    let ca = new_test_ca(now() - 60, now() + 60, &[], &[], &[]);
    ca.cert.verify_private_key(&ca.private_key).unwrap();
    assert_eq!(
        ca.cert
            .verify_private_key(&ca.private_key[..16])
            .unwrap_err(),
        CertError::InvalidPrivateKey
    );
    let (_, other) = ed25519_keypair();
    assert_eq!(
        ca.cert.verify_private_key(&other).unwrap_err(),
        CertError::PublicPrivateKeyMismatch
    );

    let h = new_test_cert(&ca, "test", now() - 30, now() + 30, &[], &[], &[]);
    let k = unmarshal_private_key_from_pem(&h.private_key_pem).unwrap();
    assert!(k.rest.is_empty());
    h.cert.verify_private_key(&k.key).unwrap();

    // the PEM text itself is not a key
    assert_eq!(
        h.cert.verify_private_key(&h.private_key_pem).unwrap_err(),
        CertError::InvalidPrivateKey
    );
    let (_, priv2) = x25519_keypair();
    assert_eq!(
        h.cert.verify_private_key(&priv2).unwrap_err(),
        CertError::PublicPrivateKeyMismatch
    );
    assert_eq!(
        h.cert.verify_private_key(&priv2[..16]).unwrap_err(),
        CertError::InvalidPrivateKey
    );
}

#[test]
fn sign_and_check_signature() {
    let (pub_key, priv_key) = ed25519_keypair();
    let tbs = TbsCertificate {
        name: "testing".into(),
        networks: vec![net("10.1.1.1/24"), net("10.1.1.2/16")],
        unsafe_networks: vec![net("9.1.1.2/24"), net("9.1.1.3/16")],
        groups: vec!["test-group1".into()],
        is_ca: true,
        not_before: now() - 60,
        not_after: now() + 60,
        public_key: pub_key.clone(),
        derived_v6: None,
    };
    let c = tbs.sign(None, &priv_key).unwrap();
    assert!(c.check_signature(&pub_key));
    let mut bad = pub_key.clone();
    bad[5] ^= 1;
    assert!(!c.check_signature(&bad));
    assert!(!c.check_signature(&pub_key[..10]));
    let c2 = Certificate::unmarshal(&c.marshal()).unwrap();
    assert_eq!(c, c2);
    let pem = c.marshal_pem();
    let (c3, rest) = unmarshal_certificate_from_pem(&pem).unwrap();
    assert!(rest.is_empty());
    assert_eq!(c3, c);

    assert_eq!(
        tbs.sign(Some(&c), &priv_key).unwrap_err(),
        CertError::SignCaWithSigner
    );
    let host = TbsCertificate {
        is_ca: false,
        ..tbs.clone()
    };
    assert_eq!(
        host.sign(None, &priv_key).unwrap_err(),
        CertError::SelfSignedNotCa
    );
    assert_eq!(
        tbs.sign_with(None, |_| Ok(vec![])).unwrap_err(),
        CertError::EmptySignature
    );
    assert_eq!(
        tbs.sign(None, &priv_key[..10]).unwrap_err(),
        CertError::InvalidPrivateKey
    );
    let no_key = TbsCertificate {
        public_key: vec![],
        ..tbs.clone()
    };
    assert_eq!(
        no_key.sign(None, &priv_key).unwrap_err(),
        CertError::InvalidPublicKey
    );
}

fn pool_with(ca: &test_helpers::TestCa) -> CaPool {
    let mut pool = CaPool::new();
    let pem = ca.cert.marshal_pem();
    let rest = pool.add_ca_from_pem(&pem, now()).unwrap();
    assert!(rest.is_empty());
    pool
}

#[test]
fn verify() {
    let n = now();
    let ca = new_test_ca(n, n + 600, &[], &[], &[]);
    let c = new_test_cert(&ca, "test cert", n, n + 300, &[], &[], &[]).cert;
    let mut pool = CaPool::new();
    pool.add_ca(ca.cert.clone(), n).unwrap();

    pool.blocklist_fingerprint(c.fingerprint());
    assert_eq!(
        pool.verify_certificate(n, c.clone())
            .unwrap_err()
            .to_string(),
        "certificate is in the block list"
    );

    pool.reset_cert_blocklist();
    let cc = pool.verify_certificate(n, c.clone()).unwrap();
    assert_eq!(cc.fingerprint, c.fingerprint());
    assert_eq!(cc.signer_fingerprint, ca.cert.fingerprint());
    assert_eq!(
        pool.verify_certificate(n + 3_600_000, c.clone())
            .unwrap_err()
            .to_string(),
        "root certificate is expired"
    );
    assert_eq!(
        pool.verify_certificate(n + 301, c.clone()).unwrap_err(),
        CertError::Expired
    );
    pool.verify_cached_certificate(n, &cc).unwrap();
    assert_eq!(
        pool.verify_cached_certificate(n + 301, &cc).unwrap_err(),
        CertError::Expired
    );

    assert_eq!(
        try_new_test_cert(&ca, "test cert2", n - 60, n + 60, &[], &[], &[])
            .unwrap_err()
            .to_string(),
        "certificate is valid before the signing certificate"
    );
    assert_eq!(
        try_new_test_cert(&ca, "test cert2", n, n + 601, &[], &[], &[])
            .unwrap_err()
            .to_string(),
        "certificate expires after signing certificate"
    );

    let ca = new_test_ca(n, n + 600, &[], &[], &["test1", "test2"]);
    let pool = pool_with(&ca);
    assert_eq!(
        try_new_test_cert(&ca, "test", n, n + 300, &[], &[], &["test1", "bad"])
            .unwrap_err()
            .to_string(),
        "certificate contained a group not present on the signing ca: bad"
    );
    let c = new_test_cert(&ca, "test2", n, n + 300, &[], &[], &["test1"]).cert;
    let cc = pool.verify_certificate(n, c).unwrap();
    assert!(cc.inverted_groups.contains("test1"));

    // a cached certificate whose signer left the pool
    let other = pool_with(&new_test_ca(n, n + 600, &[], &[], &[]));
    assert_eq!(
        other.verify_cached_certificate(n, &cc).unwrap_err(),
        CertError::CaNotFound
    );
    let mut bad = cc.clone();
    bad.signer_fingerprint = "00".into();
    assert_eq!(
        pool.verify_cached_certificate(n, &bad).unwrap_err(),
        CertError::FingerprintMismatch
    );
    // a cert from a CA with the same name but another key
    let impostor = new_test_ca(n, n + 600, &[], &[], &["test1", "test2"]);
    let c = new_test_cert(&impostor, "test", n, n + 300, &[], &[], &[]).cert;
    assert_eq!(
        pool.verify_certificate(n, c).unwrap_err(),
        CertError::CaNotFound
    );
}

fn verify_networks(unsafe_nets: bool) {
    let n = now();
    let ca_nets = [net("10.0.0.0/16"), net("192.168.0.0/24")];
    let overlay = [net("100.64.0.0/10")];
    let (ca_n, ca_u): (&[IpNet], &[IpNet]) = if unsafe_nets {
        (&overlay, &ca_nets)
    } else {
        (&ca_nets, &[])
    };
    let ca = new_test_ca(n, n + 600, ca_n, ca_u, &["test"]);
    let pool = pool_with(&ca);
    let what = if unsafe_nets {
        "an unsafe network"
    } else {
        "a network"
    };
    let try_cert = |nets: &[&str]| {
        let nets: Vec<IpNet> = nets.iter().map(|s| net(s)).collect();
        let host = [net("100.64.0.1/10")];
        let (hn, hu): (&[IpNet], &[IpNet]) = if unsafe_nets {
            (&host, &nets)
        } else {
            (&nets, &[])
        };
        try_new_test_cert(&ca, "test", n, n + 300, hn, hu, &["test"])
    };
    // A host has one network; unsafe networks may be several.
    let bad: &[(&[&str], &str)] = if unsafe_nets {
        &[
            (&["10.1.0.0/24", "192.168.0.1/16"], "10.1.0.0/24"),
            (&["192.168.0.1/24", "10.1.0.0/24"], "10.1.0.0/24"),
            (&["10.0.1.0/15", "192.168.0.1/24"], "10.0.1.0/15"),
            (&["192.168.0.1/24", "10.0.1.0/15"], "10.0.1.0/15"),
        ]
    } else {
        &[
            (&["10.1.0.0/24"], "10.1.0.0/24"),
            (&["192.168.0.1/16"], "192.168.0.1/16"),
            (&["10.0.1.0/15"], "10.0.1.0/15"),
        ]
    };
    for (nets, bad) in bad {
        assert_eq!(
            try_cert(nets).unwrap_err().to_string(),
            format!(
                "certificate contained {what} assignment outside the limitations of the signing ca: {bad}"
            )
        );
    }
    let good: &[&[&str]] = if unsafe_nets {
        &[
            &["10.0.1.0/16", "192.168.0.1/25"],
            &["10.0.0.0/16", "192.168.0.0/24"],
            &["192.168.0.0/24", "10.0.0.0/16"],
            &["10.0.0.0/16"],
        ]
    } else {
        &[
            &["10.0.1.0/16"],
            &["192.168.0.1/25"],
            &["10.0.0.0/16"],
            &["192.168.0.0/24"],
        ]
    };
    for nets in good {
        let c = try_cert(nets).unwrap().cert;
        pool.verify_certificate(n, c).unwrap();
    }
    // A CA without unsafe networks allows none; one with 0.0.0.0/0 and ::/0
    // allows any (exit nodes).
    if unsafe_nets {
        let none = new_test_ca(n, n + 600, &overlay, &[], &[]);
        let host = [net("100.64.0.1/10")];
        assert_eq!(
            try_new_test_cert(&none, "t", n, n + 300, &host, &[net("192.168.0.0/24")], &[])
                .unwrap_err(),
            CertError::UnsafeNetworkOutsideSigner(net("192.168.0.0/24"))
        );
        try_new_test_cert(&none, "t", n, n + 300, &host, &[], &[]).unwrap();
        let v6 = [overlay[0], net("fd00::/16")];
        let all = [net("0.0.0.0/0"), net("::/0")];
        let any = new_test_ca(n, n + 600, &v6, &all, &[]);
        let host = [net("100.64.0.1/10")];
        let v6_host = [net("fd00::1/64")];
        try_new_test_cert(&any, "exit", n, n + 300, &v6_host, &all[1..], &[]).unwrap();
        // An IPv4 exit for IPv6 too needs the CA's derivedV6.
        assert!(matches!(
            try_new_test_cert(&any, "exit", n, n + 300, &host, &all, &[]),
            Err(CertError::InvalidProperties(_))
        ));
        let derived = test_helpers::new_test_ca_derived(
            n,
            n + 600,
            &v6,
            &all,
            &[],
            Some("fd42::/96".parse().unwrap()),
        );
        try_new_test_cert(&derived, "exit", n, n + 300, &host, &all, &[]).unwrap();
    }
    // an IPv6 address is never inside an IPv4 CA network
    if !unsafe_nets {
        assert!(matches!(
            try_cert(&["fd00::1/64"]),
            Err(CertError::NetworkOutsideSigner(_))
        ));
    }
}

#[test]
fn verify_ips() {
    verify_networks(false);
}

#[test]
fn verify_subnets() {
    verify_networks(true);
}

#[test]
fn verify_rejects_forged_constraints() {
    // A cert whose details were changed after signing fails the signature
    // check before constraints are looked at.
    let n = now();
    let ca = new_test_ca(n, n + 600, &[net("10.0.0.0/16")], &[], &[]);
    let pool = pool_with(&ca);
    let c = new_test_cert(&ca, "test", n, n + 300, &[net("10.0.0.1/16")], &[], &[]).cert;
    let mut forged = c.clone();
    forged.details.networks = vec![net("10.9.0.1/16")];
    forged.raw_details = forged.details.marshal().unwrap();
    assert_eq!(
        pool.verify_certificate(n, forged).unwrap_err(),
        CertError::SignatureMismatch
    );
    // CAs cannot be verified as hosts
    assert_eq!(
        pool.verify_certificate(n, ca.cert.clone()).unwrap_err(),
        CertError::NotHost
    );
}

#[test]
fn add_ca_errors() {
    let n = now();
    let ca = new_test_ca(n, n + 600, &[], &[], &[]);
    let h = new_test_cert(&ca, "host", n, n + 300, &[], &[], &[]);
    let mut pool = CaPool::new();
    assert_eq!(
        pool.add_ca(h.cert.clone(), n).unwrap_err().to_string(),
        "host: certificate is not a CA"
    );
    let mut bad = ca.cert.clone();
    bad.details.name = "renamed".into();
    bad.raw_details = bad.details.marshal().unwrap();
    assert_eq!(
        pool.add_ca(bad, n).unwrap_err().to_string(),
        "renamed: certificate is not self-signed"
    );
    // A CA needs networks: they are the overlay range.
    let mut bare = ca.cert.clone();
    bare.details.networks = Vec::new();
    bare.raw_details = bare.details.marshal().unwrap();
    let e = pool.add_ca(bare, n).unwrap_err();
    assert_eq!(*e.root(), CertError::CaWithoutNetworks);
    assert!(
        e.to_string()
            .starts_with("test ca: CA certificate has no networks"),
        "{e}"
    );
    let e = pool.add_ca(ca.cert.clone(), n + 601).unwrap_err();
    assert_eq!(e.to_string(), "test ca: certificate is expired");
    assert_eq!(*e.root(), CertError::Expired);
    // An expired CA is still added.
    assert_eq!(pool.fingerprints(), vec![ca.cert.fingerprint()]);
}

#[test]
fn pool_from_pem() {
    let n = now();
    let ca1 = new_test_ca(n, n + 3600, &[], &[], &[]);
    let ca2 = new_test_ca(n, n + 3600, &[], &[], &[]);
    let expired = new_test_ca(n - 100, n - 50, &[], &[], &[]);

    assert_eq!(CaPool::from_pem(b"", n).unwrap_err(), CertError::NoCa);
    assert_eq!(
        CaPool::from_pem(b"   \n\t\n  ", n).unwrap_err(),
        CertError::NoCa
    );

    let mut bundle = b"# first\n\n".to_vec();
    bundle.extend(ca1.cert.marshal_pem());
    bundle.extend(b"\n# second\n\n\n");
    bundle.extend(ca2.cert.marshal_pem());
    bundle.extend(b"\n");
    let load = CaPool::from_pem(&bundle, n).unwrap();
    assert_eq!(load.pool.cas().len(), 2);
    assert!(load.expired.is_empty());
    assert!(load.pool.cas().contains_key(&ca1.cert.fingerprint()));
    assert!(load.pool.cas().contains_key(&ca2.cert.fingerprint()));

    let mut with_expired = expired.cert.marshal_pem();
    with_expired.extend(&bundle);
    let load = CaPool::from_pem(&with_expired, n).unwrap();
    assert_eq!(load.pool.cas().len(), 3);
    assert_eq!(load.expired.len(), 1);
    assert_eq!(load.expired[0].fingerprint, expired.cert.fingerprint());

    let load = CaPool::from_pem(&expired.cert.marshal_pem(), n).unwrap();
    assert_eq!(load.expired.len(), 1);

    assert_eq!(
        CaPool::from_pem(b"-----BEGIN CLAWBULA CERTIFICATE-----\npartialdata", n).unwrap_err(),
        CertError::InvalidPemBlock
    );
    let mut garbage = ca1.cert.marshal_pem();
    garbage.extend(b"some trailing garbage");
    assert_eq!(
        CaPool::from_pem(&garbage, n).unwrap_err(),
        CertError::InvalidPemBlock
    );

    // a host certificate in the CA bundle
    let h = new_test_cert(&ca1, "host", n, n + 300, &[], &[], &[]);
    assert_eq!(
        CaPool::from_pem(&h.cert.marshal_pem(), n)
            .unwrap_err()
            .to_string(),
        "host: certificate is not a CA"
    );
    // a key in the CA bundle
    let e = CaPool::from_pem(&marshal_signing_private_key_to_pem(&[0; 64]), n).unwrap_err();
    assert_eq!(e, CertError::InvalidPemCertificateBanner);
}
