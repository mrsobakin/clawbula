//! Tests against the certificate and key fixtures in `testdata/certs`, which
//! `testdata/certs/gen.sh` writes with `clawbula-cert`.

use std::path::PathBuf;

use super::*;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/certs")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn cert(name: &str) -> Certificate {
    let pem = fixture(&format!("{name}.crt"));
    let (c, rest) = unmarshal_certificate_from_pem(&pem).unwrap();
    assert!(is_blank(rest));
    c
}

const CERTS: &[&str] = &[
    "ca-25519",
    "host-25519",
    "revoked-25519",
    "ca-open",
    "host-open-v6",
    "host-open-pub",
    "ca-expired",
];

#[test]
fn fixtures_reencode_identically() {
    for name in CERTS {
        let c = cert(name);
        let pem = fixture(&format!("{name}.crt"));
        assert_eq!(c.marshal_pem(), pem, "{name}");
        let (again, _) = unmarshal_certificate_from_pem(&c.marshal_pem()).unwrap();
        assert_eq!(again, c, "{name}");
    }
}

#[test]
fn fixture_details() {
    let ca = cert("ca-25519");
    assert_eq!(ca.derived_v6_net(), Some("fd42:25::/96".parse().unwrap()));
    assert_eq!(cert("ca-open").derived_v6(), None);
    let h = cert("host-25519");
    assert_eq!(h.name(), "host1");
    assert_eq!(h.networks(), &["10.1.0.5/16".parse::<IpNet>().unwrap()]);
    assert_eq!(
        h.unsafe_networks(),
        &[
            "192.168.10.0/24".parse::<IpNet>().unwrap(),
            "fd99:1::/64".parse().unwrap()
        ]
    );
    assert_eq!(h.groups(), &["ops", "web"]);
    assert!(!h.is_ca());
    assert_eq!(h.public_key().len(), 32);
    assert_eq!(h.issuer(), ca.fingerprint());
    assert!(h.not_before() < h.not_after());
    assert!(h.der_len() <= MAX_CERT_DER);

    // The revocation: host1's network, no key, valid until the CA expires
    // and never before host1.
    let r = cert("revoked-25519");
    assert!(r.is_keyless() && !r.is_ca());
    assert_eq!(r.networks(), h.networks());
    assert_eq!(r.name(), h.name());
    assert!(r.unsafe_networks().is_empty() && r.groups().is_empty());
    assert_eq!(r.not_after(), ca.not_after());
    assert!(r.not_before() >= h.not_before());
    assert_eq!(r.issuer(), ca.fingerprint());
    assert!(r.check_signature(ca.public_key()));
    // The DER has no [1] element at all.
    let der = r.marshal();
    assert_eq!(der.len(), r.der_len());
    assert!(!der.windows(2).any(|w| w == [TAG_CERT_PUBLIC_KEY, 0]));
}

fn bundle() -> Vec<u8> {
    let mut b = Vec::new();
    for name in ["ca-25519", "ca-open", "ca-expired"] {
        b.extend(format!("# {name}\n").as_bytes());
        b.extend(fixture(&format!("{name}.crt")));
        b.push(b'\n');
    }
    b
}

#[test]
fn fixtures_verify_against_pool() {
    let load = CaPool::from_pem(&bundle(), now()).unwrap();
    assert_eq!(load.pool.cas().len(), 3);
    assert_eq!(load.expired.len(), 1);
    assert_eq!(load.expired[0].certificate.name(), "expired ca");
    let pool = load.pool;

    for (name, ca) in [
        ("host-25519", "ca-25519"),
        ("host-open-v6", "ca-open"),
        ("host-open-pub", "ca-open"),
    ] {
        let c = cert(name);
        let cc = pool
            .verify_certificate(now(), c.clone())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(cc.signer_fingerprint, cert(ca).fingerprint());
        pool.verify_cached_certificate(now(), &cc).unwrap();

        let hs = c.marshal_for_handshakes();
        let rc = Certificate::recombine(&hs, c.public_key()).unwrap();
        assert_eq!(rc, c);
        assert_eq!(rc.fingerprint(), c.fingerprint());

        let mut sig = c.signature().to_vec();
        let last = sig.len() - 1;
        sig[last] ^= 1;
        let bad = c.with_signature(sig).unwrap();
        assert!(pool.verify_certificate(now(), bad).is_err(), "{name}");

        let mut p2 = pool.clone();
        p2.blocklist_fingerprint(c.fingerprint());
        assert_eq!(
            p2.verify_certificate(now(), c.clone()).unwrap_err(),
            CertError::BlockListed
        );
    }
    // A revocation parses but never verifies.
    assert_eq!(
        pool.verify_certificate(now(), cert("revoked-25519"))
            .unwrap_err(),
        CertError::EmptyPublicKey
    );
}

#[test]
fn fixture_keys() {
    for name in ["host-25519", "host-open-v6"] {
        let key = fixture(&format!("{name}.key"));
        let k = unmarshal_private_key_from_pem(&key).unwrap();
        cert(name).verify_private_key(&k.key).unwrap();
        assert_eq!(marshal_private_key_to_pem(&k.key), key);
    }
    let key = fixture("ca-25519.key");
    let k = unmarshal_signing_private_key_from_pem(&key).unwrap();
    cert("ca-25519").verify_private_key(&k.key).unwrap();
    assert_eq!(marshal_signing_private_key_to_pem(&k.key), key);

    let pem = fixture("host-open-pub.pub");
    let p = unmarshal_public_key_from_pem(&pem).unwrap();
    assert_eq!(p.key, cert("host-open-pub").public_key());
    let pem = fixture("host-open-pub.key");
    let k = unmarshal_private_key_from_pem(&pem).unwrap();
    cert("host-open-pub").verify_private_key(&k.key).unwrap();
}

#[test]
fn signed_with_fixture_ca_verifies() {
    let pool = CaPool::from_pem(&bundle(), now()).unwrap().pool;
    let ca = cert("ca-25519");
    let pem = fixture("ca-25519.key");
    let key = unmarshal_signing_private_key_from_pem(&pem).unwrap();
    let (pub_key, priv_key) = x25519_keypair();
    let tbs = TbsCertificate {
        name: "signed by ca-25519".into(),
        networks: vec!["10.4.2.1/16".parse().unwrap()],
        unsafe_networks: vec![
            "192.168.42.0/24".parse().unwrap(),
            "fd99:42::/64".parse().unwrap(),
        ],
        groups: vec!["web".into(), "db".into()],
        is_ca: false,
        not_before: now() - 10,
        not_after: now() + 86400,
        public_key: pub_key,
        derived_v6: None,
    };
    let c = tbs.sign(Some(&ca), &key.key).unwrap();
    pool.verify_certificate(now(), c.clone()).unwrap();
    c.verify_private_key(&priv_key).unwrap();
}
