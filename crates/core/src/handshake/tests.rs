//! Handshake tests, including the golden vectors in `testdata/vectors/wire.txt`.
//! The vectors pin the wire format, so a change to them is a format change.
//! After an intended change, regenerate with
//!
//! ```sh
//! CLAWBULA_REGEN_VECTORS=1 cargo test -p clawbula-core wire_vectors
//! ```
//!
//! and review the diff.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::*;
use crate::cert::{Certificate, TbsCertificate};
use crate::codec::{encode_cands, encode_relay_control};
use crate::crypto::noise::StaticKeys;
use crate::crypto::{HpKey, Psk, dh, kem};
use crate::node::path::RolePreference;
use crate::wire::{self, HS_FLOOR, HS_MAX, MSG1_MAX, MSG1_MIN};

const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/vectors/wire.txt");
const VECTORS: &str = include_str!("../../testdata/vectors/wire.txt");

/// The inputs of the vectors (fixed; the outputs follow from them). The
/// certificates are outputs: full DER certificates for the static keys,
/// signed (deterministic Ed25519) by a CA from `ca_seed`.
const INPUTS: &[(&str, &str)] = &[
    (
        "i_static_priv",
        "2f03c07fb2fe8d844d44e6a70029a9168c791900c58696f5322aa18bf1f006c5",
    ),
    (
        "r_static_priv",
        "5a27403cf2b9b109cab9577bba325296004b060e68fe718a8068324651df7ac3",
    ),
    (
        "i_eph_priv",
        "96dba69904e4dcfb277a7e54d4aa15a63d6fafee092a40df085d1316b6909e19",
    ),
    (
        "r_eph_priv",
        "d9b56107c284f37508e99af36ad72337a1e9d9ee43297a86106e87615089584f",
    ),
    (
        "i_kem_seed",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
    ),
    (
        "r_encaps_seed",
        "a5a5a5a55a5a5a5a0123456789abcdef3c3c3c3cc3c3c3c3fedcba9876543210",
    ),
    (
        "ca_seed",
        "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0",
    ),
    ("ca_validity", "1750000000 1800000000"),
    ("i_cert_name", "host-a"),
    ("i_cert_network", "10.1.0.1/16"),
    ("r_cert_name", "host-b"),
    ("r_cert_network", "10.1.0.2/16"),
    (
        "psk",
        "4242424242424242424242424242424242424242424242424242424242424242",
    ),
    ("i_index", "a0b0c0d0"),
    ("r_index", "01020304"),
    ("i_time", "1760000000000000000"),
    ("i_role", "2"),
    ("i_cands", "192.0.2.7:31443 [2001:db8::7]:4242"),
    ("r_cands", "198.51.100.9:4242"),
    ("ek1_len", "400"),
    ("head_len", "1000"),
    ("tail_len", "1100"),
    ("msg2_x", "600"),
    ("msg2_pad", "7"),
    ("data_counter", "3"),
    (
        "data_plaintext",
        "4500001c000040004011000a0a0100010a01000230393039000800006869",
    ),
];

fn input(k: &str) -> &'static str {
    INPUTS.iter().find(|(n, _)| *n == k).expect(k).1
}

fn num(k: &str) -> u64 {
    input(k).parse().unwrap()
}

fn cands_in(k: &str) -> Vec<std::net::SocketAddr> {
    input(k).split(' ').map(|a| a.parse().unwrap()).collect()
}

/// A role preference by its wire value.
fn role_in(k: &str) -> RolePreference {
    match input(k) {
        "0" => RolePreference::Lead,
        "1" => RolePreference::Either,
        "2" => RolePreference::Follow,
        v => panic!("{k}={v}"),
    }
}

fn hex_in(k: &str) -> Vec<u8> {
    hex::decode(input(k)).unwrap()
}

fn arr_in<const N: usize>(k: &str) -> [u8; N] {
    hex_in(k).try_into().unwrap()
}

fn key_in(k: &str) -> dh::PrivateKey {
    zeroize::Zeroizing::new(arr_in(k))
}

/// The vectors' CA certificate and its 64 byte Ed25519 key.
fn vector_ca() -> (Certificate, Vec<u8>) {
    let sk = ed25519_dalek::SigningKey::from_bytes(&arr_in("ca_seed"));
    let key = sk.to_keypair_bytes().to_vec();
    let (nb, na) = input("ca_validity").split_once(' ').unwrap();
    let tbs = TbsCertificate {
        name: "vector ca".into(),
        networks: vec!["10.0.0.0/8".parse().unwrap()],
        is_ca: true,
        not_before: nb.parse().unwrap(),
        not_after: na.parse().unwrap(),
        public_key: sk.verifying_key().to_bytes().to_vec(),
        ..Default::default()
    };
    (tbs.sign(None, &key).unwrap(), key)
}

/// `side`'s full DER certificate for its static key.
fn vector_cert(side: &str) -> Vec<u8> {
    let (ca, key) = vector_ca();
    let tbs = TbsCertificate {
        name: input(&format!("{side}_cert_name")).into(),
        networks: vec![input(&format!("{side}_cert_network")).parse().unwrap()],
        not_before: ca.not_before(),
        not_after: ca.not_after(),
        public_key: dh::public_key(&key_in(&format!("{side}_static_priv"))).to_vec(),
        ..Default::default()
    };
    tbs.sign(Some(&ca), &key).unwrap().marshal()
}

fn cred(side: &str, psks: PskSet) -> Credential {
    Credential {
        cert: vector_cert(side),
        keys: StaticKeys::new(key_in(&format!("{side}_static_priv"))),
        psks,
    }
}

fn psk_set(keys: &[u8]) -> PskSet {
    PskSet::configured(keys.iter().map(|b| Psk::new([*b; 32])).collect()).unwrap()
}

/// Reads a whole message 1 (head and tail) as a responder.
fn read_msg1(cred: &Credential, head: &[u8], tail: &[u8]) -> Result<Msg1, HandshakeError> {
    read_head(cred, head)?.read_tail(tail)
}

/// One complete exchange; returns both sides' results and the datagrams.
struct Exchange {
    init: Initiator,
    head: Vec<u8>,
    tail: Vec<u8>,
    p1: Vec<u8>,
    p2: Vec<u8>,
    responder: Completed,
}

fn exchange(
    ic: &Credential,
    rc: &Credential,
    pad: Pad,
    cands: (&[std::net::SocketAddr], &[std::net::SocketAddr]),
) -> Exchange {
    let (init, head, tail) = Initiator::new(
        ic,
        ic.psks.primary(),
        rc.keys.public(),
        7,
        (5, RolePreference::Either),
        cands.0,
        pad,
    )
    .unwrap();
    let msg1 = read_msg1(rc, &head, &tail).unwrap();
    let (p1, p2, responder) = msg1
        .respond(rc, (77, RolePreference::Either), cands.1, Pad2::Random)
        .unwrap();
    Exchange {
        init,
        head,
        tail,
        p1,
        p2,
        responder,
    }
}

fn outputs() -> BTreeMap<String, String> {
    let psk = Psk::new(arr_in("psk"));
    let set = PskSet::configured(vec![psk.clone()]).unwrap();
    let (ic, rc) = (cred("i", set.clone()), cred("r", set));
    let n = |k: &str| num(k) as usize;
    let idx = |k: &str| u32::from_str_radix(input(k), 16).unwrap();
    let pad = Pad::Fixed {
        ek1: n("ek1_len"),
        head: n("head_len"),
        tail: n("tail_len"),
    };
    let fixed = Fixed {
        eph: Some(key_in("i_eph_priv")),
        kem_seed: Some(arr_in("i_kem_seed")),
        ..Default::default()
    };
    let (init, head, tail) = Initiator::new_with(
        &ic,
        &psk,
        rc.keys.public(),
        idx("i_index"),
        (num("i_time"), role_in("i_role")),
        &cands_in("i_cands"),
        pad,
        fixed,
    )
    .unwrap();
    assert_eq!((head.len(), tail.len()), (n("head_len"), n("tail_len")));
    let h1 = read_head(&rc, &head).unwrap();
    assert_eq!(h1.role(), role_in("i_role"));
    assert_eq!(h1.payload().ek1.len(), n("ek1_len"));
    let msg1 = h1.read_tail(&tail).unwrap();
    let fixed = Fixed {
        eph: Some(key_in("r_eph_priv")),
        encaps: Some(arr_in("r_encaps_seed")),
        ..Default::default()
    };
    let x = n("msg2_x");
    let (mut p1, mut p2, rk) = msg1
        .respond_with(
            &rc,
            (idx("r_index"), RolePreference::Lead),
            &cands_in("r_cands"),
            Pad2::Fixed {
                x,
                pad: n("msg2_pad"),
            },
            fixed,
        )
        .unwrap();
    assert_eq!(p1.len(), wire::P1_BASE + x);
    // The initiator reads unmasked and masked parts; the vectors pin the
    // masked ones (each part masks its own index).
    init.read_msg2(&p1, &p2).unwrap();
    let ik_key = wire::index_key(ic.keys.public());
    assert!(wire::mask_index(&ik_key, &mut p1));
    assert!(wire::mask_index(&ik_key, &mut p2));
    assert_eq!(init.part(&p1), Some(Part::P1));
    assert_eq!(init.part(&p2), Some(Part::P2));
    let ik = init.read_msg2(&p1, &p2).unwrap();
    assert_eq!(ik.peer.cands, cands_in("r_cands"));
    assert_eq!(rk.peer.cands, cands_in("i_cands"));
    assert_eq!(ik.peer.index, idx("r_index"));
    assert_eq!(rk.peer.index, idx("i_index"));
    assert_eq!(ik.peer.cert, rc.cert);
    assert_eq!(rk.peer.cert, ic.cert);
    assert_eq!(ik.keys.hp_i2r, rk.keys.hp_i2r);

    let mut o = BTreeMap::new();
    let h = |b: &[u8]| hex::encode(b);
    let (ek, _) = kem::generate_with(&arr_in("i_kem_seed"));
    o.insert("i_kem_ek".into(), h(&ek[..]));
    o.insert("i_cert".into(), h(&ic.cert));
    o.insert("r_cert".into(), h(&rc.cert));
    o.insert("tail_id".into(), format!("{:08x}", init.tail_id));
    o.insert("msg1_head".into(), h(&head));
    o.insert("msg1_tail".into(), h(&tail));
    o.insert("msg2_p1".into(), h(&p1));
    o.insert("msg2_p2".into(), h(&p2));
    o.insert("hp_i2r".into(), h(&ik.keys.hp_i2r));
    o.insert("hp_r2i".into(), h(&ik.keys.hp_r2i));
    // The AEAD keys are opaque; pin them through a tag each.
    let tag = |k: &AeadKey| h(&k.seal(0, b"clawbula", &mut []).unwrap());
    o.insert("i2r_tag".into(), tag(&ik.keys.i2r));
    o.insert("r2i_tag".into(), tag(&ik.keys.r2i));

    // A data packet from the initiator: the IP packet is the plaintext. It
    // acknowledges nothing (0): none of the responder's came yet.
    let pt = hex_in("data_plaintext");
    let counter = num("data_counter");
    let hp = HpKey::new(&ik.keys.hp_i2r);
    let mut data = vec![0u8; wire::HEADER_LEN + pt.len() + 16];
    assert!(wire::write_header(
        &mut data,
        idx("r_index"),
        counter,
        0,
        wire::Clock::default(),
    ));
    data[wire::HEADER_LEN..wire::HEADER_LEN + pt.len()].copy_from_slice(&pt);
    let len = ik
        .keys
        .i2r
        .encrypt_packet(counter, &mut data, pt.len())
        .unwrap();
    assert!(wire::protect(&hp, &mut data[..len]));
    let key =
        |side: &str| wire::index_key(&dh::public_key(&key_in(&format!("{side}_static_priv"))));
    assert!(wire::mask_index(&key("r"), &mut data));
    o.insert("data_packet".into(), h(&data));

    // A relay forward of that packet on the responder's hop to the
    // initiator (counter 4), stamped as from 10.1.0.2, acknowledging the
    // initiator's packet (one past its counter).
    let mut relay = vec![0u8; wire::HEADER_LEN + wire::RELAY_PREFIX + data.len() + 16];
    assert!(wire::put_relay_prefix(
        &mut relay[wire::HEADER_LEN..],
        "10.1.0.2".parse().unwrap()
    ));
    relay
        [wire::HEADER_LEN + wire::RELAY_PREFIX..wire::HEADER_LEN + wire::RELAY_PREFIX + data.len()]
        .copy_from_slice(&data);
    assert!(wire::write_header(
        &mut relay,
        idx("i_index"),
        4,
        counter + 1,
        wire::Clock::default(),
    ));
    let len = rk
        .keys
        .r2i
        .encrypt_packet(4, &mut relay, wire::RELAY_PREFIX + data.len())
        .unwrap();
    assert!(wire::protect(
        &HpKey::new(&rk.keys.hp_r2i),
        &mut relay[..len]
    ));
    assert!(wire::mask_index(&key("i"), &mut relay));
    o.insert("relay_forward".into(), h(&relay));

    let mut cands = Vec::new();
    encode_cands(&mut cands, &cands_in("i_cands"));
    o.insert("cands_body".into(), h(&cands));
    let ctl = encode_relay_control("10.1.0.2".parse().unwrap());
    o.insert("relay_control_body".into(), h(&ctl));
    o
}

fn render(o: &BTreeMap<String, String>) -> String {
    let mut s = String::from(
        "# clawbula wire format golden vectors, generated by\n# CLAWBULA_REGEN_VECTORS=1 cargo test -p clawbula-core wire_vectors\n# Inputs are in crates/core/src/handshake/tests.rs.\n",
    );
    for (k, v) in INPUTS {
        writeln!(s, "{k}={v}").unwrap();
    }
    for (k, v) in o {
        writeln!(s, "{k}={v}").unwrap();
    }
    s
}

#[test]
fn wire_vectors() {
    let want = render(&outputs());
    if std::env::var_os("CLAWBULA_REGEN_VECTORS").is_some() {
        std::fs::write(VECTORS_PATH, &want).unwrap();
        return;
    }
    assert_eq!(
        VECTORS, want,
        "wire vectors changed; regenerate with CLAWBULA_REGEN_VECTORS=1 if intended"
    );
    // Deterministic: a second run gives the same bytes.
    assert_eq!(render(&outputs()), want);
}

#[test]
fn vector_layout() {
    let o = outputs();
    let bytes = |k: &str| hex::decode(&o[k]).unwrap();
    let (head, tail, p1, p2) = (
        bytes("msg1_head"),
        bytes("msg1_tail"),
        bytes("msg2_p1"),
        bytes("msg2_p2"),
    );
    assert_eq!(head.len(), num("head_len") as usize);
    assert_eq!(tail.len(), num("tail_len") as usize);
    assert!(p1.len() <= head.len() && p2.len() <= tail.len());
    // The tail starts with the tail id, in the clear.
    assert_eq!(hex::encode(&tail[..4]), o["tail_id"]);
    // The indexes are masked with their receiver's key.
    let index = |side: &str, m: &[u8]| {
        let key = wire::index_key(&dh::public_key(&key_in(&format!("{side}_static_priv"))));
        assert_ne!(m[..4], hex_in(&format!("{side}_index"))[..]);
        wire::unmasked_index(&key, m)
            .map(u32::to_be_bytes)
            .map(Vec::from)
    };
    assert_eq!(index("i", &p1), Some(hex_in("i_index")));
    assert_eq!(index("i", &p2), Some(hex_in("i_index")));
    // The ephemeral keys are masked: neither appears in the clear.
    let eph_pub = |side: &str| dh::public_key(&key_in(&format!("{side}_eph_priv")));
    assert!(!head.windows(32).any(|w| w == eph_pub("i")));
    assert!(!p1.windows(32).any(|w| w == eph_pub("r")));
    let data = bytes("data_packet");
    assert_eq!(index("r", &data), Some(hex_in("r_index")));
    assert_eq!(data.len(), 16 + hex_in("data_plaintext").len() + 16);
    // The counter and the clock are masked.
    assert_ne!(&data[4..12], &3u64.to_be_bytes());
    assert_ne!(&data[12..16], &[0; 4]);
    // The certificates and the ML-KEM key are not in the clear.
    let clear = |secret: &[u8], m: &[u8]| m.windows(16).any(|w| secret.windows(16).any(|c| c == w));
    for m in [&head, &tail, &p1, &p2] {
        assert!(!clear(&bytes("i_cert"), m));
        assert!(!clear(&bytes("r_cert"), m));
        assert!(!clear(&bytes("i_kem_ek"), m));
    }
}

#[test]
fn roundtrip_random_lengths() {
    let set = psk_set(&[1]);
    let (ic, rc) = (cred("i", set.clone()), cred("r", set.clone()));
    let (mut heads, mut tails) = (Vec::new(), Vec::new());
    for i in 0..200u32 {
        let (init, head, tail) = Initiator::new(
            &ic,
            set.primary(),
            rc.keys.public(),
            i + 1,
            (5, RolePreference::Either),
            &[],
            Pad::Random,
        )
        .unwrap();
        for m in [&head, &tail] {
            assert!((HS_FLOOR..=HS_MAX).contains(&m.len()), "{}", m.len());
        }
        assert!(head.len() + tail.len() >= MSG1_PAIR_MIN);
        assert_eq!(wire::index(&tail), Some(init.tail_id));
        assert_ne!(init.tail_id, 0);
        heads.push(head.len());
        tails.push(tail.len());
        let h = read_head(&rc, &head).unwrap();
        assert_eq!(h.payload().index, i + 1);
        assert_eq!(h.peer_static(), ic.keys.public());
        assert_eq!(h.tail_id(), init.tail_id);
        assert_eq!(head_ephemeral(&rc, &head).as_ref(), Some(h.ephemeral()));
        assert_eq!(head_ephemeral(&rc, &tail), None);
        let msg1 = h.read_tail(&tail).unwrap();
        let (p1, p2, rk) = msg1
            .respond(&rc, (77, RolePreference::Either), &[], Pad2::Random)
            .unwrap();
        assert!(p1.len() <= head.len(), "p1 never exceeds the head");
        assert!(p2.len() <= tail.len(), "p2 never exceeds the tail");
        assert_eq!(init.part(&p1), Some(Part::P1));
        assert_eq!(init.part(&p2), Some(Part::P2));
        assert_eq!(head_ephemeral(&rc, &p2), None);
        let ik = init.read_msg2(&p1, &p2).unwrap();
        assert_eq!(ik.peer.index, 77);
        assert_eq!(ik.peer.cert, rc.cert);
        assert_eq!(rk.peer.cert, ic.cert);
        let t = ik.keys.i2r.seal(9, b"", &mut []).unwrap();
        let mut t2 = t;
        rk.keys.i2r.open(9, b"", &mut t2).unwrap();
    }
    // The lengths spread over the range.
    for lens in [&mut heads, &mut tails] {
        let lo = lens
            .iter()
            .filter(|&&l| l < (HS_FLOOR + HS_MAX) / 2)
            .count();
        assert!((20..180).contains(&lo), "{lo} of 200 below the middle");
        lens.sort();
        lens.dedup();
        assert!(lens.len() > 60, "lengths vary");
    }
}

/// Dummy certificate bytes: the handshake layer carries them opaquely.
fn sized_cred(side: &str, set: &PskSet, len: usize) -> Credential {
    let mut c = cred(side, set.clone());
    c.cert = vec![0x30; len];
    c
}

#[test]
fn largest_certificates_always_fit() {
    let set = psk_set(&[1]);
    let max = crate::cert::MAX_CERT_DER;
    let ic = sized_cred("i", &set, max);
    let rc = sized_cred("r", &set, max);
    let cands: Vec<std::net::SocketAddr> = (0..crate::node::path::MAX_CANDIDATES)
        .map(|i| format!("[2001:db8::{i}]:{}", 1000 + i).parse().unwrap())
        .collect();
    // Every extreme of the initiator's lengths, and random ones.
    let mut pads = vec![Pad::Random; 50];
    for (head, tail) in [(HS_FLOOR, HS_MAX), (HS_MAX, HS_FLOOR), (HS_MAX, HS_MAX)] {
        for ek1 in [wire::EK1_MIN, 10_000] {
            pads.push(Pad::Fixed { ek1, head, tail });
        }
    }
    for pad in pads {
        let x = exchange(&ic, &rc, pad, (&cands, &cands));
        assert!(x.head.len() + x.tail.len() >= MSG1_PAIR_MIN);
        let ik = x.init.read_msg2(&x.p1, &x.p2).unwrap();
        // The largest certificate with every candidate fits both ways.
        assert_eq!(ik.peer.cands, cands);
        assert_eq!(x.responder.peer.cands, cands);
    }
    // Too large for any message 1.
    let big = sized_cred("i", &set, wire::MAX_HANDSHAKE_CERT + 1);
    assert!(matches!(
        Initiator::new(
            &big,
            set.primary(),
            rc.keys.public(),
            1,
            (5, RolePreference::Either),
            &[],
            Pad::Random
        ),
        Err(HandshakeError::CertTooLarge(_))
    ));
}

#[test]
fn every_split_opens() {
    let set = psk_set(&[1]);
    // A short certificate, so the split may go down to `X_MIN`.
    let (ic, rc) = (cred("i", set.clone()), sized_cred("r", &set, 8));
    let pad = Pad::Fixed {
        ek1: 300,
        head: HS_FLOOR,
        tail: HS_MAX,
    };
    let (init, head, tail) = Initiator::new(
        &ic,
        set.primary(),
        rc.keys.public(),
        3,
        (5, RolePreference::Either),
        &[],
        pad,
    )
    .unwrap();
    let h = read_head(&rc, &head).unwrap();
    let mut xs = std::collections::BTreeSet::new();
    for x in [0, wire::X_MIN, 500, wire::X_MAX, usize::MAX] {
        let (p1, p2, _) = h
            .read_tail(&tail)
            .unwrap()
            .respond(
                &rc,
                (2, RolePreference::Either),
                &[],
                Pad2::Fixed { x, pad: 0 },
            )
            .unwrap();
        assert!(p1.len() <= head.len() && p2.len() <= tail.len());
        xs.insert(p1.len() - wire::P1_BASE);
        init.read_msg2(&p1, &p2).unwrap();
    }
    assert!(
        xs.contains(&wire::X_MIN) && xs.contains(&(HS_FLOOR - wire::P1_BASE)),
        "{xs:?}"
    );
}

#[test]
fn candidates() {
    let set = psk_set(&[1]);
    let (ic, mut rc) = (cred("i", set.clone()), cred("r", set.clone()));
    rc.cert = vec![0x30; crate::cert::MAX_CERT_DER];
    let mine: Vec<std::net::SocketAddr> = vec![
        "192.168.1.5:4242".parse().unwrap(),
        "[2001:db8::5]:4242".parse().unwrap(),
        "203.0.113.7:61000".parse().unwrap(),
    ];
    let theirs: Vec<std::net::SocketAddr> = (0..12)
        .map(|i| format!("[2001:db8::{i}]:{}", 1000 + i).parse().unwrap())
        .collect();
    for _ in 0..20 {
        let x = exchange(&ic, &rc, Pad::Random, (&mine, &theirs));
        assert_eq!(x.responder.peer.cands, mine);
        let got = x.init.read_msg2(&x.p1, &x.p2).unwrap().peer.cands;
        assert_eq!(got, theirs[..crate::node::path::MAX_CANDIDATES]);
    }
}

#[test]
fn psk_trial_and_mismatch() {
    let a = psk_set(&[1, 2]);
    let (ic, rc) = (cred("i", psk_set(&[2])), cred("r", a.clone()));
    let (_, head, tail) = Initiator::new(
        &ic,
        ic.psks.primary(),
        rc.keys.public(),
        1,
        (5, RolePreference::Either),
        &[],
        Pad::Random,
    )
    .unwrap();
    // Found with the second accepted key.
    let m = read_head(&rc, &head).unwrap();
    assert_eq!(m.psk_id(), Psk::new([2; 32]).id());
    assert!(head_ephemeral(&rc, &head).is_some());
    m.read_tail(&tail).unwrap();
    // No shared key: dropped, nothing learned.
    let other = cred("r", psk_set(&[3]));
    assert!(matches!(
        read_head(&other, &head),
        Err(HandshakeError::NoMatchingPsk)
    ));
    assert_eq!(head_ephemeral(&other, &head), None);
    // Wrong lengths never get to a trial.
    assert!(matches!(
        read_head(&rc, &head[..MSG1_MIN - 1]),
        Err(HandshakeError::BadLength(_))
    ));
    let mut long = head.clone();
    long.resize(MSG1_MAX + 1, 0);
    assert!(matches!(
        read_head(&rc, &long),
        Err(HandshakeError::BadLength(_))
    ));
    let mut junk = vec![0u8; 1000];
    crate::random::bytes(&mut junk);
    assert!(matches!(
        read_head(&rc, &junk),
        Err(HandshakeError::NoMatchingPsk)
    ));
    // A tail is not a head.
    assert!(matches!(
        read_head(&rc, &tail),
        Err(HandshakeError::NoMatchingPsk)
    ));
}

#[test]
fn tails_are_bound_to_their_head() {
    let set = psk_set(&[1]);
    let (ic, rc) = (cred("i", set.clone()), cred("r", set.clone()));
    let new = |i| {
        Initiator::new(
            &ic,
            set.primary(),
            rc.keys.public(),
            i,
            (5, RolePreference::Either),
            &[],
            Pad::Random,
        )
        .unwrap()
    };
    let (_, head, tail) = new(1);
    let (_, _, other_tail) = new(2);
    let h = read_head(&rc, &head).unwrap();
    assert!(h.read_tail(&other_tail).is_err(), "another round's tail");
    let mut swapped = other_tail.clone();
    swapped[..4].copy_from_slice(&tail[..4]);
    assert!(
        h.read_tail(&swapped).is_err(),
        "another round's tail under our id"
    );
    for pos in [0, 4, 20, tail.len() - 1] {
        let mut bad = tail.clone();
        bad[pos] ^= 0x01;
        assert!(h.read_tail(&bad).is_err(), "byte {pos}");
    }
    assert!(h.read_tail(&tail[..tail.len() - 1]).is_err(), "truncated");
    let mut longer = tail.clone();
    longer.push(0);
    assert!(h.read_tail(&longer).is_err(), "extended");
    // Failed reads change nothing.
    h.read_tail(&tail).unwrap();
    h.read_tail(&tail).unwrap();
}

#[test]
fn bad_msg2_changes_nothing() {
    let set = psk_set(&[1]);
    let (ic, rc) = (cred("i", set.clone()), cred("r", set.clone()));
    let x = exchange(&ic, &rc, Pad::Random, (&[], &[]));
    let (init, p1, p2) = (&x.init, &x.p1, &x.p2);
    for (part, m) in [(Part::P1, p1), (Part::P2, p2)] {
        for pos in [4, 4 + 31, 40, m.len() - 17, m.len() - 1] {
            let mut bad = m.clone();
            bad[pos] ^= 0x80;
            assert_eq!(init.part(&bad), None, "{part:?} byte {pos}");
            let r = match part {
                Part::P1 => init.read_msg2(&bad, p2),
                Part::P2 => init.read_msg2(p1, &bad),
            };
            assert!(r.is_err(), "{part:?} byte {pos}");
        }
        assert_eq!(init.part(&m[..m.len() - 1]), None);
    }
    // A part longer than the datagram it answers is refused even with a
    // valid MAC: the responder never amplifies.
    let mut wrong_index = p1.clone();
    wrong_index[0] ^= 1;
    assert_eq!(init.part(&wrong_index), None);
    assert!(init.read_msg2(p2, p1).is_err(), "swapped parts");
    let done = init.read_msg2(p1, p2).unwrap();
    assert_eq!(done.peer.index, 77);
}

#[test]
fn mixed_replies_do_not_open() {
    let set = psk_set(&[1]);
    let (ic, rc) = (cred("i", set.clone()), cred("r", set.clone()));
    let (init, head, tail) = Initiator::new(
        &ic,
        set.primary(),
        rc.keys.public(),
        5,
        (5, RolePreference::Either),
        &[],
        Pad::Random,
    )
    .unwrap();
    // Two answers to the same message 1 (a responder restart between them).
    let answer = || {
        read_msg1(&rc, &head, &tail)
            .unwrap()
            .respond(&rc, (9, RolePreference::Either), &[], Pad2::Random)
            .unwrap()
    };
    let (a1, a2, _) = answer();
    let (b1, b2, _) = answer();
    // Each part authenticates on its own (the MAC keys come from the head).
    for p in [&a1, &b1] {
        assert_eq!(init.part(p), Some(Part::P1));
    }
    for p in [&a2, &b2] {
        assert_eq!(init.part(p), Some(Part::P2));
    }
    assert!(init.read_msg2(&a1, &b2).is_err());
    assert!(init.read_msg2(&b1, &a2).is_err());
    // A failed pair changes nothing.
    init.read_msg2(&b1, &b2).unwrap();
    init.read_msg2(&a1, &a2).unwrap();
}

#[test]
fn every_message1_differs() {
    let set = psk_set(&[1]);
    let ic = cred("i", set.clone());
    let rs = *cred("r", set.clone()).keys.public();
    let mut ids = std::collections::HashSet::new();
    let msgs: Vec<(Vec<u8>, Vec<u8>)> = (0..50)
        .map(|i| {
            let (init, head, tail) = Initiator::new(
                &ic,
                set.primary(),
                &rs,
                9,
                (5 + i, RolePreference::Either),
                &[],
                Pad::Fixed {
                    ek1: 500,
                    head: 1000,
                    tail: 1000,
                },
            )
            .unwrap();
            assert!(ids.insert(init.tail_id));
            (head, tail)
        })
        .collect();
    for (i, a) in msgs.iter().enumerate() {
        for b in &msgs[..i] {
            assert_ne!(&a.0[..16], &b.0[..16]);
            assert_ne!(&a.1[4..20], &b.1[4..20]);
        }
    }
}
