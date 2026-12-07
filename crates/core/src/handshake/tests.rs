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
use crate::codec::{encode_cands, encode_relay_control};
use crate::crypto::noise::{HandshakeState, StaticKeys};
use crate::crypto::{HpKey, Psk, dh};
use crate::node::path::RolePreference;
use crate::obfs::MSG1_TARGET_MAX;
use crate::wire::{self, MSG1_MAX, MSG1_MIN, MSG2_BASE};

const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/vectors/wire.txt");
const VECTORS: &str = include_str!("../../testdata/vectors/wire.txt");

/// The inputs of the vectors (fixed; the outputs follow from them).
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
        "i_hs_cert",
        "308184a0408006686f73742d61a10704050a0100011085046ab4485c860500904151dc872052086f9256ce7753c5a5540c4a4bf21fe7df576c765213484cdff6d392308f48824038875c896d51ed4ba2976b887d75fffa24d36142f97bd2c35deb759251a2e946c45b8941d10a543cf39905947cf2f761dd688eeddfcbdad4abf5a1a0b296f200",
    ),
    (
        "r_hs_cert",
        "308184a0408006686f73742d62a10704050a0100021085046ab4485c860500904151dc872052086f9256ce7753c5a5540c4a4bf21fe7df576c765213484cdff6d392308f488240b492ec25309c398a385965dd740aead26d346cf528d8550fe3c87c1dd347da895610408826415b553f3f63f5b4954107f6bca6205f3e3d2ae7547c312d1f6b0d",
    ),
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
    ("msg1_len", "600"),
    ("msg2_len", "500"),
    ("data_counter", "3"),
    (
        "data_plaintext",
        "4500001c000040004011000a0a0100010a01000230393039000800006869",
    ),
];

fn input(k: &str) -> &'static str {
    INPUTS.iter().find(|(n, _)| *n == k).expect(k).1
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

fn key_in(k: &str) -> dh::PrivateKey {
    zeroize::Zeroizing::new(hex_in(k).try_into().unwrap())
}

fn cred(side: &str, psks: PskSet) -> Credential {
    Credential {
        handshake_cert_bytes: hex_in(&format!("{side}_hs_cert")),
        keys: StaticKeys::new(key_in(&format!("{side}_static_priv"))),
        psks,
    }
}

fn psk_set(keys: &[u8]) -> PskSet {
    PskSet::configured(keys.iter().map(|b| Psk::new([*b; 32])).collect()).unwrap()
}

fn tweak(eph: dh::PrivateKey) -> impl FnOnce(&mut HandshakeState) {
    move |hs| hs.inject_ephemeral(eph)
}

fn outputs() -> BTreeMap<String, String> {
    let psk = Psk::new(hex_in("psk").try_into().unwrap());
    let set = PskSet::configured(vec![psk.clone()]).unwrap();
    let (ic, rc) = (cred("i", set.clone()), cred("r", set));
    let n = |k: &str| input(k).parse::<u64>().unwrap();
    let idx = |k: &str| u32::from_str_radix(input(k), 16).unwrap();
    let (init, m1) = Initiator::new_with(
        &ic,
        &psk,
        rc.keys.public(),
        idx("i_index"),
        (n("i_time"), role_in("i_role")),
        &cands_in("i_cands"),
        Pad::Total(n("msg1_len") as usize),
        tweak(key_in("i_eph_priv")),
    )
    .unwrap();
    let msg1 = read_msg1(&rc, &m1).unwrap();
    assert_eq!(msg1.role(), role_in("i_role"));
    let (mut m2, rk) = msg1
        .respond_with(
            &rc,
            (idx("r_index"), RolePreference::Lead),
            &cands_in("r_cands"),
            Pad::Total(n("msg2_len") as usize),
            tweak(key_in("r_eph_priv")),
        )
        .unwrap();
    // The vectors pin the masked index; the initiator reads both.
    init.read_msg2(&m2).unwrap();
    assert!(wire::mask_index(
        &wire::index_key(ic.keys.public()),
        &mut m2
    ));
    let ik = init.read_msg2(&m2).unwrap();
    assert_eq!(ik.peer.cands, cands_in("r_cands"));
    assert_eq!(rk.peer.cands, cands_in("i_cands"));
    assert_eq!(ik.peer.index, idx("r_index"));
    assert_eq!(rk.peer.index, idx("i_index"));
    assert_eq!(ik.keys.hp_i2r, rk.keys.hp_i2r);

    let mut o = BTreeMap::new();
    let h = |b: &[u8]| hex::encode(b);
    o.insert("msg1".into(), h(&m1));
    o.insert("msg2".into(), h(&m2));
    o.insert("hp_i2r".into(), h(&ik.keys.hp_i2r));
    o.insert("hp_r2i".into(), h(&ik.keys.hp_r2i));
    // The AEAD keys are opaque; pin them through a tag each.
    let tag = |k: &AeadKey| h(&k.seal(0, b"clawbula", &mut []).unwrap());
    o.insert("i2r_tag".into(), tag(&ik.keys.i2r));
    o.insert("r2i_tag".into(), tag(&ik.keys.r2i));

    // A data packet from the initiator: the IP packet is the plaintext. It
    // acknowledges nothing (0): none of the responder's came yet.
    let pt = hex_in("data_plaintext");
    let counter = n("data_counter");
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
    let m1 = hex::decode(&o["msg1"]).unwrap();
    let m2 = hex::decode(&o["msg2"]).unwrap();
    assert_eq!(m1.len(), 600);
    assert_eq!(m2.len(), 500);
    // The indexes are masked with their receiver's key.
    let index = |side: &str, m: &[u8]| {
        let key = wire::index_key(&dh::public_key(&key_in(&format!("{side}_static_priv"))));
        assert_ne!(m[..4], hex_in(&format!("{side}_index"))[..]);
        wire::unmasked_index(&key, m)
            .map(u32::to_be_bytes)
            .map(Vec::from)
    };
    assert_eq!(
        index("i", &m2),
        Some(hex_in("i_index")),
        "message 2 starts with the initiator index"
    );
    // The ephemeral keys are masked: unmasking gives the public keys.
    let mask = Psk::new(hex_in("psk").try_into().unwrap())
        .keys()
        .mask()
        .clone();
    let eph_pub = |side: &str| dh::public_key(&key_in(&format!("{side}_eph_priv")));
    let (mut u1, mut u2) = (m1.clone(), m2[4..].to_vec());
    assert_ne!(&u1[..32], eph_pub("i"));
    assert_ne!(&u2[..32], eph_pub("r"));
    mask.apply(false, &mut u1);
    mask.apply(true, &mut u2);
    assert_eq!(&u1[..32], eph_pub("i"));
    assert_eq!(&u2[..32], eph_pub("r"));
    let data = hex::decode(&o["data_packet"]).unwrap();
    assert_eq!(index("r", &data), Some(hex_in("r_index")));
    assert_eq!(data.len(), 16 + hex_in("data_plaintext").len() + 16);
    // The counter and the clock are masked.
    assert_ne!(&data[4..12], &3u64.to_be_bytes());
    assert_ne!(&data[12..16], &[0; 4]);
    // The certificates are not in the clear.
    let cert = hex_in("i_hs_cert");
    assert!(!m1.windows(16).any(|w| cert.windows(16).any(|c| c == w)));
}

#[test]
fn roundtrip_random_lengths() {
    let set = psk_set(&[1]);
    let (ic, rc) = (cred("i", set.clone()), cred("r", set.clone()));
    let min1 = wire::MSG1_BASE + ic.handshake_cert_bytes.len();
    assert!(min1 < MSG1_MIN);
    let mut lens1 = Vec::new();
    for i in 0..200u32 {
        let (init, m1) = Initiator::new(
            &ic,
            set.primary(),
            rc.keys.public(),
            i + 1,
            (5, RolePreference::Either),
            &[],
            Pad::Random,
        )
        .unwrap();
        assert!(
            (MSG1_MIN..=MSG1_TARGET_MAX).contains(&m1.len()),
            "{}",
            m1.len()
        );
        lens1.push(m1.len());
        let msg1 = read_msg1(&rc, &m1).unwrap();
        assert_eq!(msg1.payload().index, i + 1);
        assert_eq!(msg1.peer_static(), ic.keys.public());
        let (m2, rk) = msg1
            .respond(&rc, (77, RolePreference::Either), &[], Pad::Random)
            .unwrap();
        assert!(m2.len() <= m1.len(), "message 2 never exceeds message 1");
        assert!(m2.len() >= MSG2_BASE + rc.handshake_cert_bytes.len());
        let ik = init.read_msg2(&m2).unwrap();
        assert_eq!(ik.peer.index, 77);
        assert_eq!(ik.peer.cert, rc.handshake_cert_bytes);
        assert_eq!(rk.peer.cert, ic.handshake_cert_bytes);
        let t = ik.keys.i2r.seal(9, b"", &mut []).unwrap();
        let mut t2 = t;
        rk.keys.i2r.open(9, b"", &mut t2).unwrap();
    }
    // The lengths spread over the range.
    let lo = lens1.iter().filter(|&&l| l < 750).count();
    assert!((40..160).contains(&lo), "{lo} of 200 below the middle");
    lens1.sort();
    lens1.dedup();
    assert!(lens1.len() > 100, "lengths vary");
}

#[test]
fn large_certificates() {
    let set = psk_set(&[1]);
    let mut ic = cred("i", set.clone());
    let rc = cred("r", set.clone());
    // Message 1 grows to fit a certificate beyond the random range.
    ic.handshake_cert_bytes = vec![0x30; MSG1_TARGET_MAX - wire::MSG1_BASE + 20];
    let rs = *rc.keys.public();
    let (_, m1) = Initiator::new(
        &ic,
        set.primary(),
        &rs,
        1,
        (5, RolePreference::Either),
        &[],
        Pad::Random,
    )
    .unwrap();
    assert_eq!(m1.len(), MSG1_TARGET_MAX + 20);
    assert!(m1.len() <= MSG1_MAX);
    // Too large for any message 1.
    ic.handshake_cert_bytes = vec![0x30; wire::MAX_HANDSHAKE_CERT + 1];
    assert!(matches!(
        Initiator::new(
            &ic,
            set.primary(),
            &rs,
            1,
            (5, RolePreference::Either),
            &[],
            Pad::Random
        ),
        Err(HandshakeError::CertTooLarge(_))
    ));
    // A responder whose certificate does not fit the message 1 it got does
    // not answer (no amplification).
    let ic = cred("i", set.clone());
    let mut big = rc.clone();
    big.handshake_cert_bytes = vec![0x30; 400];
    let (_, m1) = Initiator::new(
        &ic,
        set.primary(),
        &rs,
        1,
        (5, RolePreference::Either),
        &[],
        Pad::Total(MSG1_MIN),
    )
    .unwrap();
    let msg1 = read_msg1(&big, &m1).unwrap();
    assert!(matches!(
        msg1.respond(&big, (2, RolePreference::Either), &[], Pad::Random),
        Err(HandshakeError::ReplyTooLarge { .. })
    ));
}

#[test]
fn candidates() {
    let set = psk_set(&[1]);
    let (ic, mut rc) = (cred("i", set.clone()), cred("r", set.clone()));
    // A long certificate leaves room for few candidates in a short message 2.
    rc.handshake_cert_bytes = vec![0x30; 250];
    let rs = *rc.keys.public();
    let mine: Vec<std::net::SocketAddr> = vec![
        "192.168.1.5:4242".parse().unwrap(),
        "[2001:db8::5]:4242".parse().unwrap(),
        "203.0.113.7:61000".parse().unwrap(),
    ];
    let theirs: Vec<std::net::SocketAddr> = (0..12)
        .map(|i| format!("[2001:db8::{i}]:{}", 1000 + i).parse().unwrap())
        .collect();
    for len in [MSG1_MIN, MSG1_TARGET_MAX] {
        let (init, m1) = Initiator::new(
            &ic,
            set.primary(),
            &rs,
            1,
            (5, RolePreference::Either),
            &mine,
            Pad::Total(len),
        )
        .unwrap();
        let msg1 = read_msg1(&rc, &m1).unwrap();
        assert_eq!(msg1.payload().cands, mine);
        let (m2, _) = msg1
            .respond(&rc, (2, RolePreference::Either), &theirs, Pad::Random)
            .unwrap();
        assert!(m2.len() <= m1.len());
        let got = init.read_msg2(&m2).unwrap().peer.cands;
        assert!(!got.is_empty() && got.len() <= crate::node::path::MAX_CANDIDATES);
        assert_eq!(got, theirs[..got.len()]);
        if len == MSG1_MIN {
            assert!(
                got.len() < crate::node::path::MAX_CANDIDATES,
                "{}",
                got.len()
            );
        }
    }
}

#[test]
fn psk_trial_and_mismatch() {
    let a = psk_set(&[1, 2]);
    let (ic, rc) = (cred("i", psk_set(&[2])), cred("r", a.clone()));
    let (_, m1) = Initiator::new(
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
    let m = read_msg1(&rc, &m1).unwrap();
    assert_eq!(m.psk_id(), Psk::new([2; 32]).id());
    // No shared key: dropped, nothing learned.
    let other = cred("r", psk_set(&[3]));
    assert!(matches!(
        read_msg1(&other, &m1),
        Err(HandshakeError::NoMatchingPsk)
    ));
    // Wrong lengths never get to a trial.
    assert!(matches!(
        read_msg1(&rc, &m1[..MSG1_MIN - 1]),
        Err(HandshakeError::BadLength(_))
    ));
    let mut long = m1.clone();
    long.resize(MSG1_MAX + 1, 0);
    assert!(matches!(
        read_msg1(&rc, &long),
        Err(HandshakeError::BadLength(_))
    ));
    let mut junk = vec![0u8; 700];
    crate::random::bytes(&mut junk);
    assert!(matches!(
        read_msg1(&rc, &junk),
        Err(HandshakeError::NoMatchingPsk)
    ));
}

#[test]
fn bad_msg2_changes_nothing() {
    let set = psk_set(&[1]);
    let (ic, rc) = (cred("i", set.clone()), cred("r", set.clone()));
    let (init, m1) = Initiator::new(
        &ic,
        set.primary(),
        rc.keys.public(),
        0x11,
        (5, RolePreference::Either),
        &[],
        Pad::Random,
    )
    .unwrap();
    let (m2, _) = read_msg1(&rc, &m1)
        .unwrap()
        .respond(&rc, (2, RolePreference::Either), &[], Pad::Random)
        .unwrap();
    for pos in [0, 4, 4 + 31, 40, 4 + 32 + 10, m2.len() - 1] {
        let mut bad = m2.clone();
        bad[pos] ^= 0x80;
        assert!(init.read_msg2(&bad).is_err(), "byte {pos}");
    }
    assert!(matches!(
        init.read_msg2(&m2[..MSG2_BASE]),
        Err(HandshakeError::BadLength(_))
    ));
    let mut longer = m2.clone();
    longer.resize(init.msg1_len + 1, 0);
    assert!(matches!(
        init.read_msg2(&longer),
        Err(HandshakeError::BadLength(_))
    ));
    let done = init.read_msg2(&m2).unwrap();
    assert_eq!(done.peer.index, 2);
}

#[test]
fn every_message1_differs() {
    let set = psk_set(&[1]);
    let ic = cred("i", set.clone());
    let rs = *cred("r", set.clone()).keys.public();
    let msgs: Vec<Vec<u8>> = (0..50)
        .map(|i| {
            Initiator::new(
                &ic,
                set.primary(),
                &rs,
                9,
                (5 + i, RolePreference::Either),
                &[],
                Pad::Total(500),
            )
            .unwrap()
            .1
        })
        .collect();
    for (i, a) in msgs.iter().enumerate() {
        for b in &msgs[..i] {
            assert_ne!(&a[..16], &b[..16]);
        }
    }
}
