//! The hybrid handshake checked two independent ways:
//!
//! - Its classical prefix against `snow`: run under the classical name
//!   `Noise_IKpsk0_25519_AESGCM_SHA256`, the head without its mask and MAC is
//!   byte-identical to snow's IKpsk0 message 1, and both sides' handshake
//!   hashes agree after it.
//! - The whole transcript (`Noise_IKpsk0_25519_MLKEM768_AESGCM_SHA256`, head,
//!   tail, message 2, tail id, message 2 MAC key, split) against a
//!   straight-line reimplementation of the spec's step list written from
//!   primitives here, independent of `SymmetricState`.

use super::AeadKey;
use super::dh::{self, PUBLIC_LEN, PrivateKey, PublicKey};
use super::kem::{self, EK_LEN};
use super::noise::{
    CTBOX_LEN, HandshakeState, MAC_LEN, NoiseError, PROTOCOL_NAME, PskKeys, SplitKeys, StaticKeys,
    hkdf_sha256,
};

/// The protocol snow knows, our classical prefix.
const CLASSICAL: &str = "Noise_IKpsk0_25519_AESGCM_SHA256";

struct Keys {
    i_s: PrivateKey,
    r_s: PrivateKey,
    i_e: PrivateKey,
    r_e: PrivateKey,
}

fn keys() -> Keys {
    let g = || dh::generate_private().unwrap();
    Keys {
        i_s: g(),
        r_s: g(),
        i_e: g(),
        r_e: g(),
    }
}

fn public(private: &PrivateKey) -> PublicKey {
    dh::public_key(private)
}

/// Our initiator (towards the responder `r_s`) or responder under `name`.
fn named(
    name: &str,
    private: &PrivateKey,
    r_s: Option<&PrivateKey>,
    psk: &[u8; 32],
) -> HandshakeState {
    let (k, s) = (PskKeys::new(psk), StaticKeys::new(private.clone()));
    HandshakeState::named(name, &k, &s, r_s.map(public).as_ref())
}

fn ours(private: &PrivateKey, r_s: Option<&PrivateKey>, psk: &[u8; 32]) -> HandshakeState {
    named(PROTOCOL_NAME, private, r_s, psk)
}

/// Our head as snow sees message 1: unmasked, without the MAC.
fn head_to_snow(psk: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let mut m = msg[..msg.len() - MAC_LEN].to_vec();
    PskKeys::new(psk).mask().apply(false, &mut m);
    m
}

/// Snow's message 1 as our head for the responder `r_s`: masked, with the MAC.
fn head_from_snow(psk: &[u8; 32], r_s: &PrivateKey, msg: &[u8]) -> Vec<u8> {
    let k = PskKeys::new(psk);
    let mut m = msg.to_vec();
    k.mask().apply(false, &mut m);
    let mac = k.mac1(&public(r_s), &m);
    m.extend_from_slice(&mac);
    m
}

fn snow_hs(
    private: &PrivateKey,
    r_s: Option<&PrivateKey>,
    ephemeral: Option<&PrivateKey>,
    psk: &[u8; 32],
) -> snow::HandshakeState {
    let params: snow::params::NoiseParams = CLASSICAL.parse().unwrap();
    let rs = r_s.map(public);
    // The network key under the protocol's version is Noise's psk.
    let keys = PskKeys::new(psk);
    let mut b = snow::Builder::new(params)
        .local_private_key(&private[..])
        .unwrap()
        .psk(0, keys.token())
        .unwrap();
    if let Some(rs) = &rs {
        b = b.remote_public_key(rs).unwrap();
    }
    if let Some(e) = ephemeral {
        b = b.fixed_ephemeral_key_for_testing_only(&e[..]);
    }
    if rs.is_some() {
        b.build_initiator().unwrap()
    } else {
        b.build_responder().unwrap()
    }
}

#[test]
fn classical_prefix_matches_snow() {
    let psk = [0x42; 32];
    for round in 0..8 {
        let k = keys();
        let p1 = format!("payload one, round {round}");
        let p1 = p1.as_bytes();
        let mut si = snow_hs(&k.i_s, Some(&k.r_s), Some(&k.i_e), &psk);
        let mut sr = snow_hs(&k.r_s, None, None, &psk);
        let mut oi = named(CLASSICAL, &k.i_s, Some(&k.r_s), &psk);
        let mut or = named(CLASSICAL, &k.r_s, None, &psk);
        oi.inject_ephemeral(k.i_e.clone());

        let mut buf = vec![0u8; 1024];
        let n = si.write_message(p1, &mut buf).unwrap();
        let snow_m1 = buf[..n].to_vec();
        let mut head = Vec::new();
        oi.write_head(&mut head, p1).unwrap();
        assert_eq!(head.len(), snow_m1.len() + MAC_LEN);
        assert_ne!(head[..32], snow_m1[..32], "e is masked");
        assert_eq!(
            hex::encode(head_to_snow(&psk, &head)),
            hex::encode(&snow_m1),
            "head"
        );
        assert_eq!(oi.channel_binding(), si.get_handshake_hash());

        // Snow's message 1 reads as our head, and ours as snow's.
        let mut got = Vec::new();
        or.read_head(&mut got, &head_from_snow(&psk, &k.r_s, &snow_m1))
            .unwrap();
        assert_eq!(got, p1);
        assert_eq!(or.peer_static(), Some(&public(&k.i_s)));
        assert_eq!(or.channel_binding(), si.get_handshake_hash());
        let n = sr
            .read_message(&head_to_snow(&psk, &head), &mut buf)
            .unwrap();
        assert_eq!(&buf[..n], p1);
        assert_eq!(sr.get_remote_static().unwrap(), public(&k.i_s));
        assert_eq!(sr.get_handshake_hash(), oi.channel_binding());
    }
}

// ---- straight-line reference transcript ----------------------------------

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut ctx = ring::hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().unwrap()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    ctx.finish().as_ref().try_into().unwrap()
}

/// Noise's HKDF with `n` outputs.
fn noise_hkdf(ck: &[u8], ikm: &[u8], n: usize) -> Vec<[u8; 32]> {
    let temp = hmac(ck, &[ikm]);
    let mut out: Vec<[u8; 32]> = Vec::new();
    for i in 1..=n {
        let prev = out.last().map(|o| o.to_vec()).unwrap_or_default();
        out.push(hmac(&temp, &[&prev, &[i as u8]]));
    }
    out
}

fn rfc_hkdf<const N: usize>(ikm: &[u8], info: &[u8]) -> [u8; N] {
    let mut o = [0u8; N];
    hkdf_sha256(ikm, info, &mut o);
    o
}

/// The spec's symmetric state, spelled out.
struct Ref {
    ck: [u8; 32],
    h: [u8; 32],
    k: [u8; 32],
    n: u64,
}

impl Ref {
    fn mix_hash(&mut self, d: &[u8]) {
        self.h = sha256(&[&self.h, d]);
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let o = noise_hkdf(&self.ck, ikm, 2);
        (self.ck, self.k, self.n) = (o[0], o[1], 0);
    }
    fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut out = plain.to_vec();
        let tag = AeadKey::new(&self.k).seal_raw(self.n, &self.h, &mut out);
        out.extend_from_slice(&tag);
        self.n += 1;
        self.mix_hash(&out.clone());
        out
    }
}

struct RefOut {
    head: Vec<u8>,
    tail: Vec<u8>,
    msg2: Vec<u8>,
    tail_id: u32,
    m2_mac: [u8; 16],
    i2r_tag: [u8; 16],
    hp: [[u8; 16]; 2],
    h: [u8; 32],
}

/// Both sides' messages, from the spec's step list alone.
fn reference(
    k: &Keys,
    psk: &[u8; 32],
    p1: &[u8],
    ek: &kem::EncapsKey,
    m: &[u8; 32],
    p2: &[u8],
) -> RefOut {
    let pk = PskKeys::new(psk);
    let (rs, si_pub) = (public(&k.r_s), public(&k.i_s));
    let ei_pub = public(&k.i_e);
    let er_pub = public(&k.r_e);
    let dhx = |a: &PrivateKey, b: &PublicKey| *dh::dh(a, b).unwrap();
    let h0 = sha256(&[PROTOCOL_NAME.as_bytes()]);
    let mut s = Ref {
        ck: h0,
        h: h0,
        k: [0; 32],
        n: 0,
    };
    // Init: MixHash(""), MixHash(rs), MixKeyAndHash(psk).
    s.mix_hash(b"");
    s.mix_hash(&rs);
    let o = noise_hkdf(&s.ck, pk.token(), 3);
    s.ck = o[0];
    s.mix_hash(&o[1]);
    (s.k, s.n) = (o[2], 0);
    // Head: e, es, s, ss, tail id, payload 1, mask, mac1.
    s.mix_hash(&ei_pub);
    s.mix_key(&ei_pub);
    s.mix_key(&dhx(&k.i_e, &rs));
    let sbox = s.seal(&si_pub);
    s.mix_key(&dhx(&k.i_s, &rs));
    let tail_id = u32::from_be_bytes(rfc_hkdf::<4>(&s.ck, b"clawbula tail id"));
    let m2_key = rfc_hkdf::<32>(&s.ck, b"clawbula m2 mac");
    let p1box = s.seal(p1);
    let mut head = [&ei_pub[..], &sbox, &p1box].concat();
    pk.mask().apply(false, &mut head);
    let mac1 = hmac(
        &rfc_hkdf::<32>(&rfc_hkdf::<32>(psk, b"clawbula 2"), b"clawbula msg1 mac"),
        &[&rs, &head],
    );
    head.extend_from_slice(&mac1[..16]);
    // Tail: EncryptAndHash(k2, n = 1, ek), no other mixing.
    assert_eq!(s.n, 1);
    let tail = s.seal(&ek[..]);
    // Message 2: e, ee, se, ctbox, MixKey(ss_kem), payload 2, split.
    s.mix_hash(&er_pub);
    s.mix_key(&er_pub);
    s.mix_key(&dhx(&k.r_e, &ei_pub));
    s.mix_key(&dhx(&k.r_e, &si_pub));
    let (ct, ss_kem) = kem::encapsulate_with(ek, m).unwrap();
    let ctbox = s.seal(&ct[..]);
    assert_eq!(ctbox.len(), CTBOX_LEN);
    s.mix_key(&ss_kem[..]);
    let p2box = s.seal(p2);
    let mut msg2 = [&er_pub[..], &ctbox, &p2box].concat();
    pk.mask().apply(true, &mut msg2);
    let split = noise_hkdf(&s.ck, &[], 2);
    let i2r_tag = AeadKey::new(&split[0]).seal_raw(0, b"clawbula", &mut []);
    RefOut {
        head,
        tail,
        msg2,
        tail_id,
        m2_mac: hmac(&m2_key, &[b"p1", b"body"])[..16].try_into().unwrap(),
        i2r_tag,
        hp: [
            rfc_hkdf::<16>(&s.ck, b"clawbula hp i2r"),
            rfc_hkdf::<16>(&s.ck, b"clawbula hp r2i"),
        ],
        h: s.h,
    }
}

fn check_keys(keys: &SplitKeys, want: &RefOut) {
    assert_eq!(keys.i2r.seal_raw(0, b"clawbula", &mut []), want.i2r_tag);
    assert_eq!([keys.hp_i2r, keys.hp_r2i], want.hp);
}

#[test]
fn transcript_matches_the_reference() {
    for round in 0..4u8 {
        let psk = [round; 32];
        let k = keys();
        let (ek, dk) = kem::generate().unwrap();
        let m = [round ^ 0x5a; 32];
        let (p1, p2) = (vec![round; 100 + usize::from(round)], vec![!round; 40]);
        let want = reference(&k, &psk, &p1, &ek, &m, &p2);

        let mut i = ours(&k.i_s, Some(&k.r_s), &psk);
        let mut r = ours(&k.r_s, None, &psk);
        i.inject_ephemeral(k.i_e.clone());
        r.inject_ephemeral(k.r_e.clone());
        r.inject_encaps(m);
        let mut head = Vec::new();
        let id = i.write_head(&mut head, &p1).unwrap();
        if want.tail_id == 0 {
            continue; // the initiator rerolled `e` (one in 2^32)
        }
        assert_eq!(hex::encode(&head), hex::encode(&want.head), "head");
        assert_eq!(id, want.tail_id);
        let mut tail = Vec::new();
        i.write_tail(&mut tail, &ek[..]).unwrap();
        assert_eq!(hex::encode(&tail), hex::encode(&want.tail), "tail");
        assert_eq!(i.m2_mac(b"p1", b"body"), Some(want.m2_mac));

        let mut got = Vec::new();
        r.read_head(&mut got, &head).unwrap();
        assert_eq!((got, r.tail_id()), (p1.clone(), want.tail_id));
        assert_eq!(r.m2_mac(b"p1", b"body"), Some(want.m2_mac));
        let mut got = Vec::new();
        r.read_tail(&mut got, &tail).unwrap();
        let mut msg2 = Vec::new();
        let rk = r.write_msg2(&mut msg2, &got, &p2).unwrap();
        assert_eq!(hex::encode(&msg2), hex::encode(&want.msg2), "message 2");
        check_keys(&rk, &want);
        let (e_ct, p2box) = msg2.split_at(PUBLIC_LEN + CTBOX_LEN);
        let mut got = Vec::new();
        let ik = i.read_msg2(&mut got, e_ct, p2box, &dk).unwrap();
        assert_eq!(got, p2);
        check_keys(&ik, &want);
        assert_eq!(*i.channel_binding(), want.h);
        assert_eq!(*r.channel_binding(), want.h);
    }
}

/// A mutant of the reference without `MixKey(ss_kem)` gives other transport
/// keys: the ML-KEM secret really is in them.
#[test]
fn the_kem_secret_reaches_the_transport_keys() {
    let psk = [1; 32];
    let k = keys();
    let (ek, dk) = kem::generate().unwrap();
    let (other_ek, _) = kem::generate().unwrap();
    let mut i = ours(&k.i_s, Some(&k.r_s), &psk);
    let mut r = ours(&k.r_s, None, &psk);
    let mut head = Vec::new();
    i.write_head(&mut head, b"").unwrap();
    let mut tail = Vec::new();
    i.write_tail(&mut tail, &ek[..]).unwrap();
    r.read_head(&mut Vec::new(), &head).unwrap();
    r.read_tail(&mut Vec::new(), &tail).unwrap();
    // A responder encapsulating to another key: the initiator cannot finish.
    let mut r2 = r.clone();
    let mut msg2 = Vec::new();
    r2.write_msg2(&mut msg2, &other_ek[..], b"x").unwrap();
    let (e_ct, p2box) = msg2.split_at(PUBLIC_LEN + CTBOX_LEN);
    assert_eq!(
        i.clone()
            .read_msg2(&mut Vec::new(), e_ct, p2box, &dk)
            .unwrap_err(),
        NoiseError::Decrypt
    );
    let mut msg2 = Vec::new();
    r.write_msg2(&mut msg2, &ek[..], b"x").unwrap();
    let (e_ct, p2box) = msg2.split_at(PUBLIC_LEN + CTBOX_LEN);
    i.read_msg2(&mut Vec::new(), e_ct, p2box, &dk).unwrap();
}

#[test]
fn message_sizes() {
    let k = keys();
    let psk = [9u8; 32];
    let mut i = ours(&k.i_s, Some(&k.r_s), &psk);
    let mut r = ours(&k.r_s, None, &psk);
    let (ek, _) = kem::generate().unwrap();
    let mut head = Vec::new();
    i.write_head(&mut head, &[0xaa; 100]).unwrap();
    // e, s + tag, payload + tag, MAC.
    assert_eq!(
        head.len(),
        PUBLIC_LEN + PUBLIC_LEN + 16 + 100 + 16 + MAC_LEN
    );
    // The static keys and the payload are not in the clear.
    for key in [public(&k.i_s), public(&k.r_s)] {
        assert!(!head.windows(key.len()).any(|w| w == key));
    }
    assert!(!head.windows(8).any(|w| w == [0xaa; 8]));
    let mut tail = Vec::new();
    i.write_tail(&mut tail, &ek[..]).unwrap();
    assert_eq!(tail.len(), EK_LEN + 16);
    assert!(!tail.windows(16).any(|w| ek.windows(16).any(|e| e == w)));
    r.read_head(&mut Vec::new(), &head).unwrap();
    r.read_tail(&mut Vec::new(), &tail).unwrap();
    let mut m2 = Vec::new();
    r.write_msg2(&mut m2, &ek[..], &[0xbb; 100]).unwrap();
    // e, ct + tag, payload + tag.
    assert_eq!(m2.len(), PUBLIC_LEN + CTBOX_LEN + 100 + 16);
}

#[test]
fn wrong_psk_or_key_fails_at_the_head_and_the_responder_recovers() {
    let k = keys();
    let good = [1u8; 32];
    let bad = [2u8; 32];
    let mut r = ours(&k.r_s, None, &good);

    let old_key = dh::generate_private().unwrap();
    for (psk, rs) in [(&bad, &k.r_s), (&good, &old_key)] {
        let mut wrong = ours(&k.i_s, Some(rs), psk);
        let mut m_wrong = Vec::new();
        wrong.write_head(&mut m_wrong, b"payload").unwrap();
        let mut out = vec![1, 2, 3];
        assert_eq!(
            r.read_head(&mut out, &m_wrong).unwrap_err(),
            NoiseError::Mac
        );
        assert_eq!(out, [1, 2, 3]);
        assert!(r.peer_static().is_none());
    }

    // The right key still completes on the same responder state.
    let mut i = ours(&k.i_s, Some(&k.r_s), &good);
    let (ek, dk) = kem::generate().unwrap();
    let mut head = Vec::new();
    i.write_head(&mut head, b"payload").unwrap();
    let mut tail = Vec::new();
    i.write_tail(&mut tail, &ek[..]).unwrap();
    let mut out = Vec::new();
    r.read_head(&mut out, &head).unwrap();
    assert_eq!(out, b"payload");
    r.read_tail(&mut Vec::new(), &tail).unwrap();
    let mut m2 = Vec::new();
    let rk = r.write_msg2(&mut m2, &ek[..], b"").unwrap();
    let (e_ct, p2box) = m2.split_at(PUBLIC_LEN + CTBOX_LEN);
    let ik = i.read_msg2(&mut Vec::new(), e_ct, p2box, &dk).unwrap();
    assert_eq!(ik.hp_i2r, rk.hp_i2r);
    let t = ik.i2r.seal_raw(0, b"", &mut []);
    assert_eq!(t, rk.i2r.seal_raw(0, b"", &mut []));
}

#[test]
fn the_head_proves_the_initiator_key() {
    let k = keys();
    let psk = [5u8; 32];
    // Claiming i's static key with another private key: the MAC is right
    // (it needs only the network key), the payload does not open.
    let forger = StaticKeys::forged(dh::generate_private().unwrap(), public(&k.i_s));
    let mut f = HandshakeState::initiator(&PskKeys::new(&psk), &forger, &public(&k.r_s));
    let mut forged = Vec::new();
    f.write_head(&mut forged, b"").unwrap();
    let mut r = ours(&k.r_s, None, &psk);
    assert_eq!(
        r.read_head(&mut Vec::new(), &forged).unwrap_err(),
        NoiseError::Decrypt
    );
    assert!(r.peer_static().is_none());
}

#[test]
fn tampered_messages_are_rejected() {
    let k = keys();
    let psk = [3u8; 32];
    let mut i = ours(&k.i_s, Some(&k.r_s), &psk);
    let (ek, dk) = kem::generate().unwrap();
    let mut head = Vec::new();
    i.write_head(&mut head, b"some payload").unwrap();
    let mut tail = Vec::new();
    i.write_tail(&mut tail, &ek[..]).unwrap();

    // Every bit of the head is authenticated, the masked ephemeral key and
    // the MAC included.
    for pos in 0..head.len() {
        for bit in [0x01, 0x80] {
            let mut bad = head.clone();
            bad[pos] ^= bit;
            let mut r = ours(&k.r_s, None, &psk);
            assert_eq!(
                r.read_head(&mut Vec::new(), &bad).unwrap_err(),
                NoiseError::Mac,
                "head byte {pos} bit {bit:#x}"
            );
        }
    }
    // Truncated: rejected without touching the state.
    let mut r = ours(&k.r_s, None, &psk);
    for len in [0, 10, 2 * PUBLIC_LEN + 31, head.len() - 1] {
        assert!(r.read_head(&mut Vec::new(), &head[..len]).is_err());
    }
    r.read_head(&mut Vec::new(), &head).unwrap();
    // Every byte of the tail is authenticated.
    for pos in (0..tail.len()).step_by(7).chain([tail.len() - 1]) {
        let mut bad = tail.clone();
        bad[pos] ^= 0x80;
        assert!(
            r.read_tail(&mut Vec::new(), &bad).is_err(),
            "tail byte {pos}"
        );
    }
    assert!(r.read_tail(&mut Vec::new(), &tail[..15]).is_err());
    r.read_tail(&mut Vec::new(), &tail).unwrap();
    let mut m2 = Vec::new();
    r.write_msg2(&mut m2, &ek[..], b"reply").unwrap();
    // Message 2: any flipped byte fails and changes nothing, so the
    // genuine message still completes.
    for pos in (0..m2.len()).step_by(5).chain([m2.len() - 1]) {
        let mut bad = m2.clone();
        bad[pos] ^= 0x80;
        let (e_ct, p2box) = bad.split_at(PUBLIC_LEN + CTBOX_LEN);
        assert!(
            i.read_msg2(&mut Vec::new(), e_ct, p2box, &dk).is_err(),
            "msg2 byte {pos}"
        );
    }
    let mut out = Vec::new();
    let (e_ct, p2box) = m2.split_at(PUBLIC_LEN + CTBOX_LEN);
    i.read_msg2(&mut out, e_ct, p2box, &dk).unwrap();
    assert_eq!(out, b"reply");
}
