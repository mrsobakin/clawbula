#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

use std::net::IpAddr;

use rand::{Rng, RngCore, SeedableRng};

use super::*;
use crate::node::path::RolePreference;
use crate::wire::{self, EK1_LEN_LEN, EK1_MAX, EK1_MIN, HS_PAYLOAD_FIXED, HS_STAMP_LEN};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn sample_control() -> Vec<u8> {
    encode_relay_control(ip("fd00::3"))
}

#[test]
fn relay_control_layout() {
    let b = sample_control();
    assert_eq!(hex::encode(&b), "fd000000000000000000000000000003");
    assert_eq!(decode_relay_control(&b), Some(ip("fd00::3")));
    // One length for both families, as in the relay prefix.
    let b = encode_relay_control(ip("10.0.0.7"));
    assert_eq!(hex::encode(&b), "00000000000000000000ffff0a000007");
    assert_eq!(decode_relay_control(&b), Some(ip("10.0.0.7")));
    assert_eq!(decode_relay_control(&[]), None);
    assert_eq!(decode_relay_control(&[10, 0, 0, 7]), None);
}

#[test]
fn handshake_payload() {
    let p = HandshakePayload::msg1(
        0xa0b0c0d0,
        0x0102030405060708,
        RolePreference::Follow,
        vec![0x30, 0x03, 1, 2, 3],
        vec![],
        vec![0xee; EK1_MIN],
    );
    let mut b = Vec::new();
    p.encode(&mut b, 7).unwrap();
    assert_eq!(
        hex::encode(&b),
        "a0b0c0d002000102030405060708".to_string()
            + "0005300301020300"
            + "0068"
            + &"ee".repeat(EK1_MIN)
            + "00000000000000"
    );
    assert_eq!(HandshakePayload::decode(&b, true).unwrap(), p);
    let fixed = HS_PAYLOAD_FIXED + HS_STAMP_LEN + EK1_LEN_LEN;
    assert_eq!(b.len(), fixed + 5 + EK1_MIN + 7);
    assert_eq!(
        HandshakePayload::decode(&b[..fixed - 1], true),
        Err(PayloadError::Truncated)
    );
    assert_eq!(
        HandshakePayload::decode(&b[..fixed + 4], true),
        Err(PayloadError::Truncated)
    );
    let mut v = b.clone();
    v[..4].copy_from_slice(&[0; 4]);
    assert_eq!(
        HandshakePayload::decode(&v, true),
        Err(PayloadError::ZeroIndex)
    );
    let mut v = b.clone();
    v[4] = 3;
    assert_eq!(
        HandshakePayload::decode(&v, true),
        Err(PayloadError::BadRole)
    );
    let mut v = b.clone();
    v[14..16].copy_from_slice(&[0, 0]);
    assert_eq!(
        HandshakePayload::decode(&v, true),
        Err(PayloadError::NoCertificate)
    );
    // Unknown flag bits are ignored.
    let mut v = b.clone();
    v[5] = 0xff;
    assert_eq!(HandshakePayload::decode(&v, true).unwrap(), p);
    // `ek1` out of bounds, either way.
    for n in [EK1_MIN - 1, EK1_MAX + 1] {
        let mut q = p.clone();
        q.ek1 = vec![0xee; n];
        assert_eq!(q.encode(&mut Vec::new(), 0), Err(PayloadError::BadKemSplit));
        let mut v = b[..fixed - EK1_LEN_LEN + 5].to_vec();
        v.extend_from_slice(&(n as u16).to_be_bytes());
        v.extend_from_slice(&vec![0xee; n]);
        assert_eq!(
            HandshakePayload::decode(&v, true),
            Err(PayloadError::BadKemSplit)
        );
    }
    // A short `ek1`.
    assert_eq!(
        HandshakePayload::decode(&b[..fixed + 5 + EK1_MIN - 1], true),
        Err(PayloadError::Truncated)
    );
    // Message 2 has no stamp and no `ek1`.
    let p = HandshakePayload::msg2(
        0xa0b0c0d0,
        RolePreference::Lead,
        vec![0x30, 0x03, 1, 2, 3],
        vec![],
    );
    let mut b = Vec::new();
    p.encode(&mut b, 2).unwrap();
    assert_eq!(
        hex::encode(&b),
        "a0b0c0d000000005300301020300".to_string() + "0000"
    );
    assert_eq!(HandshakePayload::decode(&b, false).unwrap(), p);
}

/// What one input decodes to under every decoder of untrusted bytes; each
/// decoded value must re-encode to an input that decodes to it again.
#[derive(Default)]
struct Outcomes {
    /// `(accepted, rejected)` per decoder: cands, relay control, message 1
    /// and 2 payloads, relay prefix, framed body, index.
    seen: [(u32, u32); 7],
}

impl Outcomes {
    fn note(&mut self, i: usize, ok: bool) {
        let (a, r) = &mut self.seen[i];
        *if ok { a } else { r } += 1;
    }

    fn check(&mut self, b: &[u8]) {
        let c = decode_cands(b);
        if let Ok((c, _)) = &c {
            let mut v = Vec::new();
            encode_cands(&mut v, c);
            assert_eq!(&decode_cands(&v).unwrap().0, c);
        }
        self.note(0, c.is_ok());
        let control = decode_relay_control(b);
        if let Some(a) = control {
            assert_eq!(decode_relay_control(&encode_relay_control(a)), Some(a));
        }
        self.note(1, control.is_some());
        for (i, stamped) in [(2, true), (3, false)] {
            let p = HandshakePayload::decode(b, stamped);
            if let Ok(p) = &p {
                let mut v = Vec::new();
                p.encode(&mut v, 0).unwrap();
                assert_eq!(&HandshakePayload::decode(&v, stamped).unwrap(), p);
            }
            self.note(i, p.is_ok());
        }
        let prefix = wire::get_relay_prefix(b);
        if let Some(a) = prefix {
            let mut v = [0; wire::RELAY_PREFIX];
            assert!(wire::put_relay_prefix(&mut v, a));
            assert_eq!(wire::get_relay_prefix(&v), Some(a));
        }
        self.note(4, prefix.is_some());
        let body = wire::frame_body(b);
        if let Some(body) = body {
            let len = u16::try_from(body.len()).unwrap().to_be_bytes();
            let v = [&[b[0]], &len[..], body].concat();
            assert_eq!(wire::frame_body(&v), Some(body));
        }
        self.note(5, body.is_some());
        let idx = wire::index(b);
        if let Some(i) = idx {
            let mut v = [0; wire::INDEX_LEN];
            assert!(wire::put_index(&mut v, i));
            assert_eq!(wire::index(&v), Some(i));
        }
        self.note(6, idx.is_some());
    }

    /// Every decoder both accepted and rejected some input, so the
    /// round trips above were exercised.
    fn covered(&self) {
        for (i, &(a, r)) in self.seen.iter().enumerate() {
            assert!(a > 0 && r > 0, "decoder {i}: {a} accepted, {r} rejected");
        }
    }
}

/// Every input of up to two bytes, and every prefix of valid encodings.
#[test]
fn short_and_truncated_inputs() {
    let mut o = Outcomes::default();
    o.check(&[]);
    for a in 0..=u8::MAX {
        o.check(&[a]);
        for b in 0..=u8::MAX {
            o.check(&[a, b]);
        }
    }
    for s in seeds() {
        for n in 0..=s.len() {
            o.check(&s[..n]);
        }
    }
    o.covered();
}

fn seeds() -> Vec<Vec<u8>> {
    let mut cands = Vec::new();
    encode_cands(
        &mut cands,
        &[
            "10.0.0.1:4242".parse().unwrap(),
            "[fd00::1]:1".parse().unwrap(),
        ],
    );
    let payload = |stamped: bool| {
        let cert = vec![1; 40];
        let cands = vec!["10.0.0.1:4242".parse().unwrap()];
        let p = match stamped {
            true => {
                HandshakePayload::msg1(9, 9, RolePreference::Follow, cert, cands, vec![7; EK1_MIN])
            }
            false => HandshakePayload::msg2(9, RolePreference::Lead, cert, cands),
        };
        let mut b = Vec::new();
        p.encode(&mut b, 3).unwrap();
        b
    };
    let mut prefix = vec![0; wire::RELAY_PREFIX + 4];
    assert!(wire::put_relay_prefix(&mut prefix, ip("10.0.0.9")));
    let framed = [&[0x07, 0, 3][..], &[1, 2, 3, 0, 0]].concat();
    vec![
        cands,
        sample_control(),
        payload(true),
        payload(false),
        prefix,
        framed,
    ]
}

/// Random and mutated inputs never panic, and whatever decodes re-encodes
/// to something that decodes to the same value.
#[test]
fn fuzz_decoders() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5eed);
    let seeds = seeds();
    let mut o = Outcomes::default();
    for i in 0..200_000 {
        let b: Vec<u8> = if i % 2 == 0 {
            let len = rng.random_range(0..64);
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            b
        } else {
            let mut b = seeds[i / 2 % seeds.len()].clone();
            for _ in 0..rng.random_range(1..4) {
                match rng.random_range(0..3) {
                    0 if !b.is_empty() => {
                        let p = rng.random_range(0..b.len());
                        b[p] = rng.random();
                    }
                    1 if !b.is_empty() => {
                        let l = rng.random_range(0..b.len());
                        b.truncate(l);
                    }
                    _ => b.push(rng.random()),
                }
            }
            b
        };
        o.check(&b);
    }
    o.covered();
}
