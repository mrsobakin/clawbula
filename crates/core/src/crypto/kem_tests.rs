//! ML-KEM-768 ([`super::kem`], backed by `libcrux-ml-kem`'s portable
//! instantiation, the one every target runs) checked against the
//! official NIST ACVP vectors (`testdata/acvp/`, see the README there) and
//! cross-checked against the independent RustCrypto `ml-kem` implementation.
//!
//! Every test asserts how many interesting cases it ran (valid and invalid
//! keys, accepted and implicitly rejected ciphertexts), so a fixture or
//! generator that silently stops reaching a branch fails the test.

#![allow(deprecated)] // RustCrypto's expanded `dk` encoding is deprecated, but it is FIPS 203's.

use ml_kem::{Decapsulate, ExpandedKeyEncoding, KeyExport, ml_kem_768};
use rand::{Rng, SeedableRng, rngs::StdRng};
use serde_json::Value;

use super::CryptoError;
use super::kem::{self, CT_LEN, DK_LEN, DecapsKey, EK_LEN, SS_LEN};

type RcDk = ml_kem_768::DecapsulationKey;
type RcEk = ml_kem_768::EncapsulationKey;

/// The ML-KEM modulus.
const Q: u16 = 3329;
/// The length of `ek`'s `ByteEncode_12(t_hat)` part (`384 k`, `k = 3`); the
/// remaining 32 bytes are `rho`.
const T_LEN: usize = EK_LEN - 32;
/// Number of 12-bit coefficients in `t_hat`.
const COEFFS: usize = T_LEN * 8 / 12;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Independent FIPS 203 section 7.2 modulus check: every 12-bit coefficient
/// of `t_hat` is `< q` (equivalent to `ByteEncode_12(ByteDecode_12(t)) == t`).
fn coeffs_reduced(ek: &[u8]) -> bool {
    ek.len() == EK_LEN && (0..COEFFS).all(|i| coeff(ek, i) < Q)
}

/// The `i`-th 12-bit little-endian coefficient of `ek`'s `t_hat`.
fn coeff(ek: &[u8], i: usize) -> u16 {
    let b = &ek[3 * (i / 2)..3 * (i / 2) + 3];
    if i.is_multiple_of(2) {
        u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8)
    } else {
        u16::from(b[1] >> 4) | (u16::from(b[2]) << 4)
    }
}

/// Sets the `i`-th 12-bit coefficient of `ek`'s `t_hat` to `v < 4096`.
fn set_coeff(ek: &mut [u8], i: usize, v: u16) {
    assert!(v < 1 << 12);
    let b = &mut ek[3 * (i / 2)..3 * (i / 2) + 3];
    let [lo, hi] = v.to_le_bytes();
    if i.is_multiple_of(2) {
        b[0] = lo;
        b[1] = (b[1] & 0xf0) | hi;
    } else {
        b[1] = (b[1] & 0x0f) | (lo << 4);
        b[2] = (lo >> 4) | (hi << 4);
    }
    assert_eq!(coeff(ek, i), v);
}

/// RustCrypto's view of `ek`: `Some` iff it passes RustCrypto's input check.
fn rc_ek(ek: &[u8]) -> Option<RcEk> {
    let key = ml_kem::Key::<RcEk>::try_from(ek).ok()?;
    RcEk::new(&key).ok()
}

/// RustCrypto's view of an expanded `dk`: `Some` iff it passes its check.
fn rc_dk(dk: &[u8; DK_LEN]) -> Option<RcDk> {
    let enc = ml_kem_768::ExpandedDecapsulationKey::try_from(&dk[..]).ok()?;
    RcDk::from_expanded_bytes(&enc).ok()
}

fn rc_encaps(ek: &RcEk, m: &[u8; 32]) -> ([u8; CT_LEN], [u8; SS_LEN]) {
    let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
    (ct.into(), ss.into())
}

fn rc_decaps(dk: &RcDk, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
    dk.decapsulate(&ml_kem_768::Ciphertext::from(*ct)).into()
}

fn rng() -> StdRng {
    // Fixed seed: failures reproduce. The per-test witnesses below show the
    // seed reaches every case of interest.
    StdRng::seed_from_u64(0x6d6c_6b65_6d37_3638)
}

// ---------------------------------------------------------------------------
// Cross-implementation tests (RustCrypto `ml-kem`)
// ---------------------------------------------------------------------------

/// Key generation, encapsulation and decapsulation (including implicit
/// rejection) agree byte for byte with RustCrypto on random inputs.
#[test]
fn cross_rustcrypto_roundtrip() {
    const ROUNDS: usize = 64;
    let mut rng = rng();
    for _ in 0..ROUNDS {
        let seed: [u8; 64] = rng.random();
        let (m, m2): ([u8; 32], [u8; 32]) = (rng.random(), rng.random());

        // KeyGen_internal(d, z): identical ek and expanded dk.
        let (ek, dk) = kem::generate_with(&seed);
        let rc = RcDk::from_seed(ml_kem::Seed::from(seed));
        assert_eq!(rc.encapsulation_key().to_bytes().as_slice(), &ek[..]);
        assert_eq!(rc.to_expanded_bytes().as_slice(), &dk.bytes()[..]);
        assert_eq!(rc.to_seed().unwrap().as_slice(), &seed[..]);

        // Both accept the honest key.
        assert!(kem::validate(&ek[..]));
        let rc_pub = rc_ek(&ek[..]).expect("RustCrypto accepts the honest ek");
        assert_eq!(&rc_pub, rc.encapsulation_key());

        // Encaps_internal(ek, m): identical ciphertext and secret.
        let (ct, ss) = kem::encapsulate_with(&ek, &m).unwrap();
        let (rc_ct, rc_ss) = rc_encaps(&rc_pub, &m);
        assert_eq!(&*ct, &rc_ct);
        assert_eq!(*ss, rc_ss);

        // Each side decapsulates the other's ciphertext.
        assert_eq!(rc_decaps(&rc, &ct), *ss);
        assert_eq!(*kem::decapsulate(&dk, &ct), *ss);
        let (rc_ct2, rc_ss2) = rc_encaps(&rc_pub, &m2);
        assert_eq!(*kem::decapsulate(&dk, &rc_ct2), rc_ss2);
        assert_ne!(rc_ss2, *ss);

        // RustCrypto parses our expanded dk into the same key.
        let parsed = rc_dk(dk.bytes()).expect("RustCrypto accepts our dk");
        assert_eq!(rc_decaps(&parsed, &rc_ct2), rc_ss2);

        // Implicit rejection: a one-bit-flipped ciphertext gives both the same
        // J(z || c), unrelated to the real secret.
        let mut bad = *ct;
        bad[rng.random_range(0..CT_LEN)] ^= 1 << rng.random_range(0..8);
        let rejected = kem::decapsulate(&dk, &bad);
        assert_eq!(*rejected, rc_decaps(&rc, &bad));
        assert_ne!(*rejected, *ss);
    }
}

/// `validate` (and so `encapsulate`) accepts exactly the keys RustCrypto and
/// an independent modulus check accept, over mutants of honest keys aimed at
/// the `q` boundary and fully random byte strings.
#[test]
fn cross_rustcrypto_validate() {
    const ROUNDS: usize = 1200;
    let mut rng = rng();
    // Key generation dominates in debug builds: mutate a pool of honest keys.
    let honest: Vec<_> = (0..16)
        .map(|_| kem::generate_with(&rng.random()).0)
        .collect();
    let (mut valid, mut invalid) = (0usize, 0usize);
    let mut boundary = [0usize; 2]; // coefficients set to q - 1, q
    for round in 0..ROUNDS {
        let mut ek = *honest[rng.random_range(0..honest.len())];
        let i = rng.random_range(0..COEFFS);
        match round % 6 {
            // A coefficient just out of range, or anywhere above.
            0 => set_coeff(&mut ek, i, rng.random_range(Q..1 << 12)),
            // A coefficient anywhere in range.
            1 => set_coeff(&mut ek, i, rng.random_range(0..Q)),
            // Exactly at the boundary.
            2 => {
                let hi = rng.random_bool(0.5);
                set_coeff(&mut ek, i, if hi { Q } else { Q - 1 });
                boundary[usize::from(hi)] += 1;
            }
            // One flipped bit anywhere, `rho` included.
            3 => ek[rng.random_range(0..EK_LEN)] ^= 1 << rng.random_range(0..8),
            // A random `rho` (always valid).
            4 => rng.fill(&mut ek[T_LEN..]),
            // Uniformly random bytes (almost surely invalid).
            _ => rng.fill(&mut ek[..]),
        }

        let expected = coeffs_reduced(&ek);
        assert_eq!(kem::validate(&ek), expected, "round {round}");
        let rc = rc_ek(&ek);
        assert_eq!(
            rc.is_some(),
            expected,
            "RustCrypto disagrees, round {round}"
        );

        let m: [u8; 32] = rng.random();
        match (kem::encapsulate_with(&ek, &m), rc) {
            (Ok((ct, ss)), Some(rc)) => {
                assert_eq!((*ct, *ss), rc_encaps(&rc, &m));
                valid += 1;
            }
            (Err(e), None) => {
                assert_eq!(e, CryptoError::InvalidPublicKey);
                invalid += 1;
            }
            _ => unreachable!("validate and encapsulate disagree"),
        }
    }
    // Witnesses: both outcomes and both sides of the boundary are reached.
    assert!(valid >= ROUNDS / 3, "valid: {valid}");
    assert!(invalid >= ROUNDS / 3, "invalid: {invalid}");
    assert!(boundary.iter().all(|&n| n > 0), "boundary: {boundary:?}");

    // Type check: wrong lengths.
    let (ek, _) = kem::generate_with(&[7; 64]);
    for len in [0, 1, T_LEN, EK_LEN - 1] {
        assert!(!kem::validate(&ek[..len]), "len {len}");
    }
    let mut long = ek.to_vec();
    long.push(0);
    assert!(!kem::validate(&long));
    assert!(rc_ek(&long).is_none());
}

// ---------------------------------------------------------------------------
// NIST ACVP known-answer tests
// ---------------------------------------------------------------------------

const ACVP_KEYGEN: &str = include_str!("../../testdata/acvp/mlkem768_keygen.json");
const ACVP_ENCAP_DECAP: &str = include_str!("../../testdata/acvp/mlkem768_encapdecap.json");

/// The test cases of the ML-KEM-768 groups for `function`, with the expected
/// ACVP `testType`.
fn acvp_cases(json: &str, function: &str, test_type: &str) -> Vec<Value> {
    let v: Value = serde_json::from_str(json).unwrap();
    assert_eq!(v["algorithm"], "ML-KEM");
    assert_eq!(v["revision"], "FIPS203");
    let mut cases = Vec::new();
    for g in v["testGroups"].as_array().unwrap() {
        assert_eq!(g["parameterSet"], "ML-KEM-768");
        if g["function"] == function {
            assert_eq!(g["testType"], test_type);
            cases.extend(g["tests"].as_array().unwrap().iter().cloned());
        }
    }
    cases
}

fn hex_field<const N: usize>(case: &Value, field: &str) -> [u8; N] {
    let s = case[field]
        .as_str()
        .unwrap_or_else(|| panic!("missing {field}"));
    let mut out = [0; N];
    hex::decode_to_slice(s, &mut out).unwrap_or_else(|e| panic!("{field}: {e}"));
    out
}

fn tc_id(case: &Value) -> u64 {
    case["tcId"].as_u64().unwrap()
}

fn test_passed(case: &Value) -> bool {
    case["testPassed"].as_bool().unwrap()
}

/// keyGen (AFT): `KeyGen_internal(d, z)` gives exactly `ek` and `dk`.
#[test]
fn acvp_keygen() {
    let cases = acvp_cases(ACVP_KEYGEN, "keyGen", "AFT");
    for case in &cases {
        let id = tc_id(case);
        let d: [u8; 32] = hex_field(case, "d");
        let z: [u8; 32] = hex_field(case, "z");
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);

        let (ek, dk) = kem::generate_with(&seed);
        assert_eq!(*ek, hex_field::<EK_LEN>(case, "ek"), "tcId {id}: ek");
        assert_eq!(
            *dk.bytes(),
            hex_field::<DK_LEN>(case, "dk"),
            "tcId {id}: dk"
        );
    }
    assert_eq!(cases.len(), 25);
}

/// encapsulation (AFT): `Encaps_internal(ek, m)` gives exactly `c` and `k`,
/// and the matching `dk` decapsulates `c` back to `k`.
#[test]
fn acvp_encapsulation() {
    let cases = acvp_cases(ACVP_ENCAP_DECAP, "encapsulation", "AFT");
    for case in &cases {
        let id = tc_id(case);
        let ek: [u8; EK_LEN] = hex_field(case, "ek");
        let m: [u8; 32] = hex_field(case, "m");
        let k: [u8; SS_LEN] = hex_field(case, "k");
        assert!(kem::validate(&ek), "tcId {id}");

        let (ct, ss) = kem::encapsulate_with(&ek, &m).unwrap();
        assert_eq!(*ct, hex_field::<CT_LEN>(case, "c"), "tcId {id}: c");
        assert_eq!(*ss, k, "tcId {id}: k");

        let dk = DecapsKey::from_bytes(&hex_field(case, "dk"));
        assert_eq!(*kem::decapsulate(&dk, &ct), k, "tcId {id}: decaps");
    }
    assert_eq!(cases.len(), 25);
}

/// decapsulation (VAL): `Decaps_internal(dk, c)` gives exactly `k`, both for
/// valid ciphertexts and for modified ones (`testPassed: false`), where `k` is
/// the implicit-rejection secret `J(z || c)`.
#[test]
fn acvp_decapsulation() {
    let cases = acvp_cases(ACVP_ENCAP_DECAP, "decapsulation", "VAL");
    let mut passed = [0usize; 2];
    for case in &cases {
        let id = tc_id(case);
        let dk = DecapsKey::from_bytes(&hex_field(case, "dk"));
        let ct: [u8; CT_LEN] = hex_field(case, "c");
        let k: [u8; SS_LEN] = hex_field(case, "k");
        assert_eq!(*kem::decapsulate(&dk, &ct), k, "tcId {id}");
        passed[usize::from(test_passed(case))] += 1;
    }
    assert_eq!(passed, [5, 5], "[rejected, accepted]");
}

/// encapsulationKeyCheck (VAL): `validate(ek) == testPassed`. The failing
/// keys have a coefficient `>= q`, confirmed here by the independent check.
#[test]
fn acvp_encapsulation_key_check() {
    let cases = acvp_cases(ACVP_ENCAP_DECAP, "encapsulationKeyCheck", "VAL");
    let mut passed = [0usize; 2];
    for case in &cases {
        let id = tc_id(case);
        let ek: [u8; EK_LEN] = hex_field(case, "ek");
        let expected = test_passed(case);
        assert_eq!(coeffs_reduced(&ek), expected, "tcId {id}: fixture");
        assert_eq!(kem::validate(&ek), expected, "tcId {id}: validate");
        assert_eq!(
            kem::encapsulate_with(&ek, &[0; 32]).err(),
            (!expected).then_some(CryptoError::InvalidPublicKey),
            "tcId {id}: encapsulate"
        );
        assert_eq!(rc_ek(&ek).is_some(), expected, "tcId {id}: RustCrypto");
        passed[usize::from(expected)] += 1;
    }
    assert_eq!(passed, [5, 5], "[invalid, valid]");
}

/// decapsulationKeyCheck (VAL): the FIPS 203 section 7.3 hash check. Our
/// wrapper never accepts a `dk` from outside (it only decapsulates with keys
/// it generated), so this pins the behaviour of the pinned dependency and of
/// RustCrypto on the official vectors rather than of `kem` itself.
#[test]
fn acvp_decapsulation_key_check() {
    use libcrux_ml_kem::mlkem768::{MlKem768PrivateKey, portable};

    let cases = acvp_cases(ACVP_ENCAP_DECAP, "decapsulationKeyCheck", "VAL");
    let mut passed = [0usize; 2];
    for case in &cases {
        let id = tc_id(case);
        let dk: [u8; DK_LEN] = hex_field(case, "dk");
        let expected = test_passed(case);
        let libcrux = portable::validate_private_key_only(&MlKem768PrivateKey::from(&dk));
        assert_eq!(libcrux, expected, "tcId {id}: libcrux");
        assert_eq!(rc_dk(&dk).is_some(), expected, "tcId {id}: RustCrypto");
        passed[usize::from(expected)] += 1;
    }
    assert_eq!(passed, [5, 5], "[invalid, valid]");
}

/// The coefficient helpers agree with an honest key's encoding.
#[test]
fn coeff_helpers() {
    let (ek, _) = kem::generate_with(&[1; 64]);
    assert!(coeffs_reduced(&ek[..]));
    let mut e = *ek;
    for i in [0, 1, COEFFS - 2, COEFFS - 1] {
        let old = coeff(&e, i);
        set_coeff(&mut e, i, Q);
        assert!(!coeffs_reduced(&e));
        set_coeff(&mut e, i, old);
        assert_eq!(e, *ek, "set_coeff touches only coefficient {i}");
    }
}
