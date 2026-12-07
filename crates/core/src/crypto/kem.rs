//! ML-KEM-768 (FIPS 203) for the hybrid handshake: the initiator's fresh
//! encapsulation key per round, the responder's encapsulation, and the
//! initiator's decapsulation. Backed by `libcrux-ml-kem`'s portable
//! implementation (formally verified, pure Rust), called explicitly through
//! `mlkem768::portable`: the crate's build script turns on its NEON
//! (aarch64) and AVX2 (x86_64) backends whatever our Cargo features say, and
//! its top-level functions dispatch to them at run time. Naming the portable
//! instantiation keeps every target, Android aarch64 included, on the
//! verified code.
//!
//! - Encapsulation keys are validated (FIPS 203 section 7.2: length, and every
//!   coefficient reduced mod `q = 3329`) before any use: [`encapsulate`]
//!   refuses an invalid key.
//! - Decapsulation keys and shared secrets are zeroed on drop.
//! - Randomness comes from the OS RNG; the `_with` variants take it
//!   explicitly for tests and vectors.

use libcrux_ml_kem::mlkem768::{self, portable};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::{Zeroize, Zeroizing};

use super::CryptoError;

/// Encapsulation (public) key length.
pub const EK_LEN: usize = 1184;
/// Ciphertext length.
pub const CT_LEN: usize = 1088;
/// Shared secret length.
pub const SS_LEN: usize = 32;
/// Decapsulation (private) key length, in FIPS 203's expanded form.
pub const DK_LEN: usize = 2400;
/// Key generation randomness (`d || z`).
pub const KEYGEN_SEED_LEN: usize = 64;
/// Encapsulation randomness (`m`).
pub const ENCAPS_SEED_LEN: usize = 32;

pub type EncapsKey = [u8; EK_LEN];
pub type Ciphertext = [u8; CT_LEN];
pub type SharedSecret = Zeroizing<[u8; SS_LEN]>;

/// A decapsulation key, zeroed on drop.
pub struct DecapsKey(Box<[u8; DK_LEN]>);

impl Drop for DecapsKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
impl DecapsKey {
    /// A key from its FIPS 203 expanded encoding (for known-answer tests).
    pub(crate) fn from_bytes(dk: &[u8; DK_LEN]) -> Self {
        Self(Box::new(*dk))
    }

    /// The FIPS 203 expanded encoding (for known-answer tests).
    pub(crate) fn bytes(&self) -> &[u8; DK_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for DecapsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecapsKey").finish_non_exhaustive()
    }
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut b = Zeroizing::new([0u8; N]);
    SystemRandom::new()
        .fill(&mut b[..])
        .map_err(|_| CryptoError::Rng)?;
    Ok(b)
}

/// A fresh key pair.
pub fn generate() -> Result<(Box<EncapsKey>, DecapsKey), CryptoError> {
    Ok(generate_with(&*random::<KEYGEN_SEED_LEN>()?))
}

/// The key pair of FIPS 203 `ML-KEM.KeyGen_internal(d, z)`, `seed = d || z`.
pub fn generate_with(seed: &[u8; KEYGEN_SEED_LEN]) -> (Box<EncapsKey>, DecapsKey) {
    let pair = portable::generate_key_pair(*seed);
    let (mut sk, pk) = pair.into_parts();
    let mut dk = Box::new([0u8; DK_LEN]);
    dk.copy_from_slice(&sk[0..]);
    // `MlKemPrivateKey` does not zero itself; scrub our copy.
    sk[0..].zeroize();
    (Box::new(pk.into()), DecapsKey(dk))
}

/// Whether `ek` is a valid encapsulation key (length and modulus check).
pub fn validate(ek: &[u8]) -> bool {
    let Ok(ek) = <&EncapsKey>::try_from(ek) else {
        return false;
    };
    portable::validate_public_key(&ek.into())
}

/// Encapsulates to `ek` (validated first): the ciphertext and shared secret.
pub fn encapsulate(ek: &EncapsKey) -> Result<(Box<Ciphertext>, SharedSecret), CryptoError> {
    encapsulate_with(ek, &*random::<ENCAPS_SEED_LEN>()?)
}

/// FIPS 203 `ML-KEM.Encaps_internal(ek, m)` after validating `ek`.
pub fn encapsulate_with(
    ek: &EncapsKey,
    m: &[u8; ENCAPS_SEED_LEN],
) -> Result<(Box<Ciphertext>, SharedSecret), CryptoError> {
    let ek = mlkem768::MlKem768PublicKey::from(ek);
    if !portable::validate_public_key(&ek) {
        return Err(CryptoError::InvalidPublicKey);
    }
    let (ct, mut ss) = portable::encapsulate(&ek, *m);
    let out = Zeroizing::new(ss);
    ss.zeroize();
    Ok((Box::new(ct.into()), out))
}

/// Decapsulates `ct` with `dk`. Never fails: a wrong ciphertext yields an
/// unrelated (implicitly rejected) secret, which the caller's AEAD catches.
pub fn decapsulate(dk: &DecapsKey, ct: &Ciphertext) -> SharedSecret {
    let mut sk = mlkem768::MlKem768PrivateKey::from(&*dk.0);
    let mut ss = portable::decapsulate(&sk, &ct.into());
    let out = Zeroizing::new(ss);
    ss.zeroize();
    // `MlKemPrivateKey` does not zero itself; scrub our copy.
    sk[0..].zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let (ek, dk) = generate().unwrap();
        assert!(validate(&ek[..]));
        let (ct, ss) = encapsulate(&ek).unwrap();
        assert_eq!(*decapsulate(&dk, &ct), *ss);
        let mut bad = *ct;
        bad[0] ^= 1;
        assert_ne!(*decapsulate(&dk, &bad), *ss, "implicit rejection");
    }

    #[test]
    fn rejects_invalid_keys() {
        let (ek, _) = generate().unwrap();
        assert!(!validate(&ek[..EK_LEN - 1]));
        assert!(!validate(&[ek.as_slice(), &[0]].concat()));
        // A coefficient of 0xfff (>= q) in the first 12-bit slot.
        let mut bad = *ek;
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert!(!validate(&bad));
        assert_eq!(
            encapsulate(&bad).unwrap_err(),
            CryptoError::InvalidPublicKey
        );
    }
}
