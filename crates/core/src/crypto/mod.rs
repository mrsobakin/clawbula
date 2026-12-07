//! Cryptography: the one cipher suite (X25519 + ML-KEM-768, AES-256-GCM,
//! SHA-256, and AES-128 for header protection) and the keys built on it.

mod aead;
pub mod dh;
pub mod hp;
pub mod kem;
#[cfg(test)]
mod kem_tests;
pub mod noise;
#[cfg(test)]
mod noise_psk_tests;
mod psk;

pub use aead::{AeadKey, REJECT_AFTER_MESSAGES, REJECT_HEADROOM, TAG_LEN};
pub use dh::{PRIVATE_LEN, PUBLIC_LEN, SHARED_LEN};
pub use hp::{HP_KEY_LEN, HpKey};
pub use psk::{FALLBACK_AFTER, MAX_PSKS, PSK_LEN, Psk, PskError, PskId, PskSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The counter reached [`REJECT_AFTER_MESSAGES`].
    #[error("message counter exhausted")]
    CounterExhausted,
    #[error("buffer too small")]
    BufferTooSmall,
    #[error("message authentication failed")]
    Decrypt,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid private key")]
    InvalidPrivateKey,
    #[error("bad input point: low order point")]
    DhFailed,
    #[error("random number generator failed")]
    Rng,
}
