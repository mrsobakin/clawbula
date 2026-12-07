//! Handshake messages: building and reading message 1 (`head` + `tail`) and
//! message 2 (`p1` + `p2`) of the hybrid
//! `Noise_IKpsk0_25519_MLKEM768_AESGCM_SHA256` handshake in clawbula's
//! framing (see [`crate::wire`]), and the certificate request that tells an
//! initiator the responder's static key ([`cert_request`]).
//!
//! ```text
//! head:  e~ (32) | sbox (48) | p1box (payload 1 + 16) | mac1 (16)
//! tail:  tail_id (4) | tbox (ek2 + pad + 16)
//! p1:    idx~ (4) | e_r~ (32) | ctbox[..x] | m2mac1 (16)
//! p2:    idx~ (4) | ctbox[x..] | p2box (payload 2 + 16) | m2mac2 (16)
//! ```
//!
//! Payloads are [`HandshakePayload`]s; payload 1 carries the first part of
//! the initiator's fresh ML-KEM key, the tail the rest, and `ctbox` is the
//! encrypted ML-KEM ciphertext, split across `p1` and `p2`. Lengths are
//! chosen so that `p1 <= head` and `p2 <= tail` always (`machine` docs).
//! `m2mac1`/`m2mac2` (keyed from the chaining key after `ss`, over each
//! datagram after its index) let the initiator tell the parts apart and drop
//! forgeries before any DH.
//!
//! Both payloads carry the sender's full DER certificate. Certificates are
//! opaque here: the caller verifies the peer certificate, including that its
//! public key is the Noise static key, before using a result.
//!
//! Initiator: [`Initiator::new`], then [`Initiator::part`] on each reply
//! datagram and [`Initiator::read_msg2`] once both parts are in. Responder:
//! [`read_head`], the caller's checks, [`Head::read_tail`], then
//! [`Msg1::respond`].

pub mod cert_request;
mod machine;

use std::fmt;

pub use crate::codec::HandshakePayload;
pub use crate::crypto::noise::StaticKeys;
pub use crate::crypto::{AeadKey, PskId, PskSet};
#[cfg(test)]
pub(crate) use machine::Fixed;
#[cfg(test)]
pub use machine::head_ephemeral;
pub use machine::{
    Completed, Head, HeadMac, Initiator, MESSAGE_INDEX, MSG1_PAIR_MIN, Msg1, Pad, Pad2, Part,
    head_mac, read_head,
};

/// Everything needed to take part in a handshake: our certificate, static
/// keys and pre-shared keys.
#[derive(Clone)]
pub struct Credential {
    /// Our full DER certificate; its public key is our Noise static key.
    pub cert: Vec<u8>,
    pub keys: StaticKeys,
    pub psks: PskSet,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("cert", &hex::encode(&self.cert))
            .field("keys", &self.keys)
            .field("psks", &self.psks)
            .finish_non_exhaustive()
    }
}

/// Handshake errors. None of them changes any state.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("packet length {0} is not a valid handshake message")]
    BadLength(usize),
    #[error("no accepted pre-shared key opens the handshake")]
    NoMatchingPsk,
    #[error("the reassembled ML-KEM key is invalid")]
    BadKemKey,
    #[error("reading handshake message: {0}")]
    NoiseRead(crate::crypto::noise::NoiseError),
    #[error("writing handshake message: {0}")]
    NoiseWrite(crate::crypto::noise::NoiseError),
    #[error("handshake payload: {0}")]
    Payload(#[from] crate::codec::PayloadError),
    #[error("our certificate is too large for a handshake message ({0} bytes)")]
    CertTooLarge(usize),
}

#[cfg(test)]
mod tests;
