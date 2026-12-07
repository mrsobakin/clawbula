//! Binary encodings for encrypted inner payloads: [`HandshakePayload`],
//! underlay candidate lists ([`encode_cands`], shared by handshakes, punch
//! requests, and test replies), relay control messages
//! ([`encode_relay_control`]), and address book sync messages ([`book`]).
//! All decoders are bounds-checked and panic-free: they take
//! attacker-chosen bytes, so the module denies indexing, slicing, unchecked
//! arithmetic, and `unwrap`/`expect`.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

pub mod book;
mod handshake;
mod relay;
#[cfg(test)]
mod tests;

pub use handshake::{HandshakePayload, PayloadError, cand_len, decode_cands, encode_cands};
pub use relay::{decode_relay_control, encode_relay_control};
