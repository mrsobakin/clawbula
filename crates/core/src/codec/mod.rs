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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The one tagged address encoding of every inner message but the relay
/// prefix (fixed 16 bytes, swapped in place): `fam (1: 4 | 6) | addr (4 |
/// 16)`. Candidates follow it with a port (and canonicalize a v4-mapped
/// address first); book messages use it as is.
pub fn put_addr(out: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => {
            out.push(4);
            out.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            out.push(6);
            out.extend_from_slice(&a.octets());
        }
    }
}

/// The encoded length of `a` ([`put_addr`]).
pub fn addr_len(a: IpAddr) -> usize {
    match a {
        IpAddr::V4(_) => 1 + 4,
        IpAddr::V6(_) => 1 + 16,
    }
}

/// Reads a tagged address ([`put_addr`]) and returns it with what follows,
/// or `None` if `b` is truncated or the family unknown.
pub fn split_addr(b: &[u8]) -> Option<(IpAddr, &[u8])> {
    let (&fam, b) = b.split_first()?;
    match fam {
        4 => {
            let (a, b) = b.split_first_chunk::<4>()?;
            Some((IpAddr::V4(Ipv4Addr::from(*a)), b))
        }
        6 => {
            let (a, b) = b.split_first_chunk::<16>()?;
            Some((IpAddr::V6(Ipv6Addr::from(*a)), b))
        }
        _ => None,
    }
}
