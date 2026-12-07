//! Plaintext payload layout for handshake payloads 1 (in message 1's head)
//! and 2 (in message 2):
//!
//! ```text
//! payload 1: | index (4) | role (1) | epoch (2) | stamp (8) | cert_len (2)
//!            | cert (n) | cands | ek1_len (2) | ek1 | padding
//! payload 2: | index (4) | role (1) | epoch (2) | cert_len (2) | cert (n)
//!            | cands | padding
//! cands:     | count (1) | count * ( fam (1: 4 | 6) | addr (4 | 16) | port (2) )
//! ```
//!
//! All integers are big-endian. `index` is the sender's local session index;
//! `stamp` is the initiator's Unix nanosecond timestamp (strictly increasing
//! per static key for replay protection, see `node::replay`); `role` is the
//! sender's [`RolePreference`] (`clawbula_machines::path::View::leads`);
//! `epoch` is the sender's path decision epoch (low 12 bits; the high 4 are
//! sent as zero and ignored), so a new session starts from the peer's
//! latest decision;
//! `cert` is the full DER certificate, whose public key the receiver checks
//! against the Noise static key; `cands` lists up to [`MAX_CANDS`] underlay
//! addresses; `ek1` is the first part of the initiator's ML-KEM encapsulation
//! key (the tail carries the rest), [`EK1_MIN`]`..=`[`EK1_MAX`] bytes.
//! Trailing zero padding only adjusts datagram size. Protocol versioning is
//! mixed into the PSK-derived keys (`crypto::noise::VERSION`).

use std::net::SocketAddr;

use crate::node::path::MAX_CANDIDATES as MAX_CANDS;
use crate::node::path::{RolePreference, epoch12};
use crate::wire::{EK1_LEN_LEN, EK1_MAX, EK1_MIN, HS_PAYLOAD_FIXED, HS_STAMP_LEN};

/// The encoded length of a candidate: tagged address ([`super::put_addr`])
/// and port.
pub fn cand_len(a: &SocketAddr) -> usize {
    super::addr_len(a.ip().to_canonical()).saturating_add(2)
}

/// The longest [`cand_len`]: an IPv6 candidate.
pub const CAND_MAX_LEN: usize = 1 + 16 + 2;

/// Fixed bytes of payload 1 ([`HS_PAYLOAD_FIXED`] plus the stamp and `ek1_len`).
const MSG1_FIXED: usize = HS_PAYLOAD_FIXED + HS_STAMP_LEN + EK1_LEN_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    #[error("handshake payload is truncated")]
    Truncated,
    #[error("handshake payload carries index 0")]
    ZeroIndex,
    #[error("handshake payload carries no certificate")]
    NoCertificate,
    #[error("certificate too large for a handshake payload")]
    CertTooLarge,
    #[error("handshake payload carries a malformed candidate")]
    BadCandidate,
    #[error("handshake payload carries an unknown role preference")]
    BadRole,
    #[error("handshake payload splits the ML-KEM key out of bounds")]
    BadKemSplit,
}

/// A decoded handshake payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakePayload {
    pub index: u32,
    /// Message 1's stamp; `None` in message 2.
    pub time: Option<u64>,
    pub role: RolePreference,
    /// The sender's path decision epoch (12 bits).
    pub epoch: u16,
    pub cert: Vec<u8>,
    pub cands: Vec<SocketAddr>,
    /// Payload 1's part of the initiator's ML-KEM key; empty in payload 2.
    pub ek1: Vec<u8>,
}

impl HandshakePayload {
    pub fn msg1(
        index: u32,
        time: u64,
        role: RolePreference,
        epoch: u16,
        cert: Vec<u8>,
        cands: Vec<SocketAddr>,
        ek1: Vec<u8>,
    ) -> HandshakePayload {
        HandshakePayload {
            index,
            time: Some(time),
            role,
            epoch: epoch12(epoch),
            cert,
            cands,
            ek1,
        }
    }

    pub fn msg2(
        index: u32,
        role: RolePreference,
        epoch: u16,
        cert: Vec<u8>,
        cands: Vec<SocketAddr>,
    ) -> HandshakePayload {
        HandshakePayload {
            index,
            time: None,
            role,
            epoch: epoch12(epoch),
            cert,
            cands,
            ek1: Vec::new(),
        }
    }

    pub fn encoded_len(&self) -> usize {
        let fixed = if self.time.is_some() {
            MSG1_FIXED
        } else {
            HS_PAYLOAD_FIXED
        };
        let cands = self.cands.iter().take(MAX_CANDS).map(cand_len);
        let ek1 = if self.time.is_some() {
            self.ek1.len()
        } else {
            0
        };
        cands.fold(
            fixed.saturating_add(self.cert.len()).saturating_add(ek1),
            usize::saturating_add,
        )
    }

    /// Appends the encoding and `pad` zero bytes of padding to `out`.
    pub fn encode(&self, out: &mut Vec<u8>, pad: usize) -> Result<(), PayloadError> {
        let cert_len = u16::try_from(self.cert.len()).map_err(|_| PayloadError::CertTooLarge)?;
        out.reserve(self.encoded_len().saturating_add(pad));
        out.extend_from_slice(&self.index.to_be_bytes());
        out.push(self.role as u8);
        out.extend_from_slice(&epoch12(self.epoch).to_be_bytes());
        if let Some(t) = self.time {
            out.extend_from_slice(&t.to_be_bytes());
        }
        out.extend_from_slice(&cert_len.to_be_bytes());
        out.extend_from_slice(&self.cert);
        encode_cands(out, &self.cands);
        if self.time.is_some() {
            if !(EK1_MIN..=EK1_MAX).contains(&self.ek1.len()) {
                return Err(PayloadError::BadKemSplit);
            }
            let n = u16::try_from(self.ek1.len()).map_err(|_| PayloadError::BadKemSplit)?;
            out.extend_from_slice(&n.to_be_bytes());
            out.extend_from_slice(&self.ek1);
        }
        out.resize(out.len().saturating_add(pad), 0);
        Ok(())
    }

    /// Decodes a payload, payload 1 if `stamped`; trailing bytes are
    /// padding.
    pub fn decode(b: &[u8], stamped: bool) -> Result<HandshakePayload, PayloadError> {
        use PayloadError::Truncated;
        let fixed = if stamped {
            MSG1_FIXED
        } else {
            HS_PAYLOAD_FIXED
        };
        if b.len() < fixed {
            return Err(Truncated);
        }
        let (index, b) = b.split_first_chunk().ok_or(Truncated)?;
        let index = u32::from_be_bytes(*index);
        if index == 0 {
            return Err(PayloadError::ZeroIndex);
        }
        let (role, b) = b.split_first().ok_or(Truncated)?;
        let role = match role {
            0 => RolePreference::Lead,
            1 => RolePreference::Either,
            2 => RolePreference::Follow,
            _ => return Err(PayloadError::BadRole),
        };
        let (epoch, b) = b.split_first_chunk().ok_or(Truncated)?;
        let epoch = epoch12(u16::from_be_bytes(*epoch));
        let (time, b) = match stamped {
            true => {
                let (t, b) = b.split_first_chunk().ok_or(Truncated)?;
                (Some(u64::from_be_bytes(*t)), b)
            }
            false => (None, b),
        };
        let (cert_len, b) = b.split_first_chunk().ok_or(Truncated)?;
        let (cert, b) = b
            .split_at_checked(usize::from(u16::from_be_bytes(*cert_len)))
            .ok_or(Truncated)?;
        if cert.is_empty() {
            return Err(PayloadError::NoCertificate);
        }
        let (cands, b) = decode_cands(b)?;
        let ek1 = match stamped {
            true => {
                let (n, b) = b.split_first_chunk().ok_or(Truncated)?;
                let n = usize::from(u16::from_be_bytes(*n));
                if !(EK1_MIN..=EK1_MAX).contains(&n) {
                    return Err(PayloadError::BadKemSplit);
                }
                b.get(..n).ok_or(Truncated)?.to_vec()
            }
            false => Vec::new(),
        };
        Ok(HandshakePayload {
            index,
            time,
            role,
            epoch,
            cert: cert.to_vec(),
            cands,
            ek1,
        })
    }
}

/// Appends a candidate list (`cands` in the module docs): the first
/// [`MAX_CANDS`] of `cands`. Also a punch request's body.
pub fn encode_cands(out: &mut Vec<u8>, cands: &[SocketAddr]) {
    let cands = cands.get(..MAX_CANDS).unwrap_or(cands);
    out.push(cands.len() as u8);
    for a in cands {
        super::put_addr(out, a.ip().to_canonical());
        out.extend_from_slice(&a.port().to_be_bytes());
    }
}

/// Reads a candidate list; returns it and what follows.
pub fn decode_cands(b: &[u8]) -> Result<(Vec<SocketAddr>, &[u8]), PayloadError> {
    use PayloadError::Truncated;
    let (&count, mut rest) = b.split_first().ok_or(Truncated)?;
    let count = usize::from(count);
    if count > MAX_CANDS {
        return Err(PayloadError::BadCandidate);
    }
    let mut cands = Vec::with_capacity(count);
    for _ in 0..count {
        let (ip, r) = match super::split_addr(rest) {
            Some(x) => x,
            None if rest.first().is_some_and(|f| !matches!(f, 4 | 6)) => {
                return Err(PayloadError::BadCandidate);
            }
            None => return Err(Truncated),
        };
        let (port, r) = r.split_first_chunk().ok_or(Truncated)?;
        cands.push(SocketAddr::new(
            ip.to_canonical(),
            u16::from_be_bytes(*port),
        ));
        rest = r;
    }
    Ok((cands, rest))
}
