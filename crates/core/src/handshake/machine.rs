//! The two sides of a handshake, and its datagram sizes.
//!
//! # Sizes
//!
//! Every pre-session datagram is at most [`HS_MAX`] (1,100 B). The initiator
//! picks its lengths without regard to the responder's certificate, so a
//! stale or large peer certificate never stalls a handshake and lengths leak
//! nothing about the peer:
//!
//! - `ek1` uniformly in `[EK1_MIN, min(EK1_MAX - cert - cands, 804)]`;
//! - `head` uniformly in `[max(HS_FLOOR, head_min), HS_MAX]`;
//! - `tail` uniformly in `[max(HS_FLOOR, tail_min, 2034 - head), HS_MAX]`.
//!
//! So `head, tail >= 935` and `head + tail >= 2034`, which the responder
//! requires of every message 1 (a head shorter than `HS_FLOOR` is junk, see
//! [`wire::MSG1_MIN`], and [`Head::read_tail`] refuses a shorter tail or
//! pair). It answers with `p1 <= head` and `p2 <= tail` (no
//! amplification): with `R = cert_r + cands_r <= 832`, `p1 + p2 = 1202 + R +
//! pad`, and the split `x` (encrypted ciphertext bytes in `p1`) ranges over
//! `[max(X_MIN, P2_BASE + R - tail), min(X_MAX, head - P1_BASE)]`, which is
//! never empty under those bounds: every reply carries all candidates.

use std::net::SocketAddr;

use super::{Credential, HandshakeError};
use crate::codec::{HandshakePayload, cand_len};
use crate::crypto::dh::PublicKey;
use crate::crypto::kem::{self, DecapsKey, EK_LEN};
use crate::crypto::noise::{self, CTBOX_LEN, HandshakeState, MAC_LEN, NoiseError, SplitKeys};
use crate::crypto::{HpKey, PUBLIC_LEN, Psk, PskId, TAG_LEN};
use crate::node::path::MAX_CANDIDATES as MAX_CANDS;
use crate::node::path::RolePreference;
use crate::wire::{
    self, EK1_MAX, EK1_MIN, HEAD_BASE, HS_FLOOR, HS_MAX, INDEX_LEN, P1_BASE, P2_BASE, TAIL_BASE,
    X_MAX, X_MIN,
};

/// The largest `ek1` an initiator picks (so that a tail of `HS_FLOOR` or more
/// always has room for at least some padding).
const EK1_PICK_MAX: usize = 804;
/// Every head and tail together are at least this long, so a reply with the
/// largest certificate and all candidates fits: `P1_BASE + P2_BASE +
/// MAX_CERT_DER + MAX_CANDS_BODY`.
pub const MSG1_PAIR_MIN: usize = 2034;
/// The most padding a responder adds to `p2`.
const P2_PAD_MAX: usize = 64;
const _: () = assert!(
    MSG1_PAIR_MIN == P1_BASE + P2_BASE + crate::cert::MAX_CERT_DER + crate::wire::MAX_CANDS_BODY
);
const _: () =
    assert!(HS_FLOOR >= P2_BASE - X_MAX + crate::cert::MAX_CERT_DER + crate::wire::MAX_CANDS_BODY);
const _: () = assert!(EK_LEN - EK1_PICK_MAX + TAIL_BASE <= HS_FLOOR);

/// Message 1 lengths: random (production) or fixed (tests and vectors,
/// clamped to what is valid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pad {
    Random,
    Fixed {
        ek1: usize,
        head: usize,
        tail: usize,
    },
}

/// Message 2 split and padding: random or fixed (clamped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pad2 {
    Random,
    Fixed { x: usize, pad: usize },
}

fn pick(fixed: Option<usize>, (lo, hi): (usize, usize)) -> usize {
    match fixed {
        None => crate::random::in_range(lo, hi),
        Some(n) => n.clamp(lo, hi.max(lo)),
    }
}

#[derive(Debug)]
pub struct Completed {
    pub keys: SplitKeys,
    pub initiator: bool,
    /// The role preference we sent.
    pub role: RolePreference,
    pub peer: HandshakePayload,
    pub peer_static: PublicKey,
    pub local_index: u32,
    pub psk_id: PskId,
}

/// Handshake messages before the data plane's counters start.
pub const MESSAGE_INDEX: u64 = 2;

/// Which datagram of message 2 a packet is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    P1,
    P2,
}

/// An initiator waiting for message 2. Holds the round's ML-KEM
/// decapsulation key, zeroed when the initiator is dropped.
pub struct Initiator {
    hs: HandshakeState,
    dk: DecapsKey,
    pub local_index: u32,
    pub psk_id: PskId,
    pub head_len: usize,
    pub tail_len: usize,
    pub tail_id: u32,
    role: RolePreference,
    /// Unmasks message 2's index: our own key.
    index_key: HpKey,
}

impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator")
            .field("local_index", &self.local_index)
            .field("psk_id", &self.psk_id)
            .finish_non_exhaustive()
    }
}

fn cands_len(cands: &[SocketAddr]) -> usize {
    cands.iter().map(cand_len).sum()
}

/// Test hooks for deterministic messages: our ephemeral key, ML-KEM key
/// generation seed and encapsulation randomness.
#[derive(Default)]
pub(crate) struct Fixed {
    #[cfg(test)]
    pub eph: Option<crate::crypto::dh::PrivateKey>,
    #[cfg(test)]
    pub kem_seed: Option<[u8; kem::KEYGEN_SEED_LEN]>,
    #[cfg(test)]
    pub encaps: Option<[u8; kem::ENCAPS_SEED_LEN]>,
    /// Sends an encapsulation key whose first coefficient is `0xfff`
    /// (not reduced mod `q`): a tail that opens but fails validation.
    #[cfg(test)]
    pub bad_ek: bool,
}

impl Fixed {
    fn apply(&mut self, _hs: &mut HandshakeState) {
        #[cfg(test)]
        {
            if let Some(e) = self.eph.take() {
                _hs.inject_ephemeral(e);
            }
            if let Some(m) = self.encaps.take() {
                _hs.inject_encaps(m);
            }
        }
    }

    fn kem(&mut self) -> Result<(Box<kem::EncapsKey>, DecapsKey), HandshakeError> {
        #[cfg(test)]
        if let Some(seed) = self.kem_seed.take() {
            return Ok(kem::generate_with(&seed));
        }
        #[cfg(test)]
        if self.bad_ek {
            let (mut ek, dk) =
                kem::generate().map_err(|e| HandshakeError::NoiseWrite(NoiseError::Kem(e)))?;
            ek[0] = 0xff;
            ek[1] |= 0x0f;
            return Ok((ek, dk));
        }
        kem::generate().map_err(|e| HandshakeError::NoiseWrite(NoiseError::Kem(e)))
    }
}

impl Initiator {
    /// Builds message 1 (head and tail) for responder `rs` with timestamp
    /// `time`, `role` preference, path decision `epoch`, up to [`MAX_CANDS`]
    /// underlay candidates, and a fresh ML-KEM key pair.
    pub fn new(
        cred: &Credential,
        psk: &Psk,
        rs: &PublicKey,
        local_index: u32,
        (time, role, epoch): (u64, RolePreference, u16),
        cands: &[SocketAddr],
        pad: Pad,
    ) -> Result<(Initiator, Vec<u8>, Vec<u8>), HandshakeError> {
        let hello = (time, role, epoch);
        Self::new_with(
            cred,
            psk,
            rs,
            local_index,
            hello,
            cands,
            pad,
            Fixed::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with(
        cred: &Credential,
        psk: &Psk,
        rs: &PublicKey,
        local_index: u32,
        (time, role, epoch): (u64, RolePreference, u16),
        cands: &[SocketAddr],
        pad: Pad,
        mut fixed: Fixed,
    ) -> Result<(Initiator, Vec<u8>, Vec<u8>), HandshakeError> {
        #[cfg(test)]
        crate::node::released::witness::crypto("building message 1");
        let cert = &cred.cert;
        if cert.len() > wire::MAX_HANDSHAKE_CERT {
            return Err(HandshakeError::CertTooLarge(cert.len()));
        }
        let cands = fit(
            &cands[..cands.len().min(MAX_CANDS)],
            EK1_MAX - EK1_MIN - cert.len(),
        );
        let (ek1_f, head_f, tail_f) = match pad {
            Pad::Random => (None, None, None),
            Pad::Fixed { ek1, head, tail } => (Some(ek1), Some(head), Some(tail)),
        };
        let room = EK1_MAX - cert.len() - cands_len(cands);
        let ek1_len = pick(ek1_f, (EK1_MIN, room.min(EK1_PICK_MAX)));
        let head_min = HEAD_BASE + cert.len() + cands_len(cands) + ek1_len;
        let head_len = pick(head_f, (HS_FLOOR.max(head_min), HS_MAX));
        let tail_min = TAIL_BASE + EK_LEN - ek1_len;
        let tail_lo = HS_FLOOR.max(tail_min).max(MSG1_PAIR_MIN - head_len);
        let tail_len = pick(tail_f, (tail_lo, HS_MAX));

        let (ek, dk) = fixed.kem()?;
        let (ek1, ek2) = ek.split_at(ek1_len);
        let mut payload = Vec::with_capacity(head_len);
        HandshakePayload::msg1(
            local_index,
            time,
            role,
            epoch,
            cert.clone(),
            cands.to_vec(),
            ek1.to_vec(),
        )
        .encode(&mut payload, head_len - head_min)?;
        let mut hs = HandshakeState::initiator(psk.keys(), &cred.keys, rs);
        fixed.apply(&mut hs);
        let mut head = Vec::with_capacity(head_len);
        let tail_id = hs
            .write_head(&mut head, &payload)
            .map_err(HandshakeError::NoiseWrite)?;
        debug_assert_eq!(head.len(), head_len);
        let mut plain = zeroize::Zeroizing::new(vec![0u8; tail_len - TAIL_BASE]);
        plain[..ek2.len()].copy_from_slice(ek2);
        let mut tail = Vec::with_capacity(tail_len);
        tail.extend_from_slice(&tail_id.to_be_bytes());
        hs.write_tail(&mut tail, &plain)
            .map_err(HandshakeError::NoiseWrite)?;
        debug_assert_eq!(tail.len(), tail_len);
        Ok((
            Initiator {
                hs,
                dk,
                local_index,
                psk_id: psk.id(),
                head_len,
                tail_len,
                tail_id,
                role,
                index_key: wire::index_key(cred.keys.public()),
            },
            head,
            tail,
        ))
    }

    /// Which part of message 2 `packet` is, if it carries our masked index,
    /// its MAC verifies and it is no longer than the message 1 datagram it
    /// answers. Never changes the initiator.
    pub fn part(&self, packet: &[u8]) -> Option<Part> {
        if wire::unmasked_index(&self.index_key, packet) != Some(self.local_index) {
            return None;
        }
        let n = packet.len();
        let (body, mac) = packet
            .get(INDEX_LEN..)?
            .split_at_checked(n.checked_sub(INDEX_LEN + MAC_LEN)?)?;
        let fits = |p: Part| match p {
            Part::P1 => (P1_BASE + X_MIN..=self.head_len).contains(&n),
            Part::P2 => (P2_BASE - X_MAX..=self.tail_len).contains(&n),
        };
        [(Part::P1, &b"p1"[..]), (Part::P2, b"p2")]
            .into_iter()
            .find(|(p, label)| {
                fits(*p)
                    && self
                        .hs
                        .m2_mac(label, body)
                        .is_some_and(|m| noise::constant_time_eq(&m, mac))
            })
            .map(|(p, _)| p)
    }

    /// Reads message 2 from its two verified parts ([`Initiator::part`]), as
    /// they came. Works on a copy, so a mismatched pair (halves of two
    /// replies) leaves the initiator ready for the genuine one.
    pub fn read_msg2(&self, p1: &[u8], p2: &[u8]) -> Result<Completed, HandshakeError> {
        #[cfg(test)]
        crate::node::released::witness::crypto("reading message 2");
        if self.part(p1) != Some(Part::P1) {
            return Err(HandshakeError::BadLength(p1.len()));
        }
        if self.part(p2) != Some(Part::P2) {
            return Err(HandshakeError::BadLength(p2.len()));
        }
        let x = p1.len() - P1_BASE;
        let rest = CTBOX_LEN - x;
        let p2_body = &p2[INDEX_LEN..p2.len() - MAC_LEN];
        if !(X_MIN..=X_MAX).contains(&x) || p2_body.len() < rest + TAG_LEN {
            return Err(HandshakeError::BadLength(p2.len()));
        }
        let mut e_ct = Vec::with_capacity(PUBLIC_LEN + CTBOX_LEN);
        e_ct.extend_from_slice(&p1[INDEX_LEN..p1.len() - MAC_LEN]);
        e_ct.extend_from_slice(&p2_body[..rest]);
        let mut hs = self.hs.clone();
        let mut plain = Vec::with_capacity(p2.len());
        let keys = hs
            .read_msg2(&mut plain, &e_ct, &p2_body[rest..], &self.dk)
            .map_err(HandshakeError::NoiseRead)?;
        let peer = HandshakePayload::decode(&plain, false)?;
        let peer_static = *hs.peer_static().expect("the initiator knows it");
        Ok(Completed {
            keys,
            initiator: true,
            role: self.role,
            peer,
            peer_static,
            local_index: self.local_index,
            psk_id: self.psk_id,
        })
    }
}

/// A head for us under an accepted PSK whose MAC verified (no DH yet):
/// identifies copies of a head already handled, and reads under that PSK
/// alone without computing its MAC again ([`HeadMac::read`]).
pub struct HeadMac<'a> {
    maced: noise::MacedHead<'a>,
    psk_id: PskId,
    len: usize,
}

impl HeadMac<'_> {
    /// The initiator's ephemeral key, unmasked.
    pub fn ephemeral(&self) -> &PublicKey {
        self.maced.ephemeral()
    }

    /// Reads the head (DHs, payload).
    pub fn read(self) -> Result<Head, HandshakeError> {
        #[cfg(test)]
        crate::node::released::witness::crypto("reading a head");
        let mut plain = Vec::with_capacity(self.len);
        let hs = self
            .maced
            .read(&mut plain)
            .map_err(HandshakeError::NoiseRead)?;
        let payload = HandshakePayload::decode(&plain, true)?;
        Ok(Head {
            hs,
            payload,
            psk_id: self.psk_id,
            len: self.len,
        })
    }
}

/// `packet` as a head for us under one of `cred`'s accepted PSKs (at most
/// [`MAX_PSKS`](crate::crypto::MAX_PSKS)), if its MAC verifies under one.
/// MACs only, no DH.
pub fn head_mac<'a>(cred: &'a Credential, packet: &'a [u8]) -> Option<HeadMac<'a>> {
    if !wire::is_msg1_len(packet.len()) {
        return None;
    }
    cred.psks.accepted().iter().find_map(|psk| {
        let maced = noise::mac_head(psk.keys(), &cred.keys, packet)?;
        Some(HeadMac {
            maced,
            psk_id: psk.id(),
            len: packet.len(),
        })
    })
}

/// The unmasked `e` of `packet` if it is a head for us under an accepted
/// PSK (MAC only, no DH).
#[cfg(test)]
pub fn head_ephemeral(cred: &Credential, packet: &[u8]) -> Option<PublicKey> {
    head_mac(cred, packet).map(|m| *m.ephemeral())
}

/// A decrypted message 1 head. Authenticates the initiator's static key, but
/// callers must still enforce replay protection on [`Head::stamp`]; nothing
/// is final until its tail arrives ([`Head::read_tail`]).
pub struct Head {
    hs: HandshakeState,
    payload: HandshakePayload,
    psk_id: PskId,
    len: usize,
}

impl std::fmt::Debug for Head {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Head")
            .field("psk_id", &self.psk_id)
            .field("initiator_index", &self.payload.index)
            .finish_non_exhaustive()
    }
}

/// Tries each accepted PSK in `cred` (at most
/// [`MAX_PSKS`](crate::crypto::MAX_PSKS)) against `packet` as a head. MAC
/// mismatch skips the key without performing any DH.
pub fn read_head(cred: &Credential, packet: &[u8]) -> Result<Head, HandshakeError> {
    if !wire::is_msg1_len(packet.len()) {
        return Err(HandshakeError::BadLength(packet.len()));
    }
    head_mac(cred, packet)
        .ok_or(HandshakeError::NoMatchingPsk)?
        .read()
}

impl Head {
    /// The initiator's static key, proven by the head.
    pub fn peer_static(&self) -> &PublicKey {
        self.hs.peer_static().expect("the head was read")
    }

    pub fn payload(&self) -> &HandshakePayload {
        &self.payload
    }

    /// The initiator's stamp.
    pub fn stamp(&self) -> u64 {
        self.payload.time.expect("payload 1 is stamped")
    }

    /// The initiator's role preference.
    #[cfg(test)]
    pub fn role(&self) -> RolePreference {
        self.payload.role
    }

    pub fn psk_id(&self) -> PskId {
        self.psk_id
    }

    /// The initiator's ephemeral key: the same in every copy of the head,
    /// another in each new one.
    pub fn ephemeral(&self) -> &PublicKey {
        self.hs.peer_ephemeral().expect("the head was read")
    }

    /// The tail id the tail must start with.
    pub fn tail_id(&self) -> u32 {
        self.hs.tail_id()
    }

    /// The head's length on the wire.
    pub fn wire_len(&self) -> usize {
        self.len
    }

    /// A copy with another tail id and initiator keys. Tests only.
    #[cfg(test)]
    pub(crate) fn relabeled(&self, tail_id: u32, e: PublicKey, s: PublicKey) -> Head {
        let mut hs = self.hs.clone();
        hs.relabel(tail_id, e, s);
        Head {
            hs,
            payload: self.payload.clone(),
            psk_id: self.psk_id,
            len: self.len,
        }
    }

    /// Reads the tail that completes this head: its tail id, its length
    /// (at least [`HS_FLOOR`], and [`MSG1_PAIR_MIN`] with the head, so every
    /// reply fits), its AEAD, and the reassembled ML-KEM key's validity
    /// (FIPS 203 modulus check). Works on a copy, so a forged tail changes
    /// nothing.
    pub fn read_tail(&self, tail: &[u8]) -> Result<Msg1, HandshakeError> {
        #[cfg(test)]
        crate::node::released::witness::crypto("reading a tail");
        if wire::index(tail) != Some(self.tail_id())
            || !(HS_FLOOR..=HS_MAX).contains(&tail.len())
            || self.len + tail.len() < MSG1_PAIR_MIN
        {
            return Err(HandshakeError::BadLength(tail.len()));
        }
        let mut hs = self.hs.clone();
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(tail.len()));
        hs.read_tail(&mut plain, &tail[INDEX_LEN..])
            .map_err(HandshakeError::NoiseRead)?;
        let ek1 = &self.payload.ek1;
        let ek2 = plain
            .get(..EK_LEN - ek1.len())
            .ok_or(HandshakeError::BadLength(tail.len()))?;
        let ek = [&ek1[..], ek2].concat();
        if !kem::validate(&ek) {
            return Err(HandshakeError::BadKemKey);
        }
        Ok(Msg1 {
            hs,
            payload: self.payload.clone(),
            psk_id: self.psk_id,
            ek,
            head_len: self.len,
            tail_len: tail.len(),
        })
    }
}

/// A complete, decrypted message 1 with a valid ML-KEM key.
pub struct Msg1 {
    hs: HandshakeState,
    payload: HandshakePayload,
    psk_id: PskId,
    ek: Vec<u8>,
    head_len: usize,
    tail_len: usize,
}

impl std::fmt::Debug for Msg1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Msg1")
            .field("psk_id", &self.psk_id)
            .field("initiator_index", &self.payload.index)
            .finish_non_exhaustive()
    }
}

impl Msg1 {
    /// The initiator's static key.
    pub fn peer_static(&self) -> &PublicKey {
        self.hs.peer_static().expect("message 1 was read")
    }

    pub fn payload(&self) -> &HandshakePayload {
        &self.payload
    }

    /// Builds message 2 (`p1`, `p2`), with our `role` preference and path
    /// decision `epoch` and carrying our first [`MAX_CANDS`] candidates
    /// `cands`, `p1` no longer than the head and `p2` no longer than the
    /// tail (always room enough, see the module docs). Each part's index is
    /// masked with the initiator's index key.
    pub fn respond(
        self,
        cred: &Credential,
        (local_index, role, epoch): (u32, RolePreference, u16),
        cands: &[SocketAddr],
        pad: Pad2,
    ) -> Result<(Vec<u8>, Vec<u8>, Completed), HandshakeError> {
        self.respond_with(
            cred,
            (local_index, role, epoch),
            cands,
            pad,
            Fixed::default(),
        )
    }

    pub(crate) fn respond_with(
        mut self,
        cred: &Credential,
        (local_index, role, epoch): (u32, RolePreference, u16),
        cands: &[SocketAddr],
        pad: Pad2,
        mut fixed: Fixed,
    ) -> Result<(Vec<u8>, Vec<u8>, Completed), HandshakeError> {
        #[cfg(test)]
        crate::node::released::witness::crypto("building message 2");
        let cert = &cred.cert;
        let (head, tail) = (self.head_len, self.tail_len);
        let cands = &cands[..cands.len().min(MAX_CANDS)];
        let r = cert.len() + cands_len(cands);
        let x_hi = X_MAX.min(head.saturating_sub(P1_BASE));
        let x_lo = X_MIN.max((P2_BASE + r).saturating_sub(tail));
        // Never empty for a read message 1 and a certificate of at most
        // `MAX_CERT_DER` (module docs); a caller bug otherwise.
        if x_lo > x_hi {
            return Err(HandshakeError::BadLength(tail));
        }
        let (x_f, pad_f) = match pad {
            Pad2::Random => (None, None),
            Pad2::Fixed { x, pad } => (Some(x), Some(pad)),
        };
        let x = pick(x_f, (x_lo, x_hi));
        let p2_min = P2_BASE - x + r;
        let pad2 = pick(pad_f, (0, P2_PAD_MAX.min(tail - p2_min)));
        let mut payload = Vec::with_capacity(p2_min + pad2);
        HandshakePayload::msg2(local_index, role, epoch, cert.clone(), cands.to_vec())
            .encode(&mut payload, pad2)?;
        fixed.apply(&mut self.hs);
        let mut out = Vec::with_capacity(noise::MSG2_OVERHEAD + payload.len());
        let keys = self
            .hs
            .write_msg2(&mut out, &self.ek, &payload)
            .map_err(HandshakeError::NoiseWrite)?;
        let (a, b) = out.split_at(PUBLIC_LEN + x);
        let index = self.payload.index.to_be_bytes();
        let frame = |label: &[u8], body: &[u8]| {
            let mac = self.hs.m2_mac(label, body).expect("after the head");
            [&index[..], body, &mac].concat()
        };
        let (mut p1, mut p2) = (frame(b"p1", a), frame(b"p2", b));
        debug_assert!(p1.len() <= head && p2.len() <= tail);
        debug_assert_eq!(p2.len(), p2_min + pad2);
        let peer_static = *self.peer_static();
        // Each part masks its own index, after its MAC (which skips it); both
        // are long enough (`X_MIN`, `X_MAX`).
        let key = wire::index_key(&peer_static);
        if !wire::mask_index(&key, &mut p1) || !wire::mask_index(&key, &mut p2) {
            return Err(HandshakeError::BadLength(p2.len()));
        }
        Ok((
            p1,
            p2,
            Completed {
                keys,
                initiator: false,
                role,
                peer: self.payload,
                peer_static,
                local_index,
                psk_id: self.psk_id,
            },
        ))
    }
}

/// The first candidates that fit in `room` bytes.
fn fit(cands: &[SocketAddr], room: usize) -> &[SocketAddr] {
    let mut used = 0;
    let n = cands
        .iter()
        .take_while(|a| {
            used += cand_len(a);
            used <= room
        })
        .count();
    &cands[..n]
}
