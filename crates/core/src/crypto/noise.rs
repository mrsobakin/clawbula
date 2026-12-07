//! A minimal hybrid Noise handshake:
//! `Noise_IKpsk0_25519_MLKEM768_AESGCM_SHA256` with an empty prologue. It is
//! IKpsk0 (`<- s` / `...` / `-> psk, e, es, s, ss` / `<- e, ee, se`) plus an
//! ephemeral ML-KEM-768 exchange: the initiator sends a fresh encapsulation
//! key `ek` encrypted under the `ss` key, and the responder encapsulates to it
//! and mixes the shared secret into the chaining key before its payload and
//! the split, so the transport keys stay secret even from a holder of the
//! network key and every X25519 secret (harvest-now-decrypt-later).
//!
//! ```text
//! Init:       MixHash(b""), MixHash(rs), MixKeyAndHash(psk)
//! head:       e (MixHash, MixKey), es, s, ss, [tail id], payload_1, mac1
//! tail:       EncryptAndHash(ek2 || pad)                 (k2, nonce 1)
//! message 2:  e (MixHash, MixKey), ee, se, EncryptAndHash(ct),
//!             MixKey(ML-KEM shared secret), payload_2, Split
//! ```
//!
//! - Message 1 is two datagrams, `head` and `tail`, because `ek` (1,184 B)
//!   does not fit beside a certificate in one; the head carries `ek`'s first
//!   part inside payload 1 (the caller's framing), the tail the rest. The
//!   tail id and message 2's MAC key ([`HandshakeState::tail_id`],
//!   [`HandshakeState::m2_mac`]) come from the chaining key right after `ss`.
//! - Messages go out unframed; the caller adds headers, indexes and splits
//!   message 2 into its two datagrams.
//! - Ephemeral keys go on the wire masked ([`EphemeralMask`]), because a bare
//!   X25519 key is recognizable: about half of all 32-byte strings are not
//!   curve points. Noise itself hashes the unmasked key. ML-KEM keys and
//!   ciphertexts only ever travel inside AEAD.
//! - The head ends in a MAC ([`MAC_LEN`]) keyed by the network key and the
//!   responder's static key: IK's first AEAD comes after a DH, so the MAC is
//!   what lets a responder drop junk, other networks' messages and messages
//!   for an old static key of its own without any DH. It is framing, not
//!   Noise: the transcript does not hash it.
//! - A message that fails to read changes nothing: reading works on a copy
//!   that is committed only on success.
//! - The classical prefix (init and the head without its MAC) is
//!   cross-tested against `snow` and the whole transcript against a
//!   straight-line reimplementation in `noise_psk_tests.rs`.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use ring::{digest, hkdf, hmac};
use zeroize::Zeroizing;

use super::aead::{AeadKey, TAG_LEN};
use super::dh::{self, PUBLIC_LEN, PrivateKey, PublicKey};
use super::hp::{HP_KEY_LEN, HP_SAMPLE_LEN};
use super::kem::{self, CT_LEN, DecapsKey, EK_LEN};
use super::psk::PSK_LEN;

pub const MAX_MSG_LEN: usize = 65535;
const HASH_LEN: usize = 32;
/// 2^64-1 is reserved.
const MAX_NONCE: u64 = u64::MAX - 1;
/// The MAC at the end of the head.
pub const MAC_LEN: usize = 16;

/// The head without payload: `e`, encrypted `s` with its tag, the payload
/// tag, the MAC.
pub const HEAD_OVERHEAD: usize = PUBLIC_LEN + PUBLIC_LEN + TAG_LEN + TAG_LEN + MAC_LEN;
/// The encrypted ML-KEM ciphertext in message 2.
pub const CTBOX_LEN: usize = CT_LEN + TAG_LEN;
/// Message 2 without payload: `e`, the encrypted ciphertext, the payload tag.
pub const MSG2_OVERHEAD: usize = PUBLIC_LEN + CTBOX_LEN + TAG_LEN;

pub const PROTOCOL_NAME: &str = "Noise_IKpsk0_25519_MLKEM768_AESGCM_SHA256";
pub const SUITE_NAME: &str = "25519_MLKEM768_AESGCM_SHA256";
const _: () = assert!(PROTOCOL_NAME.len() > HASH_LEN, "hashed, not padded");

/// Protocol version mixed into every key derived from the network PSK
/// ([`PskKeys::new`]): the Noise `psk` token, ephemeral masks, and MAC keys.
/// Nodes on different versions cannot authenticate each other, preventing
/// silent incompatibilities without exposing a plaintext version field on the
/// wire or requiring version negotiation. Any breaking wire or rule change
/// bumps this string.
pub const VERSION: &[u8] = b"clawbula 2";

const HP_INFO_I2R: &[u8] = b"clawbula hp i2r";
const HP_INFO_R2I: &[u8] = b"clawbula hp r2i";
const MASK_INFO_MSG1: &[u8] = b"clawbula e mask 1";
const MASK_INFO_MSG2: &[u8] = b"clawbula e mask 2";
const MAC_INFO_MSG1: &[u8] = b"clawbula msg1 mac";
const MAC_INFO_CERT_REQUEST: &[u8] = b"clawbula cert request";
const MAC_INFO_CERT_REPLY: &[u8] = b"clawbula cert reply";
const TAIL_ID_INFO: &[u8] = b"clawbula tail id";
const M2_MAC_INFO: &[u8] = b"clawbula m2 mac";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoiseError {
    #[error("noise: expected to read a message, not write one")]
    NotWriteTurn,
    #[error("noise: expected to write a message, not read one")]
    NotReadTurn,
    #[error("noise: no handshake messages left")]
    NoMessagesLeft,
    #[error("noise: message is too long")]
    MessageTooLong,
    #[error("noise: message is too short")]
    ShortMessage,
    #[error("noise: nonce exhausted, a new handshake is needed")]
    MaxNonce,
    #[error("noise: message 1 MAC does not match")]
    Mac,
    #[error("noise: decryption failed")]
    Decrypt,
    #[error("noise: dh: {0}")]
    Dh(super::CryptoError),
    #[error("noise: ML-KEM: {0}")]
    Kem(super::CryptoError),
}

#[derive(Clone)]
struct SymmetricState {
    k: Option<Zeroizing<[u8; 32]>>,
    n: u64,
    ck: Zeroizing<[u8; HASH_LEN]>,
    h: [u8; HASH_LEN],
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().expect("32-byte HMAC-SHA256")
}

fn hkdf2(ck: &[u8], ikm: &[u8]) -> ([u8; HASH_LEN], [u8; HASH_LEN]) {
    let temp = Zeroizing::new(hmac_sha256(ck, &[ikm]));
    let out1 = hmac_sha256(&temp[..], &[&[1]]);
    let out2 = hmac_sha256(&temp[..], &[&out1, &[2]]);
    (out1, out2)
}

fn hkdf3(ck: &[u8], ikm: &[u8]) -> ([u8; HASH_LEN], [u8; HASH_LEN], [u8; HASH_LEN]) {
    let temp = Zeroizing::new(hmac_sha256(ck, &[ikm]));
    let out1 = hmac_sha256(&temp[..], &[&[1]]);
    let out2 = hmac_sha256(&temp[..], &[&out1, &[2]]);
    let out3 = hmac_sha256(&temp[..], &[&out2, &[3]]);
    (out1, out2, out3)
}

/// Standard HKDF-SHA256 (RFC 5869) with an empty salt.
pub(crate) fn hkdf_sha256(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(ikm);
    let info = [info];
    prk.expand(&info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF output length is valid");
}

fn mix_hash(h: &mut [u8; HASH_LEN], data: &[u8]) {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(h);
    ctx.update(data);
    h.copy_from_slice(ctx.finish().as_ref());
}

impl SymmetricState {
    fn new(protocol_name: &[u8]) -> SymmetricState {
        let mut h = [0u8; HASH_LEN];
        if protocol_name.len() <= HASH_LEN {
            h[..protocol_name.len()].copy_from_slice(protocol_name);
        } else {
            h.copy_from_slice(digest::digest(&digest::SHA256, protocol_name).as_ref());
        }
        SymmetricState {
            k: None,
            n: 0,
            ck: Zeroizing::new(h),
            h,
        }
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = hkdf2(&self.ck[..], ikm);
        self.ck = Zeroizing::new(ck);
        self.k = Some(Zeroizing::new(k));
        self.n = 0;
    }

    fn mix_hash(&mut self, data: &[u8]) {
        mix_hash(&mut self.h, data);
    }

    /// `MixKeyAndHash`, for the `psk` token.
    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (ck, temp_h, temp_k) = hkdf3(&self.ck[..], ikm);
        self.ck = Zeroizing::new(ck);
        self.mix_hash(&temp_h);
        self.k = Some(Zeroizing::new(temp_k));
        self.n = 0;
    }

    /// Appends `plaintext`, encrypted, to `out`.
    fn encrypt_and_hash(&mut self, out: &mut Vec<u8>, plaintext: &[u8]) -> Result<(), NoiseError> {
        let start = out.len();
        let k = self.k.as_ref().expect("psk0 sets a key before any payload");
        if self.n > MAX_NONCE {
            return Err(NoiseError::MaxNonce);
        }
        out.extend_from_slice(plaintext);
        let tag = AeadKey::new(k).seal_raw(self.n, &self.h, &mut out[start..]);
        out.extend_from_slice(&tag);
        self.n += 1;
        mix_hash(&mut self.h, &out[start..]);
        Ok(())
    }

    /// Decrypts `data` and appends the plaintext to `out`.
    fn decrypt_and_hash(&mut self, out: &mut Vec<u8>, data: &[u8]) -> Result<(), NoiseError> {
        let k = self.k.as_ref().expect("psk0 sets a key before any payload");
        if self.n > MAX_NONCE {
            return Err(NoiseError::MaxNonce);
        }
        let start = out.len();
        out.extend_from_slice(data);
        let res = AeadKey::new(k)
            .open_raw(self.n, &self.h, &mut out[start..])
            .map(|p| p.len());
        match res {
            Ok(len) => out.truncate(start + len),
            Err(_) => {
                out.truncate(start);
                return Err(NoiseError::Decrypt);
            }
        }
        self.n += 1;
        self.mix_hash(data);
        Ok(())
    }

    fn split(&self) -> SplitKeys {
        let (k1, k2) = hkdf2(&self.ck[..], &[]);
        let (k1, k2) = (Zeroizing::new(k1), Zeroizing::new(k2));
        let mut hp_i2r = [0u8; HP_KEY_LEN];
        let mut hp_r2i = [0u8; HP_KEY_LEN];
        hkdf_sha256(&self.ck[..], HP_INFO_I2R, &mut hp_i2r);
        hkdf_sha256(&self.ck[..], HP_INFO_R2I, &mut hp_r2i);
        SplitKeys {
            i2r: AeadKey::new(&k1),
            r2i: AeadKey::new(&k2),
            hp_i2r,
            hp_r2i,
        }
    }
}

/// Keys of the finished handshake, plus the header protection keys derived
/// from the final chaining key. Nonce counting is left to the caller.
pub struct SplitKeys {
    pub i2r: AeadKey,
    pub r2i: AeadKey,
    /// Header protection for initiator-to-responder packets.
    pub hp_i2r: [u8; HP_KEY_LEN],
    pub hp_r2i: [u8; HP_KEY_LEN],
}

impl std::fmt::Debug for SplitKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitKeys").finish_non_exhaustive()
    }
}

/// Masks the first 32 bytes (`e`) of a handshake message:
///
/// ```text
/// e on the wire = e XOR (AES-128(k, sample) || AES-128(k, sample XOR 1))
/// ```
///
/// `sample` is the 16 bytes after `e` (the start of the encrypted static key
/// in message 1, of the encrypted payload in message 2), which depend on `e`
/// through `MixKey`, so they never repeat. `k` is derived from the psk with a
/// per-message info string. Masking twice unmasks.
#[derive(Clone)]
pub struct EphemeralMask {
    msg1: Aes128,
    msg2: Aes128,
}

impl EphemeralMask {
    pub fn new(psk: &[u8; PSK_LEN]) -> EphemeralMask {
        let key = |info| {
            let mut k = Zeroizing::new([0u8; 16]);
            hkdf_sha256(&psk[..], info, &mut k[..]);
            Aes128::new((&*k).into())
        };
        EphemeralMask {
            msg1: key(MASK_INFO_MSG1),
            msg2: key(MASK_INFO_MSG2),
        }
    }

    /// XORs the mask into the `e` of `msg` (message 2 without its index).
    /// Messages shorter than [`MASK_MIN_LEN`] are left alone.
    pub fn apply(&self, second: bool, msg: &mut [u8]) {
        if msg.len() < MASK_MIN_LEN {
            return;
        }
        let (e, rest) = msg.split_at_mut(PUBLIC_LEN);
        let sample: [u8; HP_SAMPLE_LEN] = rest[..HP_SAMPLE_LEN].try_into().expect("16 bytes");
        let aes = if second { &self.msg2 } else { &self.msg1 };
        let mut blocks = [aes::Block::from(sample), aes::Block::from(sample)];
        blocks[1][HP_SAMPLE_LEN - 1] ^= 1;
        aes.encrypt_blocks(&mut blocks);
        for (b, m) in e.iter_mut().zip(blocks.iter().flatten()) {
            *b ^= m;
        }
    }
}

impl std::fmt::Debug for EphemeralMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralMask").finish_non_exhaustive()
    }
}

/// The shortest message [`EphemeralMask::apply`] masks: `e` and the sample.
pub const MASK_MIN_LEN: usize = PUBLIC_LEN + HP_SAMPLE_LEN;

fn mac_key(psk: &[u8; PSK_LEN], info: &[u8]) -> hmac::Key {
    let mut k = Zeroizing::new([0u8; HASH_LEN]);
    hkdf_sha256(&psk[..], info, &mut k[..]);
    hmac::Key::new(hmac::HMAC_SHA256, &k[..])
}

fn sign(key: &hmac::Key, parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut ctx = hmac::Context::with_key(key);
    for p in parts {
        ctx.update(p);
    }
    ctx.sign().as_ref().try_into().expect("32-byte HMAC-SHA256")
}

/// Keys derived from a single PSK under [`VERSION`]: the Noise `psk` token,
/// ephemeral key masks, and MAC keys for message 1 and certificate requests
/// (`handshake::cert_request`).
#[derive(Clone)]
pub struct PskKeys {
    psk: Zeroizing<[u8; PSK_LEN]>,
    mask: EphemeralMask,
    mac1: hmac::Key,
    cert_request: hmac::Key,
    cert_reply: hmac::Key,
}

impl PskKeys {
    pub fn new(psk: &[u8; PSK_LEN]) -> PskKeys {
        Self::of_version(psk, VERSION)
    }

    fn of_version(psk: &[u8; PSK_LEN], version: &[u8]) -> PskKeys {
        let mut key = Zeroizing::new([0u8; PSK_LEN]);
        hkdf_sha256(&psk[..], version, &mut key[..]);
        PskKeys {
            mask: EphemeralMask::new(&key),
            mac1: mac_key(&key, MAC_INFO_MSG1),
            cert_request: mac_key(&key, MAC_INFO_CERT_REQUEST),
            cert_reply: mac_key(&key, MAC_INFO_CERT_REPLY),
            psk: key,
        }
    }

    /// The key of the handshake's `psk` token. Tests only.
    #[cfg(test)]
    pub(crate) fn token(&self) -> &[u8; PSK_LEN] {
        &self.psk
    }

    pub fn mask(&self) -> &EphemeralMask {
        &self.mask
    }

    /// The MAC of message 1 `msg` (without its MAC) for the responder whose
    /// static key is `rs`.
    pub fn mac1(&self, rs: &[u8], msg: &[u8]) -> [u8; MAC_LEN] {
        sign(&self.mac1, &[rs, msg])[..MAC_LEN]
            .try_into()
            .expect("16 bytes")
    }

    /// HMAC-SHA256 of `parts` under the certificate request key.
    pub fn cert_request_mac(&self, parts: &[&[u8]]) -> [u8; HASH_LEN] {
        sign(&self.cert_request, parts)
    }

    /// HMAC-SHA256 of `parts` under the certificate reply key.
    pub fn cert_reply_secret(&self, parts: &[&[u8]]) -> Zeroizing<[u8; HASH_LEN]> {
        Zeroizing::new(sign(&self.cert_reply, parts))
    }
}

impl std::fmt::Debug for PskKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PskKeys").finish_non_exhaustive()
    }
}

/// Compares two byte strings in time that depends only on their lengths.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Our static key pair. The private key stays behind the box, so handshake
/// states share it without copies of the secret.
#[derive(Clone)]
pub struct StaticKeys {
    private: std::sync::Arc<PrivateKey>,
    public: PublicKey,
}

impl StaticKeys {
    pub fn new(private: PrivateKey) -> StaticKeys {
        let public = dh::public_key(&private);
        StaticKeys {
            private: std::sync::Arc::new(private),
            public,
        }
    }

    /// A key pair whose halves do not match: someone claiming `public`
    /// without its private key. Tests only.
    #[cfg(test)]
    pub fn forged(private: PrivateKey, public: PublicKey) -> StaticKeys {
        StaticKeys {
            private: std::sync::Arc::new(private),
            public,
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub(crate) fn private(&self) -> &[u8; 32] {
        &self.private
    }
}

impl std::fmt::Debug for StaticKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StaticKeys({})", hex::encode(self.public))
    }
}

/// Where a handshake is: the next message each side writes or reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Before the head.
    Start,
    /// The head is written or read; the tail is next.
    Head,
    /// Message 1 is complete; message 2 is next.
    Tail,
    /// Message 2 is written or read.
    Done,
}

/// Noise handshake state for one side of the hybrid handshake.
#[derive(Clone)]
pub struct HandshakeState {
    ss: SymmetricState,
    s: StaticKeys,
    /// Our ephemeral key pair, once generated (the public key unmasked).
    e: Option<(std::sync::Arc<PrivateKey>, PublicKey)>,
    /// The peer's static key: the responder's from the start, the
    /// initiator's once the head was read.
    rs: Option<PublicKey>,
    /// The peer's ephemeral key, unmasked, once received.
    re: Option<PublicKey>,
    keys: PskKeys,
    initiator: bool,
    stage: Stage,
    /// Derived from the chaining key right after `ss`: the tail id (never 0
    /// on the initiator's side, which rerolls `e` until it is not) and
    /// message 2's MAC key.
    tail_id: u32,
    /// `K_m2`, raw so it is zeroed on drop; the HMAC key is built per use.
    m2_key: Option<Zeroizing<[u8; HASH_LEN]>>,
    #[cfg(test)]
    injected_ephemeral: Option<PrivateKey>,
    #[cfg(test)]
    injected_encaps: Option<[u8; kem::ENCAPS_SEED_LEN]>,
}

impl std::fmt::Debug for HandshakeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeState")
            .field("initiator", &self.initiator)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

/// A head whose `mac1` verified under `keys` for our static key `s` (no DH
/// yet), with its `e` unmasked. Reading it ([`MacedHead::read`]) does not
/// compute `mac1` again: the bytes, key and static key are the ones checked.
pub struct MacedHead<'a> {
    keys: &'a PskKeys,
    s: &'a StaticKeys,
    head: &'a [u8],
    e: PublicKey,
}

impl MacedHead<'_> {
    /// The initiator's ephemeral key, unmasked.
    pub fn ephemeral(&self) -> &PublicKey {
        &self.e
    }

    /// Reads the head as the responder (DHs, payload); appends payload 1 to
    /// `out` and returns the state, ready for the tail.
    pub fn read(&self, out: &mut Vec<u8>) -> Result<HandshakeState, NoiseError> {
        let mut hs = HandshakeState::responder(self.keys, self.s);
        hs.read_head_maced(out, self.head)?;
        Ok(hs)
    }
}

/// `head` as a [`MacedHead`] if its MAC verifies for our static key `s`;
/// `None` (without any DH) otherwise.
pub fn mac_head<'a>(keys: &'a PskKeys, s: &'a StaticKeys, head: &'a [u8]) -> Option<MacedHead<'a>> {
    if head.len() < HEAD_OVERHEAD || head.len() > MAX_MSG_LEN {
        return None;
    }
    let (body, mac) = head.split_at(head.len() - MAC_LEN);
    if !constant_time_eq(&keys.mac1(&s.public, body), mac) {
        return None;
    }
    let mut e = [0u8; MASK_MIN_LEN];
    e.copy_from_slice(&body[..MASK_MIN_LEN]);
    keys.mask.apply(false, &mut e);
    Some(MacedHead {
        keys,
        s,
        head,
        e: e[..PUBLIC_LEN].try_into().ok()?,
    })
}

impl HandshakeState {
    /// The initiator's side of a handshake with the responder whose static
    /// key is `rs`.
    pub fn initiator(keys: &PskKeys, s: &StaticKeys, rs: &PublicKey) -> HandshakeState {
        Self::new(PROTOCOL_NAME, keys, s, Some(*rs))
    }

    /// The responder's side (the pre-message is its own static key).
    pub fn responder(keys: &PskKeys, s: &StaticKeys) -> HandshakeState {
        Self::new(PROTOCOL_NAME, keys, s, None)
    }

    /// Either side under another protocol name: the classical
    /// `Noise_IKpsk0_25519_AESGCM_SHA256` prefix that `snow` can check.
    /// Tests only.
    #[cfg(test)]
    pub(crate) fn named(
        name: &str,
        keys: &PskKeys,
        s: &StaticKeys,
        rs: Option<&PublicKey>,
    ) -> HandshakeState {
        Self::new(name, keys, s, rs.copied())
    }

    fn new(name: &str, keys: &PskKeys, s: &StaticKeys, rs: Option<PublicKey>) -> HandshakeState {
        let mut ss = SymmetricState::new(name.as_bytes());
        ss.mix_hash(&[]); // prologue
        ss.mix_hash(rs.as_ref().unwrap_or(&s.public)); // <- s
        ss.mix_key_and_hash(&keys.psk[..]); // psk
        HandshakeState {
            ss,
            s: s.clone(),
            e: None,
            rs,
            re: None,
            keys: keys.clone(),
            initiator: rs.is_some(),
            stage: Stage::Start,
            tail_id: 0,
            m2_key: None,
            #[cfg(test)]
            injected_ephemeral: None,
            #[cfg(test)]
            injected_encaps: None,
        }
    }

    /// Uses `private` as the next `e` instead of a fresh random key. Tests only.
    #[cfg(test)]
    pub fn inject_ephemeral(&mut self, private: PrivateKey) {
        self.injected_ephemeral = Some(private);
    }

    /// Uses `m` as the ML-KEM encapsulation randomness. Tests only.
    #[cfg(test)]
    pub fn inject_encaps(&mut self, m: [u8; kem::ENCAPS_SEED_LEN]) {
        self.injected_encaps = Some(m);
    }

    /// Relabels a read head: another tail id and peer keys, for tests of
    /// bookkeeping that depends on nothing else. Tests only.
    #[cfg(test)]
    pub(crate) fn relabel(&mut self, tail_id: u32, re: PublicKey, rs: PublicKey) {
        self.tail_id = tail_id;
        self.re = Some(re);
        self.rs = Some(rs);
    }

    /// The peer's static public key: the responder's for the initiator, the
    /// initiator's for the responder once the head was read.
    pub fn peer_static(&self) -> Option<&PublicKey> {
        self.rs.as_ref()
    }

    /// The peer's ephemeral public key (unmasked), once received.
    pub fn peer_ephemeral(&self) -> Option<&PublicKey> {
        self.re.as_ref()
    }

    /// Our ephemeral public key (unmasked), once generated.
    pub fn local_ephemeral(&self) -> Option<&PublicKey> {
        self.e.as_ref().map(|(_, p)| p)
    }

    /// The handshake hash, a channel binding once the handshake is done.
    #[cfg(test)]
    pub fn channel_binding(&self) -> &[u8; 32] {
        &self.ss.h
    }

    /// The tail id: `HKDF(ck after ss, "clawbula tail id")[..4]`, once the
    /// head is written or read.
    pub fn tail_id(&self) -> u32 {
        self.tail_id
    }

    /// `HMAC(K_m2, label || body)[..16]`, `K_m2 = HKDF(ck after ss,
    /// "clawbula m2 mac")`; `None` before the head.
    pub fn m2_mac(&self, label: &[u8], body: &[u8]) -> Option<[u8; MAC_LEN]> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.m2_key.as_deref()?[..]);
        let m = sign(&key, &[label, body]);
        m[..MAC_LEN].try_into().ok()
    }

    /// `MixKey(DH(private, public))`.
    fn mix_dh(&mut self, private: &[u8; 32], public: &PublicKey) -> Result<(), NoiseError> {
        let k = dh::dh(private, public).map_err(NoiseError::Dh)?;
        self.ss.mix_key(&k[..]);
        Ok(())
    }

    /// Derives the tail id and message 2's MAC key from the chaining key
    /// right after `ss`.
    fn after_ss(&mut self) {
        let mut id = [0u8; 4];
        hkdf_sha256(&self.ss.ck[..], TAIL_ID_INFO, &mut id);
        self.tail_id = u32::from_be_bytes(id);
        let mut k = Zeroizing::new([0u8; HASH_LEN]);
        hkdf_sha256(&self.ss.ck[..], M2_MAC_INFO, &mut k[..]);
        self.m2_key = Some(k);
    }

    /// Writes `e` unmasked; the caller masks it once the sample after it
    /// exists. Returns the private key for the DHs that follow.
    fn write_e(&mut self, out: &mut Vec<u8>) -> Result<std::sync::Arc<PrivateKey>, NoiseError> {
        #[cfg(test)]
        let injected = self.injected_ephemeral.take();
        #[cfg(not(test))]
        let injected = None;
        let private = match injected {
            Some(k) => k,
            None => dh::generate_private().map_err(NoiseError::Dh)?,
        };
        let public = dh::public_key(&private);
        let private = std::sync::Arc::new(private);
        self.e = Some((private.clone(), public));
        out.extend_from_slice(&public);
        self.ss.mix_hash(&public);
        self.ss.mix_key(&public);
        Ok(private)
    }

    /// Reads the masked `e` at the start of `msg` (at least [`MASK_MIN_LEN`]).
    fn read_e(&mut self, msg: &[u8]) -> PublicKey {
        let mut head = [0u8; MASK_MIN_LEN];
        head.copy_from_slice(&msg[..MASK_MIN_LEN]);
        self.keys.mask.apply(self.initiator, &mut head);
        let re: PublicKey = head[..PUBLIC_LEN].try_into().expect("32 bytes");
        self.re = Some(re);
        self.ss.mix_hash(&re);
        self.ss.mix_key(&re);
        re
    }

    /// Checks that it is our turn to write or read the message after `stage`.
    fn turn(&self, initiator: bool, stage: Stage, write: bool) -> Result<(), NoiseError> {
        if self.initiator == initiator && self.stage == stage {
            return Ok(());
        }
        Err(match (self.stage, write) {
            (Stage::Done, _) => NoiseError::NoMessagesLeft,
            (_, true) => NoiseError::NotWriteTurn,
            (_, false) => NoiseError::NotReadTurn,
        })
    }

    /// Runs `f` on a copy of the state, committing it only on success; on
    /// error `out` is restored.
    fn atomically<T>(
        &mut self,
        out: &mut Vec<u8>,
        f: impl FnOnce(&mut HandshakeState, &mut Vec<u8>) -> Result<T, NoiseError>,
    ) -> Result<T, NoiseError> {
        let start = out.len();
        let mut next = self.clone();
        match f(&mut next, out) {
            Ok(t) => {
                *self = next;
                Ok(t)
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }

    /// Initiator: appends the head carrying `payload` (payload 1) to `out`
    /// and returns the tail id. Draws a new `e` while the tail id would be 0.
    pub fn write_head(&mut self, out: &mut Vec<u8>, payload: &[u8]) -> Result<u32, NoiseError> {
        self.turn(true, Stage::Start, true)?;
        if payload.len() > MAX_MSG_LEN {
            return Err(NoiseError::MessageTooLong);
        }
        let (start, pristine) = (out.len(), self.clone());
        loop {
            let id = self.atomically(out, |hs, out| hs.head_inner(out, payload))?;
            if id != 0 {
                return Ok(id);
            }
            // 0 is no tail id: start over with another `e` (one in 2^32).
            out.truncate(start);
            *self = pristine.clone();
            #[cfg(test)]
            {
                self.injected_ephemeral = None;
            }
        }
    }

    fn head_inner(&mut self, out: &mut Vec<u8>, payload: &[u8]) -> Result<u32, NoiseError> {
        let start = out.len();
        let (s, rs) = (self.s.clone(), self.rs.expect("the initiator knows rs"));
        // -> e, es, s, ss  (psk was mixed in at the start)
        let e = self.write_e(out)?;
        self.mix_dh(&e, &rs)?;
        self.ss.encrypt_and_hash(out, &s.public)?;
        self.mix_dh(s.private(), &rs)?;
        self.after_ss();
        self.ss.encrypt_and_hash(out, payload)?;
        self.keys.mask.apply(false, &mut out[start..]);
        let mac = self.keys.mac1(&rs, &out[start..]);
        out.extend_from_slice(&mac);
        self.stage = Stage::Head;
        Ok(self.tail_id)
    }

    /// Initiator: appends the encrypted tail plaintext (`ek2 || pad`, under
    /// `k2` with nonce 1 and the head's hash as associated data).
    pub fn write_tail(&mut self, out: &mut Vec<u8>, plain: &[u8]) -> Result<(), NoiseError> {
        self.turn(true, Stage::Head, true)?;
        if plain.len() > MAX_MSG_LEN {
            return Err(NoiseError::MessageTooLong);
        }
        self.atomically(out, |hs, out| {
            hs.ss.encrypt_and_hash(out, plain)?;
            hs.stage = Stage::Tail;
            Ok(())
        })
    }

    /// Responder: reads a head and appends payload 1 to `out`. The MAC is
    /// checked before any DH.
    pub fn read_head(&mut self, out: &mut Vec<u8>, head: &[u8]) -> Result<(), NoiseError> {
        self.turn(false, Stage::Start, false)?;
        if head.len() < HEAD_OVERHEAD {
            return Err(NoiseError::ShortMessage);
        }
        if head.len() > MAX_MSG_LEN {
            return Err(NoiseError::MessageTooLong);
        }
        let (body, mac) = head.split_at(head.len() - MAC_LEN);
        if !constant_time_eq(&self.keys.mac1(&self.s.public, body), mac) {
            return Err(NoiseError::Mac);
        }
        self.read_head_maced(out, head)
    }

    /// [`HandshakeState::read_head`] for a head whose MAC was checked
    /// ([`MacedHead`]).
    fn read_head_maced(&mut self, out: &mut Vec<u8>, head: &[u8]) -> Result<(), NoiseError> {
        self.turn(false, Stage::Start, false)?;
        if head.len() < HEAD_OVERHEAD {
            return Err(NoiseError::ShortMessage);
        }
        if head.len() > MAX_MSG_LEN {
            return Err(NoiseError::MessageTooLong);
        }
        let body = &head[..head.len() - MAC_LEN];
        self.atomically(out, |hs, out| {
            let s = hs.s.clone();
            let re = hs.read_e(body);
            let (s_enc, payload) = body[PUBLIC_LEN..].split_at(PUBLIC_LEN + TAG_LEN);
            hs.mix_dh(s.private(), &re)?;
            let mut rs = Vec::with_capacity(PUBLIC_LEN);
            hs.ss.decrypt_and_hash(&mut rs, s_enc)?;
            let rs: PublicKey = rs.try_into().expect("32 bytes");
            hs.mix_dh(s.private(), &rs)?;
            hs.rs = Some(rs);
            hs.after_ss();
            hs.ss.decrypt_and_hash(out, payload)?;
            hs.stage = Stage::Head;
            Ok(())
        })
    }

    /// Responder: decrypts a tail box and appends its plaintext to `out`.
    pub fn read_tail(&mut self, out: &mut Vec<u8>, tbox: &[u8]) -> Result<(), NoiseError> {
        self.turn(false, Stage::Head, false)?;
        if tbox.len() < TAG_LEN {
            return Err(NoiseError::ShortMessage);
        }
        self.atomically(out, |hs, out| {
            hs.ss.decrypt_and_hash(out, tbox)?;
            hs.stage = Stage::Tail;
            Ok(())
        })
    }

    /// Responder: appends message 2 (`e`, the encrypted ML-KEM ciphertext for
    /// the initiator's `ek`, and `payload`) to `out` and returns the split
    /// keys. `ek` is validated before encapsulation.
    pub fn write_msg2(
        &mut self,
        out: &mut Vec<u8>,
        ek: &[u8],
        payload: &[u8],
    ) -> Result<SplitKeys, NoiseError> {
        self.turn(false, Stage::Tail, true)?;
        if payload.len() > MAX_MSG_LEN {
            return Err(NoiseError::MessageTooLong);
        }
        let ek: &[u8; EK_LEN] = ek
            .try_into()
            .map_err(|_| NoiseError::Kem(super::CryptoError::InvalidPublicKey))?;
        self.atomically(out, |hs, out| {
            let start = out.len();
            let (re, rs) = (
                hs.re.expect("the head was read"),
                hs.rs.expect("the head was read"),
            );
            // <- e, ee, se
            let e = hs.write_e(out)?;
            hs.mix_dh(&e, &re)?;
            hs.mix_dh(&e, &rs)?;
            #[cfg(test)]
            let encaps = match hs.injected_encaps.take() {
                Some(m) => kem::encapsulate_with(ek, &m),
                None => kem::encapsulate(ek),
            };
            #[cfg(not(test))]
            let encaps = kem::encapsulate(ek);
            let (ct, ss_kem) = encaps.map_err(NoiseError::Kem)?;
            hs.ss.encrypt_and_hash(out, &ct[..])?;
            hs.ss.mix_key(&ss_kem[..]);
            hs.ss.encrypt_and_hash(out, payload)?;
            hs.keys.mask.apply(true, &mut out[start..]);
            hs.stage = Stage::Done;
            Ok(hs.ss.split())
        })
    }

    /// Initiator: reads message 2 given as the masked `e` with the encrypted
    /// ciphertext after it (`e_ct`, [`PUBLIC_LEN`] + [`CTBOX_LEN`] bytes) and
    /// the encrypted payload `p2box`, decapsulating with our `dk`. Appends
    /// payload 2 to `out` and returns the split keys.
    pub fn read_msg2(
        &mut self,
        out: &mut Vec<u8>,
        e_ct: &[u8],
        p2box: &[u8],
        dk: &DecapsKey,
    ) -> Result<SplitKeys, NoiseError> {
        self.turn(true, Stage::Tail, false)?;
        if e_ct.len() != PUBLIC_LEN + CTBOX_LEN || p2box.len() < TAG_LEN {
            return Err(NoiseError::ShortMessage);
        }
        self.atomically(out, |hs, out| {
            let s = hs.s.clone();
            let re = hs.read_e(e_ct);
            let (e, _) = hs.e.clone().expect("the head was written");
            hs.mix_dh(&e, &re)?;
            hs.mix_dh(s.private(), &re)?;
            let mut ct = Vec::with_capacity(CTBOX_LEN);
            hs.ss.decrypt_and_hash(&mut ct, &e_ct[PUBLIC_LEN..])?;
            let ct: &[u8; CT_LEN] = ct[..].try_into().expect("ctbox length");
            let ss_kem = kem::decapsulate(dk, ct);
            hs.ss.mix_key(&ss_kem[..]);
            hs.ss.decrypt_and_hash(out, p2box)?;
            hs.stage = Stage::Done;
            Ok(hs.ss.split())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> StaticKeys {
        StaticKeys::new(dh::generate_private().unwrap())
    }

    fn pair(psk: &[u8; 32]) -> (HandshakeState, HandshakeState) {
        let (a, b) = (keys(), keys());
        let k = PskKeys::new(psk);
        let i = HandshakeState::initiator(&k, &a, b.public());
        let r = HandshakeState::responder(&k, &b);
        (i, r)
    }

    /// A whole handshake's head and message 2's masked `e || ctbox`.
    struct Run {
        head: Vec<u8>,
        e_ct: Vec<u8>,
    }

    fn run(i: &mut HandshakeState, r: &mut HandshakeState, p1: &[u8], p2: &[u8]) -> Run {
        let (ek, _) = kem::generate().unwrap();
        let mut head = Vec::new();
        let id = i.write_head(&mut head, p1).unwrap();
        assert_ne!(id, 0);
        let mut tail = Vec::new();
        i.write_tail(&mut tail, &ek[..]).unwrap();
        let mut got = Vec::new();
        r.read_head(&mut got, &head).unwrap();
        assert_eq!(got, p1);
        assert_eq!(r.tail_id(), id);
        got.clear();
        r.read_tail(&mut got, &tail).unwrap();
        assert_eq!(got, &ek[..]);
        let mut m2 = Vec::new();
        r.write_msg2(&mut m2, &ek[..], p2).unwrap();
        Run {
            head,
            e_ct: m2[..PUBLIC_LEN + CTBOX_LEN].to_vec(),
        }
    }

    #[test]
    fn roundtrip_and_split() {
        let (mut i, mut r) = pair(&[5; 32]);
        let (ek, dk) = kem::generate().unwrap();
        let mut head = Vec::new();
        i.write_head(&mut head, b"hello").unwrap();
        assert_eq!(head.len(), HEAD_OVERHEAD + 5);
        let mut tail = Vec::new();
        i.write_tail(&mut tail, &ek[..]).unwrap();
        assert_eq!(tail.len(), EK_LEN + TAG_LEN);
        let mut p = Vec::new();
        r.read_head(&mut p, &head).unwrap();
        assert_eq!(p, b"hello");
        assert_eq!(r.m2_mac(b"p1", b"x"), i.m2_mac(b"p1", b"x"));
        assert_ne!(r.m2_mac(b"p1", b"x"), r.m2_mac(b"p2", b"x"));
        p.clear();
        r.read_tail(&mut p, &tail).unwrap();
        let mut m2 = Vec::new();
        let rk = r.write_msg2(&mut m2, &p, b"world").unwrap();
        assert_eq!(m2.len(), MSG2_OVERHEAD + 5);
        let (e_ct, p2box) = m2.split_at(PUBLIC_LEN + CTBOX_LEN);
        p.clear();
        let ik = i.read_msg2(&mut p, e_ct, p2box, &dk).unwrap();
        assert_eq!(p, b"world");
        assert_eq!(i.channel_binding(), r.channel_binding());
        assert_eq!(i.peer_static(), Some(r.s.public()));
        assert_eq!(r.peer_static(), Some(i.s.public()));
        assert_eq!(ik.hp_i2r, rk.hp_i2r);
        assert_eq!(ik.hp_r2i, rk.hp_r2i);
        assert_ne!(ik.hp_i2r, ik.hp_r2i);
        let tag = ik.i2r.seal(0, b"x", &mut []).unwrap();
        let mut t = tag;
        rk.i2r.open(0, b"x", &mut t).unwrap();
        let tag = rk.r2i.seal(0, b"y", &mut []).unwrap();
        let mut t = tag;
        ik.r2i.open(0, b"y", &mut t).unwrap();
        for hs in [&mut i, &mut r] {
            assert_eq!(
                hs.write_head(&mut Vec::new(), b"").unwrap_err(),
                NoiseError::NoMessagesLeft
            );
        }
    }

    /// Out-of-turn calls fail and change nothing.
    #[test]
    fn turns() {
        let (mut i, mut r) = pair(&[5; 32]);
        let mut out = vec![7];
        assert_eq!(
            i.write_tail(&mut out, b"").unwrap_err(),
            NoiseError::NotWriteTurn
        );
        assert_eq!(
            r.write_head(&mut out, b"").unwrap_err(),
            NoiseError::NotWriteTurn
        );
        assert_eq!(
            i.read_head(&mut out, &[0; 200]).unwrap_err(),
            NoiseError::NotReadTurn
        );
        assert_eq!(
            r.read_tail(&mut out, &[0; 200]).unwrap_err(),
            NoiseError::NotReadTurn
        );
        assert_eq!(out, [7]);
        assert!(i.m2_mac(b"p1", b"").is_none());
        let (_, dk) = kem::generate().unwrap();
        assert_eq!(
            i.read_msg2(&mut out, &[0; PUBLIC_LEN + CTBOX_LEN], &[0; 16], &dk)
                .unwrap_err(),
            NoiseError::NotReadTurn
        );
        // A complete run still works afterwards.
        run(&mut i, &mut r, b"a", b"b");
    }

    #[test]
    fn ephemeral_masking() {
        let psk = [6; 32];
        let mask = PskKeys::new(&psk).mask().clone();
        let (mut i, mut r) = pair(&psk);
        let x = run(&mut i, &mut r, b"", b"");
        let (ie, re) = (*i.local_ephemeral().unwrap(), *r.local_ephemeral().unwrap());
        assert_eq!(r.peer_ephemeral(), Some(&ie));
        assert_ne!(x.head[..32], ie);
        assert_ne!(x.e_ct[..32], re);
        let k = PskKeys::new(&psk);
        let maced = mac_head(&k, &r.s, &x.head).expect("mac1 verifies");
        assert_eq!(maced.ephemeral(), &ie);
        // Reading the checked head reaches the same state as `read_head`.
        let hs = maced.read(&mut Vec::new()).unwrap();
        assert_eq!(hs.tail_id(), r.tail_id());
        assert_eq!(hs.peer_static(), Some(i.s.public()));
        let mut u1 = x.head.clone();
        mask.apply(false, &mut u1);
        assert_eq!(u1[..32], ie);
        assert_eq!(u1[32..], x.head[32..], "only e is masked");
        let mut u2 = x.e_ct.clone();
        mask.apply(true, &mut u2);
        assert_eq!(u2[..32], re);
        // The other message's key does not unmask.
        let mut wrong = x.head.clone();
        mask.apply(true, &mut wrong);
        assert_ne!(wrong[..32], ie);

        // A real X25519 key never has bit 255 set, but the masked one does
        // about half the time; the same key masks differently per handshake.
        let eph = dh::generate_private().unwrap();
        let mut seen = [false; 2];
        let mut wires = std::collections::HashSet::new();
        for _ in 0..64 {
            let (mut i, _) = pair(&psk);
            i.inject_ephemeral(eph.clone());
            let mut head = Vec::new();
            i.write_head(&mut head, b"").unwrap();
            assert_eq!(i.local_ephemeral().unwrap()[31] >> 7, 0);
            seen[(head[31] >> 7) as usize] = true;
            wires.insert(head[..32].to_vec());
        }
        assert_eq!(seen, [true, true]);
        assert_eq!(wires.len(), 64);
    }

    #[test]
    fn mask_is_an_involution() {
        let mask = EphemeralMask::new(&[9; 32]);
        let msg: Vec<u8> = (0..100u8).collect();
        for second in [false, true] {
            let mut m = msg.clone();
            mask.apply(second, &mut m);
            assert_ne!(m, msg);
            mask.apply(second, &mut m);
            assert_eq!(m, msg);
        }
        let mut short = msg[..MASK_MIN_LEN - 1].to_vec();
        mask.apply(false, &mut short);
        assert_eq!(short, msg[..MASK_MIN_LEN - 1]);
        let (mut a, mut b) = (msg.clone(), msg.clone());
        mask.apply(false, &mut a);
        EphemeralMask::new(&[8; 32]).apply(false, &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn failed_reads_change_nothing() {
        let (mut i, mut r) = pair(&[7; 32]);
        let (ek, dk) = kem::generate().unwrap();
        let mut head = Vec::new();
        i.write_head(&mut head, b"").unwrap();
        let mut tail = Vec::new();
        i.write_tail(&mut tail, &ek[..]).unwrap();
        r.read_head(&mut Vec::new(), &head).unwrap();
        // A bad tail leaves the responder ready for the genuine one.
        let mut bad = tail.clone();
        bad[3] ^= 1;
        assert_eq!(
            r.read_tail(&mut Vec::new(), &bad).unwrap_err(),
            NoiseError::Decrypt
        );
        r.read_tail(&mut Vec::new(), &tail).unwrap();
        let mut m2 = Vec::new();
        r.write_msg2(&mut m2, &ek[..], b"payload").unwrap();
        let (e_ct, p2box) = m2.split_at(PUBLIC_LEN + CTBOX_LEN);

        let mut bad_e = e_ct.to_vec();
        bad_e[..32].copy_from_slice(&[0u8; 32]);
        PskKeys::new(&[7; 32]).mask().apply(true, &mut bad_e); // low order point: DH fails
        let mut bad_ct = e_ct.to_vec();
        bad_ct[PUBLIC_LEN + 100] ^= 0x80;
        let mut bad_tag = p2box.to_vec();
        *bad_tag.last_mut().unwrap() ^= 1;
        let (_, other_dk) = kem::generate().unwrap();
        let cases: [(&[u8], &[u8], &DecapsKey); 5] = [
            (&bad_e, p2box, &dk),
            (&bad_ct, p2box, &dk),
            (e_ct, &bad_tag, &dk),
            (e_ct, p2box, &other_dk),
            (&e_ct[..100], p2box, &dk),
        ];
        for (e_ct, p2box, dk) in cases {
            let mut out = vec![1, 2, 3];
            assert!(i.read_msg2(&mut out, e_ct, p2box, dk).is_err());
            assert_eq!(out, [1, 2, 3]);
            assert_eq!(i.stage, Stage::Tail);
            assert!(i.peer_ephemeral().is_none());
        }
        let mut out = Vec::new();
        i.read_msg2(&mut out, e_ct, p2box, &dk).unwrap();
        assert_eq!(out, b"payload");
    }

    #[test]
    fn an_invalid_kem_key_is_not_answered() {
        let (mut i, mut r) = pair(&[7; 32]);
        let mut head = Vec::new();
        i.write_head(&mut head, b"").unwrap();
        r.read_head(&mut Vec::new(), &head).unwrap();
        let mut bad = [0xffu8; EK_LEN];
        bad[EK_LEN - 32..].fill(0);
        let mut tail = Vec::new();
        i.write_tail(&mut tail, &bad).unwrap();
        r.read_tail(&mut Vec::new(), &tail).unwrap();
        let mut out = vec![9];
        for ek in [&bad[..], &bad[..EK_LEN - 1]] {
            assert_eq!(
                r.write_msg2(&mut out, ek, b"").unwrap_err(),
                NoiseError::Kem(super::super::CryptoError::InvalidPublicKey)
            );
        }
        assert_eq!(out, [9]);
        assert!(r.local_ephemeral().is_none());
    }

    #[test]
    fn the_tail_is_bound_to_its_head() {
        let psk = [3; 32];
        let (a, b) = (keys(), keys());
        let k = PskKeys::new(&psk);
        let mut tails = Vec::new();
        let mut heads = Vec::new();
        for _ in 0..2 {
            let mut i = HandshakeState::initiator(&k, &a, b.public());
            let mut head = Vec::new();
            i.write_head(&mut head, b"same").unwrap();
            let mut tail = Vec::new();
            i.write_tail(&mut tail, b"same tail").unwrap();
            heads.push(head);
            tails.push(tail);
        }
        let mut r = HandshakeState::responder(&k, &b);
        r.read_head(&mut Vec::new(), &heads[0]).unwrap();
        assert_eq!(
            r.read_tail(&mut Vec::new(), &tails[1]).unwrap_err(),
            NoiseError::Decrypt
        );
        r.read_tail(&mut Vec::new(), &tails[0]).unwrap();
    }

    #[test]
    fn head_mac_binds_key_and_responder() {
        let (mut i, ours) = pair(&[4; 32]);
        let mut head = Vec::new();
        i.write_head(&mut head, b"x").unwrap();
        let k = PskKeys::new(&[4; 32]);
        let other = keys();
        let mut r = HandshakeState::responder(&k, &other);
        assert_eq!(
            r.read_head(&mut Vec::new(), &head).unwrap_err(),
            NoiseError::Mac
        );
        assert!(mac_head(&k, &other, &head).is_none());
        let rs = *i.peer_static().unwrap();
        let n = head.len() - MAC_LEN;
        assert_eq!(k.mac1(&rs, &head[..n]), head[n..]);
        assert_ne!(PskKeys::new(&[5; 32]).mac1(&rs, &head[..n]), head[n..]);
        assert!(mac_head(&k, &ours.s, &head).is_some());
        assert!(mac_head(&k, &ours.s, &head[..HEAD_OVERHEAD - 1]).is_none());
        let mut bad = head.clone();
        bad[40] ^= 1;
        assert!(
            mac_head(&k, &ours.s, &bad).is_none(),
            "the MAC covers the body"
        );
    }

    #[test]
    fn a_version_is_a_network() {
        let psk = [4; 32];
        let (ours, theirs) = (PskKeys::new(&psk), PskKeys::of_version(&psk, b"clawbula 1"));
        assert_ne!(ours.token(), theirs.token());
        let (i, r) = (keys(), keys());
        let mut hi = HandshakeState::initiator(&theirs, &i, r.public());
        let mut head = Vec::new();
        hi.write_head(&mut head, b"payload").unwrap();
        let mut hr = HandshakeState::responder(&ours, &r);
        let mut got = Vec::new();
        assert_eq!(hr.read_head(&mut got, &head).unwrap_err(), NoiseError::Mac);
        let n = head.len() - MAC_LEN;
        let mac = ours.mac1(r.public().as_ref(), &head[..n]);
        head[n..].copy_from_slice(&mac);
        assert_eq!(
            hr.read_head(&mut got, &head).unwrap_err(),
            NoiseError::Decrypt
        );
    }

    #[test]
    fn protocol_name() {
        assert_eq!(PROTOCOL_NAME, format!("Noise_IKpsk0_{SUITE_NAME}"));
        assert_eq!(PROTOCOL_NAME.len(), 41);
        assert_eq!(VERSION, b"clawbula 2");
    }
}
