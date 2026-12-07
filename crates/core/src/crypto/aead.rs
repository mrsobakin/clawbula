//! AES-256-GCM keys for the data plane and the Noise handshake.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, Tag, UnboundKey};

use super::CryptoError;
use crate::wire;

pub const TAG_LEN: usize = 16;

/// Margin kept below the counter wrap.
pub const REJECT_HEADROOM: u64 = 1 << 40;

/// Encryption refuses counters at or above this value; decryption does not check it.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - REJECT_HEADROOM;

/// An AES-256-GCM key with Noise's nonce layout (4 zero bytes, then the
/// big-endian counter). It holds no nonce state, so it is `Send + Sync`.
pub struct AeadKey {
    key: LessSafeKey,
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadKey").finish_non_exhaustive()
    }
}

impl AeadKey {
    pub fn new(key: &[u8; 32]) -> AeadKey {
        // AES-256-GCM takes 32-byte keys, so this cannot fail.
        let key = UnboundKey::new(&AES_256_GCM, key).expect("32-byte AEAD key");
        AeadKey {
            key: LessSafeKey::new(key),
        }
    }

    #[inline]
    fn nonce_bytes(n: u64) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[4..].copy_from_slice(&n.to_be_bytes());
        b
    }

    #[inline]
    fn nonce(n: u64) -> Nonce {
        Nonce::assume_unique_for_key(Self::nonce_bytes(n))
    }

    /// Raw AEAD seal without the counter limit (the Noise handshake enforces
    /// its own). Encrypts `in_out` in place and returns the tag.
    #[inline]
    pub(crate) fn seal_raw(&self, n: u64, aad: &[u8], in_out: &mut [u8]) -> [u8; TAG_LEN] {
        let tag: Tag = self
            .key
            .seal_in_place_separate_tag(Self::nonce(n), Aad::from(aad), in_out)
            // ring only fails for inputs larger than the cipher's limit
            // (about 64 GB), far beyond any buffer here.
            .expect("AEAD input too large");
        tag.as_ref().try_into().expect("16-byte tag")
    }

    /// `in_out` is ciphertext followed by the tag; returns the plaintext prefix.
    #[inline]
    pub(crate) fn open_raw<'a>(
        &self,
        n: u64,
        aad: &[u8],
        in_out: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        self.key
            .open_in_place(Self::nonce(n), Aad::from(aad), in_out)
            .map_err(|_| CryptoError::Decrypt)
    }

    /// Encrypts with `counter` as the nonce, `aad` as associated data,
    /// `in_out` in place, and returns the tag. Fails with
    /// [`CryptoError::CounterExhausted`] at [`REJECT_AFTER_MESSAGES`].
    #[inline]
    pub fn seal(
        &self,
        counter: u64,
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(CryptoError::CounterExhausted);
        }
        Ok(self.seal_raw(counter, aad, in_out))
    }

    #[inline]
    pub fn open<'a>(
        &self,
        counter: u64,
        aad: &[u8],
        in_out: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        self.open_raw(counter, aad, in_out)
    }

    /// Encrypts a session packet in place (see [`crate::wire`]). The header
    /// in `buf[..HEADER_LEN]` is authenticated *unmasked*; the caller applies
    /// header protection afterwards.
    #[inline]
    pub fn encrypt_packet(
        &self,
        counter: u64,
        buf: &mut [u8],
        payload_len: usize,
    ) -> Result<usize, CryptoError> {
        let total = wire::HEADER_LEN + payload_len + TAG_LEN;
        if buf.len() < total || payload_len == 0 {
            return Err(CryptoError::BufferTooSmall);
        }
        let (hdr, rest) = buf.split_at_mut(wire::HEADER_LEN);
        let (body, tail) = rest.split_at_mut(payload_len);
        let tag = self.seal(counter, hdr, body)?;
        tail[..TAG_LEN].copy_from_slice(&tag);
        Ok(total)
    }

    /// Decrypts a session packet (`header || ciphertext || tag`, header
    /// protection already removed) in place and returns the plaintext, a
    /// sub-slice of `packet[HEADER_LEN..]`. Replay checks are the caller's job.
    #[inline]
    pub fn decrypt_packet<'a>(
        &self,
        counter: u64,
        packet: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if packet.len() < wire::MIN_SESSION_PACKET {
            return Err(CryptoError::Decrypt);
        }
        let (hdr, rest) = packet.split_at_mut(wire::HEADER_LEN);
        self.open_raw(counter, hdr, rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn key_is_send_sync() {
        assert_send_sync::<AeadKey>();
    }

    #[test]
    fn packet_roundtrip() {
        let k = AeadKey::new(&[7u8; 32]);
        let mut buf = vec![0u8; 16 + 100 + 16 + 5];
        assert!(wire::write_header(
            &mut buf,
            9,
            3,
            0,
            wire::RouteTag::default()
        ));
        for (i, b) in buf[16..116].iter_mut().enumerate() {
            *b = i as u8;
        }
        let n = k.encrypt_packet(3, &mut buf, 100).unwrap();
        assert_eq!(n, 132);
        assert_ne!(buf[16], 0);
        let mut pkt = buf[..n].to_vec();
        assert!(k.decrypt_packet(4, &mut pkt.clone()).is_err());
        let mut tampered = pkt.clone();
        tampered[1] ^= 1;
        assert!(k.decrypt_packet(3, &mut tampered).is_err());
        let pt = k.decrypt_packet(3, &mut pkt).unwrap();
        assert_eq!(pt.len(), 100);
        assert!(pt.iter().enumerate().all(|(i, &b)| b == i as u8));

        assert_eq!(
            k.encrypt_packet(1, &mut buf[..127], 100),
            Err(CryptoError::BufferTooSmall)
        );
        assert_eq!(
            k.encrypt_packet(1, &mut buf, 0),
            Err(CryptoError::BufferTooSmall),
            "empty plaintext"
        );
        assert_eq!(
            k.encrypt_packet(REJECT_AFTER_MESSAGES, &mut buf, 100),
            Err(CryptoError::CounterExhausted)
        );
        assert!(
            k.encrypt_packet(REJECT_AFTER_MESSAGES - 1, &mut buf, 100)
                .is_ok()
        );
        assert!(k.decrypt_packet(0, &mut [0u8; 28]).is_err());
    }

    #[test]
    fn nonce_layout() {
        assert_eq!(
            AeadKey::nonce_bytes(0x0102),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]
        );
        let k = AeadKey::new(&[1u8; 32]);
        let t1 = k.seal(1, b"", &mut []).unwrap();
        let t2 = k.seal(1 << 56, b"", &mut []).unwrap();
        assert_ne!(t1, t2);
    }
}
