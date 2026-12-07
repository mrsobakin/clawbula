//! Per-session cryptographic state: AEAD keys, header protection keys, send
//! counter, and replay window.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::window::{self, ReplayWindow};
use crate::cert::{CachedCertificate, Certificate};
use crate::crypto::{AeadKey, CryptoError, HpKey, PskId, REJECT_AFTER_MESSAGES};
use crate::firewall::{PeerInfo, PeerNetworks, peer_id};
use crate::handshake::Completed;
use crate::wire;

/// Trigger a rekey well inside the AES-GCM data-volume limit.
pub const REHANDSHAKE_AFTER_MESSAGES: u64 = 1 << 34;
/// First counter refused by both the send path and the replay window.
pub const REJECT_AFTER: u64 = wire::COUNTER_LIMIT;

const _: () = assert!(REHANDSHAKE_AFTER_MESSAGES < REJECT_AFTER);
const _: () = assert!(REJECT_AFTER <= REJECT_AFTER_MESSAGES);
const _: () = assert!(REJECT_AFTER <= window::LIMIT);

// Lifetimes and timers follow WireGuard and are protocol constants rather than
// configuration. Clock skew must match network-wide or peers will reject handshakes.

/// Base session age at which the initiator rekeys on send, jittered per session
/// by `1 +/- REKEY_JITTER` via [`jittered_rekey_after`].
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REKEY_JITTER: f64 = 0.15;
/// Age at which a receive-only initiator rekeys (three-quarters of the way from
/// [`REKEY_AFTER_TIME`] to [`REJECT_AFTER_TIME`]).
pub const RX_REKEY_AFTER_TIME: Duration = Duration::from_secs(165);
/// Hard session lifetime; sessions at or past this age cannot send or receive.
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
/// Maximum allowed difference between a message 1 timestamp and local wall clock.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(300);
// Certificate request validity window matches the handshake clock-skew bound.
const _: () = assert!(crate::handshake::cert_request::PERIOD.as_secs() == MAX_CLOCK_SKEW.as_secs());

const _: () = assert!(REKEY_AFTER_TIME.as_secs() < RX_REKEY_AFTER_TIME.as_secs());
const _: () = assert!(RX_REKEY_AFTER_TIME.as_secs() < REJECT_AFTER_TIME.as_secs());
// Ensure the latest jittered rekey still leaves time to retry before REJECT_AFTER_TIME.
const _: () = assert!(
    REKEY_AFTER_TIME.as_secs_f64() * (1.0 + REKEY_JITTER)
        < (REKEY_AFTER_TIME.as_secs_f64() + REJECT_AFTER_TIME.as_secs_f64()) / 2.0
);

/// Returns [`REKEY_AFTER_TIME`] scaled by a random factor in `1 +/- REKEY_JITTER`
/// so tunnels created together do not rekey in lockstep.
pub fn jittered_rekey_after() -> Duration {
    let mut b = [0u8; 4];
    // In tests, draw from the seeded RNG when configured.
    #[cfg(test)]
    crate::random::bytes(&mut b);
    #[cfg(not(test))]
    {
        use ring::rand::{SecureRandom, SystemRandom};
        SystemRandom::new().fill(&mut b).expect("system rng");
    }
    let unit = u32::from_le_bytes(b) as f64 / u32::MAX as f64;
    REKEY_AFTER_TIME.mul_f64(1.0 + REKEY_JITTER * (2.0 * unit - 1.0))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecryptError {
    #[error("already seen")]
    AlreadySeen,
    #[error(transparent)]
    Crypto(CryptoError),
}

/// Authenticated session packet returned by [`ConnectionState::decrypt`].
#[derive(Debug)]
pub struct Opened<'a> {
    pub counter: u64,
    /// Acknowledgement field from the header ([`wire::acks`]).
    pub ack: u32,
    /// Path clock from the header.
    pub clock: wire::Clock,
    /// True if `counter` is strictly higher than every counter previously
    /// accepted on this session. Only newest packets may roam the remote address.
    pub newest: bool,
    pub plain: &'a mut [u8],
}

pub type Peer = Arc<CachedCertificate>;

/// Per-tunnel keys, counters, and peer identity. Only the send counter and
/// replay window mutate (both atomically), so instances are safely shared
/// across worker threads.
pub struct ConnectionState {
    e_key: AeadKey,
    d_key: AeadKey,
    hp_tx: HpKey,
    /// Masks the index of outbound packets when `obfuscation.mask_index` is enabled
    /// (derived from the peer's public key via [`wire::index_key`]).
    index_tx: Option<HpKey>,
    hp_rx: HpKey,
    /// Certificate presented during the handshake, used to detect local cert rotation.
    pub my_cert: Arc<Certificate>,
    pub peer_cert: Peer,
    pub initiator: bool,
    message_counter: AtomicU64,
    window: ReplayWindow,
    /// Source networks permitted for this peer from its certificate.
    pub peer_networks: PeerNetworks,
    /// Conntrack identifier derived from the peer's public key ([`peer_id`]).
    pub peer_id: u64,
    /// Signing CA name if present in our pool (for status reporting).
    pub ca_name: Option<String>,
    /// Monotonic local session ordinal so ordering by `(epoch, counter)` places
    /// packets from older sessions before newer ones across rekeys.
    pub epoch: u64,
    /// Pre-shared key used in the handshake (`None` only in tests), for key rotation.
    pub psk_id: Option<PskId>,
}

fn next_epoch() -> u64 {
    static EPOCH: AtomicU64 = AtomicU64::new(0);
    EPOCH.fetch_add(1, Ordering::Relaxed) + 1
}

impl std::fmt::Debug for ConnectionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionState")
            .field("initiator", &self.initiator)
            .field(
                "message_counter",
                &self.message_counter.load(Ordering::Relaxed),
            )
            .field("peer", &self.peer_cert.certificate.name())
            .finish_non_exhaustive()
    }
}

impl ConnectionState {
    /// Builds session state from a completed handshake, seeding the send counter
    /// and replay window past the handshake messages (first data packet uses counter 3).
    pub fn from_completed(
        c: Completed,
        peer_cert: Peer,
        my_cert: Arc<Certificate>,
        peer_networks: PeerNetworks,
        ca_name: Option<String>,
        mask_index: bool,
    ) -> ConnectionState {
        let message_index = crate::handshake::MESSAGE_INDEX;
        let k = c.keys;
        let (e_key, d_key, hp_tx, hp_rx) = if c.initiator {
            (k.i2r, k.r2i, k.hp_i2r, k.hp_r2i)
        } else {
            (k.r2i, k.i2r, k.hp_r2i, k.hp_i2r)
        };
        let peer_id = peer_id(peer_cert.certificate.public_key());
        ConnectionState {
            e_key,
            d_key,
            hp_tx: HpKey::new(&hp_tx),
            index_tx: mask_index.then(|| wire::index_key(peer_cert.certificate.public_key())),
            hp_rx: HpKey::new(&hp_rx),
            my_cert,
            peer_cert,
            initiator: c.initiator,
            message_counter: AtomicU64::new(message_index),
            window: ReplayWindow::new(message_index),
            peer_networks,
            peer_id,
            ca_name,
            epoch: next_epoch(),
            psk_id: Some(c.psk_id),
        }
    }

    /// Test helper with fixed keys (deriving header protection keys from the
    /// first 16 bytes of each AEAD key).
    #[cfg(test)]
    pub fn with_keys(
        e_key: &[u8; 32],
        d_key: &[u8; 32],
        my_cert: Arc<Certificate>,
        peer_cert: Peer,
        peer_networks: PeerNetworks,
        initiator: bool,
    ) -> ConnectionState {
        let hp = |k: &[u8; 32]| HpKey::new(k[..16].try_into().expect("16 bytes"));
        let peer_id = peer_id(peer_cert.certificate.public_key());
        ConnectionState {
            e_key: AeadKey::new(e_key),
            d_key: AeadKey::new(d_key),
            hp_tx: hp(e_key),
            index_tx: Some(wire::index_key(peer_cert.certificate.public_key())),
            hp_rx: hp(d_key),
            my_cert,
            peer_cert,
            initiator,
            message_counter: AtomicU64::new(2),
            window: ReplayWindow::new(2),
            peer_networks,
            peer_id,
            ca_name: None,
            epoch: next_epoch(),
            psk_id: None,
        }
    }

    #[inline]
    pub fn message_counter(&self) -> u64 {
        self.message_counter.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_message_counter(&self, c: u64) {
        self.message_counter.store(c, Ordering::Relaxed);
    }

    /// Reserves the next send counter. Returns `Err(c)` once [`REJECT_AFTER`] is
    /// reached, pinning the counter there so it never wraps.
    #[inline]
    pub fn next_message_counter(&self) -> Result<u64, u64> {
        let c = self.message_counter.fetch_add(1, Ordering::Relaxed) + 1;
        if c >= REJECT_AFTER {
            self.message_counter.store(REJECT_AFTER, Ordering::Relaxed);
            return Err(c);
        }
        Ok(c)
    }

    /// Encrypts a session packet in place: writes the header into `pkt[..HEADER_LEN]`,
    /// encrypts `len` plaintext bytes after it, appends the tag, and applies header
    /// and optional index masking. Returns the wire length, or
    /// [`CryptoError::BufferTooSmall`] if any of these does not fit (the
    /// packet is then not to be sent).
    #[inline]
    pub fn seal(
        &self,
        remote_index: u32,
        counter: u64,
        ack: u64,
        clock: wire::Clock,
        pkt: &mut [u8],
        len: usize,
    ) -> Result<usize, CryptoError> {
        if !wire::write_header(pkt, remote_index, counter, ack, clock) {
            return Err(CryptoError::BufferTooSmall);
        }
        let n = self.e_key.encrypt_packet(counter, pkt, len)?;
        let sealed = pkt.get_mut(..n).ok_or(CryptoError::BufferTooSmall)?;
        if !wire::protect(&self.hp_tx, sealed) {
            return Err(CryptoError::BufferTooSmall);
        }
        if let Some(key) = &self.index_tx
            && !wire::mask_index(key, sealed)
        {
            return Err(CryptoError::BufferTooSmall);
        }
        Ok(n)
    }

    /// Decrypts a session packet in place. Removes header protection, pre-checks
    /// the replay window, authenticates, and only then records the counter so
    /// workers can decrypt concurrently on the same session.
    #[inline]
    pub fn decrypt<'a>(&self, packet: &'a mut [u8]) -> Result<Opened<'a>, DecryptError> {
        let header = (packet.len() >= wire::MIN_SESSION_PACKET)
            .then(|| wire::unprotect(&self.hp_rx, packet))
            .flatten();
        let Some(wire::Header {
            counter,
            ack,
            clock,
        }) = header
        else {
            return Err(DecryptError::Crypto(CryptoError::Decrypt));
        };
        if counter >= REJECT_AFTER || !self.window.check(counter) {
            return Err(DecryptError::AlreadySeen);
        }
        let plain = self
            .d_key
            .decrypt_packet(counter, packet)
            .map_err(DecryptError::Crypto)?;
        let newest = self.window.take(counter).ok_or(DecryptError::AlreadySeen)?;
        Ok(Opened {
            counter,
            ack,
            clock,
            newest,
            plain,
        })
    }

    /// Decrypts a session packet without updating the replay window.
    #[cfg(test)]
    pub fn peek<'a>(&self, packet: &'a mut [u8]) -> Result<(u64, &'a mut [u8]), CryptoError> {
        if packet.len() < wire::MIN_SESSION_PACKET {
            return Err(CryptoError::Decrypt);
        }
        let counter = wire::unprotect(&self.hp_rx, packet)
            .ok_or(CryptoError::Decrypt)?
            .counter;
        let out = self.d_key.decrypt_packet(counter, packet)?;
        Ok((counter, out))
    }

    #[cfg(test)]
    pub fn window_check(&self, counter: u64) -> bool {
        self.window.check(counter)
    }

    #[inline]
    pub fn peer_info<'a>(&'a self, vpn_addrs: &'a [IpAddr]) -> PeerInfo<'a> {
        let c = &self.peer_cert;
        PeerInfo {
            id: self.peer_id,
            networks: &self.peer_networks,
            name: c.certificate.name(),
            groups: c.certificate.groups(),
            issuer: c.certificate.issuer(),
            vpn_addrs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::test_helpers::{new_test_ca, new_test_cert};

    #[test]
    fn next_message_counter_pins_at_reject() {
        let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
        let h = new_test_cert(&ca, "h", 0, u64::MAX / 2, &[], &[], &[]);
        let cert = Arc::new(h.cert);
        let cached = Arc::new(CachedCertificate {
            certificate: cert.clone(),
            inverted_groups: Default::default(),
            fingerprint: String::new(),
            signer_fingerprint: String::new(),
        });
        let nets = PeerNetworks::new(&[], &crate::overlay::Overlay::EMPTY, &[], &[]);
        let cs = ConnectionState::with_keys(&[1; 32], &[2; 32], cert, cached, nets, true);
        cs.set_message_counter(REJECT_AFTER - 2);
        assert_eq!(cs.next_message_counter(), Ok(REJECT_AFTER - 1));
        assert_eq!(cs.next_message_counter(), Err(REJECT_AFTER));
        assert_eq!(cs.message_counter(), REJECT_AFTER);
        for _ in 0..10 {
            assert!(cs.next_message_counter().is_err());
        }
        assert_eq!(cs.message_counter(), REJECT_AFTER);
    }
}
