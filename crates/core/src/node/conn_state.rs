//! Per-session cryptographic state: AEAD keys, header protection keys, send
//! counter, and replay window.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::window::{self, ReplayWindow};
use crate::cert::{CachedCertificate, Certificate};
use crate::crypto::{AeadKey, CryptoError, HpKey, PskId, REJECT_AFTER_MESSAGES};
use crate::firewall::{PeerInfo, PeerNetworks, peer_id};
use crate::handshake::Completed;
use crate::wire;

/// First counter refused by both the send path and the replay window
/// (`2^40 - 1`, so an acknowledgement `counter + 1` never wraps): a session
/// stops sending there (time-based rekeys replace it long before).
pub const REJECT_AFTER: u64 = wire::COUNTER_LIMIT;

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

pub type Peer = Arc<CachedCertificate>;

/// A session's immutable keys: everything a stateless worker needs to seal
/// or open its packets. Shared read-only (`Arc`) with crypto workers through
/// the node's published [`KeyTable`](super::keys::KeyTable).
pub struct SessionKeys {
    #[cfg(test)]
    pub(super) observation: (bool, u32, [u8; 32]),
    e_key: AeadKey,
    d_key: AeadKey,
    hp_tx: HpKey,
    /// Masks the index of outbound packets (derived from the peer's public
    /// key via [`wire::index_key`]).
    index_tx: HpKey,
    hp_rx: HpKey,
    /// The session's process-wide ordinal ([`super::cells::next_ordinal`]): two
    /// sessions never share one, even across a reload.
    epoch: u64,
}

/// What [`SessionKeys::open`] authenticated, before the replay window has
/// judged the counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedHeader {
    pub counter: u64,
    pub ack: u64,
    pub tag: wire::RouteTag,
    /// Plaintext length, at `HEADER_LEN` in the packet.
    pub plain_len: usize,
}

impl SessionKeys {
    #[cfg(test)]
    pub(super) fn sent_on(&self, remote: u32) -> crate::wiretap::SessionId {
        let (initiator, local, fingerprint) = self.observation;
        if initiator {
            (local, remote, fingerprint)
        } else {
            (remote, local, fingerprint)
        }
    }

    /// The session's process-wide ordinal: tells this session's keys from
    /// those of any other session that held or will hold the same index.
    #[inline]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Encrypts a session packet in place: writes the header into `pkt[..HEADER_LEN]`,
    /// encrypts `len` plaintext bytes after it, appends the tag, and applies header
    /// protection and index masking. Returns the wire length, or
    /// [`CryptoError::BufferTooSmall`] if any of these does not fit (the
    /// packet is then not to be sent).
    #[inline]
    pub fn seal(
        &self,
        remote_index: u32,
        counter: u64,
        ack: u64,
        tag: wire::RouteTag,
        pkt: &mut [u8],
        len: usize,
    ) -> Result<usize, CryptoError> {
        if !wire::write_header(pkt, remote_index, counter, ack, tag) {
            return Err(CryptoError::BufferTooSmall);
        }
        let n = self.e_key.encrypt_packet(counter, pkt, len)?;
        let sealed = pkt.get_mut(..n).ok_or(CryptoError::BufferTooSmall)?;
        if !wire::protect(&self.hp_tx, sealed) || !wire::mask_index(&self.index_tx, sealed) {
            return Err(CryptoError::BufferTooSmall);
        }
        Ok(n)
    }

    /// Removes header protection and authenticates a session packet (index
    /// already unmasked) in place, without touching any replay state: the
    /// owner of the session judges the counter afterwards
    /// ([`ConnectionState::accept`]).
    #[inline]
    pub fn open(&self, packet: &mut [u8]) -> Result<OpenedHeader, DecryptError> {
        let header = (packet.len() >= wire::MIN_SESSION_PACKET)
            .then(|| wire::unprotect(&self.hp_rx, packet))
            .flatten();
        let Some(wire::Header { counter, ack, tag }) = header else {
            return Err(DecryptError::Crypto(CryptoError::Decrypt));
        };
        if counter >= REJECT_AFTER {
            return Err(DecryptError::AlreadySeen);
        }
        let plain_len = self
            .d_key
            .decrypt_packet(counter, packet)
            .map_err(DecryptError::Crypto)?
            .len();
        Ok(OpenedHeader {
            counter,
            ack,
            tag,
            plain_len,
        })
    }
}

/// Per-tunnel keys, counters, and peer identity, owned by the node's session
/// table: the send counter and replay window mutate through `&mut` only.
pub struct ConnectionState {
    keys: Arc<SessionKeys>,
    /// Certificate presented during the handshake, used to detect local cert rotation.
    pub my_cert: Arc<Certificate>,
    pub peer_cert: Peer,
    pub initiator: bool,
    /// Last counter reserved under the peer lock. Pinned at REJECT_AFTER.
    message_counter: u64,
    window: ReplayWindow,
    /// Source networks permitted for this peer from its certificate.
    pub peer_networks: PeerNetworks,
    /// Conntrack identifier derived from the peer's public key ([`peer_id`]).
    pub peer_id: u64,
    /// Signing CA name if present in our pool (for status reporting).
    pub ca_name: Option<String>,
    /// Pre-shared key used in the handshake (`None` only in tests), for key rotation.
    pub psk_id: Option<PskId>,
}

impl std::fmt::Debug for ConnectionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionState")
            .field("initiator", &self.initiator)
            .field("message_counter", &self.message_counter)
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
    ) -> ConnectionState {
        let message_index = crate::handshake::MESSAGE_INDEX;
        let k = c.keys;
        let (e_key, d_key, hp_tx, hp_rx) = if c.initiator {
            (k.i2r, k.r2i, k.hp_i2r, k.hp_r2i)
        } else {
            (k.r2i, k.i2r, k.hp_r2i, k.hp_i2r)
        };
        let peer_id = peer_id(peer_cert.certificate.public_key());
        let epoch = super::cells::next_ordinal();
        ConnectionState {
            keys: Arc::new(SessionKeys {
                #[cfg(test)]
                observation: (
                    c.initiator,
                    c.local_index,
                    <sha2::Sha256 as sha2::Digest>::digest(k.hp_i2r).into(),
                ),
                e_key,
                d_key,
                hp_tx: HpKey::new(&hp_tx),
                index_tx: wire::index_key(peer_cert.certificate.public_key()),
                hp_rx: HpKey::new(&hp_rx),
                epoch,
            }),
            my_cert,
            peer_cert,
            initiator: c.initiator,
            message_counter: message_index,
            window: ReplayWindow::new(message_index),
            peer_networks,
            peer_id,
            ca_name,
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
        let epoch = super::cells::next_ordinal();
        ConnectionState {
            keys: Arc::new(SessionKeys {
                observation: (
                    initiator,
                    0,
                    <sha2::Sha256 as sha2::Digest>::digest(if initiator { e_key } else { d_key })
                        .into(),
                ),
                e_key: AeadKey::new(e_key),
                d_key: AeadKey::new(d_key),
                hp_tx: hp(e_key),
                index_tx: wire::index_key(peer_cert.certificate.public_key()),
                hp_rx: hp(d_key),
                epoch,
            }),
            my_cert,
            peer_cert,
            initiator,
            message_counter: 2,
            window: ReplayWindow::new(2),
            peer_networks,
            peer_id,
            ca_name: None,
            psk_id: None,
        }
    }

    /// The session's keys, for sealing or opening off the owner's thread.
    #[inline]
    pub fn keys(&self) -> &Arc<SessionKeys> {
        &self.keys
    }

    /// The last allocated send counter.
    #[inline]
    pub fn message_counter(&self) -> u64 {
        self.message_counter
    }

    #[cfg(test)]
    pub fn set_message_counter(&mut self, c: u64) {
        self.message_counter = c;
    }

    #[inline]
    pub fn next_message_counter(&mut self) -> Result<u64, u64> {
        let c = self.message_counter + 1;
        self.message_counter = c.min(REJECT_AFTER);
        if c >= REJECT_AFTER { Err(c) } else { Ok(c) }
    }

    /// Judges an authenticated counter against the replay window: `None` if
    /// already seen or out of window, else whether it is the newest so far.
    #[inline]
    pub fn accept(&mut self, counter: u64) -> Option<bool> {
        if counter >= REJECT_AFTER {
            return None;
        }
        self.window.take(counter)
    }

    /// Decrypts a session packet without updating the replay window.
    #[cfg(test)]
    pub fn peek<'a>(&self, packet: &'a mut [u8]) -> Result<(u64, &'a mut [u8]), CryptoError> {
        let h = self.keys.open(packet).map_err(|e| match e {
            DecryptError::Crypto(c) => c,
            DecryptError::AlreadySeen => CryptoError::Decrypt,
        })?;
        Ok((
            h.counter,
            &mut packet[wire::HEADER_LEN..wire::HEADER_LEN + h.plain_len],
        ))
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
        let mut cs = ConnectionState::with_keys(&[1; 32], &[2; 32], cert, cached, nets, true);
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
