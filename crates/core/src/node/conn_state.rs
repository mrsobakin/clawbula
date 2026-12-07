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

/// Authenticated session packet returned by [`ConnectionState::decrypt`].
#[derive(Debug)]
pub struct Opened<'a> {
    pub counter: u64,
    /// Acknowledgement field from the header: one past the newest roaming
    /// counter the peer received on this session (`0`: none).
    pub ack: u64,
    /// The sender's route word.
    pub tag: wire::RouteTag,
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
    /// Masks the index of outbound packets (derived from the peer's public
    /// key via [`wire::index_key`]).
    index_tx: HpKey,
    hp_rx: HpKey,
    /// Certificate presented during the handshake, used to detect local cert rotation.
    pub my_cert: Arc<Certificate>,
    pub peer_cert: Peer,
    pub initiator: bool,
    /// The send counter word: the retarget generation of the newest
    /// snapshot that allocated from it ([`GEN_MASK`] bits, see
    /// [`ConnectionState::next_counter`]) above the last allocated counter
    /// ([`COUNTER_MASK`] bits).
    ///
    /// Ownership / Lipton contract: shared lock-free by every data-path
    /// worker sending on this session. The counter part only grows (one
    /// `fetch_add` per allocation; the pin at [`REJECT_AFTER`] ends all
    /// allocation), and the generation part only moves forward (lifted by
    /// compare-and-swap), so every counter is handed out once and a counter
    /// allocated after a lift is above every counter allocated under the
    /// generations before it.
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

/// Bits of the send counter word below the generation: room for
/// [`REJECT_AFTER`] plus the increments of workers that race the pin.
pub const COUNTER_BITS: u32 = 44;
pub const COUNTER_MASK: u64 = (1 << COUNTER_BITS) - 1;
/// Mask of the retarget generation as kept in the send counter word (and in
/// the session's move mark). Generations compare by serial arithmetic,
/// exact while the compared ones lie within half this range: a worker's
/// snapshot is loaded per packet, and each send lifts the word to it.
/// Follows are not rate limited (any authenticated packet from a new source
/// retargets), so a session that sends nothing while more than half this
/// many such packets move it lets the word lag past half the range. Its
/// next sends then read as stale ([`Alloc::stale`]) and raise the mark
/// under the old generation, so acknowledgements miss and the remote stays
/// unconfirmed (the safe side) until later moves bring the generations
/// back within range. Only an exact multiple of the range in moves, with
/// nothing sent in between, aliases a generation: a racer's million
/// authenticated copies per alias, for a confirmation that lasts only
/// until the next move.
pub const GEN_MASK: u32 = (1 << (64 - COUNTER_BITS)) - 1;
const _: () = assert!(REJECT_AFTER < COUNTER_MASK / 2);

/// Packs `generation` (masked) above `counter` (masked).
#[inline]
pub fn pack(generation: u32, counter: u64) -> u64 {
    u64::from(generation & GEN_MASK) << COUNTER_BITS | counter & COUNTER_MASK
}

/// The generation of a packed word.
#[inline]
pub fn gen_of(w: u64) -> u32 {
    (w >> COUNTER_BITS) as u32 & GEN_MASK
}

/// Whether generation `a` is after `b` (both masked, serial arithmetic).
#[inline]
pub fn gen_after(a: u32, b: u32) -> bool {
    let d = a.wrapping_sub(b) & GEN_MASK;
    d != 0 && d <= GEN_MASK / 2
}

/// A send counter allocated by [`ConnectionState::next_counter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alloc {
    pub counter: u64,
    /// This allocation lifted the word to its generation: the first counter
    /// allocated under it (every counter allocated before is below).
    pub lifted: Option<(u32, u64)>,
    /// The word was already at this generation, newer than the snapshot's:
    /// the packet is routed by a stale snapshot.
    pub stale: Option<u32>,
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
            index_tx: wire::index_key(peer_cert.certificate.public_key()),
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
            index_tx: wire::index_key(peer_cert.certificate.public_key()),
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

    /// The last allocated send counter.
    #[inline]
    pub fn message_counter(&self) -> u64 {
        self.message_counter.load(Ordering::Relaxed) & COUNTER_MASK
    }

    #[cfg(test)]
    pub fn set_message_counter(&self, c: u64) {
        let w = self.message_counter.load(Ordering::Relaxed);
        self.message_counter
            .store(pack(gen_of(w), c), Ordering::Relaxed);
    }

    /// Starts the counter word at `generation` (before the session is
    /// shared).
    pub fn start_generation(&self, generation: u32) {
        let c = self.message_counter.load(Ordering::Relaxed);
        self.message_counter
            .store(pack(generation, c), Ordering::Relaxed);
    }

    /// Reserves the next send counter for a packet routed by a snapshot of
    /// retarget `generation`. Returns `Err(c)` once [`REJECT_AFTER`] is
    /// reached, pinning the counter there (generation kept) so it never
    /// wraps.
    ///
    /// Commit points: the `fetch_add` allocating the counter, and the
    /// compare-and-swap lifting the word's generation. A counter allocated
    /// under an older generation than the snapshot's is used only if the
    /// lift directly follows its allocation (the swap expects the word just
    /// past it: nothing was allocated in between, and the counter part never
    /// repeats a value, so there is no ABA); otherwise it is dropped (a gap
    /// the replay window tolerates) and allocation retries above the lift.
    /// So every counter a snapshot of `generation` sends is at or above the
    /// lift's first counter (`Alloc::lifted`), every counter below it was
    /// allocated under an older generation, and a counter allocated under a
    /// generation newer than `generation` is reported (`Alloc::stale`) for
    /// the caller to raise the move mark past it before the packet leaves.
    /// Reordering other workers' allocations around the lift moves them to
    /// one side of it, where these rules already cover them.
    #[inline]
    pub fn next_counter(&self, generation: u32) -> Result<Alloc, u64> {
        let generation = generation & GEN_MASK;
        let mut lifted = None;
        loop {
            let w = self.message_counter.fetch_add(1, Ordering::Relaxed);
            let c = (w & COUNTER_MASK) + 1;
            if c >= REJECT_AFTER {
                // Pin the counter part at the limit, keeping the word's
                // newest generation: a plain store of `w`'s could undo a
                // concurrent lift.
                let _ =
                    self.message_counter
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                            (cur & COUNTER_MASK != REJECT_AFTER)
                                .then(|| pack(gen_of(cur), REJECT_AFTER))
                        });
                return Err(c);
            }
            let g = gen_of(w);
            if !gen_after(generation, g) {
                let stale = gen_after(g, generation).then_some(g);
                return Ok(Alloc {
                    counter: c,
                    lifted,
                    stale,
                });
            }
            let next = w.wrapping_add(1);
            let mut cur = next;
            while gen_after(generation, gen_of(cur)) {
                match self.message_counter.compare_exchange_weak(
                    cur,
                    pack(generation, cur),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    // Lifted right after allocating `c`: it is the first.
                    Ok(_) if cur == next => {
                        let lifted = Some((generation, c));
                        return Ok(Alloc {
                            counter: c,
                            lifted,
                            stale: None,
                        });
                    }
                    Ok(_) => {
                        lifted = Some((generation, (cur & COUNTER_MASK) + 1));
                        break;
                    }
                    Err(now) => cur = now,
                }
            }
        }
    }

    /// [`ConnectionState::next_counter`] at the word's own generation.
    #[cfg(test)]
    pub fn next_message_counter(&self) -> Result<u64, u64> {
        let g = gen_of(self.message_counter.load(Ordering::Relaxed));
        self.next_counter(g).map(|a| a.counter)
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

    /// Decrypts a session packet in place. Removes header protection, pre-checks
    /// the replay window, authenticates, and only then records the counter so
    /// workers can decrypt concurrently on the same session.
    #[inline]
    pub fn decrypt<'a>(&self, packet: &'a mut [u8]) -> Result<Opened<'a>, DecryptError> {
        let header = (packet.len() >= wire::MIN_SESSION_PACKET)
            .then(|| wire::unprotect(&self.hp_rx, packet))
            .flatten();
        let Some(wire::Header { counter, ack, tag }) = header else {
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
            tag,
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

    fn state() -> ConnectionState {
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
        ConnectionState::with_keys(&[1; 32], &[2; 32], cert, cached, nets, true)
    }

    #[test]
    fn generations_compare_serially() {
        assert!(gen_after(1, 0) && !gen_after(0, 1) && !gen_after(5, 5));
        assert!(gen_after(0, GEN_MASK), "across the wrap");
        assert!(gen_after(GEN_MASK / 2, 0) && !gen_after(GEN_MASK / 2 + 1, 0));
        assert_eq!(gen_of(pack(GEN_MASK + 3, COUNTER_MASK + 9)), 2);
        assert_eq!(pack(7, COUNTER_MASK + 9) & COUNTER_MASK, 8);
    }

    /// A newer generation lifts the word, keeping the counter it allocated
    /// right before (nothing came between); an older one is reported stale.
    #[test]
    fn counters_lift_to_newer_generations() {
        let cs = state();
        cs.start_generation(GEN_MASK);
        assert_eq!(
            cs.next_counter(GEN_MASK),
            Ok(Alloc {
                counter: 3,
                lifted: None,
                stale: None
            })
        );
        assert_eq!(
            cs.next_counter(0),
            Ok(Alloc {
                counter: 4,
                lifted: Some((0, 4)),
                stale: None
            }),
            "across the generation wrap"
        );
        assert_eq!(
            cs.next_counter(GEN_MASK),
            Ok(Alloc {
                counter: 5,
                lifted: None,
                stale: Some(0)
            })
        );
        assert_eq!(cs.next_counter(0).unwrap().counter, 6);
        assert_eq!(cs.message_counter(), 6);
    }

    /// Racing workers on two generations: every counter used under the old
    /// generation after the lift is reported stale, every counter is unique,
    /// and the lift's mark is above every old-generation allocation.
    #[test]
    fn racing_lifts_split_the_counters() {
        let cs = state();
        cs.start_generation(1);
        let start = std::sync::Barrier::new(3);
        // Gen-1 workers keep going until they observe the lift, so the
        // post-lift stale case is always reached regardless of scheduling.
        let run = |g: u32| {
            start.wait();
            let mut out = Vec::new();
            let mut saw_stale = false;
            while out.len() < 2000 || (g == 1 && !saw_stale) {
                if out.len() >= 2000 {
                    std::thread::yield_now();
                }
                let a = cs.next_counter(g).unwrap();
                saw_stale |= a.stale.is_some();
                out.push((g, a));
            }
            out
        };
        let first = (1, cs.next_counter(1).unwrap());
        let mut all: Vec<(u32, Alloc)> = std::thread::scope(|s| {
            let a = s.spawn(|| run(1));
            let b = s.spawn(|| run(2));
            let c = s.spawn(|| run(1));
            [a, b, c]
                .into_iter()
                .flat_map(|t| t.join().unwrap())
                .collect()
        });
        all.push(first);
        let mut seen: Vec<u64> = all.iter().map(|(_, a)| a.counter).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), all.len(), "unique counters");
        let lifts: Vec<u64> = all
            .iter()
            .filter_map(|(_, a)| a.lifted)
            .map(|(_, m)| m)
            .collect();
        assert_eq!(lifts.len(), 1, "one lift");
        let mark = lifts[0];
        for (g, a) in &all {
            if *g == 1 && a.counter >= mark {
                assert_eq!(a.stale, Some(2), "{a:?}");
            }
            if *g == 2 {
                assert!(a.counter >= mark && a.stale.is_none(), "{a:?}");
            }
        }
        assert!(
            all.iter().any(|(g, a)| *g == 1 && a.counter < mark),
            "witness: before"
        );
        assert!(all.iter().any(|(_, a)| a.stale.is_some()), "witness: stale");
    }
}
