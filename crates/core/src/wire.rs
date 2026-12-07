//! Wire format layouts, sizes, and header helpers for the data path.
//!
//! Datagrams carry no outer type byte and fall into two categories:
//!
//! - **Session packets** (and handshake message 2's two datagrams, `p1` and
//!   `p2`, dispatched the same way via the first 4 bytes):
//!
//!   ```text
//!   0      4         9     12      16                 len-16      len
//!   | idx  | counter | ack | clock | AES-256-GCM ciphertext | tag (16) |
//!   ```
//!
//!   - `counter` (40 bits): AEAD nonce.
//!   - `ack` (24 bits): low 24 bits of `newest_roaming_counter + 1` accepted
//!     from the peer on this session (`0` if none), used by
//!     `clawbula_machines::node::answers` to confirm delivery.
//!   - `clock` ([`Clock`]): 15-bit local path-move counter, 1-bit flag
//!     indicating whether the last move followed a peer move, and 15-bit echo
//!     of the peer's move counter.
//!
//!   `counter`, `ack`, and `clock` are XORed with header protection; the AEAD
//!   authenticates the unmasked header as AAD. The first plaintext byte is the
//!   inner type ([`Inner`]). For session packets and message 2, `idx` is
//!   always masked with the receiver's [`index_key`] so packets share no
//!   plaintext bytes.
//! - **Handshake message 1 heads** and **certificate requests**
//!   (`handshake::cert_request`): carry no session header, are recognized by
//!   length ([`MSG1_MIN`]`..=`[`MSG1_MAX`], i.e. [`HS_FLOOR`] to [`HS_MAX`]) when the leading 4 bytes match no
//!   known session or pending index, and are distinguished by their trailing
//!   MACs. Message 1 **tails** start with their unmasked, single-use tail id,
//!   registered when the head was accepted. Certificate replies match by an
//!   unmasked, single-use 4-byte index (requests are anonymous, so the
//!   responder lacks the sender's static key).
//!
//! Handshake datagram layouts (`handshake`; `~` marks a masked field):
//!
//! ```text
//! head:  e~ (32) | sbox (48) | p1box (payload 1 + 16) | mac1 (16)       HEAD_BASE + cert + cands + ek1 + pad
//! tail:  tail_id (4) | tbox (ek2 + pad + 16)                           TAIL_BASE + ek2 + pad
//! p1:    idx~ (4) | e_r~ (32) | ctbox[..x] | m2mac1 (16)                P1_BASE + x
//! p2:    idx~ (4) | ctbox[x..] | p2box (payload 2 + 16) | m2mac2 (16)  P2_BASE - x + cert + cands + pad
//! ```
//!
//! All other datagrams are silently dropped as junk.
//!
//! Parsers here handle untrusted input, so this module denies indexing,
//! slicing, unchecked arithmetic, and `unwrap`/`expect`.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

use crate::crypto::TAG_LEN;
use crate::crypto::hp::{Block, HP_MASK_LEN, HP_SAMPLE_LEN, HpKey};

pub const INDEX_LEN: usize = 4;
pub const HEADER_LEN: usize = INDEX_LEN + COUNTER_LEN + ACK_LEN + CLOCK_LEN;
pub const COUNTER_LEN: usize = 5;
pub const ACK_LEN: usize = 3;
pub const CLOCK_LEN: usize = 4;
/// First counter value that does not fit in the 40-bit wire field.
pub const COUNTER_LIMIT: u64 = 1 << (8 * COUNTER_LEN);
/// Bitmask for the 24-bit acknowledgement field ([`acks`]).
pub const ACK_MASK: u32 = (1 << (8 * ACK_LEN)) - 1;
const _: () = assert!(HEADER_LEN - INDEX_LEN == HP_MASK_LEN);
/// Minimum valid session packet length. Guaranteed to be at least
/// `HEADER_LEN + HP_SAMPLE_LEN` so the header-protection sample always exists.
pub const MIN_SESSION_PACKET: usize = HEADER_LEN + 1 + TAG_LEN;
const _: () = assert!(MIN_SESSION_PACKET >= HEADER_LEN + HP_SAMPLE_LEN);

/// Wire encoding length of a VPN address: 16 bytes (IPv4 stored as IPv4-mapped IPv6).
pub const VPN_ADDR_LEN: usize = 16;

#[inline]
pub fn put_vpn_addr(addr: std::net::IpAddr) -> [u8; VPN_ADDR_LEN] {
    match addr {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped(),
        std::net::IpAddr::V6(a) => a,
    }
    .octets()
}

/// Decodes a 16-byte wire VPN address ([`put_vpn_addr`]), normalizing
/// IPv4-mapped IPv6 addresses back to IPv4.
#[inline]
pub fn get_vpn_addr(b: &[u8]) -> Option<std::net::IpAddr> {
    let a: [u8; VPN_ADDR_LEN] = b.try_into().ok()?;
    Some(std::net::IpAddr::from(a).to_canonical())
}

/// Relay-forward plaintext prefix: type byte plus 16-byte peer VPN address.
/// Fixed width so relays can swap the address in place without shifting the
/// inner packet.
pub const RELAY_PREFIX: usize = 1 + VPN_ADDR_LEN;
pub const RELAY_FORWARD: u8 = 0x04;
pub const RELAY_OVERHEAD: usize = HEADER_LEN + RELAY_PREFIX + TAG_LEN;

/// Writes the relay-forward prefix to the start of `out`. Returns `false`
/// without writing if `out.len() < RELAY_PREFIX`.
#[inline]
#[must_use]
pub fn put_relay_prefix(out: &mut [u8], addr: std::net::IpAddr) -> bool {
    let Some((t, a)) = out.split_first_mut() else {
        return false;
    };
    let Some(a) = a.first_chunk_mut::<VPN_ADDR_LEN>() else {
        return false;
    };
    *t = RELAY_FORWARD;
    *a = put_vpn_addr(addr);
    true
}

/// Extracts the peer VPN address from a relay-forward plaintext prefix.
#[inline]
pub fn get_relay_prefix(plain: &[u8]) -> Option<std::net::IpAddr> {
    if *plain.first()? != RELAY_FORWARD {
        return None;
    }
    get_vpn_addr(plain.get(1..RELAY_PREFIX)?)
}

// ---- handshake ------------------------------------------------------

/// Minimum datagram size treated as a message 1 head or certificate request
/// (every initiator sends at least [`HS_FLOOR`]); shorter unknown-index
/// datagrams are discarded as junk.
pub const MSG1_MIN: usize = HS_FLOOR;
/// Maximum size of every pre-session datagram (head, tail, certificate
/// request, message 2 parts): with a relay hop, IPv6 and UDP it fits the
/// IPv6 minimum MTU of 1,280 B.
pub const MSG1_MAX: usize = 1100;
pub const HS_MAX: usize = MSG1_MAX;
const _: () = assert!(HS_MAX + RELAY_OVERHEAD + 40 + 8 <= 1280);
/// Shortest head, tail or certificate request: every reply then fits on the
/// first try (see `handshake::machine`).
pub const HS_FLOOR: usize = 933;
/// Fixed bytes in a handshake payload: index (4), role (1), cert length (2),
/// candidate count (1). Payload 1 adds an 8-byte timestamp
/// ([`HS_STAMP_LEN`]) and `ek1`'s length ([`EK1_LEN_LEN`]).
pub const HS_PAYLOAD_FIXED: usize = 4 + 1 + 2 + 1;
pub const HS_STAMP_LEN: usize = 8;
pub const EK1_LEN_LEN: usize = 2;
/// The head without certificate, candidates, `ek1` and padding.
pub const HEAD_BASE: usize =
    crate::crypto::noise::HEAD_OVERHEAD + HS_PAYLOAD_FIXED + HS_STAMP_LEN + EK1_LEN_LEN;
/// The tail without `ek2` and padding: tail id and tag.
pub const TAIL_BASE: usize = INDEX_LEN + TAG_LEN;
/// `p1` without its part of the encrypted ciphertext: index, `e`, MAC.
pub const P1_BASE: usize = INDEX_LEN + crate::crypto::PUBLIC_LEN + crate::crypto::noise::MAC_LEN;
/// `p2` with all of the encrypted ciphertext, without certificate,
/// candidates and padding: index, ciphertext, payload 2's fixed bytes and
/// tag, MAC.
pub const P2_BASE: usize = INDEX_LEN
    + crate::crypto::noise::CTBOX_LEN
    + HS_PAYLOAD_FIXED
    + TAG_LEN
    + crate::crypto::noise::MAC_LEN;
/// Bounds of `ek1`, the part of the ML-KEM key in the head: the rest (at
/// most `EK_LEN - EK1_MIN`) must fit a tail of [`HS_MAX`], and the head must
/// fit `ek1` with a payload of nothing else.
pub const EK1_MIN: usize = crate::crypto::kem::EK_LEN + TAIL_BASE - HS_MAX;
pub const EK1_MAX: usize = HS_MAX - HEAD_BASE;
/// Bounds of `x`, the encrypted ciphertext bytes in `p1`: `p1`'s mask sample
/// (16 bytes after `e`) and `p2`'s index mask sample (`buf[16..32]`) both
/// fall in fresh ciphertext.
pub const X_MIN: usize = 64;
pub const X_MAX: usize = crate::crypto::noise::CTBOX_LEN - 56;
/// The largest certificate a head can carry (with no candidates and the
/// shortest `ek1`).
pub const MAX_HANDSHAKE_CERT: usize = EK1_MAX - EK1_MIN;
/// The largest candidate list body ([`MAX_CANDIDATES`](crate::node::path::MAX_CANDIDATES) IPv6 candidates).
pub const MAX_CANDS_BODY: usize = crate::node::path::MAX_CANDIDATES * (1 + 16 + 2);
const _: () = assert!(HEAD_BASE == 130 && TAIL_BASE == 20 && P1_BASE == 52 && P2_BASE == 1148);
const _: () = assert!(EK1_MIN == 104 && EK1_MAX == 970 && X_MAX == 1048);
const _: () = assert!(crate::cert::MAX_CERT_DER + MAX_CANDS_BODY <= MAX_HANDSHAKE_CERT);
const _: () = assert!(P1_BASE + X_MIN >= INDEX_MASKED_MIN && P2_BASE - X_MAX >= INDEX_MASKED_MIN);

/// Returns true if `len` falls in the valid head / certificate request
/// length range.
#[inline]
pub fn is_msg1_len(len: usize) -> bool {
    (MSG1_MIN..=MSG1_MAX).contains(&len)
}

// ---- inner types -----------------------------------------------------

/// Defines [`Inner`] from its wire table: byte tag, name, framed flag, and
/// whether it counts as data for WireGuard keepalive/dead-peer timers.
macro_rules! inner_types {
    (
        $(#[$im:meta])* $ip:ident = $ipat:pat, $iname:literal, $iframe:expr, $idata:expr;
        $($(#[$m:meta])* $variant:ident = $byte:literal, $name:literal, $frame:expr, $data:expr;)*
    ) => {
        /// First plaintext byte of a session packet.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Inner {
            $(#[$im])*
            $ip,
            $($(#[$m])* $variant,)*
        }

        impl Inner {
            /// Type byte for non-IP messages (`None` for IP packets, which use
            /// their own version nibble).
            pub const fn byte(self) -> Option<u8> {
                match self {
                    Inner::$ip => None,
                    $(Inner::$variant => Some($byte),)*
                }
            }

            /// Parses an inner type byte; returns `None` for reserved values.
            #[inline]
            pub const fn from_byte(b: u8) -> Option<Inner> {
                Some(match b {
                    $ipat => Inner::$ip,
                    $($byte => Inner::$variant,)*
                    _ => return None,
                })
            }

            pub const fn name(self) -> &'static str {
                match self {
                    Inner::$ip => $iname,
                    $(Inner::$variant => $name,)*
                }
            }

            /// True if encoded as `type | body_len (u16) | body | padding`.
            pub const fn is_framed(self) -> bool {
                match self {
                    Inner::$ip => $iframe,
                    $(Inner::$variant => $frame,)*
                }
            }

            /// True if this message arms the sender's dead-peer timer and
            /// requires a reply (or keepalive) from the receiver.
            #[inline]
            pub const fn is_data(self) -> bool {
                match self {
                    Inner::$ip => $idata,
                    $(Inner::$variant => $data,)*
                }
            }
        }
    };
}

// Non-data messages: keepalives (which are the reply), path probes/replies
// (probes to unreachable candidates must not trigger dead-peer detection),
// and punch requests (answered by probes).
inner_types! {
    /// `0x4X` / `0x6X`: IPv4 or IPv6 packet; trailing bytes beyond the IP
    /// packet's total length are padding (`obfs::DataPad`).
    Ip = 0x40..=0x4f | 0x60..=0x6f, "ip", false, true;
    /// `0x01`: connectivity test request; answered with `TestReply`.
    TestRequest = 0x01, "test_request", true, true;
    /// `0x02`: connectivity test reply and keepalive (never answered). Replies
    /// to a request include the observed source address (empty if relayed) so
    /// a lighthouse can report a node's reflexive address.
    TestReply = 0x02, "test_reply", true, false;
    /// `0x03`: relay control message (unreachable notice from a relay).
    RelayControl = 0x03, "relay_control", true, true;
    /// `0x04`: relay forward containing a 16-byte peer VPN address followed by
    /// a complete session packet.
    RelayForward = 0x04, "relay_forward", false, true;
    /// `0x05`: path probe carrying a random token; answered with
    /// `PathProbeReply` to the probe's source address. Never roams.
    PathProbe = 0x05, "path_probe", true, false;
    /// `0x06`: echoes a path probe's token. Never roams.
    PathProbeReply = 0x06, "path_probe_reply", true, false;
    /// `0x07`: punch request listing sender candidates for the receiver to
    /// probe in order to open its NAT.
    Punch = 0x07, "punch", true, false;
    /// `0x08`: address book listing request (`codec::BookList`): one page of
    /// a CA's entries below a cursor. Book messages travel only inside a
    /// session; see `node::sync`.
    BookList = 0x08, "book_list", true, false;
    /// `0x09`: one page of a CA's listing (`codec::BookSummary`), answering
    /// `BookList`.
    BookSummary = 0x09, "book_summary", true, false;
    /// `0x0A`: request for the book entries of up to 8 addresses
    /// (`codec::BookGet`).
    BookGet = 0x0A, "book_get", true, false;
    /// `0x0B`: certificates and revocations (`codec::BookCerts`), answering
    /// `BookGet`.
    BookCerts = 0x0B, "book_certs", true, false;
}

impl Inner {
    /// Maps this wire type to the state-machine packet kind used by
    /// [`clawbula_machines::node::receive`].
    pub const fn rule_kind(self) -> clawbula_machines::node::Kind {
        use clawbula_machines::node::{Kind, Packet};
        match self {
            Inner::Ip => Kind::Session(Packet::Data),
            Inner::TestRequest => Kind::Session(Packet::TestRequest),
            Inner::TestReply => Kind::Session(Packet::TestReply),
            Inner::PathProbe => Kind::Probe,
            Inner::PathProbeReply => Kind::ProbeReply,
            Inner::Punch => Kind::Punch,
            k => Kind::Other { data: k.is_data() },
        }
    }

    /// True for path probes and replies, which test a candidate without moving
    /// the active remote address.
    #[inline]
    pub const fn is_path_probe(self) -> bool {
        matches!(self, Inner::PathProbe | Inner::PathProbeReply)
    }

    /// True if receiving the newest packet of this kind may roam the tunnel's
    /// remote address. Excludes probes, probe replies, and punch requests
    /// (which intentionally arrive via relays).
    #[inline]
    pub const fn roams(self) -> bool {
        !matches!(
            self,
            Inner::PathProbe | Inner::PathProbeReply | Inner::Punch
        )
    }
}

/// Framed control message header length: 1-byte type + 2-byte big-endian length.
pub const FRAME_LEN: usize = 3;

/// Returns the body slice of a framed control message, ignoring trailing
/// padding, or `None` if truncated.
#[inline]
pub fn frame_body(plaintext: &[u8]) -> Option<&[u8]> {
    let (_, rest) = plaintext.split_first()?;
    let (len, body) = rest.split_first_chunk::<2>()?;
    body.get(..usize::from(u16::from_be_bytes(*len)))
}

// ---- session header ----------------------------------------------------

pub use clawbula_machines::path::Clock;

const FOLLOWS: u16 = !Clock::MOVES;

/// Writes an *unmasked* session header (the form authenticated as AEAD AAD)
/// to the start of `buf`, returning `false` without writing if
/// `buf.len() < HEADER_LEN`. Call [`protect`] after encryption. `counter` must
/// be `< COUNTER_LIMIT`; `ack` is `newest_peer_counter + 1` (`0` for none) and
/// is truncated to 24 bits.
#[inline]
#[must_use]
pub fn write_header(buf: &mut [u8], index: u32, counter: u64, ack: u64, clock: Clock) -> bool {
    debug_assert!(counter < COUNTER_LIMIT);
    let [i0, i1, i2, i3] = index.to_be_bytes();
    let [_, _, _, c0, c1, c2, c3, c4] = counter.to_be_bytes();
    let [_, a0, a1, a2] = (ack as u32 & ACK_MASK).to_be_bytes();
    let follows = if clock.follows { FOLLOWS } else { 0 };
    let [m0, m1] = (clock.moves & Clock::MOVES | follows).to_be_bytes();
    let [e0, e1] = (clock.echo & Clock::MOVES).to_be_bytes();
    let h = [
        i0, i1, i2, i3, c0, c1, c2, c3, c4, a0, a1, a2, m0, m1, e0, e1,
    ];
    let Some(b) = buf.first_chunk_mut::<HEADER_LEN>() else {
        return false;
    };
    *b = h;
    true
}

const ACK_HALF: u32 = 1 << (8 * ACK_LEN - 1);

/// Returns true if a 24-bit wire `ack` ([`write_header`]) acknowledges
/// `counter` (using modular half-range comparison, assuming fewer than 2^23
/// packets in flight).
#[inline]
pub fn acks(ack: u32, counter: u64) -> bool {
    ack.wrapping_sub((counter as u32).wrapping_add(1)) & ACK_MASK < ACK_HALF
}

/// Derives a node's index-masking key from its static public key. Senders
/// always have the receiver's static key in IK handshakes, and the receiver
/// can unmask incoming indices before identifying the session. Knowing this
/// key reveals only the session index.
pub fn index_key(static_public: &[u8]) -> HpKey {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"clawbula index mask");
    ctx.update(static_public);
    let mut key = [0u8; 16];
    for (k, d) in key.iter_mut().zip(ctx.finish().as_ref()) {
        *k = *d;
    }
    HpKey::new(&key)
}

/// Minimum datagram length that contains both an index and its 16-byte mask sample.
pub const INDEX_MASKED_MIN: usize = HEADER_LEN + HP_SAMPLE_LEN;
const _: () = assert!(MIN_SESSION_PACKET >= INDEX_MASKED_MIN);

/// Computes the 4-byte index mask from `buf[16..32]` (the same sample window
/// as header protection, under a distinct key). Each datagram has a unique
/// sample (session ciphertext or message 2 ephemeral key), and the sample
/// does not overlap the bytes modified by header protection.
#[inline]
fn index_mask(key: &HpKey, buf: &[u8]) -> Option<u32> {
    let m = key.mask(sample(buf)?);
    Some(u32::from_be_bytes(*m.first_chunk()?))
}

/// Masks the 4-byte index in place using the receiver's index key once the
/// sample bytes (`buf[16..32]`) are finalized. Returns `false` without writing
/// if `buf.len() < INDEX_MASKED_MIN`.
#[inline]
#[must_use]
pub fn mask_index(key: &HpKey, buf: &mut [u8]) -> bool {
    unmasked_index(key, buf).is_some_and(|idx| put_index(buf, idx))
}

/// Computes the unmasked index from `buf` without mutating it, returning `None`
/// if `buf.len() < INDEX_MASKED_MIN`.
#[inline]
pub fn unmasked_index(key: &HpKey, buf: &[u8]) -> Option<u32> {
    Some(index(buf)? ^ index_mask(key, buf)?)
}

/// [`unmasked_index`] of a batch of datagrams under one key, with a single
/// multi-block AES call ([`HpKey::mask_blocks`]) so the independent blocks
/// pipeline instead of running one after another.
#[derive(Debug, Default)]
pub struct IndexBatch {
    /// Each queued datagram's raw index, `None` if it is too short.
    raw: Vec<Option<u32>>,
    /// The samples of the datagrams with an index, in order.
    samples: Vec<Block>,
}

impl IndexBatch {
    pub fn clear(&mut self) {
        self.raw.clear();
        self.samples.clear();
    }

    /// Queues `buf` (nothing is read past its sample).
    #[inline]
    pub fn push(&mut self, buf: &[u8]) {
        match (index(buf), sample(buf)) {
            (Some(i), Some(s)) => {
                self.raw.push(Some(i));
                self.samples.push(Block::from(*s));
            }
            _ => self.raw.push(None),
        }
    }

    /// The unmasked index of every queued datagram under `key`, in order.
    pub fn unmask(&mut self, key: &HpKey) -> impl Iterator<Item = Option<u32>> + '_ {
        key.mask_blocks(&mut self.samples);
        let mut masks = self.samples.iter();
        // Only datagrams with an index queued a sample: a short one takes
        // no mask, so the rest stay aligned.
        self.raw.iter().map(move |raw| {
            let raw = (*raw)?;
            let m = masks.next()?;
            Some(raw ^ u32::from_be_bytes(*m.first_chunk()?))
        })
    }
}

/// Writes `index` to the first 4 bytes of `buf`, returning `false` without
/// writing if `buf` is shorter.
#[inline]
#[must_use]
pub fn put_index(buf: &mut [u8], index: u32) -> bool {
    let Some(b) = buf.first_chunk_mut::<INDEX_LEN>() else {
        return false;
    };
    *b = index.to_be_bytes();
    true
}

/// Reads the first 4 bytes of `buf` as a big-endian `u32`.
#[inline]
pub fn index(buf: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(*buf.first_chunk()?))
}

#[inline]
fn sample(buf: &[u8]) -> Option<&[u8; HP_SAMPLE_LEN]> {
    buf.get(HEADER_LEN..)?.first_chunk()
}

/// Applies header protection to an encrypted session packet by XORing
/// `counter`, `ack`, and `clock` with the mask derived from `buf[16..32]`.
/// Returns `false` without writing if `buf.len() < HEADER_LEN + HP_SAMPLE_LEN`.
#[inline]
#[must_use]
pub fn protect(hp: &HpKey, buf: &mut [u8]) -> bool {
    let Some(m) = sample(buf).map(|s| hp.mask(s)) else {
        return false;
    };
    for (b, m) in buf.iter_mut().skip(INDEX_LEN).zip(m) {
        *b ^= m;
    }
    true
}

/// Decoded session header returned by [`unprotect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub counter: u64,
    pub ack: u32,
    pub clock: Clock,
}

/// Removes header protection in place and decodes the session header, or
/// returns `None` (leaving `buf` alone) if `buf` is too short to carry one.
#[inline]
pub fn unprotect(hp: &HpKey, buf: &mut [u8]) -> Option<Header> {
    if !protect(hp, buf) {
        return None;
    }
    let [_, _, _, _, c0, c1, c2, c3, c4, a0, a1, a2, m0, m1, e0, e1] = *buf.first_chunk()?;
    let moves = u16::from_be_bytes([m0, m1]);
    Some(Header {
        counter: u64::from_be_bytes([0, 0, 0, c0, c1, c2, c3, c4]),
        ack: u32::from_be_bytes([0, a0, a1, a2]),
        clock: Clock {
            moves: moves & Clock::MOVES,
            echo: u16::from_be_bytes([e0, e1]) & Clock::MOVES,
            follows: moves & FOLLOWS != 0,
        },
    })
}

pub use clawbula_machines::path::PROBE_TOKEN_LEN;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]
mod tests {
    use super::*;

    /// Untrusted datagrams of any length: no panic, and a header or index
    /// exactly when long enough to carry one.
    #[test]
    fn short_datagrams() {
        let hp = HpKey::new(&[3; 16]);
        for n in 0..=2 * INDEX_MASKED_MIN {
            let mut b = vec![0xa5; n];
            assert_eq!(index(&b).is_some(), n >= INDEX_LEN);
            assert_eq!(unmasked_index(&hp, &b).is_some(), n >= INDEX_MASKED_MIN);
            assert_eq!(unprotect(&hp, &mut b).is_some(), n >= INDEX_MASKED_MIN);
        }
    }

    /// The writers on buffers of any length: each writes all of its part,
    /// or reports `false` and leaves the buffer alone.
    #[test]
    fn short_buffers() {
        let hp = HpKey::new(&[3; 16]);
        let addr = std::net::IpAddr::from([10, 0, 0, 1]);
        for n in 0..=2 * INDEX_MASKED_MIN {
            let clear = vec![0xa5; n];
            let check = |ok: bool, b: &[u8], need: usize, what: &str| {
                assert_eq!(ok, n >= need, "{what} at {n}");
                assert_eq!(ok, b != clear, "{what} at {n}");
            };
            let mut b = clear.clone();
            check(
                write_header(&mut b, 1, 2, 3, Clock::default()),
                &b,
                HEADER_LEN,
                "header",
            );
            let mut b = clear.clone();
            check(put_index(&mut b, 0), &b, INDEX_LEN, "index");
            let mut b = clear.clone();
            check(put_relay_prefix(&mut b, addr), &b, RELAY_PREFIX, "prefix");
            let mut b = clear.clone();
            check(protect(&hp, &mut b), &b, INDEX_MASKED_MIN, "protect");
            let mut b = clear.clone();
            check(mask_index(&hp, &mut b), &b, INDEX_MASKED_MIN, "mask");
        }
    }

    #[test]
    fn rule_kinds_agree() {
        for b in 0..=u8::MAX {
            if let Some(k) = Inner::from_byte(b) {
                let r = k.rule_kind();
                assert_eq!(r.is_data(), k.is_data(), "{}", k.name());
                assert_eq!(r.roams(), k.roams(), "{}", k.name());
            }
        }
    }

    #[test]
    fn book_types_are_framed_roaming_control() {
        for k in [
            Inner::BookList,
            Inner::BookSummary,
            Inner::BookGet,
            Inner::BookCerts,
        ] {
            assert!(k.is_framed() && !k.is_data() && k.roams(), "{}", k.name());
        }
    }

    #[test]
    fn inner_types() {
        for b in 0..=255u8 {
            let t = Inner::from_byte(b);
            match b {
                0x40..=0x4f | 0x60..=0x6f => assert_eq!(t, Some(Inner::Ip)),
                1..=0x0B => assert_eq!(t.and_then(Inner::byte), Some(b)),
                _ => assert_eq!(t, None, "{b:#x} is reserved"),
            }
        }
    }

    #[test]
    fn frames() {
        assert_eq!(frame_body(&[1, 0, 2, 9, 9, 7, 7]), Some(&[9u8, 9][..]));
        assert_eq!(frame_body(&[1, 0, 0]), Some(&[][..]));
        assert_eq!(frame_body(&[1, 0, 3, 9, 9]), None);
        assert_eq!(frame_body(&[1, 0]), None);
        assert_eq!(frame_body(&[]), None);
    }

    #[test]
    fn header_protection_roundtrip() {
        let hp = HpKey::new(&[3; 16]);
        let mut p = vec![0u8; MIN_SESSION_PACKET];
        let clock = Clock {
            moves: Clock::MOVES,
            echo: 9,
            follows: true,
        };
        assert!(write_header(
            &mut p,
            0xdeadbeef,
            77,
            (1 << 24) + 0x0a0b0c,
            clock
        ));
        assert_eq!(&p[4..9], &[0, 0, 0, 0, 77], "the counter's 40 bits");
        assert_eq!(
            &p[9..12],
            &[0x0a, 0x0b, 0x0c],
            "the acknowledgement's low 24"
        );
        assert_eq!(&p[12..16], &[0xff, 0xff, 0, 9], "the flag above the moves");
        for (i, b) in p[HEADER_LEN..].iter_mut().enumerate() {
            *b = i as u8 * 7;
        }
        let clear = p.clone();
        assert!(protect(&hp, &mut p));
        assert_eq!(&p[..4], &clear[..4], "the index stays");
        assert_ne!(&p[4..12], &clear[4..12]);
        assert_ne!(&p[12..16], &clear[12..16]);
        assert_eq!(&p[16..], &clear[16..]);
        let h = Header {
            counter: 77,
            ack: 0x0a0b0c,
            clock,
        };
        assert_eq!(unprotect(&hp, &mut p), Some(h));
        assert_eq!(p, clear);
    }

    #[test]
    fn index_masking() {
        let key = index_key(&[7; 32]);
        let mut a = vec![0u8; MIN_SESSION_PACKET];
        assert!(put_index(&mut a, 0xdeadbeef));
        a[INDEX_LEN..].fill(1);
        let mut b = a.clone();
        b[INDEX_MASKED_MIN - 1] = 2;
        let clear = a.clone();
        assert!(mask_index(&key, &mut a));
        assert!(mask_index(&key, &mut b));
        assert_ne!(index(&a), index(&clear));
        assert_ne!(index(&a), index(&b), "another sample, another mask");
        assert_eq!(&a[INDEX_LEN..], &clear[INDEX_LEN..]);
        assert_eq!(unmasked_index(&key, &a), Some(0xdeadbeef));
        assert_eq!(unmasked_index(&key, &b), Some(0xdeadbeef));
        assert_ne!(unmasked_index(&index_key(&[8; 32]), &a), Some(0xdeadbeef));
        assert_eq!(unmasked_index(&key, &a[..INDEX_MASKED_MIN - 1]), None);
    }

    /// A batch unmasks exactly what each datagram alone does, short ones
    /// (no sample, or no index) included, across the pipeline width.
    #[test]
    fn index_batches_match_one_at_a_time() {
        let key = index_key(&[7; 32]);
        let mut bufs: Vec<Vec<u8>> = (0..19u32)
            .map(|i| {
                let mut b = vec![i as u8; MIN_SESSION_PACKET + i as usize];
                assert!(put_index(&mut b, 0x1000 + i));
                assert!(mask_index(&key, &mut b));
                b
            })
            .collect();
        bufs.insert(3, vec![1; INDEX_MASKED_MIN - 1]);
        bufs.insert(11, vec![2; 2]);
        let mut batch = IndexBatch::default();
        for round in 0..2 {
            batch.clear();
            for b in &bufs {
                batch.push(b);
            }
            let got: Vec<Option<u32>> = batch.unmask(&key).collect();
            let want: Vec<Option<u32>> = bufs.iter().map(|b| unmasked_index(&key, b)).collect();
            assert_eq!(got, want, "round {round}");
            assert_eq!(want.iter().filter(|i| i.is_none()).count(), 2);
            assert_eq!(want[0], Some(0x1000));
        }
    }

    #[test]
    fn acknowledgements() {
        let ack = |newest: u64| (newest + 1) as u32 & ACK_MASK;
        assert!(acks(ack(5), 5) && acks(ack(9), 5));
        assert!(!acks(ack(4), 5), "an older one");
        assert!(!acks(0, 1), "none");
        let far = 3 << 30;
        assert!(acks(ack(far), far) && acks(ack(far + 100), far));
        assert!(!acks(ack(far - 100), far));
        assert!(acks(ack(far + (1 << 22)), far), "a quarter of the range on");
        let edge = (1 << 32) - 1;
        assert!(
            acks(ack(edge), edge) && !acks(ack(edge - 1), edge),
            "u32 edge"
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(HEADER_LEN, 16);
        assert_eq!(MIN_SESSION_PACKET, 33);
        assert_eq!(HEAD_BASE, 130);
        assert_eq!(P2_BASE - X_MAX, 100);
        assert_eq!(MSG1_MIN, HS_FLOOR);
        assert!(!is_msg1_len(MSG1_MIN - 1));
        assert!(is_msg1_len(MSG1_MIN) && is_msg1_len(MSG1_MAX));
        assert!(!is_msg1_len(MSG1_MAX + 1));
    }
}
