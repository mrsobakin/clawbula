//! Anonymous certificate request used to learn a peer's static key before the
//! first Noise IK handshake (e.g., when contacting a lighthouse or static
//! public peer without prior key knowledge).
//!
//! ```text
//! request: random (len - 16) | MAC (16)
//! reply:   id (4) | salt (16) | AES-256-GCM(cert_len (2) | cert | zero padding) | tag (16)
//! ```
//!
//! - Requests use the same length range (`[HS_FLOOR, HS_MAX]`, the message 1
//!   range) and uniform randomness as message 1 heads and tails; a
//!   PSK-derived MAC distinguishes them so outsiders receive no response.
//! - The MAC covers the random body, the target node's VPN address, and the
//!   requester's clock bucket (`unix_secs / PERIOD`), none of which appear on
//!   the wire. Responders accept the current, previous, and next buckets
//!   (matching message 1's clock-skew tolerance), preventing captured requests
//!   from being replayed later or against other nodes to probe for public
//!   endpoints.
//! - Every node answers requests forwarded through one of its own lighthouses
//!   (which proves membership), lighthouses answer all requests, and other
//!   nodes answer direct underlay requests only when `listen.public = true`.
//!   Replies are stateless and carry the responder's full DER certificate;
//!   staying silent on unauthenticated direct requests keeps the network PSK
//!   alone from harvesting certificates.
//! - Replies are never longer than the triggering request to prevent
//!   amplification. Every request (at least `HS_FLOOR` bytes) fits the
//!   largest certificate ([`REPLY_OVERHEAD`] + `MAX_CERT_DER`).
//! - Using a separate PSK-derived key, `id` is derived from the request and
//!   the AEAD key from the reply's random `salt`. The requester knows `id`
//!   ahead of time, observers cannot correlate request and reply bytes, and
//!   each reply uses a fresh key (nonce 0) authenticating `id || salt` as AAD.
//!   The requester still verifies the returned certificate against its CA pool
//!   and checks that it owns the requested VPN address.
//! - Because responders are stateless, duplicate requests are answered while
//!   within the accepted time window (subject to the message 1 rate limit and
//!   non-amplification bound). This allows a requester to send one request
//!   across multiple candidate paths and relays.

use std::net::IpAddr;
use std::time::Duration;

use crate::crypto::noise::{MAC_LEN, PskKeys, constant_time_eq};
use crate::crypto::{AeadKey, Psk, PskSet, TAG_LEN};
use crate::wire::{self, INDEX_LEN};

const LEN_LEN: usize = 2;
const SALT_LEN: usize = 16;
/// Fixed reply overhead excluding the DER certificate and padding.
pub const REPLY_OVERHEAD: usize = INDEX_LEN + SALT_LEN + LEN_LEN + TAG_LEN;
const _: () = assert!(REPLY_OVERHEAD + crate::cert::MAX_CERT_DER <= wire::HS_FLOOR);

/// State retained by the requester to decrypt a certificate reply.
pub struct Pending {
    /// Expected first 4 bytes of the reply.
    pub id: u32,
    psk: Psk,
    /// Request length; replies longer than this are rejected.
    len: usize,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("id", &self.id)
            .field("psk_id", &self.psk.id())
            .finish_non_exhaustive()
    }
}

fn reply_id(keys: &PskKeys, request: &[u8]) -> u32 {
    let m = keys.cert_reply_secret(&[b"id", request]);
    u32::from_be_bytes(m[..INDEX_LEN].try_into().expect("4 bytes"))
}

fn reply_key(keys: &PskKeys, salt: &[u8]) -> AeadKey {
    AeadKey::new(&keys.cert_reply_secret(&[b"key", salt]))
}

/// Time-bucket duration bound into the request MAC (matches
/// `node::MAX_CLOCK_SKEW`).
pub const PERIOD: Duration = Duration::from_secs(300);

fn mac(keys: &PskKeys, body: &[u8], asked: IpAddr, period: u64) -> [u8; MAC_LEN] {
    let m = keys.cert_request_mac(&[body, &wire::put_vpn_addr(asked), &period.to_be_bytes()]);
    m[..MAC_LEN].try_into().expect("16 bytes")
}

/// Builds a certificate request of `len` bytes (clamped to message 1 bounds)
/// for `asked` at `unix_secs`.
pub fn request(psk: &Psk, asked: IpAddr, unix_secs: u64, len: usize) -> (Pending, Vec<u8>) {
    let len = len.clamp(wire::MSG1_MIN, wire::MSG1_MAX);
    let mut msg = vec![0u8; len];
    let (body, tag) = msg.split_at_mut(len - MAC_LEN);
    crate::random::bytes(body);
    tag.copy_from_slice(&mac(psk.keys(), body, asked, unix_secs / PERIOD.as_secs()));
    (
        Pending {
            id: reply_id(psk.keys(), &msg),
            psk: psk.clone(),
            len,
        },
        msg,
    )
}

/// Returns the matching PSK if `packet` is a valid certificate request for any
/// address in `own` within +/-1 [`PERIOD`] of `unix_secs`.
pub fn is_request<'a>(
    psks: &'a PskSet,
    packet: &[u8],
    own: &[IpAddr],
    unix_secs: u64,
) -> Option<&'a Psk> {
    if !wire::is_msg1_len(packet.len()) {
        return None;
    }
    let (body, tag) = packet.split_at(packet.len() - MAC_LEN);
    let period = unix_secs / PERIOD.as_secs();
    let periods = period.saturating_sub(1)..=period.saturating_add(1);
    psks.accepted().iter().find(|k| {
        own.iter().any(|a| {
            periods
                .clone()
                .any(|p| constant_time_eq(&mac(k.keys(), body, *a, p), tag))
        })
    })
}

/// Builds an encrypted reply carrying DER `cert` for `request`, or `None` if
/// the reply would exceed `request.len()` (only for a `cert` over
/// `MAX_CERT_DER`).
pub fn reply(psk: &Psk, request: &[u8], cert: &[u8]) -> Option<Vec<u8>> {
    let min = REPLY_OVERHEAD + cert.len();
    if min > request.len() {
        return None;
    }
    let cert_len = u16::try_from(cert.len()).ok()?;
    let len = crate::random::in_range(min, request.len());
    let id = reply_id(psk.keys(), request);
    let mut msg = vec![0u8; len];
    let (head, rest) = msg.split_at_mut(INDEX_LEN + SALT_LEN);
    head[..INDEX_LEN].copy_from_slice(&id.to_be_bytes());
    crate::random::bytes(&mut head[INDEX_LEN..]);
    let (body, tag) = rest.split_at_mut(len - INDEX_LEN - SALT_LEN - TAG_LEN);
    body[..LEN_LEN].copy_from_slice(&cert_len.to_be_bytes());
    body[LEN_LEN..LEN_LEN + cert.len()].copy_from_slice(cert);
    // The key is used for this one message, so nonce 0.
    let key = reply_key(psk.keys(), &head[INDEX_LEN..]);
    tag.copy_from_slice(&key.seal_raw(0, head, body));
    Some(msg)
}

impl Pending {
    /// The certificate (DER) in `packet`, if it is the reply to our request.
    pub fn read(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < REPLY_OVERHEAD || packet.len() > self.len {
            return None;
        }
        if wire::index(packet) != Some(self.id) {
            return None;
        }
        let mut buf = packet.to_vec();
        let (head, rest) = buf.split_at_mut(INDEX_LEN + SALT_LEN);
        let key = reply_key(self.psk.keys(), &head[INDEX_LEN..]);
        let body = key.open_raw(0, head, rest).ok()?;
        let n = u16::from_be_bytes([body[0], body[1]]) as usize;
        body.get(LEN_LEN..LEN_LEN + n).map(<[u8]>::to_vec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wall clock in the middle of a period.
    const NOW: u64 = 1_700_000_000 / 300 * 300 + 150;

    fn set(keys: &[u8]) -> PskSet {
        PskSet::configured(keys.iter().map(|b| Psk::new([*b; 32])).collect()).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn request_and_reply() {
        let psks = set(&[1, 2]);
        let psk = Psk::new([2; 32]);
        let cert = vec![0x30; 200];
        let own = [ip("10.0.0.1"), ip("fd00::1")];
        // A shorter length asked for is raised to the floor.
        let (_, short) = request(&psk, own[1], NOW, 500);
        assert_eq!(short.len(), wire::MSG1_MIN);
        let (pending, req) = request(&psk, own[1], NOW, 1000);
        assert_eq!(req.len(), 1000);
        let k = is_request(&psks, &req, &own, NOW).expect("a request");
        assert_eq!(k.id(), psk.id());
        let rep = reply(k, &req, &cert).unwrap();
        assert!(rep.len() <= req.len(), "never more than the request");
        assert!(rep.len() >= REPLY_OVERHEAD + cert.len());
        assert_eq!(pending.read(&rep), Some(cert.clone()));
        // The certificate is not in the clear, and the reply does not start
        // with bytes of the request.
        assert!(!rep.windows(16).any(|w| w == &cert[..16]));
        assert_ne!(rep[..4], req[..4]);
        // Two replies to one request share only the id.
        let again = reply(k, &req, &cert).unwrap();
        assert_eq!(again[..4], rep[..4]);
        assert!(
            !again[4..]
                .windows(8)
                .any(|w| rep.windows(8).any(|r| r == w))
        );
        assert_eq!(pending.read(&again), Some(cert.clone()));
        // Tampered or for another request: nothing.
        let mut bad = rep.clone();
        bad[10] ^= 1;
        assert_eq!(pending.read(&bad), None);
        let (other, _) = request(&psk, own[1], NOW, 1000);
        assert_eq!(other.read(&rep), None);
        // Too large a certificate for the request: no reply.
        assert!(reply(k, &req, &[0x30; 1000 - REPLY_OVERHEAD + 1]).is_none());
    }

    #[test]
    fn requests_need_the_network_key() {
        let own = [ip("10.0.0.1")];
        let (_, req) = request(&Psk::new([3; 32]), own[0], NOW, 1000);
        assert!(is_request(&set(&[1, 2]), &req, &own, NOW).is_none());
        let mut junk = vec![0u8; 1000];
        crate::random::bytes(&mut junk);
        assert!(is_request(&set(&[3]), &junk, &own, NOW).is_none());
        assert!(is_request(&set(&[3]), &req[..wire::MSG1_MIN - 1], &own, NOW).is_none());
        // Every request differs.
        let (_, a) = request(&Psk::new([3; 32]), own[0], NOW, 1000);
        assert_ne!(a[..32], req[..32]);
    }

    #[test]
    fn a_request_is_for_one_node_and_time() {
        let psks = set(&[3]);
        let (asked, other) = (ip("10.0.0.1"), ip("10.0.0.2"));
        let (_, req) = request(&Psk::new([3; 32]), asked, NOW, 1000);
        assert!(is_request(&psks, &req, &[asked], NOW).is_some());
        assert!(is_request(&psks, &req, &[other, asked], NOW).is_some());
        assert!(is_request(&psks, &req, &[other], NOW).is_none());
        assert!(is_request(&psks, &req, &[], NOW).is_none());
        // The mapped form of an address is that address.
        let (_, mapped) = request(&Psk::new([3; 32]), ip("::ffff:10.0.0.1"), NOW, 1000);
        assert!(is_request(&psks, &mapped, &[asked], NOW).is_some());

        // Clocks up to a period apart, either way, always agree.
        let period = PERIOD.as_secs();
        for skew in [0, 1, period / 2, period] {
            for made in [NOW - period / 2, NOW, NOW + period / 2 - 1] {
                let (_, r) = request(&Psk::new([3; 32]), asked, made, 1000);
                assert!(is_request(&psks, &r, &[asked], made + skew).is_some());
                assert!(is_request(&psks, &r, &[asked], made - skew).is_some());
            }
        }
        // Two periods after the one it was made in, and for ever after, a
        // copy is refused; so is one from the future.
        let made = NOW / period;
        let at = |unix_secs| is_request(&psks, &req, &[asked], unix_secs).is_some();
        assert!(at((made + 2) * period - 1));
        assert!(!at((made + 2) * period));
        assert!(!at(NOW + 86400));
        assert!(at((made - 1) * period));
        assert!(!at((made - 1) * period - 1));
    }
}
