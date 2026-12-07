//! Verified peer certificate cache keyed by VPN address.
//!
//! Supplies the peer's static public key for IK handshakes and retains the full
//! certificate for identity checks. Certificates come from completed handshakes
//! (proven) or unauthenticated offers such as certificate-request replies and
//! DNS `CertFound` answers (offered).
//!
//! When a handshake attempt gives up, [`KeyCache::doubt`] marks the key as
//! doubted rather than evicting it (unless a key was proven after the attempt
//! started). Subsequent attempts send both message 1 and a certificate request
//! until a handshake proves the key. Unauthenticated offers never clear doubt
//! and never downgrade to an older `not_before`, preventing an attacker with an
//! older CA-signed certificate from pinning a node off a peer's rotated key.

use std::collections::HashMap;
use std::net::IpAddr;

use super::conn_state::Peer;
use crate::crypto::dh::{PublicKey, key_from_slice};
use crate::time::{Instant, Now};

/// Maximum cached addresses; evicts an arbitrary entry when full
/// (~1 KiB per parsed certificate, ~16 MiB upper bound).
pub const MAX_KEYS: usize = 16384;

#[derive(Debug, Clone)]
struct Entry {
    cert: Peer,
    key: PublicKey,
    learned: Instant,
    /// Set when an attempt using this key timed out without confirmation.
    /// Cleared only by [`KeyCache::proven`].
    doubted: bool,
    /// Consecutive handshake give-ups since the last `proven` or fallback switch.
    /// After two consecutive give-ups, an older `not_before` is accepted once so
    /// an operator rolling a peer back to an older certificate stays reachable.
    give_ups: u8,
    /// True if a completed handshake proved this key; false if only offered.
    proven: bool,
}

fn valid_at(cert: &Peer, now_secs: u64) -> bool {
    cert.certificate.not_before() <= now_secs && cert.certificate.not_after() > now_secs
}

#[derive(Debug, Default, Clone)]
pub struct KeyCache {
    map: HashMap<IpAddr, Entry>,
}

impl KeyCache {
    /// Returns the static public key for `vpn` if present and valid at `now_secs`.
    pub fn get(&self, vpn: IpAddr, now_secs: u64) -> Option<PublicKey> {
        self.cert(vpn, now_secs).map(|_| self.map[&vpn].key)
    }

    pub fn doubted(&self, vpn: IpAddr) -> bool {
        self.map.get(&vpn).is_some_and(|e| e.doubted)
    }

    /// Returns the cached certificate for `vpn` if present and valid at `now_secs`.
    pub fn cert(&self, vpn: IpAddr, now_secs: u64) -> Option<&Peer> {
        self.map
            .get(&vpn)
            .map(|e| &e.cert)
            .filter(|c| valid_at(c, now_secs))
    }

    /// Minimum `Msg1` wire length needed for `vpn`'s `Msg2` reply under
    /// anti-amplification (`MSG2_BASE + peer_handshake_cert_len`).
    pub fn peer_msg2_min(&self, vpn: IpAddr, now_secs: u64) -> usize {
        self.cert(vpn, now_secs).map_or(0, |p| {
            crate::wire::MSG2_BASE + p.certificate.marshal_for_handshakes().len()
        })
    }

    /// Records a certificate proven by a handshake for all of its addresses,
    /// clearing any doubt.
    pub fn proven(&mut self, cert: &Peer, now: Instant) {
        let Some(key) = key_from_slice(cert.certificate.public_key()) else {
            return;
        };
        for vpn in cert.certificate.networks().iter().map(|n| n.addr()) {
            let entry = Entry {
                cert: cert.clone(),
                key,
                learned: now,
                doubted: false,
                give_ups: 0,
                proven: true,
            };
            self.put(vpn, entry);
        }
    }

    /// Records an unauthenticated certificate offer (cert-request reply or DNS
    /// `CertFound`). Never clears `doubted`, never bumps `learned` for an
    /// unchanged key, and prefers newer `not_before` (falling back to an older
    /// `not_before` only after two consecutive give-ups so cert rollbacks stay
    /// reachable). Returns true if `target` (or any address when `target` is
    /// `None`) switched to a new key.
    pub fn offered(&mut self, cert: &Peer, now: Now, target: Option<IpAddr>) -> bool {
        let now_secs = now.unix_secs();
        if !valid_at(cert, now_secs) {
            return false;
        }
        let Some(key) = key_from_slice(cert.certificate.public_key()) else {
            return false;
        };
        let nb = cert.certificate.not_before_raw();
        let na = cert.certificate.not_after_raw();
        let mut new = false;
        for vpn in cert.certificate.networks().iter().map(|n| n.addr()) {
            let mut switched = false;
            match self.map.get_mut(&vpn) {
                Some(e) if !valid_at(&e.cert, now_secs) => {
                    *e = Entry {
                        cert: cert.clone(),
                        key,
                        learned: now.mono,
                        doubted: false,
                        give_ups: 0,
                        proven: false,
                    };
                    switched = true;
                }
                // Same key: refresh cert metadata only if fresher; preserve
                // `doubted`, `give_ups`, `proven`, and `learned` so stale replies
                // cannot clear doubt or block a timed-out attempt from doubting it.
                Some(e) if e.key == key => {
                    if (nb, na)
                        > (
                            e.cert.certificate.not_before_raw(),
                            e.cert.certificate.not_after_raw(),
                        )
                    {
                        e.cert = cert.clone();
                    }
                }
                Some(e) => {
                    let e_nb = e.cert.certificate.not_before_raw();
                    // Strictly newer `not_before` replaces any doubted or unproven
                    // entry. Equal `not_before` replaces a proven-then-doubted key
                    // once (same-second rotation). Older `not_before` is accepted
                    // once after two consecutive give-ups (certificate rollback).
                    let newer = nb > e_nb && (e.doubted || !e.proven);
                    let same_sec = nb == e_nb && e.doubted && e.proven;
                    let rollback = nb < e_nb && e.doubted && e.give_ups >= 2;
                    if newer || same_sec || rollback {
                        e.cert = cert.clone();
                        e.key = key;
                        e.learned = now.mono;
                        e.proven = false;
                        if rollback {
                            // Allow at most one fallback switch per give-up so an
                            // attacker cannot ping-pong retries.
                            e.give_ups = 1;
                        }
                        switched = true;
                    }
                }
                None => {
                    self.put(
                        vpn,
                        Entry {
                            cert: cert.clone(),
                            key,
                            learned: now.mono,
                            doubted: false,
                            give_ups: 0,
                            proven: false,
                        },
                    );
                    switched = true;
                }
            }
            if switched && target.is_none_or(|t| t == vpn) {
                new = true;
            }
        }
        new
    }

    fn put(&mut self, vpn: IpAddr, entry: Entry) {
        if !self.map.contains_key(&vpn)
            && self.map.len() >= MAX_KEYS
            && let Some(a) = self.map.keys().next().copied()
        {
            self.map.remove(&a);
        }
        self.map.insert(vpn, entry);
    }

    /// Copies missing non-doubted entries from a previous node's cache on
    /// reload when `accept` approves the cached certificate.
    pub fn inherit(&mut self, old: &KeyCache, mut accept: impl FnMut(&Peer) -> bool) {
        for (vpn, e) in &old.map {
            if !e.doubted && !self.map.contains_key(vpn) && accept(&e.cert) {
                self.put(*vpn, e.clone());
            }
        }
    }

    /// Marks the key for `vpn` (and any other address sharing that key) as
    /// doubted unless a handshake proved a key after `started`. Unproven offers
    /// are always doubted when an attempt gives up.
    pub fn doubt(&mut self, vpn: IpAddr, started: Instant) {
        let Some(key) = self
            .map
            .get(&vpn)
            .filter(|e| !e.proven || e.learned <= started)
            .map(|e| e.key)
        else {
            return;
        };
        for e in self.map.values_mut() {
            if e.key == key && (!e.proven || e.learned <= started) {
                e.doubted = true;
                e.give_ups = e.give_ups.saturating_add(1);
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::test_helpers::{new_test_ca, new_test_cert};
    use std::sync::Arc;
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn now_at(mono: Instant, secs: u64) -> Now {
        Now {
            mono,
            unix_nanos: secs * 1_000_000_000,
        }
    }

    fn cert_range(nets: &[&str], not_before: u64, not_after: u64) -> Peer {
        let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
        let nets: Vec<_> = nets.iter().map(|n| n.parse().unwrap()).collect();
        let h = new_test_cert(&ca, "h", not_before, not_after, &nets, &[], &[]);
        let mut pool = crate::cert::CaPool::new();
        pool.add_ca(ca.cert.clone(), not_before.max(1)).unwrap();
        Arc::new(pool.verify_certificate(not_before.max(1), h.cert).unwrap())
    }

    fn cert(nets: &[&str], not_after: u64) -> Peer {
        cert_range(nets, 0, not_after)
    }

    /// A cert for `net` reusing `other`'s public key (one key, several identities).
    fn same_key(other: &Peer, net: &str) -> Peer {
        let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
        let tbs = crate::cert::TbsCertificate {
            name: "h".into(),
            networks: vec![net.parse().unwrap()],
            not_after: other.certificate.not_after(),
            public_key: other.certificate.public_key().to_vec(),
            ..Default::default()
        };
        let h = tbs.sign(Some(&ca.cert), &ca.private_key).unwrap();
        let mut pool = crate::cert::CaPool::new();
        pool.add_ca(ca.cert.clone(), 1).unwrap();
        Arc::new(pool.verify_certificate(1, h).unwrap())
    }

    fn key(c: &Peer) -> PublicKey {
        c.certificate.public_key().try_into().unwrap()
    }

    #[test]
    fn sources_and_precedence() {
        let t0 = Instant::now();
        let now = now_at(t0, 50);
        let mut c = KeyCache::default();
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        let (c1, c2, c3) = (
            cert(&["10.0.0.1/24"], 100),
            cert(&["10.0.0.1/24"], 200),
            cert(&["10.0.0.1/24"], 300),
        );
        let c3b = same_key(&c3, "10.0.0.2/24");
        assert!(c.offered(&c1, now, None));
        assert_eq!(c.get(a, 50), Some(key(&c1)));
        assert_eq!(c.cert(a, 50).unwrap().fingerprint, c1.fingerprint);
        assert_eq!(c.get(a, 100), None, "expired");
        assert!(!c.offered(&c2, now, None), "same not_before cannot hijack");
        assert_eq!(c.get(a, 50), Some(key(&c1)));
        c.proven(&c3, t0);
        c.proven(&c3b, t0);
        assert_eq!(c.get(a, 250), Some(key(&c3)));
        assert_eq!(c.get(b, 250), Some(key(&c3)));
        let mut n = KeyCache::default();
        n.inherit(&c, |_| true);
        assert_eq!(n.get(a, 50), Some(key(&c3)));
        assert_eq!(n.get(b, 50), Some(key(&c3)));

        // Doubted entries are not inherited on reload, and doubting one address
        // doubts every address sharing the same key.
        c.doubt(a, t0);
        assert!(c.doubted(a) && c.doubted(b));
        let mut skip_doubted = KeyCache::default();
        skip_doubted.inherit(&c, |_| true);
        assert_eq!(skip_doubted.len(), 0);

        let mut filtered = KeyCache::default();
        filtered.inherit(&c, |_| false);
        assert_eq!(filtered.len(), 0);
    }

    #[test]
    fn offered_never_clears_doubt_or_downgrades_not_before() {
        let t0 = Instant::now();
        let now = now_at(t0, 50);
        let mut c = KeyCache::default();
        let a = ip("10.0.0.1");
        let old = cert_range(&["10.0.0.1/24"], 5, 200);
        let mid = cert_range(&["10.0.0.1/24"], 10, 200);
        let newer = cert_range(&["10.0.0.1/24"], 20, 200);
        let same_ts = cert_range(&["10.0.0.1/24"], 10, 200);

        c.proven(&mid, t0);
        c.doubt(a, t0);
        assert!(c.doubted(a));
        assert_eq!(c.get(a, 50), Some(key(&mid)), "kept");

        // Replaying the same cert does not clear doubt or block newer certs.
        assert!(!c.offered(&mid, now_at(t0 + Duration::from_secs(1), 50), Some(a)));
        assert!(c.doubted(a));
        // An older not_before cannot replace the doubted cert on the first give-up.
        assert!(!c.offered(&old, now, Some(a)));
        assert_eq!(c.get(a, 50), Some(key(&mid)));
        assert!(c.doubted(a));

        // Same-second rotation off a proven-then-doubted key works once,
        // keeps doubt, and cannot flip-flop back to the previous offer.
        assert!(c.offered(&same_ts, now, Some(a)));
        assert_eq!(c.get(a, 50), Some(key(&same_ts)));
        assert!(c.doubted(a));
        assert!(!c.offered(&mid, now, Some(a)));
        assert_eq!(c.get(a, 50), Some(key(&same_ts)));

        // Strictly newer not_before replaces it and still keeps doubt until proven.
        assert!(c.offered(&newer, now, Some(a)));
        assert_eq!(c.get(a, 50), Some(key(&newer)));
        assert!(c.doubted(a));
        // Older certs cannot downgrade it back.
        assert!(!c.offered(&mid, now, Some(a)));
        assert!(!c.offered(&old, now, Some(a)));
        assert_eq!(c.get(a, 50), Some(key(&newer)));

        // After a second consecutive give-up, rollback to an older cert is
        // accepted once (still doubted, no ping-pong back to an even older one).
        c.doubt(a, t0);
        assert!(c.offered(&mid, now, Some(a)));
        assert_eq!(c.get(a, 50), Some(key(&mid)));
        assert!(c.doubted(a));
        assert!(
            !c.offered(&old, now, Some(a)),
            "no flip-flop before next give-up"
        );

        // Only a completed handshake clears doubt.
        c.proven(&newer, t0);
        assert!(!c.doubted(a));
        c.doubt(a, t0 - Duration::from_secs(1));
        assert!(!c.doubted(a), "proven after attempt started");
        c.doubt(ip("10.0.0.9"), t0);
        assert!(!c.doubted(ip("10.0.0.9")));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn unproven_and_expired_entries_upgrade_cleanly() {
        let t0 = Instant::now();
        let mut c = KeyCache::default();
        let a = ip("10.0.0.1");
        let b = ip("10.0.0.2");
        let old = cert_range(&["10.0.0.1/24"], 10, 100);
        let newer = cert_range(&["10.0.0.1/24"], 20, 100);
        let after_exp = cert_range(&["10.0.0.1/24"], 5, 300);
        let other = cert_range(&["10.0.0.2/24"], 10, 100);

        // Cold start: attacker races `old`, then peer replies with `newer`.
        assert!(c.offered(&old, now_at(t0 + Duration::from_secs(1), 50), Some(a)));
        assert!(c.offered(&newer, now_at(t0 + Duration::from_secs(1), 50), Some(a)));
        assert_eq!(c.get(a, 50), Some(key(&newer)));
        assert!(!c.offered(&old, now_at(t0 + Duration::from_secs(1), 50), Some(a)));
        // An offer that only adds `b` does not report a change for `a`.
        assert!(!c.offered(&other, now_at(t0 + Duration::from_secs(1), 50), Some(a)));
        assert_eq!(c.get(b, 50), Some(key(&other)));

        // Unproven key learned during an attempt is still doubted if that attempt gives up.
        c.doubt(a, t0);
        assert!(c.doubted(a));

        // Expired proven entry is replaced immediately by an offer without waiting for doubt.
        c.proven(&newer, t0);
        assert!(!c.doubted(a));
        assert!(c.offered(&after_exp, now_at(t0, 150), Some(a)));
        assert_eq!(c.get(a, 150), Some(key(&after_exp)));
    }

    #[test]
    fn bounded() {
        let t0 = Instant::now();
        let now = now_at(t0, 50);
        let mut c = KeyCache::default();
        let one = cert(&["10.0.0.1/8"], 100);
        let entry = Entry {
            cert: one.clone(),
            key: key(&one),
            learned: t0,
            doubted: false,
            give_ups: 0,
            proven: true,
        };
        for i in 0..MAX_KEYS as u32 {
            c.map.insert(IpAddr::from(i.to_be_bytes()), entry.clone());
        }
        assert!(c.offered(&cert(&["10.200.0.1/8"], 100), now, None));
        assert_eq!(c.len(), MAX_KEYS);
        assert!(c.get(ip("10.200.0.1"), 50).is_some());
    }
}
