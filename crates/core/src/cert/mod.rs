//! Certificates (ASN.1 DER).
//!
//! Wire format:
//!
//! ```text
//! Certificate ::= SEQUENCE {
//!     details   [0] Details,
//!     publicKey [1] OCTET STRING OPTIONAL,  -- absent: a key-less revocation
//!     signature [2] OCTET STRING            -- over details || publicKey
//! }
//! Details ::= SEQUENCE {
//!     name [0], networks [1], unsafeNetworks [2], groups [3], isCA [4],
//!     notBefore [5], notAfter [6], issuer [7], critical [8],
//!     derivedV6 [9] OCTET STRING OPTIONAL,  -- CA only: a /96 IPv6 prefix
//!     ...
//! }
//! ```
//!
//! CAs sign with Ed25519, hosts use X25519 keys. A host certificate has
//! exactly one network. A host certificate without a public key is a
//! revocation: it parses, but nothing that needs a key accepts it
//! ([`CertError::EmptyPublicKey`]).
//!
//! Parsing is strict and every certificate has one encoding: minimal DER,
//! no trailing data, an absent rather than empty public key, valid UTF-8
//! names and groups, else [`CertError::BadFormat`]. Unknown trailing
//! `Details` fields (in ascending tag number order) are ignored while
//! remaining covered by the signature for forward compatibility. The
//! `critical` extension holds restrictions a node must understand to safely
//! use the certificate; because this version defines none, its presence
//! returns [`CertError::UnknownCritical`].
//!
//! `derivedV6` gives every IPv4 host `v4/m` of the CA the IPv6 alias
//! `(prefix | v4) / (96 + m)` ([`derive_v6`]). The prefix lies outside the
//! CA's networks so no IPv6 host certificate can claim an alias.

mod ca_pool;
mod der;
mod error;
mod pem;
mod sign;
pub mod test_helpers;

#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
mod hardening_tests;

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

pub use ca_pool::{CaPool, CaPoolLoad, CachedCertificate, SkippedCa, check_ca_constraints};
pub use error::CertError;
pub use pem::*;
pub use sign::{TbsCertificate, ed25519_keypair, x25519_keypair};

use der::{Reader, TAG_OCTET_STRING, TAG_SEQUENCE, TAG_UTF8_STRING, Writer};

const CLASS_CONSTRUCTED: u8 = 0x20;
const CLASS_CONTEXT_SPECIFIC: u8 = 0x80;

pub const TAG_CERT_DETAILS: u8 = CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_CERT_PUBLIC_KEY: u8 = 1 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_CERT_SIGNATURE: u8 = 2 | CLASS_CONTEXT_SPECIFIC;

pub const TAG_DETAILS_NAME: u8 = CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_NETWORKS: u8 = 1 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_UNSAFE_NETWORKS: u8 = 2 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_GROUPS: u8 = 3 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_IS_CA: u8 = 4 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_NOT_BEFORE: u8 = 5 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_NOT_AFTER: u8 = 6 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_ISSUER: u8 = 7 | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_CRITICAL: u8 = 8 | CLASS_CONSTRUCTED | CLASS_CONTEXT_SPECIFIC;
pub const TAG_DETAILS_DERIVED_V6: u8 = 9 | CLASS_CONTEXT_SPECIFIC;

pub const MAX_CERTIFICATE_SIZE: usize = 65536;
/// Canonical DER size limit for host certificates, so the handshake
/// messages carrying them always fit their datagrams.
pub const MAX_CERT_DER: usize = 680;
/// Most CAs a pool trusts (for rotation, not isolation).
pub const MAX_CAS: usize = 8;
/// Octets of a `derivedV6` prefix (a /96).
pub const DERIVED_V6_LEN: usize = 12;
/// Maximum length of the name (a realistic DNS name).
pub const MAX_NAME_LENGTH: usize = 253;
/// 16 address bytes plus one prefix length byte.
pub const MAX_NETWORK_LENGTH: usize = 17;
/// Ed25519 signature length. Parsing requires exactly this so the
/// fingerprint preimage `details || publicKey || signature` splits one way
/// only: a key-less certificate can never collide with a keyed one.
pub const SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Details {
    name: String,
    /// Sorted, host bits kept.
    networks: Vec<IpNet>,
    /// Sorted, host bits kept.
    unsafe_networks: Vec<IpNet>,
    groups: Vec<String>,
    is_ca: bool,
    not_before: i64,
    not_after: i64,
    /// Hex encoded issuer fingerprint, empty for CAs.
    issuer: String,
    derived_v6: Option<[u8; DERIVED_V6_LEN]>,
}

/// A parsed, structurally valid certificate. Nothing about trust is
/// implied: use [`CaPool::verify_certificate`] for that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    details: Details,
    /// The DER encoded details element (tag and length included), kept
    /// verbatim so signatures and fingerprints cover unknown fields too.
    raw_details: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

/// A network as found on the wire: `None` is an invalid prefix (no
/// address, or a prefix length longer than the address).
type RawNet = Option<IpNet>;

fn cmp_prefix(a: &IpNet, b: &IpNet) -> Ordering {
    fn key(n: &IpNet) -> (u8, u128) {
        match n.addr() {
            IpAddr::V4(a) => (0, u32::from(a) as u128),
            IpAddr::V6(a) => (1, u128::from(a)),
        }
    }
    key(a)
        .cmp(&key(b))
        .then(a.prefix_len().cmp(&b.prefix_len()))
}

fn is_4in6(a: &IpAddr) -> bool {
    matches!(a, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

fn invalid(msg: String) -> CertError {
    CertError::InvalidProperties(msg)
}

fn find_duplicate(sorted: &[IpNet]) -> Result<(), CertError> {
    for w in sorted.windows(2) {
        if cmp_prefix(&w[0], &w[1]) == Ordering::Equal {
            return Err(invalid(format!("duplicate network detected: {}", w[1])));
        }
    }
    Ok(())
}

/// Whether `outer` contains `inner`'s address and is no more specific than
/// it: the CA network constraint.
pub(crate) fn prefix_covers(outer: &IpNet, inner: &IpNet) -> bool {
    let contains = match (outer, inner.addr()) {
        (IpNet::V4(o), IpAddr::V4(a)) => o.trunc().contains(&a),
        (IpNet::V6(o), IpAddr::V6(a)) => o.trunc().contains(&a),
        _ => false,
    };
    contains && outer.prefix_len() <= inner.prefix_len()
}

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    let (a, b) = (a.trunc(), b.trunc());
    a.contains(&b) || b.contains(&a)
}

/// The /96 network of a `derivedV6` prefix.
pub fn derived_v6_net(prefix: &[u8; DERIVED_V6_LEN]) -> Ipv6Net {
    let mut a = [0u8; 16];
    a[..DERIVED_V6_LEN].copy_from_slice(prefix);
    Ipv6Net::new(Ipv6Addr::from(a), 96).expect("96 is a valid prefix length")
}

/// The IPv6 alias of `v4` under `prefix`: `(prefix | v4) / (96 + len)`,
/// host bits kept.
pub fn derive_v6(prefix: &[u8; DERIVED_V6_LEN], v4: Ipv4Net) -> Ipv6Net {
    let mut a = [0u8; 16];
    a[..DERIVED_V6_LEN].copy_from_slice(prefix);
    a[DERIVED_V6_LEN..].copy_from_slice(&v4.addr().octets());
    Ipv6Net::new(Ipv6Addr::from(a), 96 + v4.prefix_len()).expect("at most 128")
}

/// The IPv4 address embedded in `addr` if `addr` lies in `prefix`'s /96.
pub fn underive_v6(prefix: &[u8; DERIVED_V6_LEN], addr: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = addr.octets();
    (o[..DERIVED_V6_LEN] == prefix[..]).then(|| Ipv4Addr::new(o[12], o[13], o[14], o[15]))
}

/// Checks keys, times, networks and `derivedV6`; returns the networks
/// sorted. A host key may be absent (a revocation).
fn validate(
    d: &RawDetails,
    public_key: &[u8],
    signature: Option<&[u8]>,
    ca_only: bool,
) -> Result<(Vec<IpNet>, Vec<IpNet>), CertError> {
    let is_ca = d.is_ca;
    if is_ca {
        if public_key.is_empty() {
            return Err(CertError::InvalidPublicKey);
        }
    } else {
        if signature.is_some_and(|s| s.len() != SIGNATURE_LEN) {
            return Err(CertError::BadFormat);
        }
        if !public_key.is_empty() && public_key.len() != 32 {
            return Err(CertError::InvalidPublicKey);
        }
    }
    if d.not_before < 0 {
        return Err(invalid(format!(
            "notBefore must not be negative: {}",
            d.not_before
        )));
    }
    if d.not_after <= d.not_before {
        return Err(invalid(format!(
            "notAfter ({}) must be after notBefore ({})",
            d.not_after, d.not_before
        )));
    }
    if !is_ca && d.networks.len() != 1 {
        return Err(invalid(format!(
            "non-CA certificate must contain exactly 1 network, has {}",
            d.networks.len()
        )));
    }
    if ca_only && d.networks.is_empty() {
        return Err(CertError::named(&d.name, CertError::CaWithoutNetworks));
    }

    let mut has_v4 = false;
    let mut nets = Vec::with_capacity(d.networks.len());
    for n in &d.networks {
        let Some(net) = n else {
            return Err(invalid("invalid network: malformed prefix".into()));
        };
        let addr = net.addr();
        if addr.is_unspecified() {
            return Err(invalid(format!(
                "non-CA certificates must not use the zero address as a network: {net}"
            )));
        }
        if is_4in6(&addr) {
            return Err(invalid(format!("4in6 networks are not allowed: {net}")));
        }
        has_v4 |= addr.is_ipv4();
        nets.push(*net);
    }
    nets.sort_by(cmp_prefix);
    find_duplicate(&nets)?;

    if let Some(p) = &d.derived_v6 {
        if !is_ca {
            return Err(invalid(
                "derivedV6 is only allowed on CA certificates".into(),
            ));
        }
        if !has_v4 {
            return Err(invalid(
                "derivedV6 requires an IPv4 network on the CA".into(),
            ));
        }
        let p = derived_v6_net(p);
        if let Some(r) = reserved_v6(&p) {
            return Err(invalid(format!("derivedV6 {p} lies in the {r} range")));
        }
        let p = IpNet::V6(p);
        if let Some(n) = nets.iter().find(|n| overlaps(n, &p)) {
            return Err(invalid(format!(
                "derivedV6 {p} overlaps the CA network {n}"
            )));
        }
    }

    // IPv6 unsafe networks on an IPv4 host depend on the issuer's
    // derivedV6, so check_constraints decides those.
    let mut unsafe_nets = Vec::with_capacity(d.unsafe_networks.len());
    for n in &d.unsafe_networks {
        let Some(net) = n else {
            return Err(invalid("invalid unsafe network: malformed prefix".into()));
        };
        if !is_ca && net.addr().is_ipv4() && !has_v4 {
            return Err(invalid(format!(
                "IPv4 unsafe networks require an IPv4 address assignment: {net}"
            )));
        }
        unsafe_nets.push(*net);
    }
    unsafe_nets.sort_by(cmp_prefix);
    find_duplicate(&unsafe_nets)?;

    // Last, so a CA for a later version (critical extension or PQ key/sig)
    // is skipped only if it is otherwise well formed: anything else wrong
    // with it stays fatal.
    if d.critical {
        return Err(CertError::UnknownCritical);
    }
    if is_ca && public_key.len() != 32 {
        return Err(CertError::UnsupportedCaKey(public_key.len()));
    }
    if signature.is_some_and(|s| s.len() != SIGNATURE_LEN) {
        return Err(CertError::BadFormat);
    }

    Ok((nets, unsafe_nets))
}

/// IPv6 ranges a `derivedV6` /96 must stay out of, as (network, name).
/// Aliases there would collide with addresses the kernel or other
/// translators already give a meaning.
const RESERVED_V6: &[(&str, &str)] = &[
    ("::/96", "unspecified, loopback and IPv4-compatible"),
    ("::ffff:0:0/96", "IPv4-mapped"),
    ("64:ff9b::/96", "NAT64 well-known"),
    ("64:ff9b:1::/48", "NAT64 local-use"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
];

/// The name of the reserved range `p` overlaps, if any.
pub fn reserved_v6(p: &Ipv6Net) -> Option<&'static str> {
    let p = IpNet::V6(*p);
    RESERVED_V6.iter().find_map(|(r, name)| {
        let r: IpNet = r.parse().expect("valid reserved range");
        overlaps(&r, &p).then_some(*name)
    })
}

fn marshal_prefix(n: &IpNet) -> Vec<u8> {
    let mut v = match n.addr() {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    v.push(n.prefix_len());
    v
}

/// Decodes [`marshal_prefix`]'s encoding. `Err` is a hard decode error
/// (address neither 0, 4 nor 16 bytes), `Ok(None)` an invalid prefix (empty
/// address or prefix length longer than the address).
fn unmarshal_prefix(b: &[u8]) -> Result<RawNet, CertError> {
    let (addr, bits) = b.split_at(b.len() - 1);
    let bits = bits[0];
    Ok(match addr.len() {
        0 => None,
        4 => Ipv4Net::new(<[u8; 4]>::try_from(addr).unwrap().into(), bits)
            .ok()
            .map(IpNet::V4),
        16 => Ipv6Net::new(<[u8; 16]>::try_from(addr).unwrap().into(), bits)
            .ok()
            .map(IpNet::V6),
        _ => return Err(CertError::BadFormat),
    })
}

impl Details {
    /// Encodes the `[0]` details element including its header.
    fn marshal(&self) -> Result<Vec<u8>, CertError> {
        let issuer = if self.issuer.is_empty() {
            None
        } else {
            Some(
                hex::decode(&self.issuer)
                    .map_err(|e| invalid(format!("failed to decode issuer: {e}")))?,
            )
        };
        let mut w = Writer::new();
        w.add_asn1(TAG_CERT_DETAILS, |b| {
            b.add_element(TAG_DETAILS_NAME, self.name.as_bytes());
            if !self.networks.is_empty() {
                b.add_asn1(TAG_DETAILS_NETWORKS, |b| {
                    for n in &self.networks {
                        b.add_element(TAG_OCTET_STRING, &marshal_prefix(n));
                    }
                });
            }
            if !self.unsafe_networks.is_empty() {
                b.add_asn1(TAG_DETAILS_UNSAFE_NETWORKS, |b| {
                    for n in &self.unsafe_networks {
                        b.add_element(TAG_OCTET_STRING, &marshal_prefix(n));
                    }
                });
            }
            if !self.groups.is_empty() {
                b.add_asn1(TAG_DETAILS_GROUPS, |b| {
                    for g in &self.groups {
                        b.add_element(TAG_UTF8_STRING, g.as_bytes());
                    }
                });
            }
            if self.is_ca {
                b.add_element(TAG_DETAILS_IS_CA, &[0xff]);
            }
            b.add_int64_with_tag(self.not_before, TAG_DETAILS_NOT_BEFORE);
            b.add_int64_with_tag(self.not_after, TAG_DETAILS_NOT_AFTER);
            if let Some(i) = &issuer {
                b.add_element(TAG_DETAILS_ISSUER, i);
            }
            if let Some(p) = &self.derived_v6 {
                b.add_element(TAG_DETAILS_DERIVED_V6, p);
            }
        });
        Ok(w.into_bytes())
    }
}

struct RawDetails {
    name: String,
    networks: Vec<RawNet>,
    unsafe_networks: Vec<RawNet>,
    groups: Vec<String>,
    is_ca: bool,
    not_before: i64,
    not_after: i64,
    issuer: String,
    derived_v6: Option<[u8; DERIVED_V6_LEN]>,
    /// A `critical` field is present (this version knows none).
    critical: bool,
}

fn read_networks(b: &mut Reader<'_>, tag: u8) -> Result<Vec<RawNet>, CertError> {
    let mut out = Vec::new();
    if let Some(sub) = b.read_optional(tag).ok_or(CertError::BadFormat)? {
        let mut sub = Reader::new(sub);
        while !sub.is_empty() {
            let val = sub
                .read(TAG_OCTET_STRING)
                .filter(|v| !v.is_empty() && v.len() <= MAX_NETWORK_LENGTH)
                .ok_or(CertError::BadFormat)?;
            out.push(unmarshal_prefix(val)?);
        }
    }
    Ok(out)
}

fn unmarshal_details(raw: &[u8]) -> Result<RawDetails, CertError> {
    let bad = CertError::BadFormat;
    let mut outer = Reader::new(raw);
    let inner = outer
        .read(TAG_CERT_DETAILS)
        .filter(|b| !b.is_empty())
        .ok_or(bad.clone())?;
    let mut b = Reader::new(inner);

    let name = b
        .read(TAG_DETAILS_NAME)
        .filter(|n| !n.is_empty() && n.len() <= MAX_NAME_LENGTH)
        .ok_or(bad.clone())?;
    let name = std::str::from_utf8(name)
        .map_err(|_| bad.clone())?
        .to_string();

    let networks = read_networks(&mut b, TAG_DETAILS_NETWORKS)?;
    let unsafe_networks = read_networks(&mut b, TAG_DETAILS_UNSAFE_NETWORKS)?;

    let mut groups = Vec::new();
    if let Some(sub) = b.read_optional(TAG_DETAILS_GROUPS).ok_or(bad.clone())? {
        let mut sub = Reader::new(sub);
        while !sub.is_empty() {
            let g = sub
                .read(TAG_UTF8_STRING)
                .filter(|v| !v.is_empty())
                .ok_or(bad.clone())?;
            groups.push(std::str::from_utf8(g).map_err(|_| bad.clone())?.to_string());
        }
    }

    let is_ca = match b.read_optional(TAG_DETAILS_IS_CA).ok_or(bad.clone())? {
        None => false,
        Some([0xff]) => true,
        Some(_) => return Err(bad),
    };

    let not_before = b
        .read_int64_with_tag(TAG_DETAILS_NOT_BEFORE)
        .ok_or(bad.clone())?;
    let not_after = b
        .read_int64_with_tag(TAG_DETAILS_NOT_AFTER)
        .ok_or(bad.clone())?;
    let issuer = b
        .read_optional(TAG_DETAILS_ISSUER)
        .ok_or(bad.clone())?
        .map(hex::encode)
        .unwrap_or_default();

    // Trailing fields: tag numbers strictly ascending past issuer [7]. Tag
    // number 8 is only ever `critical`, 9 only `derivedV6`, in their own
    // class and form.
    let mut last = u32::from(TAG_DETAILS_ISSUER & 0x1f);
    let mut derived_v6 = None;
    let mut critical = false;
    while !b.is_empty() {
        let (tag, el, hl) = b.read_tlv().ok_or(bad.clone())?;
        if tag.number <= last {
            return Err(bad);
        }
        last = tag.number;
        let ident = (tag.number < 31).then_some(el[0]);
        match tag.number {
            8 if ident == Some(TAG_DETAILS_CRITICAL) => critical = true,
            9 if ident == Some(TAG_DETAILS_DERIVED_V6) => {
                derived_v6 =
                    Some(<[u8; DERIVED_V6_LEN]>::try_from(&el[hl..]).map_err(|_| bad.clone())?);
            }
            8 | 9 => return Err(bad),
            _ => {}
        }
    }

    Ok(RawDetails {
        name,
        networks,
        unsafe_networks,
        groups,
        is_ca,
        not_before,
        not_after,
        issuer,
        derived_v6,
        critical,
    })
}

fn secs(v: i64) -> u64 {
    v.max(0) as u64
}

impl Certificate {
    pub fn name(&self) -> &str {
        &self.details.name
    }

    /// Sorted, host bits kept (`10.1.0.5/16`).
    pub fn networks(&self) -> &[IpNet] {
        &self.details.networks
    }

    /// Networks this host may route for, sorted.
    pub fn unsafe_networks(&self) -> &[IpNet] {
        &self.details.unsafe_networks
    }

    pub fn groups(&self) -> &[String] {
        &self.details.groups
    }

    pub fn is_ca(&self) -> bool {
        self.details.is_ca
    }

    /// Start of validity, unix seconds (negative values read as 0).
    pub fn not_before(&self) -> u64 {
        secs(self.details.not_before)
    }

    /// End of validity, unix seconds (negative values read as 0).
    pub fn not_after(&self) -> u64 {
        secs(self.details.not_after)
    }

    /// Start of validity exactly as encoded.
    pub fn not_before_raw(&self) -> i64 {
        self.details.not_before
    }

    /// End of validity exactly as encoded.
    pub fn not_after_raw(&self) -> i64 {
        self.details.not_after
    }

    /// Hex fingerprint of the signing CA, empty for CA certificates.
    pub fn issuer(&self) -> &str {
        &self.details.issuer
    }

    /// The CA's `derivedV6` /96 prefix octets.
    pub fn derived_v6(&self) -> Option<[u8; DERIVED_V6_LEN]> {
        self.details.derived_v6
    }

    /// The CA's `derivedV6` prefix as a /96 network.
    pub fn derived_v6_net(&self) -> Option<Ipv6Net> {
        self.details.derived_v6.as_ref().map(derived_v6_net)
    }

    /// Empty for a revocation.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// A host certificate without a public key: a revocation of its
    /// network. Nothing that needs a key accepts it.
    pub fn is_keyless(&self) -> bool {
        self.public_key.is_empty()
    }

    /// Length of [`Certificate::marshal`]'s output.
    pub fn der_len(&self) -> usize {
        let mut n = self.raw_details.len() + der::element_len(self.signature.len());
        if !self.public_key.is_empty() {
            n += der::element_len(self.public_key.len());
        }
        der::element_len(n)
    }

    /// For a CA: the first 4 bytes of [`Certificate::fingerprint_bytes`].
    pub fn ca_id(&self) -> [u8; 4] {
        self.fingerprint_bytes()[..4].try_into().expect("4 bytes")
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The DER encoded details element the signature covers.
    pub fn raw_details(&self) -> &[u8] {
        &self.raw_details
    }

    /// SHA-256 over `raw_details || public_key || signature`. Injective
    /// over certificates because the signature length is fixed.
    pub fn fingerprint_bytes(&self) -> [u8; 32] {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        for p in [&self.raw_details, &self.public_key, &self.signature] {
            ctx.update(p);
        }
        ctx.finish().as_ref().try_into().expect("32 bytes")
    }

    /// Hex of [`Certificate::fingerprint_bytes`].
    pub fn fingerprint(&self) -> String {
        hex::encode(self.fingerprint_bytes())
    }

    /// A host certificate's overlay address: its one network's address.
    /// `None` for a CA.
    pub fn vpn_addr(&self) -> Option<IpAddr> {
        if self.details.is_ca {
            return None;
        }
        self.details.networks.first().map(IpNet::addr)
    }

    #[cfg(test)]
    pub fn with_signature(&self, signature: Vec<u8>) -> Result<Certificate, CertError> {
        if signature.is_empty() {
            return Err(CertError::EmptySignature);
        }
        Ok(Certificate {
            signature,
            ..self.clone()
        })
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(self.raw_details.len() + self.public_key.len());
        b.extend_from_slice(&self.raw_details);
        b.extend_from_slice(&self.public_key);
        b
    }

    /// True if the signature was made by the Ed25519 key
    /// `signing_public_key`.
    pub fn check_signature(&self, signing_public_key: &[u8]) -> bool {
        if self.raw_details.is_empty() || signing_public_key.len() != 32 {
            return false;
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, signing_public_key)
            .verify(&self.signed_bytes(), &self.signature)
            .is_ok()
    }

    /// True if `unix_secs` is outside `[not_before, not_after)`.
    pub fn expired(&self, unix_secs: u64) -> bool {
        let t = unix_secs as i128;
        t < self.details.not_before as i128 || t >= self.details.not_after as i128
    }

    /// Checks that `key` is the private key for this certificate's public
    /// key: the 64 byte Ed25519 signing key for a CA, the 32 byte X25519
    /// key for a host.
    pub fn verify_private_key(&self, key: &[u8]) -> Result<(), CertError> {
        let public = if self.details.is_ca {
            if key.len() != 64 {
                return Err(CertError::InvalidPrivateKey);
            }
            // The public key is the second half of the 64 byte signing key.
            key[32..].to_vec()
        } else {
            let k: [u8; 32] = key.try_into().map_err(|_| CertError::InvalidPrivateKey)?;
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(k))
                .as_bytes()
                .to_vec()
        };
        if public != self.public_key {
            return Err(CertError::PublicPrivateKeyMismatch);
        }
        Ok(())
    }

    /// The DER form, which PEM wraps. A revocation omits `publicKey`.
    pub fn marshal(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.add_asn1(TAG_SEQUENCE, |b| {
            b.add_bytes(&self.raw_details);
            if !self.public_key.is_empty() {
                b.add_element(TAG_CERT_PUBLIC_KEY, &self.public_key);
            }
            b.add_element(TAG_CERT_SIGNATURE, &self.signature);
        });
        w.into_bytes()
    }

    /// The handshake form: the public key is omitted because the peer
    /// learns it from the Noise handshake itself.
    pub fn marshal_for_handshakes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.add_asn1(TAG_SEQUENCE, |b| {
            b.add_bytes(&self.raw_details);
            b.add_element(TAG_CERT_SIGNATURE, &self.signature);
        });
        w.into_bytes()
    }

    pub fn marshal_pem(&self) -> Vec<u8> {
        pem_encode(CERTIFICATE_BANNER, &self.marshal())
    }

    /// The public key in PEM, with the signing banner for CAs.
    #[cfg(test)]
    pub fn marshal_public_key_pem(&self) -> Vec<u8> {
        if self.details.is_ca {
            marshal_signing_public_key_to_pem(&self.public_key)
        } else {
            marshal_public_key_to_pem(&self.public_key)
        }
    }

    /// Parses a full certificate (the PEM payload).
    pub fn unmarshal(b: &[u8]) -> Result<Certificate, CertError> {
        Self::unmarshal_inner(b, &[], false)
    }

    /// Parses a CA bundle entry: like [`Certificate::unmarshal`], but a
    /// certificate that is not a CA fails with [`CertError::NotCa`] before
    /// anything else, so only CAs can be skipped as
    /// [`CertError::UnknownCritical`] or [`CertError::UnsupportedCaKey`].
    pub(crate) fn unmarshal_ca(b: &[u8]) -> Result<Certificate, CertError> {
        Self::unmarshal_inner(b, &[], true)
    }

    /// Parses a certificate received in a handshake, taking its public key
    /// from the Noise static key. Fails with [`CertError::CertPubkeyPresent`]
    /// if `raw` includes an inline public key and with
    /// [`CertError::EmptyPublicKey`] if the static key is empty.
    pub fn recombine(raw: &[u8], peer_static_public_key: &[u8]) -> Result<Certificate, CertError> {
        // An empty key would make the parser fall back to an inline key (or
        // none, a revocation): a handshake certificate always has one.
        if peer_static_public_key.is_empty() {
            return Err(CertError::EmptyPublicKey);
        }
        if raw.is_empty() {
            return Err(CertError::NoPayload);
        }
        Self::unmarshal_inner(raw, peer_static_public_key, false)
    }

    /// Fails with [`CertError::TooLarge`] for a host certificate over
    /// [`MAX_CERT_DER`].
    fn check_size(&self) -> Result<(), CertError> {
        let n = self.der_len();
        if !self.details.is_ca && n > MAX_CERT_DER {
            return Err(CertError::TooLarge(n));
        }
        Ok(())
    }

    fn unmarshal_inner(
        b: &[u8],
        public_key: &[u8],
        ca_only: bool,
    ) -> Result<Certificate, CertError> {
        let bad = CertError::BadFormat;
        if b.is_empty() || b.len() > MAX_CERTIFICATE_SIZE {
            return Err(bad);
        }
        let mut outer = Reader::new(b);
        let inner = outer
            .read(TAG_SEQUENCE)
            .filter(|i| !i.is_empty())
            .ok_or(bad.clone())?;
        if !outer.is_empty() {
            return Err(bad);
        }
        let mut input = Reader::new(inner);

        let raw_details = input.read_element(TAG_CERT_DETAILS).ok_or(bad.clone())?;

        let raw_public_key: &[u8] = if !public_key.is_empty() {
            if input.peek_tag(TAG_CERT_PUBLIC_KEY) {
                return Err(CertError::CertPubkeyPresent);
            }
            public_key
        } else {
            match input
                .read_optional(TAG_CERT_PUBLIC_KEY)
                .ok_or(bad.clone())?
            {
                // Absent, never empty: one encoding per certificate.
                Some([]) => return Err(bad),
                k => k.unwrap_or_default(),
            }
        };

        let signature = input
            .read(TAG_CERT_SIGNATURE)
            .filter(|s| !s.is_empty())
            .ok_or(bad.clone())?;
        if !input.is_empty() {
            return Err(bad);
        }

        let d = unmarshal_details(raw_details)?;
        if ca_only && !d.is_ca {
            return Err(CertError::named(&d.name, CertError::NotCa));
        }
        let (networks, unsafe_networks) = validate(&d, raw_public_key, Some(signature), ca_only)?;

        let c = Certificate {
            details: Details {
                name: d.name,
                networks,
                unsafe_networks,
                groups: d.groups,
                is_ca: d.is_ca,
                not_before: d.not_before,
                not_after: d.not_after,
                issuer: d.issuer,
                derived_v6: d.derived_v6,
            },
            raw_details: raw_details.to_vec(),
            public_key: raw_public_key.to_vec(),
            signature: signature.to_vec(),
        };
        c.check_size()?;
        Ok(c)
    }

    /// The certificate as JSON with snake_case keys; times are RFC 3339 UTC.
    pub fn to_json(&self) -> String {
        fn list(items: Vec<String>) -> String {
            format!("[{}]", items.join(","))
        }
        let nets = |n: &[IpNet]| list(n.iter().map(|n| json_str(&n.to_string())).collect());
        let groups = list(self.details.groups.iter().map(|g| json_str(g)).collect());
        let derived = self
            .derived_v6_net()
            .map(|n| format!(",\"derived_v6\":{}", json_str(&n.to_string())))
            .unwrap_or_default();
        format!(
            "{{\"details\":{{\"name\":{},\"networks\":{},\"unsafe_networks\":{},\"groups\":{},\"is_ca\":{},\"not_before\":{},\"not_after\":{},\"issuer\":{}{derived}}},\"fingerprint\":{},\"public_key\":{},\"signature\":{}}}",
            json_str(&self.details.name),
            nets(&self.details.networks),
            nets(&self.details.unsafe_networks),
            groups,
            self.details.is_ca,
            json_str(&rfc3339(self.details.not_before)),
            json_str(&rfc3339(self.details.not_after)),
            json_str(&self.details.issuer),
            json_str(&self.fingerprint()),
            json_str(&hex::encode(&self.public_key)),
            json_str(&hex::encode(&self.signature)),
        )
    }
}

impl fmt::Display for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_json())
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Unix seconds as an RFC 3339 UTC timestamp (proleptic Gregorian).
fn rfc3339(t: i64) -> String {
    let days = t.div_euclid(86400);
    let rem = t.rem_euclid(86400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests;
