//! The trusted CA pool and certificate verification.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ipnet::{IpNet, Ipv4Net};

use super::pem::{ca_certificate_from_block, is_blank, pem_decode};
use super::{
    CertError, Certificate, DERIVED_V6_LEN, MAX_CAS, derived_v6_net, overlaps, prefix_covers,
};
use crate::overlay::{Aliases, Overlay};

/// A verified certificate with values cached for fast re-verification and
/// firewall lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedCertificate {
    pub certificate: Arc<Certificate>,
    pub inverted_groups: HashSet<String>,
    pub fingerprint: String,
    /// Fingerprint of the CA that signed this certificate; empty for the
    /// CA entries of a pool.
    pub signer_fingerprint: String,
}

impl CachedCertificate {
    fn new(certificate: Arc<Certificate>, fingerprint: String) -> Self {
        let inverted_groups = certificate.groups().iter().cloned().collect();
        CachedCertificate {
            certificate,
            inverted_groups,
            fingerprint,
            signer_fingerprint: String::new(),
        }
    }

    /// Wraps a certificate whose signature by the CA with fingerprint
    /// `signer_fingerprint` was already verified (by
    /// [`crate::book::verify_for_book`]), so it is not checked again.
    pub(crate) fn verified(
        certificate: Arc<Certificate>,
        fingerprint: String,
        signer_fingerprint: String,
    ) -> Self {
        let mut cc = CachedCertificate::new(certificate, fingerprint);
        cc.signer_fingerprint = signer_fingerprint;
        cc
    }
}

/// A bundle entry this version cannot use: an unknown `critical`
/// restriction or another CA key algorithm (a CA pre-distributed for a
/// later version).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedCa {
    /// Position of the PEM block in the bundle, from 0.
    pub index: usize,
    pub error: CertError,
}

/// Result of loading a CA bundle.
#[derive(Debug, Clone)]
pub struct CaPoolLoad {
    pub pool: CaPool,
    /// CAs that were expired at load time. They are in the pool but fail
    /// verification with [`CertError::RootExpired`].
    pub expired: Vec<Arc<CachedCertificate>>,
    pub skipped: Vec<SkippedCa>,
}

/// Trusted CAs plus the certificate fingerprint blocklist.
#[derive(Debug, Clone, Default)]
pub struct CaPool {
    cas: HashMap<String, Arc<CachedCertificate>>,
    blocklist: HashSet<String>,
    /// [`CaPool::aliases`], rebuilt whenever `cas` changes (only in
    /// [`CaPool::add_ca`]) so lookups never sort the CAs again.
    aliases: Aliases,
}

impl CaPool {
    pub fn new() -> Self {
        CaPool::default()
    }

    /// Loads every CA in a PEM bundle; any block that is not a CA is an
    /// error, and so is a bundle without a usable CA. Expired CAs are
    /// reported in [`CaPoolLoad::expired`], CAs this version cannot use in
    /// [`CaPoolLoad::skipped`]. Duplicates count once.
    pub fn from_pem(mut pem: &[u8], now_unix_secs: u64) -> Result<CaPoolLoad, CertError> {
        let mut pool = CaPool::new();
        let mut skipped = Vec::new();
        let mut index = 0;
        while !is_blank(pem) {
            let (block, rest) = pem_decode(pem);
            let block = block.ok_or(CertError::InvalidPemBlock)?;
            pem = rest;
            match ca_certificate_from_block(&block) {
                Ok(c) => match pool.add_ca(c, now_unix_secs) {
                    Ok(()) => {}
                    Err(e) if *e.root() == CertError::Expired => {}
                    Err(e) => return Err(e),
                },
                Err(error @ (CertError::UnknownCritical | CertError::UnsupportedCaKey(_))) => {
                    skipped.push(SkippedCa { index, error });
                }
                Err(e) => return Err(e),
            }
            index += 1;
        }
        if pool.cas.is_empty() {
            return Err(CertError::NoCa);
        }
        let expired = pool
            .cas
            .values()
            .filter(|cc| cc.certificate.expired(now_unix_secs))
            .cloned()
            .collect();
        Ok(CaPoolLoad {
            pool,
            expired,
            skipped,
        })
    }

    /// Adds the first certificate in `pem` and returns the
    /// unconsumed input.
    #[cfg(test)]
    pub fn add_ca_from_pem<'a>(
        &mut self,
        pem: &'a [u8],
        now_unix_secs: u64,
    ) -> Result<&'a [u8], CertError> {
        let (c, rest) = super::pem::unmarshal_certificate_from_pem(pem)?;
        self.add_ca(c, now_unix_secs)?;
        Ok(rest)
    }

    /// Adds a CA. The certificate must be a self-signed CA with networks
    /// (they define the overlay range) that fits the pool (see
    /// [`CaPool::check_fits`]). An expired CA is still added, and then
    /// reported as `"<name>: certificate is expired"`.
    pub fn add_ca(&mut self, c: Certificate, now_unix_secs: u64) -> Result<(), CertError> {
        if !c.is_ca() {
            return Err(CertError::named(c.name(), CertError::NotCa));
        }
        if c.networks().is_empty() {
            return Err(CertError::named(c.name(), CertError::CaWithoutNetworks));
        }
        if !c.check_signature(c.public_key()) {
            return Err(CertError::named(c.name(), CertError::NotSelfSigned));
        }
        let fp = c.fingerprint();
        if !self.cas.contains_key(&fp) {
            self.check_fits(&c)
                .map_err(|e| CertError::named(c.name(), e))?;
        }
        let expired = c.expired(now_unix_secs);
        let name = c.name().to_string();
        self.cas.insert(
            fp.clone(),
            Arc::new(CachedCertificate::new(Arc::new(c), fp)),
        );
        self.aliases = self.build_aliases();
        if expired {
            return Err(CertError::named(&name, CertError::Expired));
        }
        Ok(())
    }

    /// A new CA must keep the pool at most [`MAX_CAS`], have its own 4 byte
    /// [`Certificate::ca_id`], keep its `derivedV6` out of every other CA's
    /// networks, and not set a `derivedV6` other than that of a CA whose
    /// IPv4 networks overlap its own (so each IPv4 address has at most one
    /// alias; a CA without `derivedV6` may overlap, as when one is added).
    fn check_fits(&self, c: &Certificate) -> Result<(), CertError> {
        if self.cas.len() >= MAX_CAS {
            return Err(CertError::TooManyCas);
        }
        let id = c.ca_id();
        let v4 = |c: &Certificate| -> Vec<IpNet> {
            c.networks()
                .iter()
                .filter(|n| n.addr().is_ipv4())
                .copied()
                .collect()
        };
        let conflict = |msg: String| Err(CertError::DerivedV6Conflict(msg));
        for e in self.cas.values() {
            let e = &e.certificate;
            if e.ca_id() == id {
                return Err(CertError::CaIdCollision(hex::encode(id)));
            }
            for (a, b) in [(c, e.as_ref()), (e.as_ref(), c)] {
                let Some(p) = a.derived_v6_net().map(IpNet::V6) else {
                    continue;
                };
                if let Some(n) = b.networks().iter().find(|n| overlaps(n, &p)) {
                    return conflict(format!(
                        "derivedV6 {p} of CA {:?} overlaps network {n} of CA {:?}",
                        a.name(),
                        b.name()
                    ));
                }
            }
            let (cv4, ev4) = (v4(c), v4(e));
            if let (Some(a), Some(b)) = (c.derived_v6(), e.derived_v6())
                && a != b
                && cv4.iter().any(|a| ev4.iter().any(|b| overlaps(a, b)))
            {
                return conflict(format!(
                    "CAs {:?} and {:?} have overlapping IPv4 networks but different derivedV6",
                    c.name(),
                    e.name()
                ));
            }
        }
        Ok(())
    }

    /// The `derivedV6` aliases of the pool's IPv4 hosts.
    pub fn aliases(&self) -> &Aliases {
        &self.aliases
    }

    fn build_aliases(&self) -> Aliases {
        let mut out: Vec<([u8; DERIVED_V6_LEN], Vec<Ipv4Net>)> = Vec::new();
        let mut cas: Vec<_> = self.cas.values().collect();
        cas.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        for cc in cas {
            let c = &cc.certificate;
            let Some(p) = c.derived_v6() else { continue };
            let nets = c.networks().iter().filter_map(|n| match n {
                IpNet::V4(n) => Some(n.trunc()),
                IpNet::V6(_) => None,
            });
            match out.iter_mut().find(|(q, _)| *q == p) {
                Some((_, v)) => v.extend(nets),
                None => out.push((p, nets.collect())),
            }
        }
        Aliases::new(out)
    }

    pub fn blocklist_fingerprint(&mut self, fingerprint: impl Into<String>) {
        self.blocklist.insert(fingerprint.into());
    }

    #[cfg(test)]
    pub fn reset_cert_blocklist(&mut self) {
        self.blocklist.clear();
    }

    pub fn is_blocklisted(&self, fingerprint: &str) -> bool {
        self.blocklist.contains(fingerprint)
    }

    pub fn blocklist(&self) -> impl Iterator<Item = &str> {
        self.blocklist.iter().map(String::as_str)
    }

    pub fn cas(&self) -> &HashMap<String, Arc<CachedCertificate>> {
        &self.cas
    }

    /// The overlay range: the union of the trusted CAs' networks and
    /// `derivedV6` prefixes (expired CAs included), with the aliases.
    pub fn overlay(&self) -> Overlay {
        Overlay::new(self.cas.values().flat_map(|cc| {
            let c = &cc.certificate;
            let derived = c.derived_v6().map(|p| IpNet::V6(derived_v6_net(&p)));
            c.networks().iter().copied().chain(derived)
        }))
        .with_aliases(self.aliases.clone())
    }

    /// Fingerprints of the trusted CAs, sorted for stable output.
    pub fn fingerprints(&self) -> Vec<String> {
        let mut v: Vec<String> = self.cas.keys().cloned().collect();
        v.sort();
        v
    }

    /// Looks up the issuer of `c` by fingerprint without verifying the signature.
    pub fn issuer_of(&self, c: &Certificate) -> Result<&Arc<CachedCertificate>, CertError> {
        if c.issuer().is_empty() {
            return Err(CertError::NoIssuer);
        }
        self.cas.get(c.issuer()).ok_or(CertError::CaNotFound)
    }

    /// Checks validity at `now`, the blocklist, and the signature and
    /// constraints of a trusted CA. A revocation fails with
    /// [`CertError::EmptyPublicKey`].
    pub fn verify_certificate(
        &self,
        now_unix_secs: u64,
        c: impl Into<Arc<Certificate>>,
    ) -> Result<CachedCertificate, CertError> {
        let c = c.into();
        let fp = c.fingerprint();
        let signer = self.verify(&c, now_unix_secs, &fp, None)?;
        let signer_fingerprint = signer.fingerprint.clone();
        let mut cc = CachedCertificate::new(c, fp);
        cc.signer_fingerprint = signer_fingerprint;
        Ok(cc)
    }

    /// Re-checks a certificate that passed [`CaPool::verify_certificate`]
    /// without the signature check: blocklist, expiry, signer still trusted.
    pub fn verify_cached_certificate(
        &self,
        now_unix_secs: u64,
        c: &CachedCertificate,
    ) -> Result<(), CertError> {
        let signer = (!c.signer_fingerprint.is_empty()).then_some(c.signer_fingerprint.as_str());
        self.verify(&c.certificate, now_unix_secs, &c.fingerprint, signer)
            .map(|_| ())
    }

    fn verify(
        &self,
        c: &Certificate,
        now: u64,
        cert_fp: &str,
        signer_fp: Option<&str>,
    ) -> Result<&Arc<CachedCertificate>, CertError> {
        if c.is_keyless() {
            return Err(CertError::EmptyPublicKey);
        }
        // Defense in depth: a CA-signed certificate claiming isCA must not
        // pass as a host (host rules such as one network would not hold).
        if c.is_ca() {
            return Err(CertError::NotHost);
        }
        if self.is_blocklisted(cert_fp) {
            return Err(CertError::BlockListed);
        }
        let signer = self.issuer_of(c)?;
        if signer.certificate.expired(now) {
            return Err(CertError::RootExpired);
        }
        if c.expired(now) {
            return Err(CertError::Expired);
        }
        if let Some(signer_fp) = signer_fp {
            if signer_fp != signer.fingerprint {
                return Err(CertError::FingerprintMismatch);
            }
            return Ok(signer);
        }
        if !c.check_signature(signer.certificate.public_key()) {
            return Err(CertError::SignatureMismatch);
        }
        check_ca_constraints(&signer.certificate, c)?;
        Ok(signer)
    }
}

/// Checks that `sub` is within `signer`'s limits: `sub` must not outlive `signer`, and must only
/// use groups, networks and unsafe networks the signer allows. A signer without groups or networks
/// does not limit them; a signer without unsafe networks allows none. IPv6 unsafe networks need an
/// IPv6 network, or an IPv4 one and a signer with `derivedV6`.
pub fn check_ca_constraints(signer: &Certificate, sub: &Certificate) -> Result<(), CertError> {
    check_constraints(
        signer,
        sub.not_before_raw(),
        sub.not_after_raw(),
        sub.groups(),
        sub.networks(),
        sub.unsafe_networks(),
    )
}

pub(crate) fn check_constraints(
    signer: &Certificate,
    not_before: i64,
    not_after: i64,
    groups: &[String],
    networks: &[IpNet],
    unsafe_networks: &[IpNet],
) -> Result<(), CertError> {
    if not_after > signer.not_after_raw() {
        return Err(CertError::ExpiresAfterSigner);
    }
    if not_before < signer.not_before_raw() {
        return Err(CertError::ValidBeforeSigner);
    }
    let signer_groups = signer.groups();
    if !signer_groups.is_empty() {
        for g in groups {
            if !signer_groups.contains(g) {
                return Err(CertError::GroupNotInSigner(g.clone()));
            }
        }
    }
    let signer_nets = signer.networks();
    if !signer_nets.is_empty() {
        for n in networks {
            if !signer_nets.iter().any(|s| prefix_covers(s, n)) {
                return Err(CertError::NetworkOutsideSigner(*n));
            }
        }
    }
    let has_v6 = networks.iter().any(|n| n.addr().is_ipv6()) || signer.derived_v6().is_some();
    if let Some(n) = unsafe_networks
        .iter()
        .find(|n| n.addr().is_ipv6() && !has_v6)
    {
        return Err(CertError::InvalidProperties(format!(
            "IPv6 unsafe networks require an IPv6 address assignment or a CA with derivedV6: {n}"
        )));
    }
    // Unlike networks and groups, an empty unsafe_networks list on the signer
    // permits none; routing for external prefixes (e.g., 0.0.0.0/0, ::/0 for
    // exit nodes) must be granted explicitly.
    let signer_unsafe = signer.unsafe_networks();
    for n in unsafe_networks {
        if !signer_unsafe.iter().any(|s| prefix_covers(s, n)) {
            return Err(CertError::UnsafeNetworkOutsideSigner(*n));
        }
    }
    Ok(())
}
