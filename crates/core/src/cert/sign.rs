//! Certificate signing and key generation helpers for tests and tools.

use ed25519_dalek::Signer as _;
use ipnet::{IpNet, Ipv6Net};

use super::ca_pool::check_constraints;
use super::{CertError, Certificate, DERIVED_V6_LEN, Details, RawDetails, validate};

/// A certificate to be signed. Times are unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TbsCertificate {
    pub name: String,
    pub networks: Vec<IpNet>,
    pub unsafe_networks: Vec<IpNet>,
    pub groups: Vec<String>,
    pub is_ca: bool,
    pub not_before: u64,
    pub not_after: u64,
    /// For a CA the Ed25519 signing key, for a host the X25519 key; empty
    /// for a revocation.
    pub public_key: Vec<u8>,
    /// CA only: a /96 whose aliases the CA's IPv4 hosts get.
    pub derived_v6: Option<Ipv6Net>,
}

/// The prefix octets of a /96 network without host bits.
fn derived_prefix(n: Ipv6Net) -> Result<[u8; DERIVED_V6_LEN], CertError> {
    let o = n.addr().octets();
    if n.prefix_len() != 96 || o[DERIVED_V6_LEN..] != [0; 4] {
        return Err(CertError::InvalidProperties(format!(
            "derivedV6 must be a /96 prefix without host bits: {n}"
        )));
    }
    Ok(o[..DERIVED_V6_LEN].try_into().expect("12 bytes"))
}

fn time(v: u64) -> Result<i64, CertError> {
    i64::try_from(v).map_err(|_| CertError::InvalidProperties(format!("time out of range: {v}")))
}

impl TbsCertificate {
    /// Signs with `key`, a 64 byte Ed25519 key. `signer` is the CA
    /// certificate, or `None` to self-sign a CA.
    pub fn sign(&self, signer: Option<&Certificate>, key: &[u8]) -> Result<Certificate, CertError> {
        self.sign_with(signer, |msg| {
            let kp: &[u8; 64] = key.try_into().map_err(|_| CertError::InvalidPrivateKey)?;
            let sk = ed25519_dalek::SigningKey::from_keypair_bytes(kp)
                .map_err(|_| CertError::InvalidPrivateKey)?;
            Ok(sk.sign(msg).to_bytes().to_vec())
        })
    }

    /// Like [`TbsCertificate::sign`], with a caller supplied signing function.
    pub fn sign_with(
        &self,
        signer: Option<&Certificate>,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, CertError>,
    ) -> Result<Certificate, CertError> {
        self.sign_inner(signer, sign, true)
    }

    /// Signs without checking `signer`'s constraints: a certificate a CA
    /// key could sign but a verifier must reject.
    #[cfg(test)]
    pub(crate) fn sign_unconstrained(
        &self,
        signer: &Certificate,
        key: &[u8],
    ) -> Result<Certificate, CertError> {
        self.sign_inner(
            Some(signer),
            |msg| {
                let kp: &[u8; 64] = key.try_into().map_err(|_| CertError::InvalidPrivateKey)?;
                let sk = ed25519_dalek::SigningKey::from_keypair_bytes(kp)
                    .map_err(|_| CertError::InvalidPrivateKey)?;
                Ok(sk.sign(msg).to_bytes().to_vec())
            },
            false,
        )
    }

    fn sign_inner(
        &self,
        signer: Option<&Certificate>,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, CertError>,
        constrain: bool,
    ) -> Result<Certificate, CertError> {
        let not_before = time(self.not_before)?;
        let not_after = time(self.not_after)?;

        let issuer = match signer {
            Some(signer) => {
                if self.is_ca {
                    return Err(CertError::SignCaWithSigner);
                }
                if constrain {
                    check_constraints(
                        signer,
                        not_before,
                        not_after,
                        &self.groups,
                        &self.networks,
                        &self.unsafe_networks,
                    )?;
                }
                signer.fingerprint()
            }
            None => {
                if !self.is_ca {
                    return Err(CertError::SelfSignedNotCa);
                }
                String::new()
            }
        };

        let raw = RawDetails {
            name: self.name.clone(),
            networks: self.networks.iter().copied().map(Some).collect(),
            unsafe_networks: self.unsafe_networks.iter().copied().map(Some).collect(),
            groups: self.groups.clone(),
            is_ca: self.is_ca,
            not_before,
            not_after,
            issuer,
            derived_v6: self.derived_v6.map(derived_prefix).transpose()?,
            critical: false,
        };
        let (networks, unsafe_networks) = validate(&raw, &self.public_key, None, false)?;

        let details = Details {
            name: raw.name,
            networks,
            unsafe_networks,
            groups: raw.groups,
            is_ca: raw.is_ca,
            not_before,
            not_after,
            issuer: raw.issuer,
            derived_v6: raw.derived_v6,
        };
        let raw_details = details.marshal()?;
        let mut c = Certificate {
            details,
            raw_details,
            public_key: self.public_key.clone(),
            signature: vec![],
        };

        let sig = sign(&c.signed_bytes())?;
        if sig.is_empty() {
            return Err(CertError::EmptySignature);
        }
        if sig.len() != super::SIGNATURE_LEN {
            return Err(CertError::Signer(format!(
                "signature is {} bytes, expected {}",
                sig.len(),
                super::SIGNATURE_LEN
            )));
        }
        c.signature = sig;
        c.check_size()?;
        Ok(c)
    }
}

fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    // Tests: from the simulation's seed when it has one.
    #[cfg(test)]
    crate::random::bytes(&mut b);
    #[cfg(not(test))]
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
    b
}

/// A new X25519 keypair: (public key, private key), 32 bytes each.
pub fn x25519_keypair() -> (Vec<u8>, Vec<u8>) {
    let private = random_32();
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private));
    (public.as_bytes().to_vec(), private.to_vec())
}

/// A new Ed25519 CA keypair: (32 byte public key, 64 byte seed || public).
pub fn ed25519_keypair() -> (Vec<u8>, Vec<u8>) {
    let sk = ed25519_dalek::SigningKey::from_bytes(&random_32());
    (
        sk.verifying_key().to_bytes().to_vec(),
        sk.to_keypair_bytes().to_vec(),
    )
}
