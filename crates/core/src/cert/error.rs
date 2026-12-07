use ipnet::IpNet;

/// Certificate, key and PEM errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    #[error("bad wire format")]
    BadFormat,
    #[error("root certificate is expired")]
    RootExpired,
    #[error("certificate is expired")]
    Expired,
    #[error("certificate is not a CA")]
    NotCa,
    #[error("certificate is a CA, not a host certificate")]
    NotHost,
    #[error("certificate is not self-signed")]
    NotSelfSigned,
    #[error("CA certificate has no networks (required to define the overlay range)")]
    CaWithoutNetworks,
    #[error("certificate is in the block list")]
    BlockListed,
    #[error("certificate fingerprint did not match")]
    FingerprintMismatch,
    #[error("certificate signature did not match")]
    SignatureMismatch,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid private key")]
    InvalidPrivateKey,
    #[error("public key and private key are not a pair")]
    PublicPrivateKeyMismatch,
    #[error("private key must be decrypted")]
    PrivateKeyEncrypted,
    #[error("could not find ca for the certificate")]
    CaNotFound,
    #[error("no issuer in certificate")]
    NoIssuer,
    #[error("certificate has restrictions this version does not know; upgrade clawbula")]
    UnknownCritical,
    /// A handshake certificate whose key is not the sender's Noise static key.
    #[error("certificate public key is not the handshake's static key")]
    StaticKeyMismatch,
    /// A key-less certificate (a revocation) where a usable one is needed.
    #[error("certificate has no public key (a revocation)")]
    EmptyPublicKey,
    /// A CA key of another algorithm; skipped when loading a CA bundle.
    #[error("unsupported CA public key length {0} (expected 32)")]
    UnsupportedCaKey(usize),
    #[error("certificate is {0} bytes in DER, over the {max} byte limit", max = super::MAX_CERT_DER)]
    TooLarge(usize),
    #[error("no usable CA certificates")]
    NoCa,
    #[error("more than {max} CA certificates", max = super::MAX_CAS)]
    TooManyCas,
    #[error("CA id {0} is shared by two different CAs")]
    CaIdCollision(String),
    #[error("{0}")]
    DerivedV6Conflict(String),

    #[error("no valid PEM block found")]
    InvalidPemBlock,
    #[error("PEM block is not a clawbula certificate")]
    InvalidPemCertificateBanner,
    #[error("PEM block is not an X25519 private key")]
    InvalidPrivateKeyBanner,
    #[error("PEM block is not an X25519 public key")]
    InvalidPublicKeyBanner,
    #[error("PEM block is not an Ed25519 private key")]
    InvalidSigningPrivateKeyBanner,
    #[error("PEM block is not an Ed25519 public key")]
    InvalidSigningPublicKeyBanner,
    /// `what` names the key, e.g. "Ed25519 private key".
    #[error("invalid {what}: expected {expected} bytes")]
    InvalidKeyLength { expected: usize, what: String },

    #[error("certificate did not contain details")]
    MissingDetails,
    #[error("empty signature")]
    EmptySignature,

    /// Invalid certificate contents (names, networks, groups).
    #[error("{0}")]
    InvalidProperties(String),

    #[error("certificate expires after signing certificate")]
    ExpiresAfterSigner,
    #[error("certificate is valid before the signing certificate")]
    ValidBeforeSigner,
    #[error("certificate contained a group not present on the signing ca: {0}")]
    GroupNotInSigner(String),
    #[error(
        "certificate contained a network assignment outside the limitations of the signing ca: {0}"
    )]
    NetworkOutsideSigner(IpNet),
    #[error(
        "certificate contained an unsafe network assignment outside the limitations of the signing ca: {0}"
    )]
    UnsafeNetworkOutsideSigner(IpNet),

    #[error("can not sign a CA certificate with another")]
    SignCaWithSigner,
    #[error("self signed certificates must have IsCA set to true")]
    SelfSignedNotCa,
    #[error("signing failed: {0}")]
    Signer(String),

    #[error("{name}: {source}")]
    Named {
        name: String,
        source: Box<CertError>,
    },
}

impl CertError {
    /// Strips [`CertError::Named`] wrappers so callers can match the cause.
    pub fn root(&self) -> &CertError {
        match self {
            CertError::Named { source, .. } => source.root(),
            e => e,
        }
    }

    pub(crate) fn named(name: &str, e: CertError) -> CertError {
        CertError::Named {
            name: name.to_string(),
            source: Box::new(e),
        }
    }
}
