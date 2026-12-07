//! RFC 1421/7468 style PEM decoder and encoder, the clawbula banners and the
//! key helpers. The decoder skips anything before a block, and any candidate
//! block that does not decode, so comments in CA bundles are fine.

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use super::{CertError, Certificate};

pub const CERTIFICATE_BANNER: &str = "CLAWBULA CERTIFICATE";

pub const X25519_PRIVATE_KEY_BANNER: &str = "CLAWBULA X25519 PRIVATE KEY";
pub const X25519_PUBLIC_KEY_BANNER: &str = "CLAWBULA X25519 PUBLIC KEY";

pub const ENCRYPTED_ED25519_PRIVATE_KEY_BANNER: &str = "CLAWBULA ED25519 ENCRYPTED PRIVATE KEY";
pub const ED25519_PRIVATE_KEY_BANNER: &str = "CLAWBULA ED25519 PRIVATE KEY";
pub const ED25519_PUBLIC_KEY_BANNER: &str = "CLAWBULA ED25519 PUBLIC KEY";

/// Padding required, non-zero trailing bits tolerated.
const STD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

const PEM_START: &[u8] = b"\n-----BEGIN ";
const PEM_END: &[u8] = b"\n-----END ";
const PEM_END_OF_LINE: &[u8] = b"-----";

/// A decoded PEM block. Headers are parsed but not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemBlock {
    pub kind: String,
    pub bytes: Vec<u8>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// The first `\n` or `\r\n` terminated line without trailing spaces/tabs,
/// the rest, and the number of bytes consumed.
fn next_line(data: &[u8]) -> (&[u8], &[u8], usize) {
    let (mut i, j) = match data.iter().position(|&b| b == b'\n') {
        None => (data.len(), data.len()),
        Some(i) => (i, i + 1),
    };
    if j != i && i > 0 && data[i - 1] == b'\r' {
        i -= 1;
    }
    let mut line = &data[..i];
    while let [head @ .., b' ' | b'\t'] = line {
        line = head;
    }
    (line, &data[j..], j)
}

/// Only whitespace: nothing left in a PEM bundle.
pub fn is_blank(b: &[u8]) -> bool {
    String::from_utf8_lossy(b).chars().all(char::is_whitespace)
}

/// Finds and decodes the next PEM block. On failure returns `None` and the
/// whole input as the rest.
pub fn pem_decode(data: &[u8]) -> (Option<PemBlock>, &[u8]) {
    let mut rest = data;
    let mut end_trailer_index: isize = 0;
    loop {
        if end_trailer_index < 0 || end_trailer_index as usize > rest.len() {
            return (None, data);
        }
        rest = &rest[end_trailer_index as usize..];

        let Some(end) = find(rest, PEM_END) else {
            return (None, data);
        };
        let mut end_index = end as isize;
        end_trailer_index = end_index + PEM_END.len() as isize;
        let begin = match rfind(&rest[..end], &PEM_START[1..]) {
            Some(b) if b == 0 || rest[b - 1] == b'\n' => b,
            _ => continue,
        };
        let off = (begin + PEM_START.len() - 1) as isize;
        rest = &rest[off as usize..];
        end_index -= off;
        end_trailer_index -= off;

        let (type_line, r, consumed) = next_line(rest);
        rest = r;
        end_index -= consumed as isize;
        end_trailer_index -= consumed as isize;
        let Some(type_line) = type_line.strip_suffix(PEM_END_OF_LINE) else {
            continue;
        };

        let mut has_headers = false;
        loop {
            if rest.is_empty() {
                return (None, data);
            }
            let (line, next, consumed) = next_line(rest);
            if !line.contains(&b':') {
                break;
            }
            has_headers = true;
            rest = next;
            end_index -= consumed as isize;
            end_trailer_index -= consumed as isize;
        }

        if has_headers && end_index < 0 {
            continue;
        }
        if end_trailer_index < 0 || end_trailer_index as usize > rest.len() {
            // Unreachable given the checks above; guards the slice below.
            return (None, data);
        }

        let end_trailer = &rest[end_trailer_index as usize..];
        let end_trailer_len = type_line.len() + PEM_END_OF_LINE.len();
        if end_trailer.len() < end_trailer_len {
            continue;
        }
        let rest_of_end_line = &end_trailer[end_trailer_len..];
        let end_trailer = &end_trailer[..end_trailer_len];
        if !end_trailer.starts_with(type_line) || !end_trailer.ends_with(PEM_END_OF_LINE) {
            continue;
        }
        if !next_line(rest_of_end_line).0.is_empty() {
            continue;
        }

        let mut bytes = Vec::new();
        if end_index > 0 {
            let b64: Vec<u8> = rest[..end_index as usize]
                .iter()
                .copied()
                .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .collect();
            match STD.decode(&b64) {
                Ok(b) => bytes = b,
                Err(_) => continue,
            }
        }

        let (_, r, _) = next_line(&rest[(end_index + PEM_END.len() as isize - 1) as usize..]);
        let kind = String::from_utf8_lossy(type_line).into_owned();
        return (Some(PemBlock { kind, bytes }), r);
    }
}

/// Encodes a block without headers, 64 base64 characters per line.
pub fn pem_encode(kind: &str, bytes: &[u8]) -> Vec<u8> {
    let b64 = STD.encode(bytes);
    let mut out = Vec::with_capacity(b64.len() + b64.len() / 64 + 2 * kind.len() + 40);
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(kind.as_bytes());
    out.extend_from_slice(b"-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(kind.as_bytes());
    out.extend_from_slice(b"-----\n");
    out
}

pub(crate) fn certificate_from_block(block: &PemBlock) -> Result<Certificate, CertError> {
    match block.kind.as_str() {
        CERTIFICATE_BANNER => Certificate::unmarshal(&block.bytes),
        _ => Err(CertError::InvalidPemCertificateBanner),
    }
}

/// [`certificate_from_block`] for a CA bundle entry (see
/// [`Certificate::unmarshal_ca`]).
pub(crate) fn ca_certificate_from_block(block: &PemBlock) -> Result<Certificate, CertError> {
    match block.kind.as_str() {
        CERTIFICATE_BANNER => Certificate::unmarshal_ca(&block.bytes),
        _ => Err(CertError::InvalidPemCertificateBanner),
    }
}

/// Only `CLAWBULA CERTIFICATE` blocks are certificates.
pub fn unmarshal_certificate_from_pem(b: &[u8]) -> Result<(Certificate, &[u8]), CertError> {
    let (block, rest) = pem_decode(b);
    let block = block.ok_or(CertError::InvalidPemBlock)?;
    Ok((certificate_from_block(&block)?, rest))
}

/// Parses every certificate in a PEM bundle. Whitespace and comments
/// between blocks are allowed, trailing garbage is not.
pub fn unmarshal_certificates_from_pem(mut b: &[u8]) -> Result<Vec<Certificate>, CertError> {
    let mut out = Vec::new();
    while !is_blank(b) {
        let (c, rest) = unmarshal_certificate_from_pem(b)?;
        out.push(c);
        b = rest;
    }
    Ok(out)
}

/// A key parsed from PEM together with the unconsumed input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemKey<'a> {
    pub key: Vec<u8>,
    pub rest: &'a [u8],
}

/// Decodes the next PEM block.
fn decode_block(b: &[u8]) -> Result<(PemBlock, &[u8]), CertError> {
    let (block, rest) = pem_decode(b);
    Ok((block.ok_or(CertError::InvalidPemBlock)?, rest))
}

fn decode_key<'a>(
    b: &'a [u8],
    banner: &str,
    expected: usize,
    bad_banner: CertError,
    what: &str,
) -> Result<PemKey<'a>, CertError> {
    let (block, rest) = decode_block(b)?;
    if block.kind != banner {
        return Err(bad_banner);
    }
    if block.bytes.len() != expected {
        return Err(CertError::InvalidKeyLength {
            expected,
            what: what.to_string(),
        });
    }
    Ok(PemKey {
        key: block.bytes,
        rest,
    })
}

pub fn unmarshal_private_key_from_pem(b: &[u8]) -> Result<PemKey<'_>, CertError> {
    decode_key(
        b,
        X25519_PRIVATE_KEY_BANNER,
        32,
        CertError::InvalidPrivateKeyBanner,
        "X25519 private key",
    )
}

pub fn unmarshal_public_key_from_pem(b: &[u8]) -> Result<PemKey<'_>, CertError> {
    decode_key(
        b,
        X25519_PUBLIC_KEY_BANNER,
        32,
        CertError::InvalidPublicKeyBanner,
        "X25519 public key",
    )
}

/// An Ed25519 (CA signing) public key.
#[cfg(test)]
pub fn unmarshal_signing_public_key_from_pem(b: &[u8]) -> Result<PemKey<'_>, CertError> {
    decode_key(
        b,
        ED25519_PUBLIC_KEY_BANNER,
        32,
        CertError::InvalidSigningPublicKeyBanner,
        "Ed25519 public key",
    )
}

/// An unencrypted Ed25519 CA key (64 bytes). Encrypted keys yield
/// [`CertError::PrivateKeyEncrypted`].
pub fn unmarshal_signing_private_key_from_pem(b: &[u8]) -> Result<PemKey<'_>, CertError> {
    let (block, _) = decode_block(b)?;
    if block.kind == ENCRYPTED_ED25519_PRIVATE_KEY_BANNER {
        return Err(CertError::PrivateKeyEncrypted);
    }
    decode_key(
        b,
        ED25519_PRIVATE_KEY_BANNER,
        64,
        CertError::InvalidSigningPrivateKeyBanner,
        "Ed25519 private key",
    )
}

pub fn marshal_public_key_to_pem(b: &[u8]) -> Vec<u8> {
    pem_encode(X25519_PUBLIC_KEY_BANNER, b)
}

pub fn marshal_signing_public_key_to_pem(b: &[u8]) -> Vec<u8> {
    pem_encode(ED25519_PUBLIC_KEY_BANNER, b)
}

pub fn marshal_private_key_to_pem(b: &[u8]) -> Vec<u8> {
    pem_encode(X25519_PRIVATE_KEY_BANNER, b)
}

pub fn marshal_signing_private_key_to_pem(b: &[u8]) -> Vec<u8> {
    pem_encode(ED25519_PRIVATE_KEY_BANNER, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn decode_encode_roundtrip() {
        let data: Vec<u8> = (0..200u8).collect();
        let enc = pem_encode("SOME THING", &data);
        let s = std::str::from_utf8(&enc).unwrap();
        assert!(s.lines().all(|l| l.len() <= 64 || l.starts_with("-----")));
        let (b, rest) = pem_decode(&enc);
        assert_eq!(
            b.unwrap(),
            PemBlock {
                kind: "SOME THING".into(),
                bytes: data
            }
        );
        assert!(rest.is_empty());
        assert_eq!(
            pem_encode("E", &[]),
            b"-----BEGIN E-----\n-----END E-----\n"
        );
        let (b, _) = pem_decode(b"-----BEGIN E-----\n-----END E-----\n");
        assert_eq!(b.unwrap().bytes, Vec::<u8>::new());
    }

    #[test]
    fn decode_quirks() {
        // headers, CRLF, whitespace in the base64 body
        let (b, rest) =
            pem_decode(b"junk\r\n-----BEGIN X-----\r\nProc-Type: 4\r\n\r\nAA \tEC\r\nAw==\r\n-----END X-----  \r\nrest");
        assert_eq!(b.unwrap().bytes, vec![0, 1, 2, 3]);
        assert_eq!(rest, b"rest");
        // mismatched END type
        let input = b"-----BEGIN X-----\nAAAA\n-----END Y-----\n";
        let (b, rest) = pem_decode(input);
        assert!(b.is_none());
        assert_eq!(rest, input);
        // BEGIN must start a line
        assert!(
            pem_decode(b"x-----BEGIN X-----\nAAAA\n-----END X-----\n")
                .0
                .is_none()
        );
        // bad base64 skips the block
        assert!(
            pem_decode(b"-----BEGIN X-----\nA\n-----END X-----\n")
                .0
                .is_none()
        );
        // repeated BEGIN lines: the last one before END wins
        let (b, _) = pem_decode(b"-----BEGIN A-----\n-----BEGIN X-----\nAAAA\n-----END X-----\n");
        assert_eq!(b.unwrap().kind, "X");
    }

    const GOOD_CA: &str = include_str!("../../testdata/certs/ca-25519.crt");

    #[test]
    fn certificate_from_pem() {
        let good = GOOD_CA.as_bytes();
        let bad_banner: &[u8] = b"# A bad banner\n-----BEGIN NOT A CLAWBULA CERTIFICATE-----\nbm90IGEgZGVyIGNlcnQ=\n-----END NOT A CLAWBULA CERTIFICATE-----\n";
        let invalid: &[u8] = b"# Not a valid PEM format\n-BEGIN CLAWBULA CERTIFICATE-----\nbm90IGEgZGVyIGNlcnQ=\n-END CLAWBULA CERTIFICATE----";
        let not_der: &[u8] = b"-----BEGIN CLAWBULA CERTIFICATE-----\nbm90IGEgZGVyIGNlcnQ=\n-----END CLAWBULA CERTIFICATE-----\n";
        let bundle = cat(&[good, bad_banner, invalid]);
        let (c, rest) = unmarshal_certificate_from_pem(&bundle).unwrap();
        assert_eq!(c.name(), "ca 25519");
        assert_eq!(rest, cat(&[bad_banner, invalid]));
        assert_eq!(
            unmarshal_certificate_from_pem(rest).unwrap_err(),
            CertError::InvalidPemCertificateBanner
        );
        assert_eq!(
            unmarshal_certificate_from_pem(invalid).unwrap_err(),
            CertError::InvalidPemBlock
        );
        assert_eq!(
            unmarshal_certificate_from_pem(not_der).unwrap_err(),
            CertError::BadFormat
        );
    }

    #[test]
    fn signing_private_key() {
        let priv_key: &[u8] = b"# A good key\n-----BEGIN CLAWBULA ED25519 PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END CLAWBULA ED25519 PRIVATE KEY-----\n";
        let short: &[u8] = b"# A short key\n-----BEGIN CLAWBULA ED25519 PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END CLAWBULA ED25519 PRIVATE KEY-----\n";
        let bad_banner: &[u8] = b"# Invalid banner\n-----BEGIN NOT A CLAWBULA PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END NOT A CLAWBULA PRIVATE KEY-----\n";
        let invalid: &[u8] = b"# Not a valid PEM format\n-BEGIN CLAWBULA ED25519 PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-END CLAWBULA ED25519 PRIVATE KEY-----";
        let encrypted: &[u8] = b"-----BEGIN CLAWBULA ED25519 ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END CLAWBULA ED25519 ENCRYPTED PRIVATE KEY-----\n";
        let bundle = cat(&[priv_key, short, bad_banner, invalid]);

        let k = unmarshal_signing_private_key_from_pem(&bundle).unwrap();
        assert_eq!(k.key.len(), 64);
        assert_eq!(k.rest, cat(&[short, bad_banner, invalid]));
        let e = unmarshal_signing_private_key_from_pem(k.rest).unwrap_err();
        assert_eq!(
            e.to_string(),
            "invalid Ed25519 private key: expected 64 bytes"
        );
        let e = unmarshal_signing_private_key_from_pem(&cat(&[bad_banner, invalid])).unwrap_err();
        assert_eq!(e.to_string(), "PEM block is not an Ed25519 private key");
        let e = unmarshal_signing_private_key_from_pem(invalid).unwrap_err();
        assert_eq!(e.to_string(), "no valid PEM block found");
        assert_eq!(
            unmarshal_signing_private_key_from_pem(encrypted).unwrap_err(),
            CertError::PrivateKeyEncrypted
        );
    }

    #[test]
    fn private_key() {
        let x: &[u8] = b"# A good key\n-----BEGIN CLAWBULA X25519 PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END CLAWBULA X25519 PRIVATE KEY-----\n";
        let short: &[u8] = b"# A short key\n-----BEGIN CLAWBULA X25519 PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END CLAWBULA X25519 PRIVATE KEY-----\n";
        let bad: &[u8] = b"# Invalid banner\n-----BEGIN NOT A CLAWBULA PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END NOT A CLAWBULA PRIVATE KEY-----\n";
        let bundle = cat(&[x, short, bad]);
        let k = unmarshal_private_key_from_pem(&bundle).unwrap();
        assert_eq!(k.key.len(), 32);
        assert_eq!(k.rest, cat(&[short, bad]));
        let e = unmarshal_private_key_from_pem(k.rest).unwrap_err();
        assert_eq!(
            e.to_string(),
            "invalid X25519 private key: expected 32 bytes"
        );
        let e = unmarshal_private_key_from_pem(bad).unwrap_err();
        assert_eq!(e.to_string(), "PEM block is not an X25519 private key");
    }

    #[test]
    fn public_keys() {
        let x: &[u8] = b"-----BEGIN CLAWBULA X25519 PUBLIC KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END CLAWBULA X25519 PUBLIC KEY-----\n";
        let se: &[u8] = b"-----BEGIN CLAWBULA ED25519 PUBLIC KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END CLAWBULA ED25519 PUBLIC KEY-----\n";
        let short: &[u8] = b"-----BEGIN CLAWBULA X25519 PUBLIC KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END CLAWBULA X25519 PUBLIC KEY-----\n";

        assert_eq!(unmarshal_public_key_from_pem(x).unwrap().key.len(), 32);
        assert_eq!(
            unmarshal_public_key_from_pem(se).unwrap_err(),
            CertError::InvalidPublicKeyBanner
        );
        assert_eq!(
            unmarshal_public_key_from_pem(short)
                .unwrap_err()
                .to_string(),
            "invalid X25519 public key: expected 32 bytes"
        );
        assert_eq!(
            unmarshal_signing_public_key_from_pem(se).unwrap().key.len(),
            32
        );
        assert_eq!(
            unmarshal_signing_public_key_from_pem(x)
                .unwrap_err()
                .to_string(),
            "PEM block is not an Ed25519 public key"
        );
        // encoders produce what the decoders accept
        let k = unmarshal_public_key_from_pem(x).unwrap().key;
        assert_eq!(marshal_public_key_to_pem(&k), x);
        assert_eq!(marshal_signing_public_key_to_pem(&k), se);
    }
}
