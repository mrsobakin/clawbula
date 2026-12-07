use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use clawbula_core::cert::{
    CERTIFICATE_BANNER, CaPool, CertError, Certificate, ENCRYPTED_ED25519_PRIVATE_KEY_BANNER,
    MAX_NAME_LENGTH, TbsCertificate, ed25519_keypair, is_blank, marshal_private_key_to_pem,
    marshal_public_key_to_pem, marshal_signing_private_key_to_pem, pem_decode, reserved_v6,
    unmarshal_certificate_from_pem, unmarshal_certificates_from_pem, unmarshal_public_key_from_pem,
    unmarshal_signing_private_key_from_pem, x25519_keypair,
};
use ipnet::{IpNet, Ipv6Net};
use zeroize::Zeroizing;

use clawbula_core::overlay::{Overlay, Relation};

use crate::duration::{Duration, format_unix};
use crate::files::{self, Output, check_outputs, read_input, write_outputs};
use crate::{CaArgs, CheckArgs, KeygenArgs, PrintArgs, PskArgs, RevokeArgs, SignArgs, VerifyArgs};
use crate::{encrypted_key, passphrase};

/// How far `sign` backdates `not_before`, so peers whose clocks lag the
/// CA's a little accept a fresh certificate.
const SIGN_BACKDATE: u64 = 60;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before 1970")
        .as_secs()
}

fn check_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "--name must not be empty");
    ensure!(
        name.len() <= MAX_NAME_LENGTH,
        "--name is longer than {MAX_NAME_LENGTH} bytes"
    );
    Ok(())
}

/// Parses non-empty CIDR entries, preserving host bits (e.g. `10.1.0.5/16`).
fn parse_networks(flag: &str, items: &[String]) -> Result<Vec<IpNet>> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpNet>().with_context(|| {
                format!("invalid --{flag} entry {s:?} (expected CIDR, e.g. 10.1.0.5/16)")
            })
        })
        .collect()
}

/// Parses `--derived-v6`: a /96 without host bits, outside the CA's
/// networks, for a CA with an IPv4 network.
fn parse_derived_v6(s: &str, networks: &[IpNet]) -> Result<Ipv6Net> {
    let n: Ipv6Net = s
        .trim()
        .parse()
        .with_context(|| format!("invalid --derived-v6 {s:?} (expected e.g. fd42:1234::/96)"))?;
    ensure!(
        n.prefix_len() == 96,
        "--derived-v6 {n} must be a /96 (the low 32 bits hold the IPv4 address)"
    );
    ensure!(n == n.trunc(), "--derived-v6 {n} has host bits set");
    if let Some(r) = reserved_v6(&n) {
        bail!(
            "--derived-v6 {n} lies in the {r} range; use a unique local prefix such as fd42:1234::/96"
        );
    }
    let p = IpNet::V6(n);
    if let Some(o) = networks
        .iter()
        .find(|o| o.trunc().contains(&p) || p.contains(&o.trunc()))
    {
        bail!(
            "--derived-v6 {n} overlaps --networks {o}; aliases must lie outside the CA's networks"
        );
    }
    ensure!(
        networks.iter().any(|n| n.addr().is_ipv4()),
        "--derived-v6 needs an IPv4 network in --networks"
    );
    Ok(n)
}

fn parse_groups(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn ca(a: CaArgs) -> Result<()> {
    check_name(&a.name)?;
    let networks = parse_networks("networks", &a.networks)?;
    ensure!(
        !networks.is_empty(),
        "--networks must contain at least one network (the overlay range)"
    );
    let unsafe_networks = parse_networks("unsafe-networks", &a.unsafe_networks)?;
    let groups = parse_groups(&a.groups);
    let derived_v6 = a
        .derived_v6
        .as_deref()
        .map(|s| parse_derived_v6(s, &networks))
        .transpose()?;
    // Keep any existing PSK file even under --force so rotating a CA does not replace the network key.
    let psk_path = (!a.no_psk).then(|| {
        a.out_psk
            .clone()
            .unwrap_or_else(|| a.out_crt.with_file_name("net.psk"))
    });
    let kept_psk = psk_path
        .as_deref()
        .filter(|p| std::fs::symlink_metadata(p).is_ok());
    let new_psk = psk_path.as_deref().filter(|_| kept_psk.is_none());
    check_outputs(
        [("certificate", &*a.out_crt), ("key", &*a.out_key)]
            .into_iter()
            .chain(new_psk.map(|p| ("pre-shared key", p))),
        a.force,
    )?;
    let passphrase = a
        .encrypt
        .then(|| passphrase::new_passphrase(a.passphrase_file.as_deref(), &a.out_key))
        .transpose()?;
    let psk = match new_psk {
        Some(_) => {
            Some(clawbula_core::crypto::Psk::generate().context("generating a pre-shared key")?)
        }
        None => None,
    };

    let (public_key, private_key) = ed25519_keypair();
    let now = now();
    let not_after = now
        .checked_add(a.duration.0)
        .context("--duration is too large")?;
    let tbs = TbsCertificate {
        name: a.name,
        networks,
        unsafe_networks,
        groups,
        is_ca: true,
        not_before: now,
        not_after,
        public_key,
        derived_v6,
    };
    let cert = tbs
        .sign(None, &private_key)
        .context("creating the CA certificate")?;

    let mut outputs = vec![
        Output {
            what: "key",
            path: &a.out_key,
            data: match &passphrase {
                Some(p) => encrypted_key::encrypt(&private_key, p)?,
                None => marshal_signing_private_key_to_pem(&private_key),
            },
            mode: files::PRIVATE,
        },
        Output {
            what: "certificate",
            path: &a.out_crt,
            data: cert.marshal_pem(),
            mode: files::PUBLIC,
        },
    ];
    if let (Some(path), Some(key)) = (new_psk, &psk) {
        outputs.push(Output {
            what: "pre-shared key",
            path,
            data: format!("{}\n", *key.to_base64()).into_bytes(),
            mode: files::PRIVATE,
        });
    }
    write_outputs(&outputs, a.force)?;
    println!(
        "Created CA {:?}, valid until {}",
        cert.name(),
        format_unix(cert.not_after_raw())
    );
    println!("  certificate: {}", a.out_crt.display());
    println!(
        "  key:         {}{}",
        a.out_key.display(),
        if a.encrypt { " (encrypted)" } else { "" }
    );
    println!("  fingerprint: {}", cert.fingerprint());
    if let Some(n) = cert.derived_v6_net() {
        println!("  derived v6:  {n}");
    }
    if let (Some(path), Some(key)) = (new_psk, &psk) {
        println!("  network key: {} (id {})", path.display(), key.id());
    }
    if let Some(path) = kept_psk {
        println!("  network key: {} exists, kept", path.display());
    }
    Ok(())
}

pub fn keygen(a: KeygenArgs) -> Result<()> {
    let (public_key, private_key) = x25519_keypair();
    write_outputs(
        &[
            Output {
                what: "key",
                path: &a.out_key,
                data: marshal_private_key_to_pem(&private_key),
                mode: files::PRIVATE,
            },
            Output {
                what: "public key",
                path: &a.out_pub,
                data: marshal_public_key_to_pem(&public_key),
                mode: files::PUBLIC,
            },
        ],
        a.force,
    )?;
    println!("Generated X25519 keypair");
    println!("  key:        {}", a.out_key.display());
    println!("  public key: {}", a.out_pub.display());
    Ok(())
}

/// Loads and checks the signing CA and its key. A CA past its end is
/// refused; a CA whose validity has not started yet is refused unless
/// `allow_future` (`--allow-future-ca`): what it signs starts in the future,
/// and in the timeless address book a future `notBefore` outranks every
/// current entry for the address at once.
fn load_ca(
    crt: &Path,
    key: &Path,
    passphrase_file: Option<&Path>,
    now: u64,
    allow_future: bool,
) -> Result<(Certificate, Zeroizing<Vec<u8>>)> {
    let pem = read_input("CA certificate", crt)?;
    let (ca, _) = unmarshal_certificate_from_pem(&pem)
        .with_context(|| format!("parsing CA certificate {}", crt.display()))?;
    ensure!(ca.is_ca(), "{} is not a CA certificate", crt.display());
    ensure!(
        !ca.networks().is_empty(),
        "CA certificate {} has no networks (required to define the overlay range)",
        crt.display()
    );
    ensure!(
        (now as i128) < ca.not_after_raw() as i128,
        "CA certificate {} has expired (valid {} to {})",
        crt.display(),
        format_unix(ca.not_before_raw()),
        format_unix(ca.not_after_raw())
    );
    if (now as i128) < ca.not_before_raw() as i128 {
        ensure!(
            allow_future,
            "CA certificate {} is not valid yet (valid {} to {}): what it signs would start \
             then, and once published would outrank the address's current certificate at once; \
             check this machine's clock, or use --allow-future-ca to pre-sign for a CA rotation",
            crt.display(),
            format_unix(ca.not_before_raw()),
            format_unix(ca.not_after_raw())
        );
        eprintln!(
            "warning: CA {:?} is not valid until {}: do not publish what it signs before then",
            ca.name(),
            format_unix(ca.not_before_raw())
        );
    }

    let pem = Zeroizing::new(read_input("CA key", key)?);
    let parse = || format!("parsing CA key {}", key.display());
    let ca_key = match pem_decode(&pem).0 {
        Some(block) if block.kind == ENCRYPTED_ED25519_PRIVATE_KEY_BANNER => {
            let block = Zeroizing::new(block.bytes);
            let p = passphrase::passphrase(passphrase_file, key)?;
            encrypted_key::decrypt(&block, &p).with_context(parse)?
        }
        _ => Zeroizing::new(
            unmarshal_signing_private_key_from_pem(&pem)
                .with_context(parse)?
                .key,
        ),
    };
    ca.verify_private_key(&ca_key).with_context(|| {
        format!(
            "CA key {} does not belong to CA certificate {}",
            key.display(),
            crt.display()
        )
    })?;
    Ok((ca, ca_key))
}

pub fn sign(a: SignArgs) -> Result<()> {
    check_name(&a.name)?;
    let networks = parse_networks("networks", &a.networks)?;
    ensure!(
        networks.len() == 1,
        "--networks must be exactly one network (a host has one overlay address; \
         a CA made with --derived-v6 gives IPv4 hosts an IPv6 alias)"
    );
    let unsafe_networks = parse_networks("unsafe-networks", &a.unsafe_networks)?;
    let groups = parse_groups(&a.groups);

    let out_crt = a
        .out_crt
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{}.crt", a.name)));
    let out_key = match (&a.in_pub, &a.out_key) {
        (Some(_), _) => None,
        (None, Some(p)) => Some(p.clone()),
        (None, None) => Some(PathBuf::from(format!("{}.key", a.name))),
    };
    let mut planned = vec![("certificate", out_crt.as_path())];
    if let Some(k) = &out_key {
        planned.push(("key", k.as_path()));
    }
    check_outputs(planned, a.force)?;

    let now = now();
    let (ca, ca_key) = load_ca(
        &a.ca_crt,
        &a.ca_key,
        a.passphrase_file.as_deref(),
        now,
        a.allow_future_ca,
    )?;
    check_unsafe_vs_overlay(&ca, &unsafe_networks)?;

    let (public_key, private_key) = match &a.in_pub {
        Some(path) => {
            let pem = read_input("public key", path)?;
            let key = unmarshal_public_key_from_pem(&pem)
                .with_context(|| format!("parsing public key {}", path.display()))?;
            (key.key, None)
        }
        None => {
            let (public, private) = x25519_keypair();
            (public, Some(private))
        }
    };

    let backdate = if a.no_backdate { 0 } else { SIGN_BACKDATE };
    let not_before = now.saturating_sub(backdate).max(ca.not_before());
    // Validity is half-open, [not_before, not_after), so ending with the CA
    // is the full lifetime (as for revocations). A duration counts from now,
    // or from the start of a CA not valid yet.
    let start = now.max(ca.not_before());
    let not_after = match a.duration {
        Some(d) => start.checked_add(d.0).context("--duration is too large")?,
        None => ca.not_after(),
    };
    ensure!(
        not_after <= ca.not_after(),
        "the certificate would expire at {}, after the CA ({}); use a shorter --duration \
         (at most {})",
        format_unix(not_after as i64),
        format_unix(ca.not_after_raw()),
        Duration(ca.not_after().saturating_sub(start))
    );

    let tbs = TbsCertificate {
        name: a.name,
        networks,
        unsafe_networks,
        groups,
        is_ca: false,
        not_before,
        not_after,
        public_key,
        derived_v6: None,
    };
    let cert = tbs
        .sign(Some(&ca), &ca_key)
        .map_err(|e| sign_error(&ca, e))?;

    let mut outputs = Vec::new();
    if let (Some(path), Some(private)) = (&out_key, &private_key) {
        outputs.push(Output {
            what: "key",
            path,
            data: marshal_private_key_to_pem(private),
            mode: files::PRIVATE,
        });
    }
    outputs.push(Output {
        what: "certificate",
        path: &out_crt,
        data: cert.marshal_pem(),
        mode: files::PUBLIC,
    });
    write_outputs(&outputs, a.force)?;

    println!(
        "Signed {:?} with CA {:?}, valid until {}",
        cert.name(),
        ca.name(),
        format_unix(cert.not_after_raw())
    );
    println!("  certificate: {}", out_crt.display());
    if let Some(k) = &out_key {
        println!("  key:         {}", k.display());
    }
    println!("  fingerprint: {}", cert.fingerprint());
    Ok(())
}

/// Explains a signing failure in terms of the CA's limits.
fn sign_error(ca: &Certificate, e: CertError) -> anyhow::Error {
    match e {
        CertError::UnsafeNetworkOutsideSigner(_) if ca.unsafe_networks().is_empty() => {
            anyhow::Error::new(e).context(format!(
                "not allowed by CA {:?}, which allows no unsafe networks (a CA made with \
                 --unsafe-networks 0.0.0.0/0,::/0 allows any)",
                ca.name()
            ))
        }
        CertError::GroupNotInSigner(_)
        | CertError::NetworkOutsideSigner(_)
        | CertError::UnsafeNetworkOutsideSigner(_)
        | CertError::ExpiresAfterSigner
        | CertError::ValidBeforeSigner => {
            anyhow::Error::new(e).context(format!("not allowed by CA {:?}", ca.name()))
        }
        CertError::TooLarge(_) => anyhow::Error::new(e)
            .context("use a shorter name, fewer groups or fewer unsafe networks"),
        e => anyhow::Error::new(e).context("signing the certificate"),
    }
}

pub fn revoke(a: RevokeArgs) -> Result<()> {
    let now = now();
    let target = match &a.cert {
        Some(path) => {
            let pem = read_input("certificate", path)?;
            let (t, _) = unmarshal_certificate_from_pem(&pem)
                .with_context(|| format!("parsing certificate {}", path.display()))?;
            ensure!(!t.is_ca(), "{} is a CA certificate", path.display());
            Some((path, t))
        }
        None => None,
    };
    let (network, target_name, not_before) = match (&target, &a.ip) {
        // Never before the target, so the revocation outranks it.
        (Some((_, t)), None) => (
            t.networks()[0],
            t.name().to_string(),
            now.max(t.not_before()),
        ),
        (None, Some(ip)) => {
            let n = parse_networks("ip", std::slice::from_ref(ip))?;
            let [n] = n[..] else {
                bail!("--ip must be one network, e.g. 10.1.0.5/16");
            };
            (n, n.addr().to_string(), now)
        }
        _ => bail!("give one of --cert or --ip"),
    };
    let name = a.name.clone().unwrap_or(target_name);
    check_name(&name)?;
    check_outputs([("certificate", a.out_crt.as_path())], a.force)?;

    let (ca, ca_key) = load_ca(
        &a.ca_crt,
        &a.ca_key,
        a.passphrase_file.as_deref(),
        now,
        a.allow_future_ca,
    )?;
    // Never before the CA (one not valid yet, with --allow-future-ca).
    let not_before = not_before.max(ca.not_before());
    if let Some((path, t)) = &target
        && t.issuer() != ca.fingerprint()
    {
        ensure!(
            a.allow_other_issuer,
            "{} was not signed by CA {:?} ({}), but by {}; revoke it under its own CA, \
             or use --allow-other-issuer",
            path.display(),
            ca.name(),
            a.ca_crt.display(),
            t.issuer()
        );
        eprintln!(
            "warning: {} was not signed by CA {:?}, revoking anyway",
            path.display(),
            ca.name()
        );
    }
    let not_after = ca.not_after();
    ensure!(
        not_before < not_after,
        "the revocation would start at {}, when CA {:?} has expired",
        format_unix(not_before as i64),
        ca.name()
    );
    let tbs = TbsCertificate {
        name,
        networks: vec![network],
        is_ca: false,
        not_before,
        not_after,
        ..TbsCertificate::default()
    };
    let cert = tbs
        .sign(Some(&ca), &ca_key)
        .map_err(|e| sign_error(&ca, e))?;
    write_outputs(
        &[Output {
            what: "certificate",
            path: &a.out_crt,
            data: cert.marshal_pem(),
            mode: files::PUBLIC,
        }],
        a.force,
    )?;
    println!(
        "Revoked {network} with CA {:?}, until {}",
        ca.name(),
        format_unix(cert.not_after_raw())
    );
    println!("  revocation:  {}", a.out_crt.display());
    println!("  fingerprint: {}", cert.fingerprint());
    println!(
        "hint: to give {network} a new certificate within {SIGN_BACKDATE} s, wait at least 1 s \
         and sign with --no-backdate (revocations outrank host certificates at equal or earlier \
         notBefore)"
    );
    Ok(())
}

pub fn check(a: CheckArgs) -> Result<ExitCode> {
    let mut failed = 0;
    for path in &a.files {
        let data = read_input("certificate", path)?;
        let mut rest = data.as_slice();
        let mut i = 0;
        while !is_blank(rest) {
            i += 1;
            let at = format!("{}#{i}", path.display());
            let (block, next) = pem_decode(rest);
            let Some(block) = block else {
                failed += 1;
                println!("FAILED: {at}: {}", CertError::InvalidPemBlock);
                break;
            };
            rest = next;
            if block.kind != CERTIFICATE_BANNER {
                failed += 1;
                println!("FAILED: {at}: {}", CertError::InvalidPemCertificateBanner);
                continue;
            }
            match check_der(&block.bytes) {
                Ok(c) => println!(
                    "ok: {at} {:?} ({}{} bytes)",
                    c.name(),
                    if c.is_keyless() { "revocation, " } else { "" },
                    c.der_len()
                ),
                Err(e) => {
                    failed += 1;
                    println!("FAILED: {at}: {e}");
                }
            }
        }
    }
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Parses with every current rule (host size limit, one network, times),
/// and requires the input to be the one canonical encoding.
fn check_der(der: &[u8]) -> Result<Certificate> {
    let c = Certificate::unmarshal(der)?;
    ensure!(c.marshal() == der, "not in canonical DER");
    Ok(c)
}

/// Validates `unsafe_networks` against the CA's overlay range: its networks
/// and its `derivedV6` prefix.
///
/// The overlay range is always excluded from unsafe routes: an unsafe network
/// inside the overlay is rejected, and one that strictly contains it (other than
/// `0.0.0.0/0` or `::/0`) emits a warning.
fn check_unsafe_vs_overlay(ca: &Certificate, unsafe_networks: &[IpNet]) -> Result<()> {
    let derived = ca.derived_v6_net().map(IpNet::V6);
    let overlay = Overlay::new(ca.networks().iter().copied().chain(derived));
    let range = || list(overlay.networks().iter().map(ToString::to_string));
    for n in unsafe_networks {
        match overlay.relation(n) {
            Relation::Inside => bail!(
                "--unsafe-networks {n} is inside the overlay range of CA {:?} ({}); \
                 overlay addresses belong to the certificates that carry them",
                ca.name(),
                range()
            ),
            Relation::Contains => eprintln!(
                "warning: --unsafe-networks {n} contains the overlay range of CA {:?} ({}), \
                 which is excluded from it",
                ca.name(),
                range()
            ),
            Relation::Disjoint | Relation::Everything => {}
        }
    }
    Ok(())
}

fn list(items: impl IntoIterator<Item = String>) -> String {
    let v: Vec<String> = items.into_iter().collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(", ")
    }
}

fn describe(c: &Certificate, now: u64) -> String {
    let status = if (c.not_before_raw() as i128) > now as i128 {
        "not yet valid"
    } else if c.expired(now) {
        "expired"
    } else {
        "valid"
    };
    let mut s = String::new();
    let mut line = |k: &str, v: &str| s.push_str(&format!("  {k:<16} {v}\n"));
    line("Name:", c.name());
    let kind = match (c.is_ca(), c.is_keyless()) {
        (true, _) => "CA",
        (false, false) => "host",
        (false, true) => "revocation (host without a public key)",
    };
    line("Type:", kind);
    line(
        "Networks:",
        &list(c.networks().iter().map(ToString::to_string)),
    );
    if let Some(n) = c.derived_v6_net() {
        line("Derived IPv6:", &n.to_string());
    }
    line(
        "Unsafe networks:",
        &list(c.unsafe_networks().iter().map(ToString::to_string)),
    );
    line("Groups:", &list(c.groups().iter().cloned()));
    line("Not before:", &format_unix(c.not_before_raw()));
    line("Not after:", &format_unix(c.not_after_raw()));
    line("Status:", status);
    line("Issuer:", if c.is_ca() { "-" } else { c.issuer() });
    line(
        "Public key:",
        &if c.is_keyless() {
            "-".to_string()
        } else {
            hex::encode(c.public_key())
        },
    );
    line("Fingerprint:", &c.fingerprint());
    line("Signature:", &hex::encode(c.signature()));
    s
}

fn load_certificates(what: &str, path: &Path) -> Result<Vec<Certificate>> {
    let pem = read_input(what, path)?;
    let certs = unmarshal_certificates_from_pem(&pem)
        .with_context(|| format!("parsing {what} {}", path.display()))?;
    ensure!(!certs.is_empty(), "no certificates in {}", path.display());
    Ok(certs)
}

pub fn print(a: PrintArgs) -> Result<()> {
    let certs = load_certificates("certificate", &a.file)?;
    if a.json {
        let items: Vec<String> = certs.iter().map(Certificate::to_json).collect();
        println!("[{}]", items.join(","));
        return Ok(());
    }
    let now = now();
    for (i, c) in certs.iter().enumerate() {
        if i > 0 {
            println!();
        }
        println!("Certificate {} of {}", i + 1, certs.len());
        print!("{}", describe(c, now));
    }
    Ok(())
}

pub fn verify(a: VerifyArgs) -> Result<ExitCode> {
    let now = now();
    let ca_pem = read_input("CA bundle", &a.ca)?;
    let load = CaPool::from_pem(&ca_pem, now)
        .with_context(|| format!("loading CA bundle {}", a.ca.display()))?;
    for cc in &load.expired {
        eprintln!(
            "warning: CA {:?} ({}) is expired",
            cc.certificate.name(),
            cc.fingerprint
        );
    }
    for s in &load.skipped {
        eprintln!(
            "warning: skipped CA certificate {} of {}: {}",
            s.index + 1,
            a.ca.display(),
            s.error
        );
    }
    if load.pool.cas().is_empty() {
        bail!("no CA certificates in {}", a.ca.display());
    }

    let certs = load_certificates("certificate", &a.crt)?;
    let mut failed = 0;
    for c in certs {
        let name = c.name().to_string();
        let fingerprint = c.fingerprint();
        let issuer = c.issuer().to_string();
        match load.pool.verify_certificate(now, c) {
            Ok(_) => println!("ok: {name:?} ({fingerprint})"),
            Err(e) => {
                failed += 1;
                let reason = match e.root() {
                    CertError::CaNotFound => format!("{e} (issuer {issuer})"),
                    _ => e.to_string(),
                };
                println!("FAILED: {name:?} ({fingerprint}): {reason}");
            }
        }
    }
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub fn psk(a: PskArgs) -> Result<()> {
    let key = clawbula_core::crypto::Psk::generate().context("generating a key")?;
    let text = key.to_base64();
    match &a.out {
        None => println!("{}", *text),
        Some(path) => {
            write_outputs(
                &[Output {
                    what: "pre-shared key",
                    path,
                    data: format!("{}\n", *text).into_bytes(),
                    mode: files::PRIVATE,
                }],
                a.force,
            )?;
            // Print only the key ID, keeping the secret key material in the file.
            println!("Generated pre-shared key {}", key.id());
            println!("  file: {}", path.display());
        }
    }
    Ok(())
}
