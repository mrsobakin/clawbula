//! The address book: every certificate and key-less revocation this node
//! knows, partitioned per CA, deciding which certificate owns each overlay
//! address.
//!
//! `book[ca][ip]` holds the winning entry for `ip` among the entries `ca`
//! signed, under the total order of [`clawbula_machines::book::order`]
//! on `(nb, keyless, fp32, na)`: the later `nb`, then a revocation over a
//! certificate, then the greater fingerprint, then the later `na` (a tie
//! break no two distinct certificates reach). An
//! address resolves ([`Book::resolve`]) to the greatest of its per-CA winners
//! across every CA in the pool, expired or not; the winner is usable only if
//! it is a certificate inside its validity window and not blocklisted
//! ([`BookSnapshot::resolve_usable`]). That window lies inside its CA's
//! (admission checks `ca.nb <= nb < na <= ca.na`), so a usable winner is
//! under a CA active then (the kernel's `lemma_usable_ca_active`).
//!
//! The book is timeless: admission ([`verify_for_book`]), merging and
//! reconciling read no clock, so peers with different blocklists or clocks
//! converge on the same book. Entries are kept for as long as their CA is in
//! the pool, even past their own expiry and their CA's (as blockers of older
//! entries): a CA's partition is dropped whole, and only once the CA leaves
//! the pool ([`Book::reconcile_pool`]). Remove a retired CA from `pki.ca`
//! only once no revocation it signed is still needed.
//!
//! The ranking, merging, admission, and resolution rules are the Verus
//! verified kernel in `clawbula_machines::book`; this module adds the
//! certificates, the per-CA maps, and the snapshot published to readers.

pub mod snapshot;
pub mod store;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use clawbula_machines::book as kernel;
pub use clawbula_machines::book::{CaBounds, EntryMeta};

use crate::cert::{CaPool, CertError, Certificate, MAX_CERT_DER, check_ca_constraints, derive_v6};
use ipnet::{IpNet, Ipv4Net};

pub use snapshot::{BookSnapshot, Cursor, Page};

/// A CA's book identity: the first 4 bytes of its fingerprint
/// ([`Certificate::ca_id`]).
pub type CaId = [u8; 4];

/// How far past now an origin may set a certificate's `notBefore` before
/// it warns or refuses (`clawbula book publish`, `book.seed`, our own
/// certificate), in seconds: the clock skew tolerated between the CA and
/// peers. Admission itself ignores it (the book is timeless).
pub const MAX_CLOCK_SKEW: i64 = 300;

const _: () = assert!(crate::node::MAX_CLOCK_SKEW.as_secs() == MAX_CLOCK_SKEW as u64);

/// Unix seconds as the kernel's `i64`, saturating.
pub(crate) fn unix_i64(now: u64) -> i64 {
    i64::try_from(now).unwrap_or(i64::MAX)
}

fn ca_bounds(ca: &Certificate) -> CaBounds {
    CaBounds {
        nb: ca.not_before_raw(),
        na: ca.not_after_raw(),
    }
}

/// An admitted certificate or revocation, as stored in the book.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookEntry {
    cert: Arc<Certificate>,
    /// Canonical DER (`cert.marshal()`), stored and forwarded as is.
    der: Arc<[u8]>,
    meta: EntryMeta,
    /// The certificate's one overlay address.
    addr: IpAddr,
    /// The derived IPv6 alias of `addr` under the issuing CA's `derivedV6`.
    alias: Option<Ipv6Addr>,
    /// Hex fingerprint, for the blocklist.
    fingerprint: Arc<str>,
    /// The certificate name as a DNS host name, if it is one.
    host: Option<Arc<str>>,
}

impl BookEntry {
    pub fn cert(&self) -> &Arc<Certificate> {
        &self.cert
    }

    /// The canonical DER encoding.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn meta(&self) -> &EntryMeta {
        &self.meta
    }

    /// The overlay address (canonical: an IPv4 host's derived alias is not
    /// its address).
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The derived IPv6 alias of an IPv4 host under a CA with `derivedV6`.
    pub fn alias(&self) -> Option<Ipv6Addr> {
        self.alias
    }

    /// A key-less revocation of [`BookEntry::addr`].
    pub fn is_revocation(&self) -> bool {
        self.meta.keyless
    }

    /// The static public key; empty for a revocation.
    pub fn public_key(&self) -> &[u8] {
        self.cert.public_key()
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The certificate name as a lowercase DNS host name.
    pub fn host_name(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Whether `ip` is this entry's address or its derived alias.
    pub fn owns(&self, ip: IpAddr) -> bool {
        ip == self.addr || matches!(ip, IpAddr::V6(a) if Some(a) == self.alias)
    }

    /// Usable at `now`: a certificate (not a revocation) inside its validity
    /// window. The blocklist is checked separately.
    pub fn usable(&self, now: u64) -> bool {
        kernel::usable(self.meta, unix_i64(now))
    }

    /// Its `notBefore` is more than [`MAX_CLOCK_SKEW`] past `now`: a
    /// certificate signed for the future, or by a CA whose clock runs ahead.
    /// Such an entry outranks every current one for its address at once (as
    /// a blocker) but is unusable until then, so origins warn or refuse.
    pub fn signed_ahead(&self, now: u64) -> bool {
        self.meta.nb > unix_i64(now).saturating_add(MAX_CLOCK_SKEW)
    }
}

/// A certificate that passed [`verify_for_book`], ready to merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBookCert {
    ca: Arc<Certificate>,
    ca_id: CaId,
    entry: BookEntry,
}

impl VerifiedBookCert {
    pub fn ca_id(&self) -> CaId {
        self.ca_id
    }

    /// The issuing CA.
    pub fn ca(&self) -> &Arc<Certificate> {
        &self.ca
    }

    pub fn entry(&self) -> &BookEntry {
        &self.entry
    }

    pub fn addr(&self) -> IpAddr {
        self.entry.addr
    }
}

/// Admits `cert` into the book: a host certificate or key-less revocation
/// with one network, at most [`MAX_CERT_DER`] bytes, signed by a CA in the
/// pool (expired or not) and within its constraints, admissible under the
/// kernel's rules (`0 <= nb`, `ca.nb <= nb < na <= ca.na`).
///
/// Timeless and policy-free: no clock is read, and neither the
/// certificate's expiry, its CA's, nor the blocklist is checked here (they
/// apply at use time), so peers with different policies and clocks admit
/// the same entries.
pub fn verify_for_book(
    pool: &CaPool,
    cert: impl Into<Arc<Certificate>>,
) -> Result<VerifiedBookCert, CertError> {
    let cert = cert.into();
    if cert.is_ca() {
        return Err(CertError::NotHost);
    }
    let [net] = cert.networks() else {
        return Err(CertError::InvalidProperties(format!(
            "a book entry must have exactly 1 network, has {}",
            cert.networks().len()
        )));
    };
    let net = *net;
    let size = cert.der_len();
    if size > MAX_CERT_DER {
        return Err(CertError::TooLarge(size));
    }
    let signer = pool.issuer_of(&cert)?;
    let ca = &signer.certificate;
    if !cert.check_signature(ca.public_key()) {
        return Err(CertError::SignatureMismatch);
    }
    check_ca_constraints(ca, &cert)?;
    let fp32 = cert.fingerprint_bytes();
    let meta = EntryMeta {
        nb: cert.not_before_raw(),
        na: cert.not_after_raw(),
        keyless: cert.is_keyless(),
        fp32,
    };
    if !kernel::admissible(ca_bounds(ca), meta) {
        return Err(inadmissible(ca, meta));
    }
    let alias = match (net, ca.derived_v6()) {
        (IpNet::V4(n), Some(p)) => Some(derive_v6(&p, Ipv4Net::from(n.addr())).addr()),
        _ => None,
    };
    let entry = BookEntry {
        der: cert.marshal().into(),
        meta,
        addr: net.addr(),
        alias,
        fingerprint: hex::encode(fp32).into(),
        host: crate::dns::host_name(cert.name()).map(Into::into),
        cert,
    };
    Ok(VerifiedBookCert {
        ca_id: ca.ca_id(),
        ca: ca.clone(),
        entry,
    })
}

/// Why the kernel's `admissible` refused `meta` under `ca`.
fn inadmissible(ca: &Certificate, meta: EntryMeta) -> CertError {
    let (ca_nb, ca_na) = (ca.not_before_raw(), ca.not_after_raw());
    let why = if meta.nb < 0 {
        format!("notBefore {} is negative", meta.nb)
    } else if meta.nb < ca_nb {
        format!("notBefore {} is before the CA's notBefore {ca_nb}", meta.nb)
    } else if meta.na <= meta.nb {
        format!("notAfter {} is not after notBefore {}", meta.na, meta.nb)
    } else {
        format!("notAfter {} is past the CA's notAfter {ca_na}", meta.na)
    };
    CertError::InvalidProperties(why)
}

/// What a merge did, for the caller's session handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    /// The entry did not outrank its slot: the book is unchanged.
    Unchanged,
    /// The slot changed, but the address resolves as before (the entry is
    /// outranked under another CA).
    Shadowed,
    /// The address now resolves to a certificate where it resolved to
    /// nothing or to a revocation.
    Added,
    /// The address now resolves to a newer certificate with the same static
    /// key: update the certificate, keep sessions and connection state.
    Renewed,
    /// The address now resolves to a certificate with another static key:
    /// evict its sessions and flush its connection tracking.
    Rekeyed,
    /// The address now resolves to a revocation: evict its sessions and
    /// flush its connection tracking.
    Revoked,
}

impl MergeOutcome {
    /// The book changed.
    pub fn changed(self) -> bool {
        self != MergeOutcome::Unchanged
    }

    /// The address resolves to a different entry.
    pub fn resolve_changed(self) -> bool {
        !matches!(self, MergeOutcome::Unchanged | MergeOutcome::Shadowed)
    }

    /// Sessions with the address must be evicted.
    pub fn evicts(self) -> bool {
        matches!(self, MergeOutcome::Rekeyed | MergeOutcome::Revoked)
    }
}

/// What [`Book::reconcile_pool`] dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// CAs whose partitions were dropped (removed from the pool).
    pub dropped_cas: Vec<CaId>,
    /// Entries dropped with them.
    pub dropped_entries: usize,
    /// Addresses that resolved to a revocation of a dropped CA and now
    /// resolve to a certificate under a CA still in the pool: removing the
    /// CA lifted those revocations.
    pub unrevoked: Vec<IpAddr>,
}

/// One CA's entries.
#[derive(Debug, Clone)]
pub(crate) struct Partition {
    ca: Arc<Certificate>,
    ca_fp32: [u8; 32],
    ca_fp: String,
    entries: HashMap<IpAddr, BookEntry>,
}

impl Partition {
    fn new(ca: Arc<Certificate>) -> Self {
        let ca_fp32 = ca.fingerprint_bytes();
        Partition {
            ca,
            ca_fp32,
            ca_fp: hex::encode(ca_fp32),
            entries: HashMap::new(),
        }
    }
}

/// A CA's partition as resolution reads it, in the book or a snapshot.
trait Part {
    fn ca(&self) -> &Certificate;
    fn ca_fp(&self) -> &str;
    fn lookup(&self, ip: IpAddr) -> Option<&BookEntry>;

    /// Whether the CA is in `pool`, expired or not.
    fn trusted(&self, pool: &CaPool) -> bool {
        pool.cas().contains_key(self.ca_fp())
    }
}

impl Part for Partition {
    fn ca(&self) -> &Certificate {
        &self.ca
    }

    fn ca_fp(&self) -> &str {
        &self.ca_fp
    }

    fn lookup(&self, ip: IpAddr) -> Option<&BookEntry> {
        self.entries.get(&ip)
    }
}

/// The greatest of the candidate per-CA winners (through the kernel's
/// `resolve_slice`), with the CA it is under.
fn greatest<'a, C>(cands: impl Iterator<Item = (C, &'a BookEntry)>) -> Option<(C, &'a BookEntry)> {
    let cands: Vec<(C, &BookEntry)> = cands.collect();
    let metas: Vec<EntryMeta> = cands.iter().map(|(_, e)| e.meta).collect();
    let w = kernel::resolve_slice(&metas)?;
    cands.into_iter().find(|(_, e)| e.meta == w)
}

/// `ip` with a derived IPv6 alias mapped back to its IPv4 address.
fn canonical(pool: &CaPool, ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(_) => pool.aliases().canonical(ip),
    }
}

/// Resolves `ip` (an address or a derived alias) among `parts`: the
/// greatest winner across the partitions of every CA in `pool` (expired or
/// not: an expired CA's revocations keep shadowing), with its partition,
/// provided it owns `ip` (a winner under a CA without `derivedV6` does not
/// own an alias).
fn resolve_part<'a, P: Part + 'a>(
    parts: impl Iterator<Item = &'a P>,
    pool: &CaPool,
    ip: IpAddr,
) -> Option<(&'a P, &'a BookEntry)> {
    let canon = canonical(pool, ip);
    let (p, w) = greatest(
        parts
            .filter(|p| p.trusted(pool))
            .filter_map(|p| Some((p, p.lookup(canon)?))),
    )?;
    w.owns(ip).then_some((p, w))
}

/// [`resolve_part`] without the partition.
fn resolve_in<'a, P: Part + 'a>(
    parts: impl Iterator<Item = &'a P>,
    pool: &CaPool,
    ip: IpAddr,
) -> Option<&'a BookEntry> {
    resolve_part(parts, pool, ip).map(|(_, w)| w)
}

/// [`resolve_in`], if the winner is usable at `now` and not blocklisted.
/// Time gates the winner alone: admission put its window inside its CA's,
/// so a usable winner is under a CA active at `now` (the kernel's
/// `lemma_usable_ca_active`; checked again here in debug builds).
fn resolve_usable_in<'a, P: Part + 'a>(
    parts: impl Iterator<Item = &'a P>,
    pool: &CaPool,
    ip: IpAddr,
    now: u64,
) -> Option<&'a BookEntry> {
    let (p, e) = resolve_part(parts, pool, ip)?;
    if !e.usable(now) || pool.is_blocklisted(&e.fingerprint) {
        return None;
    }
    debug_assert!(!p.ca().expired(now), "a usable winner under an inactive CA");
    Some(e)
}

/// The book: per CA, overlay address to its winning entry. Owned by the
/// node's control state; readers use [`BookSnapshot`]s.
#[derive(Debug, Clone, Default)]
pub struct Book {
    parts: HashMap<CaId, Partition>,
    /// Snapshots of the partitions unchanged since they were taken.
    snaps: HashMap<CaId, Arc<snapshot::SnapPart>>,
}

impl Book {
    pub fn new() -> Self {
        Book::default()
    }

    /// The number of entries across all CAs.
    pub fn len(&self) -> usize {
        self.parts.values().map(|p| p.entries.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.parts.values().all(|p| p.entries.is_empty())
    }

    /// The CAs with a partition.
    pub fn ca_ids(&self) -> impl Iterator<Item = CaId> + '_ {
        self.parts.keys().copied()
    }

    /// The winning entry for `ip` under `ca_id`.
    pub fn get(&self, ca_id: CaId, ip: IpAddr) -> Option<&BookEntry> {
        self.parts.get(&ca_id)?.entries.get(&ip)
    }

    /// Whether both books hold the same entries in the same slots.
    pub fn same_entries(&self, other: &Book) -> bool {
        self.len() == other.len()
            && self.parts.iter().all(|(id, p)| {
                p.entries
                    .iter()
                    .all(|(ip, e)| other.get(*id, *ip).is_some_and(|o| o.meta == e.meta))
            })
    }

    /// Every entry, in no particular order.
    pub fn entries(&self) -> impl Iterator<Item = &BookEntry> + '_ {
        self.parts.values().flat_map(|p| p.entries.values())
    }

    /// The winner for `ip` across every partition (all of which belong to
    /// CAs in the pool between reconciles).
    fn resolve_all(&self, ip: IpAddr) -> Option<&BookEntry> {
        greatest(
            self.parts
                .values()
                .filter_map(|p| Some(((), p.entries.get(&ip)?))),
        )
        .map(|(_, e)| e)
    }

    /// Merges an admitted entry into its slot: it replaces the slot's entry
    /// only if it outranks it (the kernel's `merge_entry`), so merging is
    /// monotonic and the result does not depend on the order or repetition
    /// of merges.
    pub fn merge(&mut self, v: VerifiedBookCert) -> MergeOutcome {
        let VerifiedBookCert { ca, ca_id, entry } = v;
        let ip = entry.addr;
        let before = self.resolve_all(ip).map(|e| (e.meta, e.cert.clone()));
        let part = self
            .parts
            .entry(ca_id)
            .or_insert_with(|| Partition::new(ca.clone()));
        if part.ca_fp32 != ca.fingerprint_bytes() {
            // A different CA with the same id: the old one left the pool (a
            // pool admits no id collisions) without a reconcile. Merging
            // never drops entries (the kernel's `lemma_merge_monotone`):
            // only `reconcile_pool` drops a partition, and every pool change
            // reconciles before merging.
            debug_assert!(
                false,
                "book merge saw a colliding CA id before reconcile_pool"
            );
            return MergeOutcome::Unchanged;
        }
        if let Some(cur) = part.entries.get(&ip)
            && kernel::merge_entry(&cur.meta, &entry.meta) == cur.meta
        {
            return MergeOutcome::Unchanged;
        }
        part.entries.insert(ip, entry);
        self.snaps.remove(&ca_id);
        let after = self.resolve_all(ip).expect("the slot was just filled");
        match before {
            Some((meta, _)) if meta == after.meta => MergeOutcome::Shadowed,
            _ if after.meta.keyless => MergeOutcome::Revoked,
            None => MergeOutcome::Added,
            Some((meta, _)) if meta.keyless => MergeOutcome::Added,
            Some((_, cert)) if cert.public_key() == after.public_key() => MergeOutcome::Renewed,
            Some(_) => MergeOutcome::Rekeyed,
        }
    }

    /// Merges every entry of `other` (whose entries were admitted like this
    /// book's) into this book, entry by entry, so the result is the same as
    /// merging them one by one in any order.
    pub fn absorb(&mut self, other: Book) {
        for (ca_id, part) in other.parts {
            for entry in part.entries.into_values() {
                self.merge(VerifiedBookCert {
                    ca: part.ca.clone(),
                    ca_id,
                    entry,
                });
            }
        }
    }

    /// Reconciles the book with `pool` (startup, `SIGHUP`): drops the
    /// partitions of CAs that left the pool, and keeps every other partition
    /// whole, expired CAs included (the kernel's `reconcile`: no clock is
    /// read, so a clock jump drops nothing).
    ///
    /// A kept partition's CA is the very certificate (same fingerprint) its
    /// entries were admitted under, so their signatures and constraints
    /// still hold, and admission is timeless: every kept entry is still
    /// admissible.
    ///
    /// Warns when dropping a CA lifts one of its revocations: the address
    /// resolved to it and now resolves to a certificate under another CA
    /// ([`Reconciled::unrevoked`]).
    pub fn reconcile_pool(&mut self, pool: &CaPool) -> Reconciled {
        let mut out = Reconciled::default();
        let gone: Vec<CaId> = self
            .parts
            .iter()
            .filter(|(_, p)| !pool.cas().contains_key(&p.ca_fp))
            .map(|(id, _)| *id)
            .collect();
        // Addresses a dropped CA's revocation resolves today.
        let revoked: Vec<IpAddr> = gone
            .iter()
            .flat_map(|id| self.parts[id].entries.values())
            .filter(|e| e.meta.keyless)
            .filter(|e| self.resolve_all(e.addr).is_some_and(|w| w.meta == e.meta))
            .map(|e| e.addr)
            .collect();
        for id in &gone {
            let part = self.parts.remove(id).expect("listed above");
            out.dropped_entries += part.entries.len();
            self.snaps.remove(id);
        }
        out.dropped_cas = gone;
        out.dropped_cas.sort_unstable();
        for p in self.parts.values_mut() {
            if let Some(cc) = pool.cas().get(&p.ca_fp) {
                p.ca = cc.certificate.clone();
            }
        }
        for ip in revoked {
            if let Some(w) = self.resolve_all(ip).filter(|w| !w.meta.keyless) {
                tracing::warn!(addr = %ip, fingerprint = %w.fingerprint, name = %w.cert.name(), "a CA removed from pki.ca held a revocation of this address: it no longer shadows a certificate signed by another trusted CA; revoke under that CA or restore the removed CA");
                out.unrevoked.push(ip);
            }
        }
        out.unrevoked.sort_unstable();
        out
    }

    /// Resolves `ip` (an overlay address or a derived IPv6 alias) to the
    /// greatest winner across the CAs of `pool`, if that winner owns `ip`.
    /// The winner may be a revocation or expired: see
    /// [`BookSnapshot::resolve_usable`].
    pub fn resolve(&self, pool: &CaPool, ip: IpAddr) -> Option<&BookEntry> {
        resolve_in(self.parts.values(), pool, ip)
    }

    /// [`Book::resolve`], if the winner is usable at `now` and not
    /// blocklisted.
    pub fn resolve_usable(&self, pool: &CaPool, ip: IpAddr, now: u64) -> Option<&BookEntry> {
        resolve_usable_in(self.parts.values(), pool, ip, now)
    }

    /// An immutable snapshot for lock-free readers (to publish through an
    /// `ArcSwap`). Only the partitions changed since the last snapshot are
    /// sorted and hashed again.
    pub fn snapshot(&mut self) -> BookSnapshot {
        let mut parts = std::collections::BTreeMap::new();
        for (id, p) in &self.parts {
            let s = self
                .snaps
                .entry(*id)
                .or_insert_with(|| Arc::new(snapshot::SnapPart::new(p)));
            parts.insert(*id, s.clone());
        }
        BookSnapshot::from_parts(parts)
    }
}
