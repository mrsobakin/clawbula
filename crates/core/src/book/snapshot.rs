//! Immutable book snapshots: the per-CA listings in sync order with their
//! precomputed backward hash chains, and lock-free resolution.
//!
//! Each CA's entries `E[0..n]` are listed in strict descending order of
//! `(nb, keyless, fp8, fam, addr_bytes)` (a [`Cursor`]), and hashed into the
//! backward chain
//!
//! ```text
//! R[n] = SHA-256("clawbula book 2" || ca_fp32)
//! R[i] = SHA-256(R[i + 1] || kind(1) || addr_bytes(4|16) || nb_be(8) || fp32(32))
//! ```
//!
//! so the CA's digest is `R[0][..12]` and the digest of the entries after
//! any cursor is `R[i][..12]` for the first index `i` past it: a binary
//! search and a lookup, no hashing per request.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use super::{BookEntry, CaId, Part, Partition, resolve_in, resolve_usable_in};
use crate::cert::{CaPool, Certificate};

/// The chain head's domain separator.
const CHAIN_LABEL: &[u8] = b"clawbula book 2";
/// Bytes of a digest on the wire.
pub const DIGEST_LEN: usize = 12;
/// `BookSummary` header and trailer: `req_id(4) | ca_id(4) | flags(1) |
/// count(1) | ... | rest_digest(12)`.
pub const SUMMARY_OVERHEAD: usize = 22;
/// Most entries in one `BookSummary` (its count is one byte).
pub const MAX_SUMMARY_COUNT: usize = 255;

/// An entry's `kind`, as hashed into the chain and held by a [`Cursor`]:
/// `0x04`/`0x06` for a certificate of an IPv4/IPv6 address, with `0x80` set
/// for a revocation. On the wire, a listing key carries the two halves
/// apart (`keyless` and the address family tag, see `codec::book`).
pub fn kind(keyless: bool, addr: IpAddr) -> u8 {
    let fam = match addr {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    };
    (u8::from(keyless) << 7) | fam
}

/// The address as big-endian bytes (4 or 16).
fn addr_bytes(addr: &IpAddr) -> ([u8; 16], usize) {
    let mut b = [0u8; 16];
    match addr {
        IpAddr::V4(a) => {
            b[..4].copy_from_slice(&a.octets());
            (b, 4)
        }
        IpAddr::V6(a) => (a.octets(), 16),
    }
}

/// Length of a `BookSummary` entry: `keyless(1) | fam(1) | addr(4|16) |
/// nb(8) | fp8(8)`.
pub fn summary_entry_len(addr: IpAddr) -> usize {
    1 + 1 + addr_bytes(&addr).1 + 8 + 8
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for p in parts {
        ctx.update(p);
    }
    ctx.finish().as_ref().try_into().expect("32 bytes")
}

fn digest12(r: &[u8; 32]) -> [u8; DIGEST_LEN] {
    r[..DIGEST_LEN].try_into().expect("12 bytes")
}

/// `R[n]`: the chain head of CA `ca_fp32`.
pub fn chain_head(ca_fp32: &[u8; 32]) -> [u8; 32] {
    sha256(&[CHAIN_LABEL, ca_fp32])
}

/// `R[i]` from `R[i + 1]` and entry `E[i]`.
fn chain_link(next: &[u8; 32], e: &BookEntry) -> [u8; 32] {
    let (a, n) = addr_bytes(&e.addr);
    sha256(&[
        next,
        &[kind(e.meta.keyless, e.addr)],
        &a[..n],
        &e.meta.nb.to_be_bytes(),
        &e.meta.fp32,
    ])
}

/// A position in a CA's listing: the key `(nb, keyless, fp8, fam,
/// addr_bytes)` of an entry (`kind` holds `keyless` and `fam`), or
/// [`Cursor::START`], above every entry. Ordered ascending by that key; the
/// listing runs descending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cursor {
    pub nb: i64,
    pub kind: u8,
    pub fp8: [u8; 8],
    /// `None` only in [`Cursor::START`].
    pub addr: Option<IpAddr>,
}

impl Cursor {
    /// The start of a listing (`BookList`'s start sentinel): above every
    /// entry, as its `fam` (`0x7F`) is above every real one.
    pub const START: Cursor = Cursor {
        nb: i64::MAX,
        kind: 0xFF,
        fp8: [0xFF; 8],
        addr: None,
    };

    /// The cursor of entry `e`: the entries after it are those below it.
    pub fn of(e: &BookEntry) -> Cursor {
        Cursor {
            nb: e.meta.nb,
            kind: kind(e.meta.keyless, e.addr),
            fp8: e.meta.fp32[..8].try_into().expect("8 bytes"),
            addr: Some(e.addr),
        }
    }

    fn key(&self) -> (i64, u8, [u8; 8], u8, ([u8; 16], usize)) {
        let addr = self.addr.as_ref().map_or(([0; 16], 0), addr_bytes);
        (self.nb, self.kind >> 7, self.fp8, self.kind & 0x7F, addr)
    }
}

impl Ord for Cursor {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, b) = (self.key(), other.key());
        (a.0, a.1, a.2, a.3)
            .cmp(&(b.0, b.1, b.2, b.3))
            .then_with(|| a.4.0[..a.4.1].cmp(&b.4.0[..b.4.1]))
    }
}

impl PartialOrd for Cursor {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// One `BookSummary` page of a CA's listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page<'a> {
    /// The page's entries, in listing order.
    pub entries: &'a [BookEntry],
    /// More entries follow the page.
    pub more: bool,
    /// The digest of the entries after the page (`R[last + 1][..12]`; the
    /// empty chain's head when `!more`).
    pub rest_digest: [u8; DIGEST_LEN],
}

/// One CA's partition, listed and hashed.
#[derive(Debug)]
pub(crate) struct SnapPart {
    ca: Arc<Certificate>,
    ca_fp32: [u8; 32],
    ca_fp: String,
    /// `E[0..n]`, descending.
    listing: Vec<BookEntry>,
    /// `keys[i] == Cursor::of(&listing[i])`.
    keys: Vec<Cursor>,
    /// `R[0..=n]`.
    chain: Vec<[u8; 32]>,
    /// Address to its index in `listing`.
    index: HashMap<IpAddr, usize>,
    /// DNS host name to the addresses of entries carrying it.
    names: HashMap<Arc<str>, Vec<IpAddr>>,
}

impl SnapPart {
    pub(crate) fn new(p: &Partition) -> SnapPart {
        let mut listing: Vec<BookEntry> = p.entries.values().cloned().collect();
        listing.sort_unstable_by_key(|e| std::cmp::Reverse(Cursor::of(e)));
        let keys: Vec<Cursor> = listing.iter().map(Cursor::of).collect();
        let mut chain = vec![[0u8; 32]; listing.len() + 1];
        chain[listing.len()] = chain_head(&p.ca_fp32);
        for i in (0..listing.len()).rev() {
            chain[i] = chain_link(&chain[i + 1], &listing[i]);
        }
        let index = listing
            .iter()
            .enumerate()
            .map(|(i, e)| (e.addr, i))
            .collect();
        let mut names: HashMap<Arc<str>, Vec<IpAddr>> = HashMap::new();
        for e in &listing {
            if let Some(h) = &e.host {
                names.entry(h.clone()).or_default().push(e.addr);
            }
        }
        SnapPart {
            ca: p.ca.clone(),
            ca_fp32: p.ca_fp32,
            ca_fp: p.ca_fp.clone(),
            listing,
            keys,
            chain,
            index,
            names,
        }
    }

    /// The index of the first entry after `cursor`.
    fn after(&self, cursor: &Cursor) -> usize {
        self.keys.partition_point(|k| k >= cursor)
    }

    /// See [`BookSnapshot::page`].
    fn page(&self, cursor: &Cursor, max_body: usize) -> Page<'_> {
        let start = self.after(cursor);
        let mut end = start;
        let mut size = SUMMARY_OVERHEAD;
        while end < self.listing.len() && end - start < MAX_SUMMARY_COUNT {
            let len = summary_entry_len(self.listing[end].addr);
            if size + len > max_body {
                break;
            }
            size += len;
            end += 1;
        }
        Page {
            entries: &self.listing[start..end],
            more: end < self.listing.len(),
            rest_digest: digest12(&self.chain[end]),
        }
    }
}

impl Part for SnapPart {
    fn ca(&self) -> &Certificate {
        &self.ca
    }

    fn ca_fp(&self) -> &str {
        &self.ca_fp
    }

    fn lookup(&self, ip: IpAddr) -> Option<&BookEntry> {
        self.index.get(&ip).map(|&i| &self.listing[i])
    }
}

/// An immutable view of the book, published after every change for
/// lock-free readers (data path workers, sync responders, DNS, the
/// persistence writer).
#[derive(Debug, Clone, Default)]
pub struct BookSnapshot {
    parts: BTreeMap<CaId, Arc<SnapPart>>,
}

impl BookSnapshot {
    pub(crate) fn from_parts(parts: BTreeMap<CaId, Arc<SnapPart>>) -> Self {
        BookSnapshot { parts }
    }

    /// The number of entries across all CAs.
    pub fn len(&self) -> usize {
        self.parts.values().map(|p| p.listing.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.parts.values().all(|p| p.listing.is_empty())
    }

    /// The CAs with a partition, ascending.
    pub fn ca_ids(&self) -> impl Iterator<Item = CaId> + '_ {
        self.parts.keys().copied()
    }

    /// The issuing CA of a partition.
    pub fn ca(&self, ca_id: CaId) -> Option<&Arc<Certificate>> {
        self.parts.get(&ca_id).map(|p| &p.ca)
    }

    /// A CA's entries in listing order.
    pub fn listing(&self, ca_id: CaId) -> &[BookEntry] {
        self.parts.get(&ca_id).map_or(&[], |p| &p.listing)
    }

    /// Every entry: by CA, in listing order.
    pub fn entries(&self) -> impl Iterator<Item = &BookEntry> + '_ {
        self.parts.values().flat_map(|p| p.listing.iter())
    }

    /// The winning entry for `ip` under `ca_id`.
    pub fn get(&self, ca_id: CaId, ip: IpAddr) -> Option<&BookEntry> {
        self.parts.get(&ca_id)?.lookup(ip)
    }

    /// The digest of `ca`'s partition (`R[0][..12]`), the empty chain's if
    /// it has none.
    pub fn digest_for(&self, ca: &Certificate) -> [u8; DIGEST_LEN] {
        match self.part_for(ca) {
            Ok(p) => digest12(&p.chain[0]),
            Err(fp32) => digest12(&chain_head(&fp32)),
        }
    }

    /// `ca`'s partition, if its CA is `ca` itself (full fingerprint, not
    /// just the 4-byte id); otherwise `ca`'s fingerprint.
    fn part_for(&self, ca: &Certificate) -> Result<&SnapPart, [u8; 32]> {
        let fp32 = ca.fingerprint_bytes();
        match self.parts.get(&ca.ca_id()) {
            Some(p) if p.ca_fp32 == fp32 => Ok(p),
            _ => Err(fp32),
        }
    }

    /// [`BookSnapshot::suffix_digest`] for the partition of `ca` itself
    /// (checked by full fingerprint): the empty chain's digest if the book
    /// holds no partition of `ca`.
    pub fn suffix_digest_for(&self, ca: &Certificate, cursor: &Cursor) -> [u8; DIGEST_LEN] {
        match self.part_for(ca) {
            Ok(p) => digest12(&p.chain[p.after(cursor)]),
            Err(fp32) => digest12(&chain_head(&fp32)),
        }
    }

    /// [`BookSnapshot::page`] for the partition of `ca` itself (checked by
    /// full fingerprint): an empty page with the empty chain's digest if the
    /// book holds no partition of `ca`.
    pub fn page_for(&self, ca: &Certificate, cursor: &Cursor, max_body: usize) -> Page<'_> {
        match self.part_for(ca) {
            Ok(p) => p.page(cursor, max_body),
            Err(fp32) => Page {
                entries: &[],
                more: false,
                rest_digest: digest12(&chain_head(&fp32)),
            },
        }
    }

    /// The digest of `ca_id`'s partition (`R[0][..12]`).
    pub fn digest(&self, ca_id: CaId) -> Option<[u8; DIGEST_LEN]> {
        self.parts.get(&ca_id).map(|p| digest12(&p.chain[0]))
    }

    /// The digest of the entries of `ca_id` after `cursor`, by binary search
    /// and one lookup.
    pub fn suffix_digest(&self, ca_id: CaId, cursor: &Cursor) -> Option<[u8; DIGEST_LEN]> {
        let p = self.parts.get(&ca_id)?;
        Some(digest12(&p.chain[p.after(cursor)]))
    }

    /// The longest run of `ca_id`'s entries after `cursor` whose
    /// `BookSummary` fits `max_body` bytes (and [`MAX_SUMMARY_COUNT`]
    /// entries), with the digest of the rest. `None` without a partition.
    /// The page is empty only if no entry follows the cursor or
    /// `max_body` cannot hold one.
    pub fn page(&self, ca_id: CaId, cursor: &Cursor, max_body: usize) -> Option<Page<'_>> {
        Some(self.parts.get(&ca_id)?.page(cursor, max_body))
    }

    /// Resolves `ip` (an overlay address or a derived IPv6 alias): see
    /// [`super::Book::resolve`].
    pub fn resolve(&self, pool: &CaPool, ip: IpAddr) -> Option<&BookEntry> {
        resolve_in(self.parts.values().map(|p| &**p), pool, ip)
    }

    /// The winner for `ip` among every CA in the pool (expired or not), if
    /// it is a certificate valid at `now` and not blocklisted (so its CA is
    /// active at `now`).
    pub fn resolve_usable(&self, pool: &CaPool, ip: IpAddr, now: u64) -> Option<&BookEntry> {
        resolve_usable_in(self.parts.values().map(|p| &**p), pool, ip, now)
    }

    /// The usable winner named `name` (a lowercase host name, as
    /// [`crate::dns::host_name`] gives), breaking ties between addresses
    /// claiming one name by the highest `(nb, fp32)`.
    pub fn resolve_name(&self, pool: &CaPool, name: &str, now: u64) -> Option<&BookEntry> {
        let mut addrs: Vec<IpAddr> = self
            .parts
            .values()
            .filter_map(|p| p.names.get(name))
            .flatten()
            .copied()
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        addrs
            .into_iter()
            .filter_map(|ip| self.resolve_usable(pool, ip, now))
            .filter(|e| e.host_name() == Some(name))
            .max_by_key(|e| (e.meta.nb, e.meta.fp32))
    }
}
