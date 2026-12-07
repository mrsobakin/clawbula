//! Address book sync messages (`node::sync`), all big-endian, carried only
//! inside an authenticated session as framed control messages with bodies of
//! at most [`MAX_BOOK_BODY`] bytes (`ca_id` is the first 4 bytes of the CA
//! fingerprint):
//!
//! ```text
//! book_block:   nca(1, <= 8) | nca * ( ca_id(4) | digest(12) )
//! TestRequest:  empty OR book_block
//! TestReply:    empty OR cands | [book_block]
//! BookList:     req_id(4) | ca_id(4) | after_nb(8) | after_kind(1) | after_fp8(8) | after_addr(0|4|16)
//! BookSummary:  req_id(4) | ca_id(4) | flags(1: bit0 = more) | count(1) | count * entry | rest_digest(12)
//!   entry:      kind(1) | addr(4|16) | nb(8) | fp8(8)
//! BookGet:      req_id(4) | ca_id(4) | count(1, 1..=8) | count * ( fam(1: 4|6) | addr(4|16) )
//! BookCerts:    flags(1: bit0 = push) | req_id(4, 0 if push) | ca_id(4) | count(1) | count * ( len(2) | der(len) )
//! ```
//!
//! `kind` is `0x04`/`0x06` for a certificate of an IPv4/IPv6 address and
//! `0x84`/`0x86` for a key-less revocation; `BookList`'s start sentinel is
//! [`Cursor::START`] with an empty `after_addr`. A `BookCerts` entry of
//! length 0 marks an address the responder no longer holds. Decoders reject
//! trailing bytes, out-of-range counts, unknown kinds and families, and
//! bodies over [`MAX_BOOK_BODY`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::book::snapshot::{DIGEST_LEN, Page, SUMMARY_OVERHEAD, kind as entry_kind};
use crate::book::{CaId, Cursor};
use crate::cert::MAX_CERT_DER;

/// Largest body of a book message (a framed control message): `<= 1,089 B`
/// on the wire directly, `<= 1,138 B` relayed, with `CONTROL_PAD`.
pub const MAX_BOOK_BODY: usize = 990;
/// Most CAs in a `book_block` (a CA pool holds at most 8).
pub const MAX_BLOCK_CAS: usize = 8;
/// Most addresses in one `BookGet`.
pub const MAX_GET: usize = 8;
/// `BookCerts` header: `flags(1) | req_id(4) | ca_id(4) | count(1)`.
pub const CERTS_HEADER: usize = 10;
/// A `book_block` entry: `ca_id(4) | digest(12)`.
const BLOCK_ENTRY: usize = 4 + DIGEST_LEN;
/// Largest `book_block`.
pub const MAX_BLOCK: usize = 1 + MAX_BLOCK_CAS * BLOCK_ENTRY;
const _: () = assert!(MAX_BLOCK == 129);
const _: () = assert!(CERTS_HEADER + 2 + MAX_CERT_DER <= MAX_BOOK_BODY);

/// A CA's book digest as advertised (`R[0][..12]`).
pub type Digest = [u8; DIGEST_LEN];

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BookCodecError {
    #[error("book message is truncated")]
    Truncated,
    #[error("book message has trailing bytes")]
    Trailing,
    #[error("book message is longer than {MAX_BOOK_BODY} bytes")]
    TooLong,
    #[error("book message has a count out of range")]
    BadCount,
    #[error("book message has an unknown entry kind or address family")]
    BadKind,
    #[error("book listing cursor is malformed")]
    BadCursor,
    #[error("book push carries a request id")]
    BadReqId,
    #[error("book push carries an empty entry")]
    EmptyPush,
}

use BookCodecError::{BadCount, BadKind, Trailing, Truncated};

/// Bounds-checked big-endian reader.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Result<Reader<'a>, BookCodecError> {
        if b.len() > MAX_BOOK_BODY {
            return Err(BookCodecError::TooLong);
        }
        Ok(Reader(b))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], BookCodecError> {
        let (h, t) = self.0.split_at_checked(n).ok_or(Truncated)?;
        self.0 = t;
        Ok(h)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BookCodecError> {
        let (h, t) = self.0.split_first_chunk::<N>().ok_or(Truncated)?;
        self.0 = t;
        Ok(*h)
    }

    fn u8(&mut self) -> Result<u8, BookCodecError> {
        let [b] = self.array::<1>()?;
        Ok(b)
    }

    fn u32(&mut self) -> Result<u32, BookCodecError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn i64(&mut self) -> Result<i64, BookCodecError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    /// An address of family `fam` (`4` or `6`).
    fn addr(&mut self, fam: u8) -> Result<IpAddr, BookCodecError> {
        match fam {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(self.array::<4>()?))),
            6 => Ok(IpAddr::V6(Ipv6Addr::from(self.array::<16>()?))),
            _ => Err(BadKind),
        }
    }

    fn end(self) -> Result<(), BookCodecError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Trailing)
        }
    }
}

fn put_addr(out: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
    }
}

fn fam(a: IpAddr) -> u8 {
    match a {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }
}

/// Whether `kind` is a valid entry kind (`0x04`, `0x06`, `0x84`, `0x86`).
fn valid_kind(kind: u8) -> bool {
    matches!(kind, 0x04 | 0x06 | 0x84 | 0x86)
}

// ---- book_block ------------------------------------------------------------

/// Appends a `book_block` of `cas` (at most [`MAX_BLOCK_CAS`]; extra ones
/// are left out).
pub fn encode_block(out: &mut Vec<u8>, cas: &[(CaId, Digest)]) {
    let cas = cas.get(..MAX_BLOCK_CAS).unwrap_or(cas);
    out.push(u8::try_from(cas.len()).unwrap_or(0));
    for (id, d) in cas {
        out.extend_from_slice(id);
        out.extend_from_slice(d);
    }
}

/// Decodes a whole `book_block`.
pub fn decode_block(b: &[u8]) -> Result<Vec<(CaId, Digest)>, BookCodecError> {
    let mut r = Reader::new(b)?;
    let n = usize::from(r.u8()?);
    if n > MAX_BLOCK_CAS {
        return Err(BadCount);
    }
    let mut cas = Vec::with_capacity(n);
    for _ in 0..n {
        cas.push((r.array()?, r.array()?));
    }
    r.end()?;
    Ok(cas)
}

/// Decodes a `TestRequest` body: empty, or a `book_block`.
pub fn decode_test_request(b: &[u8]) -> Result<Option<Vec<(CaId, Digest)>>, BookCodecError> {
    if b.is_empty() {
        return Ok(None);
    }
    decode_block(b).map(Some)
}

/// What a `TestReply` body carries: the observed address candidates and an
/// optional `book_block`.
pub type TestReplyBody = (Vec<std::net::SocketAddr>, Option<Vec<(CaId, Digest)>>);

/// Decodes a `TestReply` body: empty, or `cands | [book_block]`.
pub fn decode_test_reply(b: &[u8]) -> Result<TestReplyBody, BookCodecError> {
    if b.is_empty() {
        return Ok((Vec::new(), None));
    }
    let (cands, rest) = super::decode_cands(b).map_err(|_| BadKind)?;
    if rest.is_empty() {
        return Ok((cands, None));
    }
    Ok((cands, Some(decode_block(rest)?)))
}

// ---- BookList --------------------------------------------------------------

/// A listing request: the page of `ca_id`'s entries after `after`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BookList {
    pub req_id: u32,
    pub ca_id: CaId,
    pub after: Cursor,
}

impl BookList {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.req_id.to_be_bytes());
        out.extend_from_slice(&self.ca_id);
        out.extend_from_slice(&self.after.nb.to_be_bytes());
        out.push(self.after.kind);
        out.extend_from_slice(&self.after.fp8);
        if let Some(a) = self.after.addr {
            put_addr(out, a);
        }
    }

    /// Decodes a request; the cursor is an entry's key (its `kind`
    /// matching its address family) or exactly [`Cursor::START`].
    pub fn decode(b: &[u8]) -> Result<BookList, BookCodecError> {
        let mut r = Reader::new(b)?;
        let req_id = r.u32()?;
        let ca_id = r.array()?;
        let nb = r.i64()?;
        let kind = r.u8()?;
        let fp8 = r.array()?;
        let addr = if r.0.is_empty() {
            None
        } else if valid_kind(kind) {
            Some(r.addr(kind & 0x7F).map_err(|_| BookCodecError::BadCursor)?)
        } else {
            return Err(BookCodecError::BadCursor);
        };
        r.end()?;
        let after = Cursor {
            nb,
            kind,
            fp8,
            addr,
        };
        if addr.is_none() && after != Cursor::START {
            return Err(BookCodecError::BadCursor);
        }
        Ok(BookList {
            req_id,
            ca_id,
            after,
        })
    }
}

// ---- BookSummary -----------------------------------------------------------

/// A `BookSummary` entry: the listing key of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SummaryEntry {
    pub keyless: bool,
    pub addr: IpAddr,
    pub nb: i64,
    pub fp8: [u8; 8],
}

impl SummaryEntry {
    /// The entry's position in the listing.
    pub fn cursor(&self) -> Cursor {
        Cursor {
            nb: self.nb,
            kind: entry_kind(self.keyless, self.addr),
            fp8: self.fp8,
            addr: Some(self.addr),
        }
    }
}

/// One page of a CA's listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookSummary {
    pub req_id: u32,
    pub ca_id: CaId,
    pub more: bool,
    pub entries: Vec<SummaryEntry>,
    pub rest_digest: Digest,
}

impl BookSummary {
    /// Encodes `page` (built for a body of at most [`MAX_BOOK_BODY`] bytes
    /// and 255 entries, see [`crate::book::BookSnapshot::page_for`]).
    pub fn encode_page(out: &mut Vec<u8>, req_id: u32, ca_id: CaId, page: &Page<'_>) {
        out.extend_from_slice(&req_id.to_be_bytes());
        out.extend_from_slice(&ca_id);
        out.push(u8::from(page.more));
        out.push(u8::try_from(page.entries.len()).unwrap_or(u8::MAX));
        for e in page.entries.iter().take(usize::from(u8::MAX)) {
            let c = Cursor::of(e);
            out.push(c.kind);
            put_addr(out, e.addr());
            out.extend_from_slice(&c.nb.to_be_bytes());
            out.extend_from_slice(&c.fp8);
        }
        out.extend_from_slice(&page.rest_digest);
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.req_id.to_be_bytes());
        out.extend_from_slice(&self.ca_id);
        out.push(u8::from(self.more));
        out.push(u8::try_from(self.entries.len()).unwrap_or(u8::MAX));
        for e in self.entries.iter().take(usize::from(u8::MAX)) {
            out.push(entry_kind(e.keyless, e.addr));
            put_addr(out, e.addr);
            out.extend_from_slice(&e.nb.to_be_bytes());
            out.extend_from_slice(&e.fp8);
        }
        out.extend_from_slice(&self.rest_digest);
    }

    /// Decodes a page; unknown flag bits are ignored.
    pub fn decode(b: &[u8]) -> Result<BookSummary, BookCodecError> {
        if b.len() < SUMMARY_OVERHEAD {
            return Err(Truncated);
        }
        let mut r = Reader::new(b)?;
        let req_id = r.u32()?;
        let ca_id = r.array()?;
        let more = r.u8()? & 1 == 1;
        let count = usize::from(r.u8()?);
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = r.u8()?;
            if !valid_kind(kind) {
                return Err(BadKind);
            }
            let addr = r.addr(kind & 0x7F)?;
            entries.push(SummaryEntry {
                keyless: kind & 0x80 != 0,
                addr,
                nb: r.i64()?,
                fp8: r.array()?,
            });
        }
        let rest_digest = r.array()?;
        r.end()?;
        Ok(BookSummary {
            req_id,
            ca_id,
            more,
            entries,
            rest_digest,
        })
    }
}

// ---- BookGet ---------------------------------------------------------------

/// A request for the entries of 1 to [`MAX_GET`] addresses under `ca_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookGet {
    pub req_id: u32,
    pub ca_id: CaId,
    pub addrs: Vec<IpAddr>,
}

impl BookGet {
    /// Encodes the request; `addrs` must hold 1 to [`MAX_GET`] addresses
    /// (only the first [`MAX_GET`] are sent).
    pub fn encode(&self, out: &mut Vec<u8>) {
        let addrs = self.addrs.get(..MAX_GET).unwrap_or(&self.addrs);
        out.extend_from_slice(&self.req_id.to_be_bytes());
        out.extend_from_slice(&self.ca_id);
        out.push(u8::try_from(addrs.len()).unwrap_or(0));
        for &a in addrs {
            out.push(fam(a));
            put_addr(out, a);
        }
    }

    pub fn decode(b: &[u8]) -> Result<BookGet, BookCodecError> {
        let mut r = Reader::new(b)?;
        let req_id = r.u32()?;
        let ca_id = r.array()?;
        let count = usize::from(r.u8()?);
        if !(1..=MAX_GET).contains(&count) {
            return Err(BadCount);
        }
        let mut addrs = Vec::with_capacity(count);
        for _ in 0..count {
            let f = r.u8()?;
            addrs.push(r.addr(f)?);
        }
        r.end()?;
        Ok(BookGet {
            req_id,
            ca_id,
            addrs,
        })
    }
}

// ---- BookCerts -------------------------------------------------------------

/// Certificates (canonical DER) answering a `BookGet` in its order, or
/// pushed (`push`, `req_id == 0`). An empty entry marks an address the
/// sender no longer holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookCerts<'a> {
    pub push: bool,
    pub req_id: u32,
    pub ca_id: CaId,
    pub certs: Vec<&'a [u8]>,
}

/// Appends a `BookCerts` holding the longest prefix of `ders` (at least one
/// entry; each at most [`MAX_CERT_DER`] bytes, a longer one sent empty)
/// whose body fits [`MAX_BOOK_BODY`]; returns how many entries it holds.
pub fn encode_certs<'a>(
    out: &mut Vec<u8>,
    push: bool,
    req_id: u32,
    ca_id: CaId,
    ders: impl IntoIterator<Item = &'a [u8]>,
) -> usize {
    let start = out.len();
    out.push(u8::from(push));
    out.extend_from_slice(&req_id.to_be_bytes());
    out.extend_from_slice(&ca_id);
    let count_at = out.len();
    out.push(0);
    let mut size = CERTS_HEADER;
    let mut n: u8 = 0;
    for der in ders {
        let der = if der.len() > MAX_CERT_DER {
            &[][..]
        } else {
            der
        };
        let len = 2usize.saturating_add(der.len());
        if n == u8::MAX || size.saturating_add(len) > MAX_BOOK_BODY {
            break;
        }
        size = size.saturating_add(len);
        out.extend_from_slice(&u16::try_from(der.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(der);
        n = n.saturating_add(1);
    }
    if let Some(c) = out.get_mut(count_at) {
        *c = n;
    }
    debug_assert!(out.len().saturating_sub(start) <= MAX_BOOK_BODY);
    usize::from(n)
}

impl<'a> BookCerts<'a> {
    /// Decodes a message of at least one entry; a push must carry
    /// `req_id == 0` and no empty entry (an empty entry answers a `BookGet`
    /// for an address the responder lacks). Unknown flag bits are ignored.
    pub fn decode(b: &'a [u8]) -> Result<BookCerts<'a>, BookCodecError> {
        let mut r = Reader::new(b)?;
        let push = r.u8()? & 1 == 1;
        let req_id = r.u32()?;
        let ca_id = r.array()?;
        let count = usize::from(r.u8()?);
        if count == 0 {
            return Err(BadCount);
        }
        if push && req_id != 0 {
            return Err(BookCodecError::BadReqId);
        }
        let mut certs = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(u16::from_be_bytes(r.array()?));
            if len > MAX_CERT_DER {
                return Err(BookCodecError::TooLong);
            }
            if push && len == 0 {
                return Err(BookCodecError::EmptyPush);
            }
            certs.push(r.take(len)?);
        }
        r.end()?;
        Ok(BookCerts {
            push,
            req_id,
            ca_id,
            certs,
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn block_round_trips_and_is_bounded() {
        let cas: Vec<(CaId, Digest)> = (0..8u8).map(|i| ([i; 4], [i; 12])).collect();
        let mut b = Vec::new();
        encode_block(&mut b, &cas);
        assert_eq!(b.len(), MAX_BLOCK);
        assert_eq!(decode_block(&b).unwrap(), cas);
        // Nine CAs: only eight are sent.
        let mut nine = cas.clone();
        nine.push(([9; 4], [9; 12]));
        let mut b9 = Vec::new();
        encode_block(&mut b9, &nine);
        assert_eq!(b9, b);
        // A count over 8, truncation, and trailing bytes are refused.
        let mut over = b.clone();
        over[0] = 9;
        over.extend([0; 16]);
        assert_eq!(decode_block(&over), Err(BadCount));
        assert_eq!(decode_block(&b[..b.len() - 1]), Err(Truncated));
        let mut long = b.clone();
        long.push(0);
        assert_eq!(decode_block(&long), Err(Trailing));
        assert_eq!(decode_block(&[]), Err(Truncated));
        assert_eq!(decode_block(&[0]).unwrap(), vec![]);
    }

    #[test]
    fn test_messages_carry_an_optional_block() {
        assert_eq!(decode_test_request(&[]).unwrap(), None);
        let mut block = Vec::new();
        encode_block(&mut block, &[([1; 4], [2; 12])]);
        assert_eq!(
            decode_test_request(&block).unwrap(),
            Some(vec![([1; 4], [2; 12])])
        );
        assert!(decode_test_request(&[1, 2]).is_err());
        // A reply: empty, candidates alone, or candidates and a block.
        assert_eq!(decode_test_reply(&[]).unwrap(), (vec![], None));
        let seen: std::net::SocketAddr = "192.0.2.1:4242".parse().unwrap();
        let mut cands = Vec::new();
        crate::codec::encode_cands(&mut cands, &[seen]);
        assert_eq!(decode_test_reply(&cands).unwrap(), (vec![seen], None));
        let mut both = cands.clone();
        both.extend(&block);
        assert_eq!(
            decode_test_reply(&both).unwrap(),
            (vec![seen], Some(vec![([1; 4], [2; 12])]))
        );
        // A passive keepalive: no candidates, then the block.
        let mut ka = vec![0];
        ka.extend(&block);
        assert_eq!(
            decode_test_reply(&ka).unwrap(),
            (vec![], Some(vec![([1; 4], [2; 12])]))
        );
        let mut bad = both.clone();
        bad.push(7);
        assert!(decode_test_reply(&bad).is_err());
    }

    #[test]
    fn list_cursors_are_strict() {
        let start = BookList {
            req_id: 7,
            ca_id: [1, 2, 3, 4],
            after: Cursor::START,
        };
        let mut b = Vec::new();
        start.encode(&mut b);
        assert_eq!(b.len(), 25);
        assert_eq!(BookList::decode(&b).unwrap(), start);
        for (kind, addr) in [
            (0x04, ip("10.0.0.1")),
            (0x84, ip("10.0.0.1")),
            (0x06, ip("fd00::1")),
            (0x86, ip("fd00::1")),
        ] {
            let l = BookList {
                req_id: 1,
                ca_id: [9; 4],
                after: Cursor {
                    nb: 1234,
                    kind,
                    fp8: [5; 8],
                    addr: Some(addr),
                },
            };
            let mut b = Vec::new();
            l.encode(&mut b);
            assert_eq!(BookList::decode(&b).unwrap(), l);
        }
        // Malformed cursors: a kind whose family does not match its
        // address, an unknown kind, an empty address that is not the start
        // sentinel, an address with the sentinel kind.
        let mut v4 = Vec::new();
        BookList {
            req_id: 1,
            ca_id: [9; 4],
            after: Cursor {
                nb: 1,
                kind: 0x04,
                fp8: [0; 8],
                addr: Some(ip("10.0.0.1")),
            },
        }
        .encode(&mut v4);
        let mut wrong_fam = v4.clone();
        wrong_fam[16] = 0x06;
        assert_eq!(BookList::decode(&wrong_fam), Err(BookCodecError::BadCursor));
        let mut unknown = v4.clone();
        unknown[16] = 0x05;
        assert_eq!(BookList::decode(&unknown), Err(BookCodecError::BadCursor));
        let mut sentinel_addr = v4.clone();
        sentinel_addr[16] = 0xFF;
        assert_eq!(
            BookList::decode(&sentinel_addr),
            Err(BookCodecError::BadCursor)
        );
        let not_start = &v4[..25];
        assert_eq!(BookList::decode(not_start), Err(BookCodecError::BadCursor));
        assert_eq!(BookList::decode(&v4[..24]), Err(Truncated));
        let mut long = v4.clone();
        long.push(0);
        assert_eq!(BookList::decode(&long), Err(Trailing));
    }

    #[test]
    fn summaries_round_trip_and_reject_bad_kinds() {
        let s = BookSummary {
            req_id: 3,
            ca_id: [1; 4],
            more: true,
            entries: vec![
                SummaryEntry {
                    keyless: true,
                    addr: ip("10.0.0.2"),
                    nb: 99,
                    fp8: [1; 8],
                },
                SummaryEntry {
                    keyless: false,
                    addr: ip("fd00::2"),
                    nb: -1,
                    fp8: [2; 8],
                },
            ],
            rest_digest: [4; 12],
        };
        let mut b = Vec::new();
        s.encode(&mut b);
        assert_eq!(b.len(), 22 + 21 + 33);
        assert_eq!(BookSummary::decode(&b).unwrap(), s);
        // The entry kind byte sits after the 10 byte header.
        let mut bad = b.clone();
        bad[10] = 0x05;
        assert_eq!(BookSummary::decode(&bad), Err(BadKind));
        assert_eq!(BookSummary::decode(&b[..b.len() - 1]), Err(Truncated));
        let mut long = b.clone();
        long.push(0);
        assert_eq!(BookSummary::decode(&long), Err(Trailing));
        // Unknown flag bits are ignored.
        let mut flags = b.clone();
        flags[8] = 0xFF;
        assert!(BookSummary::decode(&flags).unwrap().more);
        assert_eq!(
            BookSummary::decode(&vec![0; MAX_BOOK_BODY + 1]),
            Err(BookCodecError::TooLong)
        );
    }

    #[test]
    fn gets_hold_one_to_eight_addresses() {
        let g = BookGet {
            req_id: 5,
            ca_id: [2; 4],
            addrs: vec![ip("10.0.0.1"), ip("fd00::1")],
        };
        let mut b = Vec::new();
        g.encode(&mut b);
        assert_eq!(BookGet::decode(&b).unwrap(), g);
        let full = BookGet {
            req_id: 5,
            ca_id: [2; 4],
            addrs: (1..=9).map(|i| IpAddr::from([10, 0, 0, i])).collect(),
        };
        let mut b = Vec::new();
        full.encode(&mut b);
        assert_eq!(BookGet::decode(&b).unwrap().addrs.len(), MAX_GET);
        let mut zero = b[..9].to_vec();
        zero[8] = 0;
        assert_eq!(BookGet::decode(&zero), Err(BadCount));
        let mut nine = b.clone();
        nine[8] = 9;
        assert_eq!(BookGet::decode(&nine), Err(BadCount));
        let mut fam = b.clone();
        fam[9] = 5;
        assert_eq!(BookGet::decode(&fam), Err(BadKind));
    }

    #[test]
    fn certs_pack_the_longest_prefix_into_990_bytes() {
        let big = [0xAB; MAX_CERT_DER];
        let small = [0xCD; 200];
        // One certificate of the largest size always fits.
        let mut b = Vec::new();
        assert_eq!(encode_certs(&mut b, false, 9, [1; 4], [&big[..]]), 1);
        assert_eq!(b.len(), CERTS_HEADER + 2 + MAX_CERT_DER);
        // 680 + 200 fits (10 + 682 + 202 = 894), a third (+ 202) does not.
        let mut b = Vec::new();
        let n = encode_certs(
            &mut b,
            false,
            9,
            [1; 4],
            [&big[..], &small[..], &small[..], &[][..]],
        );
        assert_eq!(n, 2);
        assert!(b.len() <= MAX_BOOK_BODY);
        let m = BookCerts::decode(&b).unwrap();
        assert_eq!((m.push, m.req_id, m.ca_id), (false, 9, [1; 4]));
        assert_eq!(m.certs, vec![&big[..], &small[..]]);
        // Empty entries mark absent addresses; four small ones fit exactly.
        let mut b = Vec::new();
        let n = encode_certs(
            &mut b,
            false,
            7,
            [2; 4],
            [&[][..], &small[..], &small[..], &small[..], &small[..]],
        );
        assert_eq!(n, 5);
        assert_eq!(b.len(), CERTS_HEADER + 2 + 4 * 202);
        let m = BookCerts::decode(&b).unwrap();
        assert!(!m.push && m.certs[0].is_empty());
        // The same entries as a push are refused: a push names no absent
        // address.
        let mut b = Vec::new();
        encode_certs(&mut b, true, 0, [2; 4], [&small[..], &[][..]]);
        assert_eq!(BookCerts::decode(&b), Err(BookCodecError::EmptyPush));
        // A push with a request id, no entries, an entry over 680 bytes,
        // truncation and trailing bytes are refused.
        let mut b = Vec::new();
        encode_certs(&mut b, true, 0, [2; 4], [&small[..]]);
        let mut req = b.clone();
        req[4] = 1;
        assert_eq!(BookCerts::decode(&req), Err(BookCodecError::BadReqId));
        let mut none = b[..10].to_vec();
        none[9] = 0;
        assert_eq!(BookCerts::decode(&none), Err(BadCount));
        let mut huge = b[..10].to_vec();
        huge.extend(((MAX_CERT_DER + 1) as u16).to_be_bytes());
        huge.extend(vec![0; MAX_CERT_DER + 1]);
        assert_eq!(BookCerts::decode(&huge), Err(BookCodecError::TooLong));
        assert_eq!(BookCerts::decode(&b[..b.len() - 1]), Err(Truncated));
        let mut long = b.clone();
        long.push(0);
        assert_eq!(BookCerts::decode(&long), Err(Trailing));
    }

    #[test]
    fn decoders_never_panic_on_noise() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..20_000 {
            let len = (next() % 1000) as usize;
            let b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = decode_block(&b);
            let _ = decode_test_reply(&b);
            let _ = BookList::decode(&b);
            let _ = BookSummary::decode(&b);
            let _ = BookGet::decode(&b);
            let _ = BookCerts::decode(&b);
        }
    }
}
