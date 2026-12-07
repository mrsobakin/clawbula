//! The DNS message format (RFC 1035, EDNS0 from RFC 6891): a strict query
//! parser and helpers to write a response. The parser never panics and never
//! loops: every read is bounds checked and compression pointers must point
//! strictly backwards.

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_IXFR: u16 = 251;
pub const TYPE_AXFR: u16 = 252;
pub const TYPE_MAILB: u16 = 253;
pub const TYPE_MAILA: u16 = 254;
pub const TYPE_ANY: u16 = 255;
pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;
/// Extended rcode 16 (upper 8 bits in the OPT record).
pub const RCODE_BADVERS: u16 = 16;

pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_AA: u16 = 0x0400;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_CD: u16 = 0x0010;

pub const HEADER_LEN: usize = 12;
/// Longest name on the wire, length bytes and the root label included.
pub const MAX_NAME_WIRE: usize = 255;
/// Belt and braces: backwards-only pointers already bound the walk.
const MAX_POINTERS: usize = 64;

/// A name as uncompressed wire labels, in the case it was sent in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    wire: Vec<u8>,
}

impl Name {
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut p = 0;
        std::iter::from_fn(move || {
            let len = *self.wire.get(p)? as usize;
            if len == 0 {
                return None;
            }
            let l = &self.wire[p + 1..p + 1 + len];
            p += 1 + len;
            Some(l)
        })
    }

    /// Wire length of the first `n` labels.
    pub fn prefix_len(&self, n: usize) -> usize {
        self.labels().take(n).map(|l| l.len() + 1).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    pub udp_size: u16,
    pub version: u8,
    pub dnssec_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    pub edns: Option<Edns>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Query(Query),
    /// Answer with just a header carrying this rcode.
    Error {
        id: u16,
        flags: u16,
        rcode: u8,
    },
    /// Too short to answer, or a response: send nothing.
    Drop,
}

fn u16_at(m: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(p)?, *m.get(p + 1)?]))
}

/// Reads the name at `pos`, returning it and the position after it (after
/// the first pointer if compressed).
pub fn read_name(msg: &[u8], pos: usize) -> Option<(Name, usize)> {
    let mut wire = Vec::with_capacity(32);
    let mut p = pos;
    // Where this run of labels started; a pointer must go below it.
    let mut run_start = pos;
    let mut end = None;
    let mut pointers = 0;
    loop {
        let len = *msg.get(p)?;
        match len & 0xC0 {
            0x00 if len == 0 => {
                wire.push(0);
                if wire.len() > MAX_NAME_WIRE {
                    return None;
                }
                return Some((Name { wire }, end.unwrap_or(p + 1)));
            }
            0x00 => {
                let l = len as usize;
                let label = msg.get(p + 1..p + 1 + l)?;
                wire.push(len);
                wire.extend_from_slice(label);
                // Room for the root label must remain.
                if wire.len() >= MAX_NAME_WIRE {
                    return None;
                }
                p += 1 + l;
            }
            0xC0 => {
                let target = (((len & 0x3F) as usize) << 8) | *msg.get(p + 1)? as usize;
                pointers += 1;
                if target >= run_start || pointers > MAX_POINTERS {
                    return None;
                }
                end.get_or_insert(p + 2);
                run_start = target;
                p = target;
            }
            // 0x40 and 0x80: extended and reserved label types.
            _ => return None,
        }
    }
}

struct RawRr {
    owner: Name,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata: std::ops::Range<usize>,
}

fn read_rr(msg: &[u8], pos: usize) -> Option<(RawRr, usize)> {
    let (owner, p) = read_name(msg, pos)?;
    let rtype = u16_at(msg, p)?;
    let class = u16_at(msg, p + 2)?;
    let ttl = (u16_at(msg, p + 4)? as u32) << 16 | u16_at(msg, p + 6)? as u32;
    let rdlen = u16_at(msg, p + 8)? as usize;
    let start = p + 10;
    let end = start + rdlen;
    if end > msg.len() {
        return None;
    }
    let rr = RawRr {
        owner,
        rtype,
        class,
        ttl,
        rdata: start..end,
    };
    Some((rr, end))
}

/// Parses a query: one question, answer and authority records (skipped), and
/// at most one OPT record. Anything malformed, including trailing bytes, is
/// a FORMERR.
pub fn parse_query(msg: &[u8]) -> Parsed {
    let (Some(id), Some(flags)) = (u16_at(msg, 0), u16_at(msg, 2)) else {
        return Parsed::Drop;
    };
    if msg.len() < HEADER_LEN || flags & FLAG_QR != 0 {
        return Parsed::Drop;
    }
    let err = |rcode| Parsed::Error { id, flags, rcode };
    let opcode = (flags >> 11) & 0xF;
    if opcode != 0 {
        return err(RCODE_NOTIMP);
    }
    let count = |i: usize| u16_at(msg, 4 + 2 * i).unwrap_or(0);
    let (qd, an, ns, ar) = (count(0), count(1), count(2), count(3));
    if qd != 1 {
        return err(RCODE_FORMERR);
    }
    match parse_body(msg, id, flags, an as usize + ns as usize, ar as usize) {
        Some(q) => Parsed::Query(q),
        None => err(RCODE_FORMERR),
    }
}

fn parse_body(msg: &[u8], id: u16, flags: u16, skip: usize, additional: usize) -> Option<Query> {
    let (name, p) = read_name(msg, HEADER_LEN)?;
    let qtype = u16_at(msg, p)?;
    let qclass = u16_at(msg, p + 2)?;
    let mut p = p + 4;
    for _ in 0..skip {
        p = read_rr(msg, p)?.1;
    }
    let mut edns = None;
    for _ in 0..additional {
        let (rr, next) = read_rr(msg, p)?;
        p = next;
        if rr.rtype != TYPE_OPT {
            continue;
        }
        // One OPT, owned by the root, with well-formed options.
        if edns.is_some() || rr.owner.wire() != [0] {
            return None;
        }
        let mut o = rr.rdata.start;
        while o < rr.rdata.end {
            o += 4 + u16_at(msg, o + 2)? as usize;
        }
        if o != rr.rdata.end {
            return None;
        }
        edns = Some(Edns {
            udp_size: rr.class,
            version: (rr.ttl >> 16) as u8,
            dnssec_ok: rr.ttl & 0x8000 != 0,
        });
    }
    if p != msg.len() {
        return None;
    }
    Some(Query {
        id,
        flags,
        name,
        qtype,
        qclass,
        edns,
    })
}

/// A name to write: a compression pointer into the message or labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutName {
    Pointer(u16),
    Labels(Vec<String>),
}

pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_name(out: &mut Vec<u8>, n: &OutName) {
    match n {
        OutName::Pointer(off) => put_u16(out, 0xC000 | off),
        OutName::Labels(ls) => {
            for l in ls {
                out.push(l.len() as u8);
                out.extend_from_slice(l.as_bytes());
            }
            out.push(0);
        }
    }
}

pub fn labels_wire_len(ls: &[String]) -> usize {
    ls.iter().map(|l| l.len() + 1).sum::<usize>() + 1
}

pub fn put_header(out: &mut Vec<u8>, id: u16, flags: u16, counts: [u16; 4]) {
    put_u16(out, id);
    put_u16(out, flags);
    for c in counts {
        put_u16(out, c);
    }
}

/// Overwrites the count of section `i` (0 question, 1 answer, 2 authority,
/// 3 additional) in a written header.
pub fn set_count(out: &mut [u8], i: usize, v: u16) {
    out[4 + 2 * i..6 + 2 * i].copy_from_slice(&v.to_be_bytes());
}

/// An OPT record advertising `udp_size`, with the upper rcode bits and DO.
pub fn put_opt(out: &mut Vec<u8>, udp_size: u16, ext_rcode: u8, dnssec_ok: bool) {
    out.push(0);
    put_u16(out, TYPE_OPT);
    put_u16(out, udp_size);
    out.push(ext_rcode);
    out.push(0); // version
    put_u16(out, if dnssec_ok { 0x8000 } else { 0 });
    put_u16(out, 0);
}
