//! The pure resolver: a [`Zone`], an [`Index`] of known hosts, and [`answer`],
//! which turns one query message into one response.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;

use super::name::{covering, host_name, parse_zone, valid_label};
use super::wire::*;
use crate::config::DnsConfig;

/// Largest UDP response we send, whatever the client advertises: the EDNS
/// size that avoids fragmentation on common paths.
pub const MAX_UDP_PAYLOAD: u16 = 1232;
/// Largest `dns.ttl`, in seconds (RFC 2181: TTLs are 31-bit).
pub const MAX_TTL: u32 = i32::MAX as u32;

/// Longest negative-caching TTL, in seconds: the SOA `minimum`, and the
/// SOA's own TTL in `NXDOMAIN` and `NODATA` answers, are capped to it (and
/// to `dns.ttl`). A miss is often transient (a certificate the book has not
/// synced yet), so resolvers must not cache it for long.
pub const MAX_NEGATIVE_TTL: u32 = 5;

const SOA_REFRESH: u32 = 3600;
const SOA_RETRY: u32 = 600;
const SOA_EXPIRE: u32 = 86400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// The served zone: `dns.suffix` as labels (empty: bare names) and the TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    pub suffix: Vec<String>,
    pub ttl: u32,
}

impl Zone {
    /// From a validated config (an invalid suffix is treated as none).
    pub fn from_config(c: &DnsConfig) -> Zone {
        Zone {
            suffix: parse_zone(&c.suffix).unwrap_or_default(),
            ttl: c.ttl.as_secs().min(MAX_TTL as u64) as u32,
        }
    }

    /// The negative-caching TTL: `dns.ttl`, at most [`MAX_NEGATIVE_TTL`].
    pub fn negative_ttl(&self) -> u32 {
        self.ttl.min(MAX_NEGATIVE_TTL)
    }

    fn fqdn(&self, host: &str) -> Vec<String> {
        host.split('.')
            .map(str::to_string)
            .chain(self.suffix.iter().cloned())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    pub name: String,
    pub addrs: Vec<IpAddr>,
}

/// A reverse zone (`in-addr.arpa` / `ip6.arpa`) for one of our networks,
/// cut at the last whole octet or nibble of its prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReverseZone {
    v6: bool,
    /// Octets or nibbles in address order, as canonical labels.
    digits: Vec<String>,
}

impl ReverseZone {
    fn for_network(n: &IpNet) -> Option<ReverseZone> {
        let (v6, digits): (bool, Vec<String>) = match n.network() {
            IpAddr::V4(a) => {
                let depth = n.prefix_len() as usize / 8;
                (
                    false,
                    a.octets()[..depth].iter().map(|o| o.to_string()).collect(),
                )
            }
            IpAddr::V6(a) => {
                let depth = n.prefix_len() as usize / 4;
                let nibbles = a
                    .octets()
                    .iter()
                    .flat_map(|b| [b >> 4, b & 0xF])
                    .collect::<Vec<_>>();
                (
                    true,
                    nibbles[..depth].iter().map(|d| format!("{d:x}")).collect(),
                )
            }
        };
        (!digits.is_empty()).then_some(ReverseZone { v6, digits })
    }

    fn labels(&self) -> Vec<String> {
        let tail: [&str; 2] = if self.v6 {
            ["ip6", "arpa"]
        } else {
            ["in-addr", "arpa"]
        };
        self.digits
            .iter()
            .rev()
            .cloned()
            .chain(tail.iter().map(|s| s.to_string()))
            .collect()
    }
}

/// A host in the [`Index`], under its name.
#[derive(Debug, Clone)]
struct Named {
    /// Its place in the order of preference: lower wins.
    rank: usize,
    addrs: Vec<IpAddr>,
}

/// Everything the resolver knows about the hosts. Names are stored without the
/// zone suffix, so a suffix change needs no rebuild.
#[derive(Debug, Clone, Default)]
pub struct Index {
    names: HashMap<String, Named>,
    /// Names with hosts below them but none of their own (`roam` for
    /// `laptop.roam`): they exist with no records (RFC 8020).
    empty_non_terminals: HashSet<String>,
    ptr: HashMap<IpAddr, String>,
    self_name: Option<String>,
    reverse: Vec<ReverseZone>,
    serial: u32,
    /// The address book is not synced yet: a name or address the index
    /// does not know gets `SERVFAIL` (not a cacheable `NXDOMAIN`).
    unsynced: bool,
}

impl Index {
    /// Builds the index. `peers` are in order of preference (most recently
    /// seen first), and `me` wins over every peer. Hosts whose name is not a
    /// valid DNS name are skipped. Each of our `networks` gets a reverse zone.
    pub fn build(
        me: Option<HostEntry>,
        networks: &[IpNet],
        peers: impl IntoIterator<Item = HostEntry>,
        serial: u32,
    ) -> Index {
        let mut ix = Index {
            serial,
            ..Index::default()
        };
        if let Some(me) = &me {
            ix.self_name = host_name(&me.name);
        }
        let mut ranked = Vec::new();
        for h in me.into_iter().chain(peers) {
            let Some(name) = host_name(&h.name) else {
                tracing::debug!(name = %h.name, "certificate name is not a valid DNS name");
                continue;
            };
            if ix.names.contains_key(&name) {
                continue;
            }
            let mut addrs = Vec::new();
            for a in h.addrs {
                if !addrs.contains(&a) {
                    addrs.push(a);
                }
            }
            let mut rest = name.as_str();
            while let Some((_, parent)) = rest.split_once('.') {
                ix.empty_non_terminals.insert(parent.to_string());
                rest = parent;
            }
            let rank = ranked.len();
            ix.names.insert(name.clone(), Named { rank, addrs });
            ranked.push(name);
        }
        for n in ix.names.keys() {
            ix.empty_non_terminals.remove(n);
        }
        // Only a host its own name resolves to gets that name for its
        // addresses, so the losers of a collision get none.
        let mut ptr = HashMap::new();
        for (rank, name) in ranked.into_iter().enumerate() {
            if let Some(h) = ix.owner(&name).filter(|h| h.rank == rank) {
                for &a in &h.addrs {
                    ptr.entry(a).or_insert_with(|| name.clone());
                }
            }
        }
        ix.ptr = ptr;
        for n in networks {
            if let Some(z) = ReverseZone::for_network(n)
                && !ix.reverse.contains(&z)
            {
                ix.reverse.push(z);
            }
        }
        ix
    }

    /// Resolves `host` (lowercase, without zone suffix) via the highest-ranked
    /// host whose name covers it (`covering`).
    ///
    /// Host names are not meant to nest (e.g., `docker.vm1` alongside `vm1`),
    /// because `vm1` already covers all subdomains beneath it and the CA does
    /// not track previously issued names. If multiple hosts cover a name, the
    /// collision is broken purely by preference rank rather than label depth.
    pub fn lookup(&self, host: &str) -> Option<&[IpAddr]> {
        self.owner(host).map(|h| h.addrs.as_slice())
    }

    fn owner(&self, host: &str) -> Option<&Named> {
        covering(host)
            .filter_map(|n| self.names.get(n))
            .min_by_key(|h| h.rank)
    }

    pub fn reverse_lookup(&self, addr: IpAddr) -> Option<&str> {
        self.ptr.get(&addr).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Marks the index as built from an address book not synced yet
    /// (misses answer `SERVFAIL`).
    pub fn set_unsynced(&mut self, unsynced: bool) {
        self.unsynced = unsynced;
    }

    pub fn is_unsynced(&self) -> bool {
        self.unsynced
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

enum Rdata {
    Addr(IpAddr),
    Name(Vec<String>),
    Soa {
        mname: Vec<String>,
        rname: Vec<String>,
        serial: u32,
        minimum: u32,
    },
}

struct Rr {
    owner: OutName,
    rtype: u16,
    data: Rdata,
}

struct Outcome {
    rcode: u8,
    authoritative: bool,
    answer: Vec<Rr>,
    authority: Vec<Rr>,
    additional: Vec<Rr>,
}

impl Outcome {
    fn rcode(rcode: u8, authoritative: bool) -> Outcome {
        Outcome {
            rcode,
            authoritative,
            answer: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
        }
    }
}

/// Where a zone apex sits inside the query name, so its owner can be a
/// pointer into the question.
struct Apex {
    owner: OutName,
    labels: Vec<String>,
}

struct Ctx<'a> {
    zone: &'a Zone,
    ix: &'a Index,
    qtype: u16,
}

impl Ctx<'_> {
    /// The name our NS records point to: our own name in the zone, or the
    /// zone apex when that is not a valid name.
    fn ns_name(&self) -> Vec<String> {
        match &self.ix.self_name {
            Some(me) if self.fits(me) => self.zone.fqdn(me),
            _ if !self.zone.suffix.is_empty() => self.zone.suffix.clone(),
            _ => vec!["localhost".to_string()],
        }
    }

    fn fits(&self, host: &str) -> bool {
        labels_wire_len(&self.zone.fqdn(host)) <= MAX_NAME_WIRE
    }

    fn soa(&self, apex: &Apex) -> Rr {
        let rname = std::iter::once("hostmaster".to_string())
            .chain(apex.labels.iter().cloned())
            .collect();
        Rr {
            owner: apex.owner.clone(),
            rtype: TYPE_SOA,
            data: Rdata::Soa {
                mname: self.ns_name(),
                rname,
                serial: self.ix.serial,
                minimum: self.zone.negative_ttl(),
            },
        }
    }

    /// NOERROR with no answer, or NXDOMAIN, with the SOA for negative
    /// caching when there is a zone (sent with the negative TTL, see
    /// [`Zone::negative_ttl`]).
    fn negative(&self, rcode: u8, apex: Option<&Apex>) -> Outcome {
        let mut o = Outcome::rcode(rcode, true);
        if let Some(a) = apex {
            o.authority.push(self.soa(a));
        }
        o
    }

    fn apex(&self, apex: &Apex) -> Outcome {
        let mut o = Outcome::rcode(RCODE_NOERROR, true);
        let ns = || Rr {
            owner: apex.owner.clone(),
            rtype: TYPE_NS,
            data: Rdata::Name(self.ns_name()),
        };
        match self.qtype {
            TYPE_SOA => o.answer.push(self.soa(apex)),
            TYPE_NS => {
                o.answer.push(ns());
                if let Some(me) = &self.ix.self_name
                    && self.fits(me)
                    && let Some(addrs) = self.ix.lookup(me)
                {
                    let owner = OutName::Labels(self.zone.fqdn(me));
                    for &a in addrs {
                        o.additional.push(Rr {
                            owner: owner.clone(),
                            rtype: addr_type(a),
                            data: Rdata::Addr(a),
                        });
                    }
                }
            }
            TYPE_ANY => {
                o.answer.push(self.soa(apex));
                o.answer.push(ns());
            }
            _ => return self.negative(RCODE_NOERROR, Some(apex)),
        }
        o
    }

    fn forward(&self, q: &Query, labels: &[Vec<u8>]) -> Outcome {
        let s = self.zone.suffix.len();
        let apex = if s == 0 {
            if labels.is_empty() {
                return Outcome::rcode(RCODE_REFUSED, false);
            }
            None
        } else {
            let n = labels.len();
            if n < s
                || !labels[n - s..]
                    .iter()
                    .zip(&self.zone.suffix)
                    .all(|(a, b)| a == b.as_bytes())
            {
                return Outcome::rcode(RCODE_REFUSED, false);
            }
            Some(Apex {
                owner: OutName::Pointer((HEADER_LEN + q.name.prefix_len(n - s)) as u16),
                labels: self.zone.suffix.clone(),
            })
        };
        let host = &labels[..labels.len() - s];
        if host.is_empty() {
            // Only reachable with a suffix.
            return match &apex {
                Some(a) => self.apex(a),
                None => Outcome::rcode(RCODE_REFUSED, false),
            };
        }
        let host = if host.iter().all(|l| valid_label(l)) {
            let parts: Vec<&str> = host
                .iter()
                .map(|l| std::str::from_utf8(l).unwrap_or(""))
                .collect();
            parts.join(".")
        } else {
            return self.negative(RCODE_NXDOMAIN, apex.as_ref());
        };
        let Some(addrs) = self.ix.lookup(&host) else {
            let rcode = if self.ix.empty_non_terminals.contains(&host) {
                RCODE_NOERROR
            } else if self.ix.unsynced {
                return Outcome::rcode(RCODE_SERVFAIL, false);
            } else {
                RCODE_NXDOMAIN
            };
            return self.negative(rcode, apex.as_ref());
        };
        let mut o = Outcome::rcode(RCODE_NOERROR, true);
        for &a in addrs {
            let t = addr_type(a);
            if self.qtype == t || self.qtype == TYPE_ANY {
                o.answer.push(Rr {
                    owner: OutName::Pointer(HEADER_LEN as u16),
                    rtype: t,
                    data: Rdata::Addr(a),
                });
            }
        }
        if o.answer.is_empty() {
            return self.negative(RCODE_NOERROR, apex.as_ref());
        }
        o
    }

    fn reverse(&self, q: &Query, labels: &[Vec<u8>], v6: bool) -> Outcome {
        let digits: Vec<&[u8]> = labels[..labels.len() - 2]
            .iter()
            .rev()
            .map(|l| &l[..])
            .collect();
        let full = if v6 { 32 } else { 4 };
        let zone = self
            .ix
            .reverse
            .iter()
            .filter(|z| z.v6 == v6 && z.digits.len() <= digits.len())
            .filter(|z| {
                z.digits
                    .iter()
                    .zip(&digits)
                    .all(|(a, b)| a.as_bytes() == *b)
            })
            .max_by_key(|z| z.digits.len());
        let apex = zone.map(|z| Apex {
            owner: OutName::Pointer(
                (HEADER_LEN + q.name.prefix_len(digits.len() - z.digits.len())) as u16,
            ),
            labels: z.labels(),
        });
        let valid: Option<Vec<u8>> = digits.iter().map(|d| parse_digit(d, v6)).collect();

        if let Some(ds) = valid.as_ref().filter(|ds| ds.len() == full) {
            let addr = digits_to_addr(ds, v6);
            if let Some(name) = self.ix.reverse_lookup(addr).filter(|n| self.fits(n)) {
                if self.qtype != TYPE_PTR && self.qtype != TYPE_ANY {
                    return self.negative(RCODE_NOERROR, apex.as_ref());
                }
                let mut o = Outcome::rcode(RCODE_NOERROR, true);
                o.answer.push(Rr {
                    owner: OutName::Pointer(HEADER_LEN as u16),
                    rtype: TYPE_PTR,
                    data: Rdata::Name(self.zone.fqdn(name)),
                });
                return o;
            }
        }
        let (Some(z), Some(apex)) = (zone, apex) else {
            return Outcome::rcode(RCODE_REFUSED, false);
        };
        if self.ix.unsynced && valid.as_ref().is_some_and(|ds| ds.len() == full) {
            return Outcome::rcode(RCODE_SERVFAIL, false);
        }
        if digits.len() == z.digits.len() {
            return self.apex(&apex);
        }
        // Below the apex but not a known address: an empty non-terminal if
        // some known address lies beneath, else nothing.
        let ent = valid.as_ref().is_some_and(|ds| {
            ds.len() < full
                && self
                    .ix
                    .ptr
                    .keys()
                    .any(|a| a.is_ipv6() == v6 && addr_digits(*a).starts_with(ds))
        });
        let rcode = if ent { RCODE_NOERROR } else { RCODE_NXDOMAIN };
        self.negative(rcode, Some(&apex))
    }
}

fn addr_type(a: IpAddr) -> u16 {
    if a.is_ipv4() { TYPE_A } else { TYPE_AAAA }
}

/// A decimal octet (no leading zeros) or a single hex nibble.
fn parse_digit(l: &[u8], v6: bool) -> Option<u8> {
    let s = std::str::from_utf8(l).ok()?;
    if v6 {
        if s.len() != 1 {
            return None;
        }
        return u8::from_str_radix(s, 16).ok();
    }
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

fn addr_digits(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().iter().flat_map(|b| [b >> 4, b & 0xF]).collect(),
    }
}

fn digits_to_addr(ds: &[u8], v6: bool) -> IpAddr {
    if v6 {
        let mut o = [0u8; 16];
        for (i, pair) in ds.chunks(2).enumerate() {
            o[i] = pair[0] << 4 | pair[1];
        }
        IpAddr::from(o)
    } else {
        IpAddr::from([ds[0], ds[1], ds[2], ds[3]])
    }
}

fn put_rr(out: &mut Vec<u8>, rr: &Rr, ttl: u32) {
    put_name(out, &rr.owner);
    put_u16(out, rr.rtype);
    put_u16(out, CLASS_IN);
    put_u32(out, ttl);
    let len_at = out.len();
    put_u16(out, 0);
    match &rr.data {
        Rdata::Addr(IpAddr::V4(a)) => out.extend_from_slice(&a.octets()),
        Rdata::Addr(IpAddr::V6(a)) => out.extend_from_slice(&a.octets()),
        Rdata::Name(n) => put_name(out, &OutName::Labels(n.clone())),
        Rdata::Soa {
            mname,
            rname,
            serial,
            minimum,
        } => {
            put_name(out, &OutName::Labels(mname.clone()));
            put_name(out, &OutName::Labels(rname.clone()));
            for v in [*serial, SOA_REFRESH, SOA_RETRY, SOA_EXPIRE, *minimum] {
                put_u32(out, v);
            }
        }
    }
    let len = (out.len() - len_at - 2) as u16;
    out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
}

fn response_flags(query_flags: u16, rcode: u8, authoritative: bool) -> u16 {
    let mut f = FLAG_QR | (query_flags & (0x7800 | FLAG_RD | FLAG_CD)) | (rcode as u16 & 0xF);
    if authoritative {
        f |= FLAG_AA;
    }
    f
}

/// Answers one DNS message. The response goes into `out` (cleared first);
/// false means send nothing (not a query, or too short to answer).
pub fn answer(
    zone: &Zone,
    ix: &Index,
    msg: &[u8],
    transport: Transport,
    out: &mut Vec<u8>,
) -> bool {
    out.clear();
    let q = match parse_query(msg) {
        Parsed::Drop => return false,
        Parsed::Error { id, flags, rcode } => {
            put_header(out, id, response_flags(flags, rcode, false), [0; 4]);
            return true;
        }
        Parsed::Query(q) => q,
    };
    let limit = match (transport, q.edns) {
        (Transport::Tcp, _) => u16::MAX as usize,
        (Transport::Udp, None) => 512,
        (Transport::Udp, Some(e)) => e.udp_size.clamp(512, MAX_UDP_PAYLOAD) as usize,
    };
    let outcome = if q.edns.is_some_and(|e| e.version != 0) {
        None
    } else {
        Some(resolve(zone, ix, &q))
    };
    let (rcode, ext_rcode, aa) = match &outcome {
        None => (0, (RCODE_BADVERS >> 4) as u8, false),
        Some(o) => (o.rcode, 0, o.authoritative),
    };

    put_header(out, q.id, response_flags(q.flags, rcode, aa), [1, 0, 0, 0]);
    out.extend_from_slice(q.name.wire());
    put_u16(out, q.qtype);
    put_u16(out, q.qclass);
    let question_end = out.len();
    let put_opt_rr = |out: &mut Vec<u8>| {
        if let Some(e) = q.edns {
            put_opt(out, MAX_UDP_PAYLOAD, ext_rcode, e.dnssec_ok);
        }
    };
    let opt_count = q.edns.is_some() as u16;

    if let Some(o) = &outcome {
        let sections = [&o.answer, &o.authority, &o.additional];
        for (i, rrs) in sections.iter().enumerate() {
            for rr in rrs.iter() {
                // An authority SOA is only ever the negative-caching SOA of
                // an NXDOMAIN or NODATA answer (RFC 2308 section 3).
                let ttl = if i == 1 && rr.rtype == TYPE_SOA {
                    zone.negative_ttl()
                } else {
                    zone.ttl
                };
                put_rr(out, rr, ttl);
            }
            set_count(out, i + 1, rrs.len() as u16);
        }
        set_count(out, 3, o.additional.len() as u16 + opt_count);
    } else {
        set_count(out, 3, opt_count);
    }
    put_opt_rr(out);

    if out.len() > limit {
        out.truncate(question_end);
        set_count(out, 1, 0);
        set_count(out, 2, 0);
        set_count(out, 3, opt_count);
        let f = u16::from_be_bytes([out[2], out[3]]) | FLAG_TC;
        out[2..4].copy_from_slice(&f.to_be_bytes());
        put_opt_rr(out);
    }
    true
}

fn resolve(zone: &Zone, ix: &Index, q: &Query) -> Outcome {
    if q.qclass != CLASS_IN {
        return Outcome::rcode(RCODE_REFUSED, false);
    }
    if matches!(
        q.qtype,
        TYPE_OPT | TYPE_AXFR | TYPE_IXFR | TYPE_MAILA | TYPE_MAILB
    ) {
        return Outcome::rcode(RCODE_REFUSED, false);
    }
    let labels: Vec<Vec<u8>> = q.name.labels().map(|l| l.to_ascii_lowercase()).collect();
    let ctx = Ctx {
        zone,
        ix,
        qtype: q.qtype,
    };
    let n = labels.len();
    if n >= 2 && labels[n - 1] == b"arpa" {
        match &labels[n - 2][..] {
            b"in-addr" => return ctx.reverse(q, &labels, false),
            b"ip6" => return ctx.reverse(q, &labels, true),
            _ => {}
        }
    }
    ctx.forward(q, &labels)
}
