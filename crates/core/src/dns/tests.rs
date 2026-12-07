use std::net::IpAddr;
use std::time::Duration;

use super::wire::*;
use super::*;
use crate::config::DnsConfig;
use crate::ratelimit::Rate;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn name_wire(name: &str) -> Vec<u8> {
    let mut w = Vec::new();
    for l in name
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        w.push(l.len() as u8);
        w.extend_from_slice(l.as_bytes());
    }
    w.push(0);
    w
}

struct Q {
    name: String,
    qtype: u16,
    qclass: u16,
    /// (udp size, version, DO)
    edns: Option<(u16, u8, bool)>,
    flags: u16,
}

fn q(name: &str, qtype: u16) -> Q {
    Q {
        name: name.to_string(),
        qtype,
        qclass: CLASS_IN,
        edns: None,
        flags: FLAG_RD,
    }
}

impl Q {
    fn edns(mut self, size: u16) -> Q {
        self.edns = Some((size, 0, false));
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let mut m = Vec::new();
        put_header(
            &mut m,
            0xBEEF,
            self.flags,
            [1, 0, 0, self.edns.is_some() as u16],
        );
        m.extend_from_slice(&name_wire(&self.name));
        put_u16(&mut m, self.qtype);
        put_u16(&mut m, self.qclass);
        if let Some((size, version, dok)) = self.edns {
            m.push(0);
            put_u16(&mut m, TYPE_OPT);
            put_u16(&mut m, size);
            m.push(0);
            m.push(version);
            put_u16(&mut m, if dok { 0x8000 } else { 0 });
            put_u16(&mut m, 0);
        }
        m
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Data {
    Addr(IpAddr),
    Name(String),
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        minimum: u32,
    },
    Opt {
        size: u16,
        ext_rcode: u8,
        dok: bool,
    },
    Other(Vec<u8>),
}

#[derive(Debug, Clone)]
struct Record {
    name: String,
    rtype: u16,
    ttl: u32,
    data: Data,
}

#[derive(Debug)]
struct Resp {
    id: u16,
    flags: u16,
    qname: String,
    answer: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
}

impl Resp {
    fn rcode(&self) -> u8 {
        (self.flags & 0xF) as u8
    }
    fn aa(&self) -> bool {
        self.flags & FLAG_AA != 0
    }
    fn tc(&self) -> bool {
        self.flags & FLAG_TC != 0
    }
    fn addrs(&self) -> Vec<IpAddr> {
        self.answer
            .iter()
            .filter_map(|r| match r.data {
                Data::Addr(a) => Some(a),
                _ => None,
            })
            .collect()
    }
    fn opt(&self) -> Option<&Data> {
        self.additional
            .iter()
            .find(|r| r.rtype == TYPE_OPT)
            .map(|r| &r.data)
    }
    fn neg_soa(&self) -> Option<(&str, &Record)> {
        let r = self.authority.iter().find(|r| r.rtype == TYPE_SOA)?;
        Some((r.name.as_str(), r))
    }
}

fn text(n: &super::wire::Name) -> String {
    let mut s = String::new();
    for l in n.labels() {
        s.push_str(&String::from_utf8_lossy(l));
        s.push('.');
    }
    if s.is_empty() {
        s.push('.');
    }
    s
}

fn u16_at(m: &[u8], p: usize) -> u16 {
    u16::from_be_bytes([m[p], m[p + 1]])
}

fn u32_at(m: &[u8], p: usize) -> u32 {
    u32::from_be_bytes([m[p], m[p + 1], m[p + 2], m[p + 3]])
}

/// Decodes a response strictly: panics on anything malformed, so a
/// passing decode means the encoder wrote a valid message.
fn decode(m: &[u8]) -> Resp {
    assert!(m.len() >= HEADER_LEN, "short response");
    let flags = u16_at(m, 2);
    assert!(flags & FLAG_QR != 0, "QR set");
    let counts: Vec<u16> = (0..4).map(|i| u16_at(m, 4 + 2 * i)).collect();
    let mut p = HEADER_LEN;
    let mut qname = String::new();
    for _ in 0..counts[0] {
        let (n, next) = read_name(m, p).expect("question name");
        qname = text(&n);
        p = next + 4;
    }
    let mut sections = [Vec::new(), Vec::new(), Vec::new()];
    for (i, sec) in sections.iter_mut().enumerate() {
        for _ in 0..counts[i + 1] {
            let (n, next) = read_name(m, p).expect("owner name");
            let rtype = u16_at(m, next);
            let class = u16_at(m, next + 2);
            let ttl = u32_at(m, next + 4);
            let len = u16_at(m, next + 8) as usize;
            let rd = next + 10;
            let end = rd + len;
            assert!(end <= m.len(), "rdata overruns");
            let data = match rtype {
                TYPE_A => {
                    assert_eq!(len, 4);
                    Data::Addr(IpAddr::from([m[rd], m[rd + 1], m[rd + 2], m[rd + 3]]))
                }
                TYPE_AAAA => {
                    assert_eq!(len, 16);
                    let o: [u8; 16] = m[rd..end].try_into().unwrap();
                    Data::Addr(IpAddr::from(o))
                }
                TYPE_PTR | TYPE_NS => {
                    let (t, after) = read_name(m, rd).expect("rdata name");
                    assert_eq!(after, end);
                    Data::Name(text(&t))
                }
                TYPE_SOA => {
                    let (mn, a) = read_name(m, rd).unwrap();
                    let (rn, a) = read_name(m, a).unwrap();
                    assert_eq!(a + 20, end);
                    Data::Soa {
                        mname: text(&mn),
                        rname: text(&rn),
                        serial: u32_at(m, a),
                        minimum: u32_at(m, a + 16),
                    }
                }
                TYPE_OPT => Data::Opt {
                    size: class,
                    ext_rcode: (ttl >> 24) as u8,
                    dok: ttl & 0x8000 != 0,
                },
                _ => Data::Other(m[rd..end].to_vec()),
            };
            if rtype != TYPE_OPT {
                assert_eq!(class, CLASS_IN);
            }
            sec.push(Record {
                name: text(&n),
                rtype,
                ttl,
                data,
            });
            p = end;
        }
    }
    assert_eq!(p, m.len(), "trailing bytes in response");
    let [answer, authority, additional] = sections;
    Resp {
        id: u16_at(m, 0),
        flags,
        qname,
        answer,
        authority,
        additional,
    }
}

fn zone(suffix: &str) -> Zone {
    Zone::from_config(&DnsConfig {
        suffix: suffix.to_string(),
        ttl: Duration::from_secs(30),
        ..DnsConfig::default()
    })
}

fn host(name: &str, addrs: &[&str]) -> HostEntry {
    HostEntry {
        name: name.to_string(),
        addrs: addrs.iter().map(|a| ip(a)).collect(),
        stale: false,
    }
}

fn index() -> Index {
    Index::build(
        Some(host("lighthouse", &["10.100.0.1", "fd00:100::1"])),
        &[
            "10.100.0.0/24".parse().unwrap(),
            "fd00:100::/64".parse().unwrap(),
        ],
        [
            host("Laptop.Roam", &["10.100.0.2", "fd00:100::2"]),
            host("phone.roam.", &["10.100.0.3"]),
            host("v6only.lab", &["fd00:100::4"]),
            host("not a dns name", &["10.100.0.9"]),
            host("héllo", &["10.100.0.10"]),
        ],
        7,
    )
}

fn ask(z: &Zone, ix: &Index, query: &Q) -> Resp {
    ask_raw(z, ix, &query.bytes(), Transport::Udp).expect("an answer")
}

fn ask_raw(z: &Zone, ix: &Index, msg: &[u8], t: Transport) -> Option<Resp> {
    let mut out = Vec::new();
    answer(z, ix, msg, t, &mut out).then(|| decode(&out))
}

const Z: &str = "mynet.internal";

#[test]
fn read_name_compression_and_limits() {
    // "a.b." at 0, then "c" + pointer to 0 at 5.
    let m = [1, b'a', 1, b'b', 0, 1, b'c', 0xC0, 0];
    let (n, next) = read_name(&m, 5).unwrap();
    assert_eq!(text(&n), "c.a.b.");
    assert_eq!(next, 9);
    let (n, next) = read_name(&m, 0).unwrap();
    assert_eq!((text(&n).as_str(), next), ("a.b.", 5));

    // Pointer to itself, forwards, and a loop between two pointers.
    assert!(read_name(&[0xC0, 0], 0).is_none());
    assert!(read_name(&[0xC0, 2, 0], 0).is_none());
    let lp = [1, b'a', 0xC0, 4, 1, b'b', 0xC0, 0];
    assert!(read_name(&lp, 4).is_none(), "0 -> 4 goes forwards again");
    // A label pointing backwards into itself: 1 'x' then pointer to 0.
    assert!(read_name(&[1, b'x', 0xC0, 0], 0).is_none());
    assert!(read_name(&[0x40, 0], 0).is_none());
    assert!(read_name(&[0x80, 0], 0).is_none());
    assert!(read_name(&[3, b'a', b'b'], 0).is_none());
    assert!(read_name(&[1, b'a'], 0).is_none());
    assert!(read_name(&[0xC0], 0).is_none());
    assert!(read_name(&[], 0).is_none());

    // 255 bytes on the wire is the maximum.
    let mut ok = Vec::new();
    for _ in 0..3 {
        ok.push(63);
        ok.extend_from_slice(&[b'a'; 63]);
    }
    ok.push(61);
    ok.extend_from_slice(&[b'a'; 61]);
    ok.push(0);
    assert_eq!(ok.len(), 255);
    assert!(read_name(&ok, 0).is_some());
    let mut long = ok.clone();
    long.insert(0, b'b');
    long.insert(0, 1);
    assert!(read_name(&long, 0).is_none());
    // Long through pointers too: two 127-byte halves joined by pointers.
    let mut m = Vec::new();
    for _ in 0..2 {
        m.push(63);
        m.extend_from_slice(&[b'x'; 63]);
    }
    m.push(0);
    let base = m.len();
    for _ in 0..2 {
        m.push(63);
        m.extend_from_slice(&[b'y'; 63]);
    }
    m.extend_from_slice(&[0xC0, 0]);
    assert!(read_name(&m, base).is_none(), "256 bytes via a pointer");
}

#[test]
fn parse_query_strictness() {
    let good = q("a.mynet.internal", TYPE_A).bytes();
    assert!(matches!(parse_query(&good), Parsed::Query(_)));
    assert_eq!(parse_query(&good[..11]), Parsed::Drop);
    let mut resp = good.clone();
    resp[2] |= 0x80;
    assert_eq!(parse_query(&resp), Parsed::Drop);
    let mut op = good.clone();
    op[2] |= 2 << 3;
    assert!(matches!(
        parse_query(&op),
        Parsed::Error {
            rcode: RCODE_NOTIMP,
            ..
        }
    ));
    // qdcount 0 and 2, trailing bytes, truncated question: FORMERR.
    for bad in [
        {
            let mut m = good.clone();
            m[5] = 0;
            m
        },
        {
            let mut m = good.clone();
            m[5] = 2;
            m
        },
        {
            let mut m = good.clone();
            m.push(0);
            m
        },
        good[..good.len() - 1].to_vec(),
    ] {
        assert!(
            matches!(
                parse_query(&bad),
                Parsed::Error {
                    rcode: RCODE_FORMERR,
                    ..
                }
            ),
            "{bad:?}"
        );
    }
    let e = q("a.mynet.internal", TYPE_A).edns(4096).bytes();
    let Parsed::Query(p) = parse_query(&e) else {
        panic!()
    };
    assert_eq!(
        p.edns,
        Some(Edns {
            udp_size: 4096,
            version: 0,
            dnssec_ok: false
        })
    );
    let mut two = e.clone();
    two[11] = 2;
    two.extend_from_slice(&e[e.len() - 11..]);
    assert!(matches!(
        parse_query(&two),
        Parsed::Error {
            rcode: RCODE_FORMERR,
            ..
        }
    ));
    let mut owner = good.clone();
    owner[11] = 1;
    owner.extend_from_slice(&[1, b'x', 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        parse_query(&owner),
        Parsed::Error {
            rcode: RCODE_FORMERR,
            ..
        }
    ));
    let mut opts = good.clone();
    opts[11] = 1;
    // rdlen 5, but an option header claims 8 bytes of data.
    opts.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 5, 0, 10, 0, 8, 1]);
    assert!(matches!(
        parse_query(&opts),
        Parsed::Error {
            rcode: RCODE_FORMERR,
            ..
        }
    ));
    let mut cookie = good.clone();
    cookie[11] = 1;
    cookie.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8]);
    cookie.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(matches!(parse_query(&cookie), Parsed::Query(_)));
    let mut an = good.clone();
    an[7] = 1;
    an.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]);
    assert!(matches!(parse_query(&an), Parsed::Query(_)));
}

#[test]
fn errors_echo_id_and_carry_no_question() {
    let (z, ix) = (zone(Z), index());
    let mut m = q("a.mynet.internal", TYPE_A).bytes();
    m.push(0);
    let r = ask_raw(&z, &ix, &m, Transport::Udp).unwrap();
    assert_eq!((r.id, r.rcode()), (0xBEEF, RCODE_FORMERR));
    assert!(r.flags & FLAG_RD != 0, "RD copied");
    assert!(r.qname.is_empty());
    assert!(ask_raw(&z, &ix, &[0; 5], Transport::Udp).is_none());
}

/// xorshift64*, deterministic.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn fuzz_never_panics_and_answers_are_well_formed() {
    let (z, ix) = (zone(Z), index());
    let z0 = zone("");
    let seeds: Vec<Vec<u8>> = [
        q("laptop.roam.mynet.internal", TYPE_A).edns(1232),
        q("mynet.internal", TYPE_NS),
        q("2.0.100.10.in-addr.arpa", TYPE_PTR),
        q(
            "4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.d.f.ip6.arpa",
            TYPE_PTR,
        ),
        q("nope.mynet.internal", TYPE_ANY),
    ]
    .iter()
    .map(Q::bytes)
    .collect();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::new();
    for i in 0..200_000 {
        let msg: Vec<u8> = if i % 4 == 0 {
            let n = rng.below(80);
            (0..n).map(|_| rng.next() as u8).collect()
        } else {
            let mut m = seeds[rng.below(seeds.len())].clone();
            for _ in 0..1 + rng.below(4) {
                match rng.below(4) {
                    0 => {
                        let p = rng.below(m.len());
                        m[p] ^= 1 << rng.below(8);
                    }
                    1 => {
                        let p = rng.below(m.len());
                        m[p] = rng.next() as u8;
                    }
                    2 => m.truncate(rng.below(m.len() + 1)),
                    _ => {
                        let p = rng.below(m.len() + 1);
                        m.insert(p, [0xC0, 0x3F, 0, 63][rng.below(4)]);
                    }
                }
                if m.is_empty() {
                    break;
                }
            }
            m
        };
        for (zz, t) in [(&z, Transport::Udp), (&z0, Transport::Tcp)] {
            if answer(zz, &ix, &msg, t, &mut out) {
                let r = decode(&out);
                assert_eq!(r.id, u16::from_be_bytes([msg[0], msg[1]]));
                if t == Transport::Udp {
                    assert!(out.len() <= MAX_UDP_PAYLOAD as usize);
                }
            }
        }
    }
}

#[test]
fn forward_a_aaaa_any_case_insensitive() {
    let (z, ix) = (zone(Z), index());
    let r = ask(&z, &ix, &q("laptop.roam.mynet.internal", TYPE_A));
    assert_eq!((r.rcode(), r.aa()), (RCODE_NOERROR, true));
    assert_eq!(r.addrs(), vec![ip("10.100.0.2")]);
    assert_eq!(r.answer[0].ttl, 30);
    assert_eq!(r.answer[0].name, "laptop.roam.mynet.internal.");
    assert!(
        r.flags & FLAG_RD != 0 && r.flags & 0x0080 == 0,
        "RD copied, no RA"
    );

    let r = ask(&z, &ix, &q("laptop.roam.mynet.internal", TYPE_AAAA));
    assert_eq!(r.addrs(), vec![ip("fd00:100::2")]);
    let r = ask(&z, &ix, &q("laptop.roam.mynet.internal", TYPE_ANY));
    assert_eq!(r.addrs(), vec![ip("10.100.0.2"), ip("fd00:100::2")]);

    // Mixed case in the query: matched, echoed as sent (0x20 randomization).
    let r = ask(&z, &ix, &q("LaPtOp.ROAM.MyNet.Internal", TYPE_A));
    assert_eq!(r.addrs(), vec![ip("10.100.0.2")]);
    assert_eq!(r.qname, "LaPtOp.ROAM.MyNet.Internal.");
    assert_eq!(r.answer[0].name, "LaPtOp.ROAM.MyNet.Internal.");

    let r = ask(&z, &ix, &q("phone.roam.mynet.internal.", TYPE_A));
    assert_eq!(r.addrs(), vec![ip("10.100.0.3")]);
    let r = ask(&z, &ix, &q("lighthouse.mynet.internal", TYPE_AAAA));
    assert_eq!(r.addrs(), vec![ip("fd00:100::1")]);
}

#[test]
fn negative_answers_carry_the_soa() {
    let (z, ix) = (zone(Z), index());
    let check_soa = |r: &Resp, owner: &str| {
        let (o, soa) = r.neg_soa().expect("SOA in authority");
        assert_eq!(o.to_ascii_lowercase(), owner);
        assert_eq!(soa.ttl, 30);
        let Data::Soa {
            mname,
            rname,
            serial,
            minimum,
        } = &soa.data
        else {
            panic!()
        };
        assert_eq!(mname, "lighthouse.mynet.internal.");
        assert_eq!(rname, "hostmaster.mynet.internal.");
        assert_eq!((*serial, *minimum), (7, 30));
        assert!(r.answer.is_empty() && r.aa());
    };
    let r = ask(&z, &ix, &q("tablet.roam.mynet.internal", TYPE_A));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
    check_soa(&r, "mynet.internal.");
    let r = ask(&z, &ix, &q("Nope.MYNET.internal", TYPE_A));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
    check_soa(&r, "mynet.internal.");
    // Known name, no record of that type: NODATA.
    for t in [TYPE_AAAA, 16 /* TXT */, TYPE_SOA] {
        let r = ask(&z, &ix, &q("phone.roam.mynet.internal", t));
        assert_eq!(r.rcode(), RCODE_NOERROR, "type {t}");
        check_soa(&r, "mynet.internal.");
    }
    let r = ask(&z, &ix, &q("v6only.lab.mynet.internal", TYPE_A));
    assert_eq!(r.rcode(), RCODE_NOERROR);
    // Empty non-terminal: NODATA, not NXDOMAIN.
    let r = ask(&z, &ix, &q("roam.mynet.internal", TYPE_A));
    assert_eq!(r.rcode(), RCODE_NOERROR);
    check_soa(&r, "mynet.internal.");
    // Names that could never be a host: NXDOMAIN.
    let r = ask(&z, &ix, &q("not a dns name.mynet.internal", TYPE_A));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
}

#[test]
fn invalid_certificate_names_are_not_resolvable() {
    let ix = index();
    assert_eq!(ix.len(), 4);
    assert_eq!(ix.reverse_lookup(ip("10.100.0.9")), None);
    assert_eq!(ix.reverse_lookup(ip("10.100.0.10")), None);
}

#[test]
fn zone_apex() {
    let (z, ix) = (zone(Z), index());
    let r = ask(&z, &ix, &q("mynet.internal", TYPE_SOA));
    assert_eq!(
        (r.rcode(), r.aa(), r.answer.len()),
        (RCODE_NOERROR, true, 1)
    );
    assert!(matches!(r.answer[0].data, Data::Soa { serial: 7, .. }));
    let r = ask(&z, &ix, &q("mynet.internal", TYPE_NS));
    assert_eq!(
        r.answer[0].data,
        Data::Name("lighthouse.mynet.internal.".into())
    );
    let glue: Vec<_> = r
        .additional
        .iter()
        .map(|g| (g.name.as_str(), g.data.clone()))
        .collect();
    assert_eq!(
        glue,
        vec![
            ("lighthouse.mynet.internal.", Data::Addr(ip("10.100.0.1"))),
            ("lighthouse.mynet.internal.", Data::Addr(ip("fd00:100::1"))),
        ]
    );
    let r = ask(&z, &ix, &q("mynet.internal", TYPE_ANY));
    assert_eq!(r.answer.len(), 2);
    let r = ask(&z, &ix, &q("mynet.internal", TYPE_A));
    assert_eq!((r.rcode(), r.answer.len()), (RCODE_NOERROR, 0));
    assert!(r.neg_soa().is_some());
}

#[test]
fn outside_the_zone_is_refused() {
    let (z, ix) = (zone(Z), index());
    for name in [
        "example.com",
        "laptop.roam",
        "internal",
        "xmynet.internal",
        "laptop.roam.mynet.internal.evil",
        ".",
    ] {
        let r = ask(&z, &ix, &q(name, TYPE_A));
        assert_eq!((r.rcode(), r.aa()), (RCODE_REFUSED, false), "{name}");
        assert!(r.answer.is_empty() && r.authority.is_empty());
    }
    let mut ch = q("laptop.roam.mynet.internal", TYPE_A);
    ch.qclass = 3;
    assert_eq!(ask(&z, &ix, &ch).rcode(), RCODE_REFUSED);
    let r = ask(&z, &ix, &q("mynet.internal", TYPE_AXFR));
    assert_eq!(r.rcode(), RCODE_REFUSED);
}

#[test]
fn no_suffix_answers_bare_names() {
    let (z, ix) = (zone(""), index());
    let r = ask(&z, &ix, &q("laptop.roam", TYPE_A));
    assert_eq!(r.addrs(), vec![ip("10.100.0.2")]);
    let r = ask(&z, &ix, &q("LIGHTHOUSE", TYPE_A));
    assert_eq!(r.addrs(), vec![ip("10.100.0.1")]);
    let r = ask(&z, &ix, &q("example.com", TYPE_A));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
    assert!(r.authority.is_empty(), "no zone, no SOA");
    let r = ask(&z, &ix, &q(".", TYPE_NS));
    assert_eq!(r.rcode(), RCODE_REFUSED);
    let r = ask(&z, &ix, &q("2.0.100.10.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.answer[0].data, Data::Name("laptop.roam.".into()));
}

#[test]
fn reverse_lookups() {
    let (z, ix) = (zone(Z), index());
    let r = ask(&z, &ix, &q("2.0.100.10.in-addr.arpa", TYPE_PTR));
    assert_eq!((r.rcode(), r.aa()), (RCODE_NOERROR, true));
    assert_eq!(
        r.answer[0].data,
        Data::Name("laptop.roam.mynet.internal.".into())
    );
    assert_eq!(r.answer[0].name, "2.0.100.10.in-addr.arpa.");
    let v6 = "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.D.F.ip6.ARPA";
    let r = ask(&z, &ix, &q(v6, TYPE_PTR));
    assert_eq!(
        r.answer[0].data,
        Data::Name("laptop.roam.mynet.internal.".into())
    );
    // Known address, other type: NODATA.
    let r = ask(&z, &ix, &q("2.0.100.10.in-addr.arpa", TYPE_A));
    assert_eq!((r.rcode(), r.answer.len()), (RCODE_NOERROR, 0));
    // Unknown address in our network: NXDOMAIN with the reverse zone's SOA.
    let r = ask(&z, &ix, &q("77.0.100.10.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
    let (owner, soa) = r.neg_soa().unwrap();
    assert_eq!(owner, "0.100.10.in-addr.arpa.");
    assert!(
        matches!(&soa.data, Data::Soa { rname, .. } if rname == "hostmaster.0.100.10.in-addr.arpa.")
    );
    // Malformed digits inside the zone: NXDOMAIN; leading zeros never match.
    let r = ask(&z, &ix, &q("x.0.100.10.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
    let r = ask(&z, &ix, &q("2.00.100.10.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_REFUSED);
    // The reverse zone apex and names above it.
    let r = ask(&z, &ix, &q("0.100.10.in-addr.arpa", TYPE_SOA));
    assert_eq!((r.rcode(), r.answer.len()), (RCODE_NOERROR, 1));
    let r = ask(&z, &ix, &q("0.100.10.in-addr.arpa", TYPE_NS));
    assert_eq!(
        r.answer[0].data,
        Data::Name("lighthouse.mynet.internal.".into())
    );
    let r = ask(&z, &ix, &q("100.10.in-addr.arpa", TYPE_NS));
    assert_eq!(r.rcode(), RCODE_REFUSED);
    // Outside our networks: REFUSED.
    let r = ask(&z, &ix, &q("1.1.168.192.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_REFUSED);
    // ip6.arpa: partial names below the apex with hosts under them are
    // empty non-terminals, others NXDOMAIN.
    let v6_zone = "0.0.0.0.0.0.0.0.0.0.1.0.0.0.d.f.ip6.arpa";
    let r = ask(&z, &ix, &q(v6_zone, TYPE_SOA));
    assert_eq!(r.answer.len(), 1);
    let r = ask(&z, &ix, &q(&format!("0.0.0.0.{v6_zone}"), TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_NOERROR);
    let r = ask(&z, &ix, &q(&format!("f.0.0.0.{v6_zone}"), TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
}

#[test]
fn reverse_for_hosts_outside_our_networks() {
    let ix = Index::build(
        Some(host("me", &["10.1.0.1"])),
        &["10.1.0.0/16".parse().unwrap()],
        [host("far", &["192.168.7.7"])],
        1,
    );
    let z = zone(Z);
    let r = ask(&z, &ix, &q("7.7.168.192.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.answer[0].data, Data::Name("far.mynet.internal.".into()));
    // A /16 gets a two-label reverse zone.
    let r = ask(&z, &ix, &q("1.10.in-addr.arpa", TYPE_SOA));
    assert_eq!(r.answer.len(), 1);
    let r = ask(&z, &ix, &q("9.9.1.10.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
}

#[test]
fn duplicate_names_prefer_the_first_entry_and_self() {
    let ix = Index::build(
        Some(host("me", &["10.0.0.1"])),
        &[],
        [
            host("dup", &["10.0.0.3"]),
            host("dup", &["10.0.0.2"]),
            host("ME", &["10.0.0.9"]),
        ],
        1,
    );
    assert_eq!(ix.lookup("dup"), Some(&[ip("10.0.0.3")][..]));
    assert_eq!(ix.lookup("me"), Some(&[ip("10.0.0.1")][..]));
    // The losers' addresses are not given a name either.
    assert_eq!(ix.reverse_lookup(ip("10.0.0.2")), None);
    assert_eq!(ix.reverse_lookup(ip("10.0.0.9")), None);
}

#[test]
fn names_below_a_host_are_its() {
    let ix = Index::build(
        Some(host("lighthouse", &["10.100.0.1"])),
        &["10.100.0.0/24".parse().unwrap()],
        [
            host("vm1", &["10.100.0.4", "fd00:100::4"]),
            host("laptop.roam", &["10.100.0.2"]),
        ],
        1,
    );
    let z = zone(Z);
    // One, two and three labels below.
    for name in ["Docker.vm1", "immich.docker.vm1", "a.immich.docker.vm1"] {
        let r = ask(&z, &ix, &q(&format!("{name}.mynet.internal"), TYPE_A));
        assert_eq!((r.rcode(), r.aa()), (RCODE_NOERROR, true), "{name}");
        assert_eq!(r.addrs(), vec![ip("10.100.0.4")], "{name}");
        assert_eq!(r.answer[0].name, format!("{name}.mynet.internal."));
    }
    let r = ask(&z, &ix, &q("immich.docker.vm1.mynet.internal", TYPE_AAAA));
    assert_eq!(r.addrs(), vec![ip("fd00:100::4")]);
    let r = ask(&z, &ix, &q("x.y.laptop.roam.mynet.internal", TYPE_A));
    assert_eq!(r.addrs(), vec![ip("10.100.0.2")]);
    let r = ask(&z, &ix, &q("ns.lighthouse.mynet.internal", TYPE_A));
    assert_eq!(r.addrs(), vec![ip("10.100.0.1")]);
    // A covered name with no record of the type: NODATA.
    let r = ask(&z, &ix, &q("x.laptop.roam.mynet.internal", TYPE_AAAA));
    assert_eq!((r.rcode(), r.answer.len()), (RCODE_NOERROR, 0));
    assert!(r.neg_soa().is_some());
    // Only hosts cover, not empty non-terminals (which stay NODATA) nor
    // the zone apex.
    for name in ["x.roam", "a.b.roam", "nope", "a.nope"] {
        let r = ask(&z, &ix, &q(&format!("{name}.mynet.internal"), TYPE_A));
        assert_eq!(r.rcode(), RCODE_NXDOMAIN, "{name}");
        assert!(r.neg_soa().is_some());
    }
    let r = ask(&z, &ix, &q("roam.mynet.internal", TYPE_A));
    assert_eq!((r.rcode(), r.answer.len()), (RCODE_NOERROR, 0));
    // Outside the zone stays refused.
    let r = ask(&z, &ix, &q("immich.docker.vm1", TYPE_A));
    assert_eq!(r.rcode(), RCODE_REFUSED);
    // PTR stays the certificate's name; covered names add no host.
    let r = ask(&z, &ix, &q("4.0.100.10.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.answer[0].data, Data::Name("vm1.mynet.internal.".into()));
    assert_eq!(ix.len(), 3);

    // Without a suffix, bare names are covered the same way.
    let z = zone("");
    for name in ["docker.vm1", "immich.docker.vm1", "a.immich.docker.vm1"] {
        let r = ask(&z, &ix, &q(name, TYPE_A));
        assert_eq!(r.addrs(), vec![ip("10.100.0.4")], "{name}");
    }
    let r = ask(&z, &ix, &q("roam", TYPE_A));
    assert_eq!((r.rcode(), r.answer.len()), (RCODE_NOERROR, 0));
    let r = ask(&z, &ix, &q("example.com", TYPE_A));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
}

#[test]
fn nested_names_collide_like_shared_names() {
    // The nested host is preferred (seen more recently): it wins its name
    // and the names below it, and the other host the rest.
    let ix = Index::build(
        Some(host("me", &["10.0.0.1"])),
        &[],
        [
            host("docker.vm1", &["10.0.0.5"]),
            host("vm1", &["10.0.0.4"]),
        ],
        1,
    );
    assert_eq!(ix.lookup("docker.vm1"), Some(&[ip("10.0.0.5")][..]));
    assert_eq!(
        ix.lookup("a.immich.docker.vm1"),
        Some(&[ip("10.0.0.5")][..])
    );
    assert_eq!(ix.lookup("web.vm1"), Some(&[ip("10.0.0.4")][..]));
    assert_eq!(ix.reverse_lookup(ip("10.0.0.5")), Some("docker.vm1"));
    assert_eq!(ix.reverse_lookup(ip("10.0.0.4")), Some("vm1"));
    // The outer host is preferred: no precedence of the nearer name, and
    // the loser's addresses are not given a name.
    let ix = Index::build(
        Some(host("me", &["10.0.0.1"])),
        &["10.0.0.0/24".parse().unwrap()],
        [
            host("vm1", &["10.0.0.4"]),
            host("immich.docker.vm1", &["10.0.0.5"]),
        ],
        1,
    );
    assert_eq!(ix.lookup("immich.docker.vm1"), Some(&[ip("10.0.0.4")][..]));
    assert_eq!(
        ix.lookup("a.immich.docker.vm1"),
        Some(&[ip("10.0.0.4")][..])
    );
    assert_eq!(ix.reverse_lookup(ip("10.0.0.5")), None);
    assert_eq!(ix.reverse_lookup(ip("10.0.0.4")), Some("vm1"));
    let z = zone(Z);
    let r = ask(&z, &ix, &q("5.0.0.10.in-addr.arpa", TYPE_PTR));
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);
    // This node wins its own name and the names it covers, at any depth.
    let ix = Index::build(
        Some(host("a.docker.vm1", &["10.0.0.1"])),
        &[],
        [host("vm1", &["10.0.0.4"])],
        1,
    );
    assert_eq!(ix.lookup("a.docker.vm1"), Some(&[ip("10.0.0.1")][..]));
    assert_eq!(ix.lookup("docker.vm1"), Some(&[ip("10.0.0.4")][..]));
    let ix = Index::build(
        Some(host("me", &["10.0.0.1"])),
        &[],
        [host("a.b.me", &["10.0.0.6"])],
        1,
    );
    assert_eq!(ix.lookup("a.b.me"), Some(&[ip("10.0.0.1")][..]));
    assert_eq!(ix.reverse_lookup(ip("10.0.0.6")), None);
}

#[test]
fn unknown_names_are_looked_up_once() {
    let z = zone(Z);
    let unknown = |ix: &Index, name: &str| unknown_host(&z, ix, &q(name, TYPE_A).bytes());
    let none = Index::default();
    assert_eq!(
        unknown(&none, "a.immich.docker.mynet.internal").as_deref(),
        Some("a.immich.docker")
    );
    assert_eq!(
        unknown(&none, "docker.mynet.internal").as_deref(),
        Some("docker")
    );
    assert_eq!(unknown(&none, "mynet.internal"), None);
    assert_eq!(unknown(&none, "docker.example.com"), None);
    let ix = Index::build(None, &[], [host("docker", &["10.0.0.4"])], 1);
    assert_eq!(unknown(&ix, "a.immich.docker.mynet.internal"), None);
    assert_eq!(
        unknown(&ix, "docker.x.mynet.internal").as_deref(),
        Some("docker.x")
    );
    // Empty non-terminals are known.
    let ix = Index::build(None, &[], [host("laptop.roam", &["10.0.0.2"])], 1);
    assert_eq!(unknown(&ix, "roam.mynet.internal"), None);
    assert_eq!(
        unknown(&ix, "x.roam.mynet.internal").as_deref(),
        Some("x.roam")
    );
}

#[test]
fn edns_echo_badvers_and_truncation() {
    let (z, ix) = (zone(Z), index());
    let r = ask(&z, &ix, &q("laptop.roam.mynet.internal", TYPE_A).edns(4096));
    assert_eq!(
        r.opt(),
        Some(&Data::Opt {
            size: MAX_UDP_PAYLOAD,
            ext_rcode: 0,
            dok: false
        })
    );
    let r = ask(&z, &ix, &q("laptop.roam.mynet.internal", TYPE_A));
    assert!(r.opt().is_none());
    let mut d = q("laptop.roam.mynet.internal", TYPE_A);
    d.edns = Some((1232, 0, true));
    assert!(matches!(
        ask(&z, &ix, &d).opt(),
        Some(Data::Opt { dok: true, .. })
    ));
    // EDNS version 1: BADVERS, no answer.
    let mut v1 = q("laptop.roam.mynet.internal", TYPE_A);
    v1.edns = Some((1232, 1, false));
    let r = ask(&z, &ix, &v1);
    assert!(r.answer.is_empty());
    assert_eq!(r.rcode(), 0);
    assert!(matches!(r.opt(), Some(Data::Opt { ext_rcode: 1, .. })));

    // A host with many addresses: 60 A records (16 bytes each) overflow 512
    // bytes and fit 1232.
    let addrs: Vec<String> = (1..=60).map(|i| format!("10.9.0.{i}")).collect();
    let refs: Vec<&str> = addrs.iter().map(String::as_str).collect();
    let big = Index::build(None, &[], [host("big", &refs)], 1);
    let name = "big.mynet.internal";
    let r = ask(&z, &big, &q(name, TYPE_A));
    assert!(r.tc() && r.answer.is_empty(), "truncated without EDNS");
    assert_eq!(r.qname, "big.mynet.internal.");
    let r = ask(&z, &big, &q(name, TYPE_A).edns(400));
    assert!(r.tc(), "EDNS sizes below 512 count as 512");
    assert!(r.opt().is_some(), "OPT kept when truncating");
    let r = ask(&z, &big, &q(name, TYPE_A).edns(4096));
    assert!(!r.tc());
    assert_eq!(r.addrs().len(), 60);
    let r = ask_raw(&z, &big, &q(name, TYPE_A).bytes(), Transport::Tcp).unwrap();
    assert!(!r.tc());
    assert_eq!(r.addrs().len(), 60);
}

#[test]
fn zone_changes_need_no_rebuild() {
    let ix = index();
    let r = ask(&zone("other.lan"), &ix, &q("laptop.roam.other.lan", TYPE_A));
    assert_eq!(r.addrs(), vec![ip("10.100.0.2")]);
    let r = ask(
        &zone("other.lan"),
        &ix,
        &q("laptop.roam.mynet.internal", TYPE_A),
    );
    assert_eq!(r.rcode(), RCODE_REFUSED);
}

#[test]
fn config_section() {
    use crate::config::Config;
    let c = Config::from_toml_str("").unwrap();
    assert!(!c.dns.enabled);
    assert_eq!(c.dns.listen, None);
    assert_eq!(c.dns.ttl, Duration::from_secs(60));
    let c = Config::from_toml_str(
        "[dns]\nenabled = true\nlisten = \"10.0.0.1\"\nsuffix = \"MyNet.Internal.\"\nttl = \"5m\"\n",
    )
    .unwrap();
    assert_eq!(c.dns.listen, Some("10.0.0.1:53".parse().unwrap()));
    assert_eq!(
        Zone::from_config(&c.dns),
        Zone {
            suffix: vec!["mynet".into(), "internal".into()],
            ttl: 300
        }
    );
    // The config round-trips through --test output.
    let again = Config::from_toml_str(&c.to_toml_string()).unwrap();
    assert_eq!(again, c);
    let c = Config::from_toml_str("[dns]\nlisten = \"[::1]:5353\"\n").unwrap();
    assert_eq!(c.dns.listen, Some("[::1]:5353".parse().unwrap()));
    let err = |s: &str| Config::from_toml_str(s).unwrap_err().to_string();
    assert!(err("[dns]\nsuffix = \"bad name\"\n").starts_with("dns.suffix:"));
    assert!(err("[dns]\nsuffix = \"x.in-addr.arpa\"\n").starts_with("dns.suffix:"));
    assert!(err("[dns]\nlisten = \"nope\"\n").contains("dns.listen"));
    assert!(err("[dns]\nlisten = \"1.2.3.4:0\"\n").starts_with("dns.listen:"));
    assert!(err("[dns]\nttl = \"100y\"\n").starts_with("dns.ttl:"));
    assert!(err("[dns]\nbogus = 1\n").contains("unknown field"));
}

#[test]
fn queries_are_rate_limited_per_client() {
    use crate::node::sim::{Ca, Sim, node_cfg};
    use std::sync::Arc;

    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (m, _) = ca.host("lighthouse", &["10.0.0.100/24"], &[], &[]);
    let l = sim.add_node(
        "lh",
        &node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n"),
        m,
    );
    let dns = NodeDns::new(Arc::clone(sim.node(l)), &DnsConfig::default());
    let t = sim.now;
    let msg = q("lighthouse", TYPE_A).bytes();
    let ask = |client: &str, t| {
        let mut out = Vec::new();
        matches!(
            dns.handle_query(t, ip(client), &msg, Transport::Udp, &mut out),
            Handled::Answered
        )
    };
    let Rate { per_sec, burst } = super::QUERY_RATE;
    let answered = (0..100).filter(|_| ask("10.0.0.1", t)).count();
    assert_eq!(answered, burst as usize);
    assert!(ask("10.0.0.2", t), "another client");
    let later = t.advance(std::time::Duration::from_secs(1));
    let answered = (0..100).filter(|_| ask("10.0.0.1", later)).count();
    assert_eq!(answered, per_sec as usize);
    let stats = &sim.node(l).stats;
    assert_eq!(stats.get(&stats.dns_queries_limited), 200 - burst - per_sec);
}

#[test]
fn lighthouse_answers_for_registered_hosts() {
    use crate::node::sim::{Ca, Sim, node_cfg};
    use std::sync::Arc;

    let mut sim = Sim::new();
    // IPv4 hosts with derived IPv6 aliases (AAAA) from the CA.
    let ca = Ca::with_derived(sim.now, Some("fc00:a::/96"));
    let (ml, _) = ca.host("lighthouse", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("laptop.roam", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("Phone.Roam", &["10.0.0.2/24"], &[], &[]);
    let (mc, _) = ca.host("laptop.roam", &["10.0.0.3/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let yn = node_cfg(&[(lh, addr_l)], &[lh], "");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &yn, ma);
    let b = sim.add_node("b", &yn, mb);

    let cfg = DnsConfig {
        enabled: true,
        suffix: "mynet.internal".into(),
        ..DnsConfig::default()
    };
    let dns = NodeDns::new(Arc::clone(sim.node(l)), &cfg);
    // The simulator's clock: its certificates are valid by it.
    let query = |d: &NodeDns, now: crate::time::Now, name: &str, t: u16| {
        let mut out = Vec::new();
        let client = "10.1.0.7".parse().unwrap();
        let h = d.handle_query(now, client, &q(name, t).bytes(), Transport::Udp, &mut out);
        assert!(matches!(h, Handled::Answered));
        decode(&out)
    };
    // Before anyone registered, the lighthouse knows only itself.
    let r = query(&dns, sim.now, "lighthouse.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![lh]);
    let r = query(&dns, sim.now, "lighthouse.mynet.internal", TYPE_AAAA);
    assert_eq!(r.addrs(), vec![ip("fc00:a::a00:64")]);
    let r = query(&dns, sim.now, "laptop.roam.mynet.internal", TYPE_A);
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);

    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
    let r = query(&dns, sim.now, "laptop.roam.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![ip("10.0.0.1")]);
    let r = query(&dns, sim.now, "laptop.roam.mynet.internal", TYPE_AAAA);
    assert_eq!(r.addrs(), vec![ip("fc00:a::a00:1")]);
    // The alias's PTR is in the reverse zone of our own alias's network.
    let r = query(&dns, sim.now, &ip6_arpa("fc00:a::a00:1"), TYPE_PTR);
    assert_eq!(
        r.answer[0].data,
        Data::Name("laptop.roam.mynet.internal.".into())
    );
    let r = query(&dns, sim.now, "PHONE.roam.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![ip("10.0.0.2")]);
    let r = query(&dns, sim.now, "2.0.0.10.in-addr.arpa", TYPE_PTR);
    assert_eq!(
        r.answer[0].data,
        Data::Name("phone.roam.mynet.internal.".into())
    );

    // A normal node knows the hosts it has tunnels with and looks the
    // others up: the query waits while the lighthouse sends the
    // certificate, which the node verifies itself.
    let dns_b = NodeDns::new(Arc::clone(sim.node(b)), &cfg);
    let r = query(&dns_b, sim.now, "lighthouse.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![lh]);
    let held = |d: &NodeDns, now: crate::time::Now, name: &str| {
        let client = "10.1.0.7".parse().unwrap();
        let msg = q(name, TYPE_A).bytes();
        match d.handle_query(now, client, &msg, Transport::Udp, &mut Vec::new()) {
            Handled::Held(h) => h,
            _ => panic!("{name} not held"),
        }
    };
    // A name below the host's, at any depth, finds the host: the
    // lighthouse answers with the certificate covering it, which answers
    // the held query, and the next one right away.
    let h = held(&dns_b, sim.now, "a.b.laptop.roam.mynet.internal");
    let mut out = Vec::new();
    assert!(!dns_b.settle(sim.now, &h, &mut out));
    sim.tick();
    assert!(dns_b.settle(sim.now, &h, &mut out));
    assert_eq!(decode(&out).addrs(), vec![ip("10.0.0.1")]);
    let r = query(&dns_b, sim.now, "a.b.laptop.roam.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![ip("10.0.0.1")]);
    let r = query(&dns_b, sim.now, "laptop.roam.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![ip("10.0.0.1")]);
    // Looked-up certificates get their alias too.
    let r = query(&dns_b, sim.now, "laptop.roam.mynet.internal", TYPE_AAAA);
    assert_eq!(r.addrs(), vec![ip("fc00:a::a00:1")]);
    let r = query(&dns_b, sim.now, "1.0.0.10.in-addr.arpa", TYPE_PTR);
    assert_eq!(
        r.answer[0].data,
        Data::Name("laptop.roam.mynet.internal.".into())
    );
    // A name nobody has: looked up, and no such name at the deadline.
    let h = held(&dns_b, sim.now, "nobody.mynet.internal");
    sim.tick();
    assert!(!dns_b.settle(sim.now, &h, &mut out));
    let deadline = sim.now.advance(HOLD);
    assert!(!dns_b.settle(sim.now.advance(HOLD / 2), &h, &mut out));
    assert!(dns_b.settle(deadline, &h, &mut out));
    assert_eq!(decode(&out).rcode(), RCODE_NXDOMAIN);
    let r = query(&dns_b, deadline, "nobody.mynet.internal", TYPE_A);
    assert_eq!(r.rcode(), RCODE_NXDOMAIN);

    // A second host with the same name registers later and takes it over.
    let c = sim.add_node("c", &yn, mc);
    sim.tick();
    assert!(sim.tunnel(c, l));
    let r = query(&dns, sim.now, "laptop.roam.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![ip("10.0.0.3")]);
    // Both keep rekeying their tunnels to the lighthouse (their updates
    // are traffic); the name does not move with the new sessions.
    for _ in 0..300 {
        sim.advance(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        let r = query(&dns, sim.now, "laptop.roam.mynet.internal", TYPE_A);
        assert_eq!(r.addrs(), vec![ip("10.0.0.3")]);
    }
    assert!(
        sim.node(a)
            .stats
            .rekeys_started
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 2
    );
    assert!(
        sim.node(c)
            .stats
            .rekeys_started
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 2
    );
    let other = NodeDns::new(
        Arc::clone(sim.node(l)),
        &DnsConfig {
            suffix: "other.lan".into(),
            ..cfg.clone()
        },
    );
    let r = query(&other, sim.now, "phone.roam.other.lan", TYPE_A);
    assert_eq!(r.addrs(), vec![ip("10.0.0.2")]);

    // The tunnel to c goes away: the older laptop is back.
    let now = sim.now;
    let vc = sim.nodes[c].vpn;
    sim.with_node(l, |n, _, out| assert!(n.close_tunnel(now, vc, out)));
    let r = query(&dns, sim.now, "laptop.roam.mynet.internal", TYPE_A);
    assert_eq!(r.addrs(), vec![ip("10.0.0.1")]);
}

/// The `ip6.arpa` name of `addr`.
fn ip6_arpa(addr: &str) -> String {
    let a: std::net::Ipv6Addr = addr.parse().unwrap();
    let mut labels: Vec<String> = a
        .octets()
        .iter()
        .flat_map(|b| [b >> 4, b & 0xf])
        .map(|n| format!("{n:x}"))
        .collect();
    labels.reverse();
    format!("{}.ip6.arpa", labels.join("."))
}

#[test]
fn stale_names_are_looked_up_again() {
    use crate::node::lookup::{FRESH, NEGATIVE};
    use crate::node::sim::{Ca, FW_ALLOW_ALL, Sim, node_cfg};
    use std::sync::Arc;

    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (ml, _) = ca.host("lighthouse", &["10.0.0.100/24"], &[], &[]);
    let (ma, _) = ca.host("laptop", &["10.0.0.1/24"], &[], &[]);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let (mc, _) = ca.host("laptop", &["10.0.0.3/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let yn = node_cfg(&[(lh, addr_l)], &[lh], FW_ALLOW_ALL);
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let a = sim.add_node("a", &yn, ma);
    let b = sim.add_node("b", &yn, mb);
    sim.tick();
    assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
    let dns = NodeDns::new(Arc::clone(sim.node(b)), &DnsConfig::default());
    // The address answered, or the query held.
    let ask = |sim: &Sim| {
        let mut out = Vec::new();
        let client = "10.1.0.7".parse().unwrap();
        let msg = q("laptop", TYPE_A).bytes();
        match dns.handle_query(sim.now, client, &msg, Transport::Udp, &mut out) {
            Handled::Answered => Ok(decode(&out).addrs()),
            Handled::Held(h) => Err(h),
            Handled::Ignore => panic!("ignored"),
        }
    };
    let settle = |sim: &Sim, h: &Held| {
        let mut out = Vec::new();
        dns.settle(sim.now, h, &mut out)
            .then(|| decode(&out).addrs())
    };
    let stale = |sim: &Sim| {
        let kept = sim.node(b).found_names(sim.now).1;
        kept.iter()
            .find(|h| h.name == "laptop")
            .expect("kept")
            .stale
    };
    // Time passes as the driver refreshes the index, about once a second.
    let pass = |sim: &mut Sim, d: Duration, each: &mut dyn FnMut(&mut Sim)| {
        let mut left = d;
        while !left.is_zero() {
            let step = left.min(Duration::from_secs(1));
            sim.advance(step, step);
            dns.refresh(sim.now);
            each(sim);
            left -= step;
        }
    };

    // A tunnel's name stays fresh however long the tunnel lives.
    assert!((0..5).any(|_| sim.ping_pong(b, a, 1000, 2000)));
    pass(&mut sim, FRESH * 2, &mut |sim| {
        assert!(sim.ping_pong(b, a, 1000, 2000))
    });
    assert!(sim.tunnel(b, a));
    assert!(!stale(&sim));
    assert_eq!(ask(&sim).ok(), Some(vec![ip("10.0.0.1")]));

    // It ends: fresh for FRESH from then, answered from the kept name.
    let (now, va, vb) = (sim.now, sim.nodes[a].vpn, sim.nodes[b].vpn);
    sim.with_node(b, |n, _, out| assert!(n.close_tunnel(now, va, out)));
    sim.with_node(a, |n, _, out| assert!(n.close_tunnel(now, vb, out)));
    dns.refresh(sim.now);
    pass(&mut sim, FRESH - Duration::from_secs(1), &mut |_| {});
    assert!(!sim.tunnel(b, a) && !stale(&sim));
    assert_eq!(ask(&sim).ok(), Some(vec![ip("10.0.0.1")]));
    pass(&mut sim, Duration::from_secs(1), &mut |_| {});
    assert!(stale(&sim));

    // Stale: looked up once, and a repeat waits for the same lookup; with
    // no answer the stale name answers both at the deadline, and repeats
    // right away.
    let h = ask(&sim).expect_err("held");
    sim.drop_fn = Some(Box::new(move |d| d.src == addr_l));
    sim.tick();
    sim.drop_fn = None;
    sim.now = sim.now.advance(HOLD / 2);
    let again = ask(&sim).expect_err("held");
    assert_eq!(settle(&sim, &h), None);
    sim.now = sim.now.advance(HOLD / 2);
    assert_eq!(settle(&sim, &h), Some(vec![ip("10.0.0.1")]));
    assert_eq!(settle(&sim, &again), Some(vec![ip("10.0.0.1")]));
    assert_eq!(ask(&sim).ok(), Some(vec![ip("10.0.0.1")]));
    assert!(stale(&sim));

    // Once NEGATIVE is over, looked up again: the same certificate makes
    // it fresh again.
    pass(&mut sim, NEGATIVE, &mut |_| {});
    let h = ask(&sim).expect_err("held");
    sim.tick();
    assert_eq!(settle(&sim, &h), Some(vec![ip("10.0.0.1")]));
    assert!(!stale(&sim));
    assert_eq!(ask(&sim).ok(), Some(vec![ip("10.0.0.1")]));
    pass(&mut sim, FRESH - Duration::from_secs(1), &mut |_| {});
    assert!(!stale(&sim));

    // The laptop is replaced: the old one goes offline, and the
    // lighthouse answers with the new host's certificate, which wins.
    let addr_a = sim.nodes[a].addr;
    sim.drop_fn = Some(Box::new(move |d| d.src == addr_a || d.dst == addr_a));
    let now = sim.now;
    sim.with_node(l, |n, _, out| assert!(n.close_tunnel(now, va, out)));
    let c = sim.add_node("c", &yn, mc);
    sim.tick();
    assert!(sim.tunnel(c, l) && !sim.tunnel(l, a));
    assert_eq!(ask(&sim).ok(), Some(vec![ip("10.0.0.1")]));
    pass(&mut sim, Duration::from_secs(1), &mut |_| {});
    assert!(stale(&sim));
    let h = ask(&sim).expect_err("held");
    sim.tick();
    assert_eq!(settle(&sim, &h), Some(vec![ip("10.0.0.3")]));
    assert!(!stale(&sim));
    assert_eq!(ask(&sim).ok(), Some(vec![ip("10.0.0.3")]));
}

#[test]
fn held_queries_are_bounded() {
    use crate::node::sim::{Ca, Sim, node_cfg};
    use std::sync::Arc;

    let mut sim = Sim::new();
    let ca = Ca::new(sim.now);
    let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
    let lh = ip("10.0.0.100");
    let addr_l = sim.alloc_addr();
    let b = sim.add_node("b", &node_cfg(&[(lh, addr_l)], &[lh], ""), mb);
    let dns = NodeDns::new(Arc::clone(sim.node(b)), &DnsConfig::default());
    let now = sim.now;
    let msg = q("nobody", TYPE_A).bytes();
    let mut out = Vec::new();
    let mut ask = |client: u8| {
        let client = IpAddr::from([10, 1, 0, client]);
        dns.handle_query(now, client, &msg, Transport::Udp, &mut out)
    };
    let mut held = Vec::new();
    for _ in 0..MAX_HELD_PER_CLIENT {
        let Handled::Held(h) = ask(1) else {
            panic!("not held")
        };
        held.push(h);
    }
    assert!(matches!(ask(1), Handled::Answered), "per client");
    for client in 2.. {
        if held.len() == MAX_HELD {
            break;
        }
        let Handled::Held(h) = ask(client) else {
            panic!("not held")
        };
        held.push(h);
    }
    assert!(matches!(ask(200), Handled::Answered), "overall");
    let h = held.pop().unwrap();
    let mut out = Vec::new();
    assert!(dns.settle(now.advance(HOLD), &h, &mut out));
    assert_eq!(decode(&out).rcode(), RCODE_NXDOMAIN);
    drop(h);
    assert!(matches!(ask(200), Handled::Held(_)));
}

/// Without our own alias on the TUN (`tun.ipv6 = false` here, or a
/// `tun.mtu` below 1280), alias `AAAA` answers would send IPv6 out the
/// underlay: none are given, ours or a peer's.
#[test]
fn no_alias_aaaa_without_a_local_alias() {
    use crate::node::sim::{Ca, Sim, node_cfg};
    use std::sync::Arc;

    let mut sim = Sim::new();
    let ca = Ca::with_derived(sim.now, Some("fc00:a::/96"));
    let (ml, _) = ca.host("lighthouse", &["10.0.0.100/24"], &[], &[]);
    let (mon, _) = ca.host("on", &["10.0.0.1/24"], &[], &[]);
    let (moff, _) = ca.host("off", &["10.0.0.2/24"], &[], &[]);
    let addr_l = sim.alloc_addr();
    let lh = ip("10.0.0.100");
    let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
    let l = sim.add_node_at("lh", &yl, ml, addr_l);
    let on = sim.add_node("on", &node_cfg(&[(lh, addr_l)], &[lh], ""), mon);
    let off = sim.add_node(
        "off",
        &node_cfg(&[(lh, addr_l)], &[lh], "[tun]\nipv6 = false\n"),
        moff,
    );
    sim.tick();
    assert!(sim.tunnel(on, l) && sim.tunnel(off, l));
    assert!(sim.node(on).local_alias().is_some());
    assert_eq!(sim.node(off).local_alias(), None);

    let cfg = DnsConfig {
        enabled: true,
        suffix: "mynet.internal".into(),
        ..DnsConfig::default()
    };
    let query = |d: &NodeDns, name: &str, t: u16| {
        let mut out = Vec::new();
        let client = "10.0.0.9".parse().unwrap();
        let h = d.handle_query(
            sim.now,
            client,
            &q(name, t).bytes(),
            Transport::Udp,
            &mut out,
        );
        assert!(matches!(h, Handled::Answered), "{name}");
        decode(&out)
    };
    // Witness: with the alias on the TUN, both get AAAA answers.
    let dns_on = NodeDns::new(Arc::clone(sim.node(on)), &cfg);
    assert_eq!(
        query(&dns_on, "on.mynet.internal", TYPE_AAAA).addrs(),
        vec![ip("fc00:a::a00:1")]
    );
    assert_eq!(
        query(&dns_on, "lighthouse.mynet.internal", TYPE_AAAA).addrs(),
        vec![ip("fc00:a::a00:64")]
    );
    // Without it, A records only.
    let dns_off = NodeDns::new(Arc::clone(sim.node(off)), &cfg);
    for name in ["off.mynet.internal", "lighthouse.mynet.internal"] {
        let r = query(&dns_off, name, TYPE_AAAA);
        assert_eq!(r.rcode(), 0, "{name}");
        assert!(r.addrs().is_empty(), "{name}: {:?}", r.addrs());
    }
    assert_eq!(
        query(&dns_off, "lighthouse.mynet.internal", TYPE_A).addrs(),
        vec![lh]
    );
    assert_eq!(
        query(&dns_off, "off.mynet.internal", TYPE_A).addrs(),
        vec![ip("10.0.0.2")]
    );
}
