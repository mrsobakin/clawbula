//! Coalescer tests: TCP and UDP chaining, the conditions that seal or
//! reseed a chain, and sort order.

use std::cell::RefCell;

use clawbula_core::packet::gso::{GsoProto, Segmenter, Superpacket};
use clawbula_core::packet::set_transport_checksum;

use super::*;

#[derive(Debug, Clone, PartialEq)]
enum Out {
    Plain(Vec<u8>),
    Gso {
        vh: VnetHdr,
        head: Vec<u8>,
        pays: Vec<Vec<u8>>,
    },
}

impl Out {
    fn plain(&self) -> &[u8] {
        match self {
            Out::Plain(p) => p,
            o => panic!("want a plain write, got {o:?}"),
        }
    }

    fn gso(&self) -> (&VnetHdr, &[u8], &[Vec<u8>]) {
        match self {
            Out::Gso { vh, head, pays } => (vh, head, pays),
            o => panic!("want a gso write, got {o:?}"),
        }
    }
}

#[derive(Default)]
struct Sink(RefCell<Vec<Out>>);

impl GsoSink for Sink {
    fn writev(&self, iovs: &[libc::iovec]) -> io::Result<usize> {
        let parts: Vec<Vec<u8>> = iovs
            .iter()
            .map(|v| {
                unsafe { std::slice::from_raw_parts(v.iov_base as *const u8, v.iov_len) }.to_vec()
            })
            .collect();
        let vh = VnetHdr::decode(parts[0].as_slice().try_into().unwrap());
        let out = if vh.gso_type == vnet::GSO_NONE {
            assert_eq!(parts[0], vnet::VALID);
            assert_eq!(parts.len(), 2);
            Out::Plain(parts[1].clone())
        } else {
            Out::Gso {
                vh,
                head: parts[1].clone(),
                pays: parts[2..].to_vec(),
            }
        };
        self.0.borrow_mut().push(out);
        Ok(parts.iter().map(Vec::len).sum())
    }
}

/// Packets are appended to one buffer, like a receive batch.
struct H {
    buf: Vec<u8>,
    c: Coalescer,
    /// Sort key for the next commit.
    key: Option<SortKey>,
}

impl H {
    fn new(tso: bool, uso: bool) -> H {
        H {
            buf: Vec::new(),
            c: Coalescer::new(tso, uso),
            key: None,
        }
    }

    fn commit_key(&mut self, pkt: &[u8], epoch: u64, counter: u64) {
        self.key = Some(SortKey { epoch, counter });
        self.commit(pkt);
    }

    fn commit(&mut self, pkt: &[u8]) {
        // Some junk between packets, like packet headers and tags.
        self.buf.extend_from_slice(&[0xee; 16]);
        let off = self.buf.len();
        self.buf.extend_from_slice(pkt);
        self.buf.extend_from_slice(&[0xdd; 16]);
        self.c.commit(off, pkt.len(), self.key.take());
    }

    fn flush(&mut self) -> Vec<Out> {
        let s = Sink::default();
        self.c.flush(&self.buf, &s).unwrap();
        assert!(self.c.is_empty());
        self.buf.clear();
        s.0.into_inner()
    }
}

const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const ECE: u8 = 0x40;
const CWR: u8 = 0x80;

fn tcp4_ports(sport: u16, dport: u16, seq: u32, flags: u8, pay: &[u8]) -> Vec<u8> {
    let total = 40 + pay.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&12345u32.to_be_bytes());
    p[32] = 0x50;
    p[33] = flags;
    p[34..36].copy_from_slice(&0xffffu16.to_be_bytes());
    p[40..].copy_from_slice(pay);
    fix4(&mut p);
    p
}

fn tcp4(seq: u32, flags: u8, pay: &[u8]) -> Vec<u8> {
    tcp4_ports(1000, 2000, seq, flags, pay)
}

/// Valid IPv4 header checksum and L4 checksum.
fn fix4(p: &mut [u8]) {
    p[10] = 0;
    p[11] = 0;
    let c = !clawbula_core::packet::checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    set_transport_checksum(p);
}

fn set_id(p: &mut [u8], id: u16, df: bool) {
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&(if df { 0x4000u16 } else { 0 }).to_be_bytes());
    fix4(p);
}

fn tcp6(seq: u32, flags: u8, tclass: u8, pay: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 60 + pay.len()];
    p[0] = 0x60 | (tclass >> 4);
    p[1] = tclass << 4;
    p[4..6].copy_from_slice(&((20 + pay.len()) as u16).to_be_bytes());
    p[6] = 6;
    p[7] = 64;
    p[8] = 0xfd;
    p[23] = 1;
    p[24] = 0xfd;
    p[39] = 2;
    p[40..42].copy_from_slice(&1000u16.to_be_bytes());
    p[42..44].copy_from_slice(&2000u16.to_be_bytes());
    p[44..48].copy_from_slice(&seq.to_be_bytes());
    p[48..52].copy_from_slice(&7u32.to_be_bytes());
    p[52] = 0x50;
    p[53] = flags;
    p[54..56].copy_from_slice(&0xffffu16.to_be_bytes());
    p[60..].copy_from_slice(pay);
    set_transport_checksum(&mut p);
    p
}

fn udp(v6: bool, sport: u16, pay: &[u8]) -> Vec<u8> {
    let ip = if v6 { 40 } else { 20 };
    let mut p = vec![0u8; ip + 8 + pay.len()];
    if v6 {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + pay.len()) as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 1;
        p[24] = 0xfd;
        p[39] = 2;
    } else {
        p[0] = 0x45;
        let n = p.len() as u16;
        p[2..4].copy_from_slice(&n.to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    }
    p[ip..ip + 2].copy_from_slice(&sport.to_be_bytes());
    p[ip + 2..ip + 4].copy_from_slice(&53u16.to_be_bytes());
    p[ip + 4..ip + 6].copy_from_slice(&((8 + pay.len()) as u16).to_be_bytes());
    p[ip + 8..].copy_from_slice(pay);
    if v6 {
        set_transport_checksum(&mut p);
    } else {
        fix4(&mut p);
    }
    p
}

fn seq_of(p: &[u8]) -> u32 {
    u32::from_be_bytes(p[24..28].try_into().unwrap())
}

/// Simulates kernel GSO segmentation on a coalesced write to verify it
/// reproduces the original packets byte for byte.
fn resegment(o: &Out) -> Vec<Vec<u8>> {
    let (vh, head, pays) = o.gso();
    assert_eq!(vh.flags, vnet::F_NEEDS_CSUM);
    assert_eq!(vh.hdr_len as usize, head.len());
    let mut sp = head.to_vec();
    for p in pays {
        sp.extend_from_slice(p);
    }
    let proto = if vh.gso_type == vnet::GSO_UDP_L4 {
        GsoProto::Udp
    } else {
        GsoProto::Tcp
    };
    // The L4 checksum field must hold the folded pseudo-header sum.
    let cs = vh.csum_start as usize;
    let at = cs + vh.csum_offset as usize;
    let l4 = (sp.len() - cs) as u32;
    let p = if sp[0] >> 4 == 4 { 6u32 } else { 0 };
    let proto_num = if proto == GsoProto::Tcp { 6 } else { 17 };
    let seed = if p == 6 {
        clawbula_core::packet::ipv4_pseudoheader_checksum(
            sp[12..16].try_into().unwrap(),
            sp[16..20].try_into().unwrap(),
            proto_num,
            l4,
        )
    } else {
        clawbula_core::packet::ipv6_pseudoheader_checksum(
            sp[8..24].try_into().unwrap(),
            sp[24..40].try_into().unwrap(),
            proto_num,
            l4,
        )
    };
    assert_eq!(
        u16::from_be_bytes([sp[at], sp[at + 1]]),
        fold(seed),
        "pseudo-header seed"
    );
    if sp[0] >> 4 == 4 {
        assert_eq!(
            !clawbula_core::packet::checksum(&sp[..20], 0),
            0,
            "superpacket ip checksum"
        );
    }
    let s = Segmenter::new(
        &sp,
        Superpacket {
            proto,
            csum_start: cs,
            hdr_len: vh.hdr_len as usize,
            gso_size: vh.gso_size as usize,
        },
    )
    .unwrap();
    (0..s.count())
        .map(|i| {
            let mut v = vec![0u8; s.segment_len(i)];
            s.write(i, &mut v).unwrap();
            // GSO numbers IPv4 IDs seed+n. With DF they carry no meaning
            // and the builders use 0: normalize after checking the header.
            if v[0] >> 4 == 4 && v[6] & 0x40 != 0 {
                assert_eq!(!clawbula_core::packet::checksum(&v[..20], 0), 0);
                v[4] = 0;
                v[5] = 0;
                v[10] = 0;
                v[11] = 0;
                let c = !clawbula_core::packet::checksum(&v[..20], 0);
                v[10..12].copy_from_slice(&c.to_be_bytes());
            }
            v
        })
        .collect()
}

#[test]
fn non_tcp_and_no_tso_pass_through() {
    let mut h = H::new(true, false);
    let mut icmp = vec![0u8; 28];
    icmp[0] = 0x45;
    icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
    icmp[9] = 1;
    h.commit(&icmp);
    let u = udp(false, 1, &[1; 100]);
    h.commit(&u);
    h.commit(&u);
    assert_eq!(
        h.flush(),
        vec![Out::Plain(icmp), Out::Plain(u.clone()), Out::Plain(u)]
    );

    let mut h = H::new(false, false);
    let a = tcp4(1000, ACK, &[0; 1200]);
    let b = tcp4(2200, ACK, &[0; 1200]);
    h.commit(&a);
    h.commit(&b);
    assert_eq!(h.flush(), vec![Out::Plain(a), Out::Plain(b)]);
}

#[test]
fn single_segment_is_written_verbatim() {
    let mut h = H::new(true, true);
    let a = tcp4(1000, ACK, &[7; 1200]);
    h.commit(&a);
    assert_eq!(h.flush(), vec![Out::Plain(a)]);
}

#[test]
fn coalesces_adjacent_segments() {
    let mut h = H::new(true, true);
    let pkts: Vec<Vec<u8>> = (0..3u32)
        .map(|i| {
            let pay: Vec<u8> = (0..1200).map(|b| (b + i as usize) as u8).collect();
            tcp4(1000 + 1200 * i, ACK, &pay)
        })
        .collect();
    for p in &pkts {
        h.commit(p);
    }
    let out = h.flush();
    assert_eq!(out.len(), 1);
    let (vh, head, pays) = out[0].gso();
    assert_eq!(vh.gso_type, vnet::GSO_TCPV4);
    assert_eq!(
        (vh.gso_size, vh.hdr_len, vh.csum_start, vh.csum_offset),
        (1200, 40, 20, 16)
    );
    assert_eq!(u16::from_be_bytes([head[2], head[3]]), 40 + 3600);
    assert_eq!(pays.len(), 3);
    assert_eq!(resegment(&out[0]), pkts);
}

#[test]
fn pure_ack_does_not_seal() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    h.commit(&tcp4(1000, ACK, &pay));
    let ack = tcp4(2200, ACK, &[]);
    h.commit(&ack);
    h.commit(&tcp4(2200, ACK, &pay));
    let out = h.flush();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].gso().2.len(), 2);
    assert_eq!(out[1].plain(), ack.as_slice());
}

#[test]
fn fin_and_syn_seal() {
    for flags in [FIN | ACK, SYN | ACK, CWR | ACK] {
        let mut h = H::new(true, true);
        let pay = [0u8; 1200];
        let a = tcp4(1000, ACK, &pay);
        let f = tcp4(2200, flags, if flags & CWR != 0 { &pay[..] } else { &[] });
        let next = if flags & CWR != 0 { 3400 } else { 2200 };
        let b = tcp4(next, ACK, &pay);
        h.commit(&a);
        h.commit(&f);
        h.commit(&b);
        assert_eq!(
            h.flush(),
            vec![Out::Plain(a), Out::Plain(f), Out::Plain(b)],
            "flags {flags:#x}"
        );
    }
}

#[test]
fn seq_gap_reseeds_and_wrap_appends() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    h.commit(&tcp4(1000, ACK, &pay));
    h.commit(&tcp4(9999, ACK, &pay));
    assert_eq!(h.flush().len(), 2);

    let start = u32::MAX - 599;
    let pkts = [
        tcp4(start, ACK, &pay),
        tcp4(start.wrapping_add(1200), ACK, &pay),
    ];
    for p in &pkts {
        h.commit(p);
    }
    let out = h.flush();
    assert_eq!(out.len(), 1);
    assert_eq!(resegment(&out[0]), pkts);
}

#[test]
fn short_or_psh_segment_closes_chain() {
    let mut h = H::new(true, true);
    let pay = [1u8; 1200];
    let pkts = [tcp4(1000, ACK, &pay), tcp4(2200, ACK, &pay[..500])];
    for p in &pkts {
        h.commit(p);
    }
    // Contiguous but after a short segment: a new chain.
    let c = tcp4(2700, ACK, &pay);
    h.commit(&c);
    let out = h.flush();
    assert_eq!(out.len(), 2);
    assert_eq!(resegment(&out[0]), pkts);
    assert_eq!(out[1].plain(), c.as_slice());

    let pkts = [tcp4(1000, ACK, &pay), tcp4(2200, ACK | PSH, &pay)];
    for p in &pkts {
        h.commit(p);
    }
    let d = tcp4(3400, ACK, &pay);
    h.commit(&d);
    let out = h.flush();
    assert_eq!(out.len(), 2);
    let (_, head, _) = out[0].gso();
    assert_eq!(head[33], ACK | PSH, "PSH propagated to the superpacket");
    assert_eq!(
        resegment(&out[0]),
        pkts,
        "kernel puts PSH on the last segment only"
    );
    assert_eq!(out[1].plain(), d.as_slice());

    // PSH on the seed: never opened.
    let a = tcp4(1000, ACK | PSH, &pay);
    let b = tcp4(2200, ACK, &pay);
    h.commit(&a);
    h.commit(&b);
    assert_eq!(h.flush(), vec![Out::Plain(a), Out::Plain(b)]);
}

#[test]
fn larger_than_seed_reseeds() {
    let mut h = H::new(true, true);
    h.commit(&tcp4(1000, ACK, &[0; 1000]));
    h.commit(&tcp4(2000, ACK, &[0; 1200]));
    assert!(h.flush().iter().all(|o| matches!(o, Out::Plain(_))));
}

#[test]
fn flows_are_separate_and_ordered() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    let a: Vec<_> = (0..3)
        .map(|i| tcp4_ports(1, 2, 100 + 1200 * i, ACK, &pay))
        .collect();
    let b: Vec<_> = (0..3)
        .map(|i| tcp4_ports(3, 4, 500 + 1200 * i, ACK, &pay))
        .collect();
    for i in 0..3 {
        h.commit(&a[i]);
        h.commit(&b[i]);
    }
    let syn = tcp4_ports(3, 4, 0, SYN, &[]);
    h.commit(&syn);
    let b4 = tcp4_ports(3, 4, 500 + 3600, ACK, &pay);
    let a4 = tcp4_ports(1, 2, 100 + 3600, ACK, &pay);
    h.commit(&b4);
    h.commit(&a4);
    let out = h.flush();
    assert_eq!(out.len(), 4);
    let mut a_all = a.clone();
    a_all.push(a4);
    assert_eq!(
        resegment(&out[0]),
        a_all,
        "flow a kept coalescing across b's SYN"
    );
    assert_eq!(resegment(&out[1]), b);
    assert_eq!(out[2].plain(), syn.as_slice());
    assert_eq!(out[3].plain(), b4.as_slice());
}

#[test]
fn arrival_order_with_other_protocols() {
    let mut h = H::new(true, true);
    let x = tcp4_ports(1000, 2000, 100, ACK, &[0; 1200]);
    let mut icmp = vec![0u8; 28];
    icmp[0] = 0x45;
    icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
    icmp[9] = 1;
    let y = tcp4_ports(3000, 2000, 500, ACK, &[0; 1200]);
    h.commit(&x);
    h.commit(&icmp);
    h.commit(&y);
    assert_eq!(
        h.flush(),
        vec![Out::Plain(x), Out::Plain(icmp), Out::Plain(y)]
    );
}

#[test]
fn unparseable_seals_all_chains() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    h.commit(&tcp4(1000, ACK, &pay));
    h.commit(&tcp4(2200, ACK, &pay));
    let mut opts = tcp4(5000, ACK, &[0; 500]);
    opts[0] = 0x46;
    h.commit(&opts);
    h.commit(&tcp4(3400, ACK, &pay));
    let out = h.flush();
    assert_eq!(out.len(), 3);
    assert_eq!(out[0].gso().2.len(), 2);
    assert_eq!(out[1].plain()[0], 0x46);
    assert_eq!(seq_of(out[2].plain()), 3400);

    // IPv4 fragments are opaque as well.
    let mut frag = tcp4(1000, ACK, &pay);
    frag[6] = 0x20; // MF
    h.commit(&frag);
    h.commit(&tcp4(2200, ACK, &pay));
    assert_eq!(h.flush().len(), 2);
}

#[test]
fn capped_at_max_segments() {
    let mut h = H::new(true, true);
    let pay = [0u8; 100];
    for i in 0..(MAX_SEGMENTS as u32 + 5) {
        h.commit(&tcp4(1000 + 100 * i, ACK, &pay));
    }
    let out = h.flush();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].gso().2.len(), MAX_SEGMENTS);
    assert_eq!(out[1].gso().2.len(), 5);
    // And by bytes: 65535 total.
    let big = [0u8; 9000];
    for i in 0..8u32 {
        h.commit(&tcp4(1000 + 9000 * i, ACK, &big));
    }
    let out = h.flush();
    assert_eq!(out[0].gso().2.len(), 7);
}

#[test]
fn ecn_and_dscp() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    let e = [tcp4(1000, ACK | ECE, &pay), tcp4(2200, ACK | ECE, &pay)];
    for p in &e {
        h.commit(p);
    }
    let out = h.flush();
    assert_eq!(resegment(&out[0]), e);

    h.commit(&tcp4(1000, ACK, &pay));
    h.commit(&tcp4(2200, ACK | ECE, &pay));
    assert_eq!(h.flush().len(), 2, "ECE mismatch");

    for (t1, t2) in [(0x02, 0x01), (0x00, 0x02), (0x20, 0x00)] {
        let mut a = tcp4(1000, ACK, &pay);
        let mut b = tcp4(2200, ACK, &pay);
        a[1] = t1;
        b[1] = t2;
        fix4(&mut a);
        fix4(&mut b);
        h.commit(&a);
        h.commit(&b);
        assert_eq!(
            h.flush(),
            vec![Out::Plain(a), Out::Plain(b)],
            "tos {t1:#x} vs {t2:#x}"
        );
    }
}

#[test]
fn ipv6() {
    let mut h = H::new(true, true);
    let pay = [3u8; 1200];
    let p = [
        tcp6(1, ACK | ECE, 0, &pay),
        tcp6(1201, ACK | ECE, 0, &pay),
        tcp6(2401, ACK | PSH, 0, &pay[..9]),
    ];
    // ECE mismatch on the third: separate.
    for x in &p {
        h.commit(x);
    }
    let out = h.flush();
    assert_eq!(out.len(), 2);
    let (vh, head, _) = out[0].gso();
    assert_eq!(vh.gso_type, vnet::GSO_TCPV6);
    assert_eq!(u16::from_be_bytes([head[4], head[5]]), 20 + 2400);
    assert_eq!(resegment(&out[0]), p[..2]);

    h.commit(&tcp6(1, ACK, 0x01, &pay));
    h.commit(&tcp6(1201, ACK, 0x02, &pay));
    assert_eq!(h.flush().len(), 2, "traffic class mismatch");

    // An extension header (hop-by-hop) seals like an unparseable packet.
    let a = tcp6(1, ACK, 0, &pay);
    let mut ext = a.clone();
    ext[6] = 0;
    h.commit(&a);
    h.commit(&ext);
    h.commit(&tcp6(1201, ACK, 0, &pay));
    assert_eq!(h.flush().len(), 3);
}

#[test]
fn ipv4_ids() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    let mut seq = [
        tcp4(1000, ACK, &pay),
        tcp4(2200, ACK, &pay),
        tcp4(3400, ACK, &pay),
    ];
    for (i, p) in seq.iter_mut().enumerate() {
        set_id(p, 700 + i as u16, false);
    }
    for p in &seq {
        h.commit(p);
    }
    let out = h.flush();
    assert_eq!(resegment(&out[0]), seq);

    let mut a = tcp4(1000, ACK, &pay);
    let mut b = tcp4(2200, ACK, &pay);
    set_id(&mut a, 700, false);
    set_id(&mut b, 900, false);
    h.commit(&a);
    h.commit(&b);
    assert_eq!(h.flush().len(), 2);

    set_id(&mut a, 700, true);
    set_id(&mut b, 12, true);
    h.commit(&a);
    h.commit(&b);
    assert_eq!(h.flush().len(), 1, "DF: ids carry no meaning");
}

#[test]
fn options_must_match() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    let with_ts = |seq: u32, ts: u8| {
        let mut p = tcp4(seq, ACK, &[]);
        p.truncate(40);
        p[32] = 0x80;
        p.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, ts, 0, 0, 0, 1]);
        p.extend_from_slice(&pay);
        let n = p.len() as u16;
        p[2..4].copy_from_slice(&n.to_be_bytes());
        fix4(&mut p);
        p
    };
    let same = [with_ts(1000, 5), with_ts(2200, 5)];
    for p in &same {
        h.commit(p);
    }
    let out = h.flush();
    assert_eq!(out[0].gso().0.hdr_len, 52);
    assert_eq!(resegment(&out[0]), same);
    h.commit(&with_ts(1000, 5));
    h.commit(&with_ts(2200, 6));
    assert_eq!(h.flush().len(), 2, "timestamp changed");
}

#[test]
fn udp_chains() {
    let mut h = H::new(true, true);
    let pkts: Vec<_> = (0..3).map(|i| udp(false, 9, &[i as u8; 1000])).collect();
    for p in &pkts {
        h.commit(p);
    }
    let short = udp(false, 9, &[9; 10]);
    h.commit(&short);
    let after = udp(false, 9, &[1; 1000]);
    h.commit(&after);
    let out = h.flush();
    assert_eq!(out.len(), 2);
    let (vh, head, pays) = out[0].gso();
    assert_eq!(
        (vh.gso_type, vh.gso_size, vh.csum_offset),
        (vnet::GSO_UDP_L4, 1000, 6)
    );
    assert_eq!(u16::from_be_bytes([head[24], head[25]]), 8 + 3010);
    assert_eq!(pays.len(), 4);
    let mut want = pkts.clone();
    want.push(short);
    assert_eq!(resegment(&out[0]), want);
    assert_eq!(out[1].plain(), after.as_slice());

    // Larger than the seed: new chain. Different ports: separate.
    h.commit(&udp(false, 9, &[0; 500]));
    h.commit(&udp(false, 9, &[0; 600]));
    h.commit(&udp(false, 10, &[0; 600]));
    assert_eq!(h.flush().len(), 3);

    // Zero-length datagrams are delivered, seal and are not coalesced.
    let z = udp(false, 9, &[]);
    let d = udp(false, 9, &[0; 100]);
    h.commit(&d);
    h.commit(&z);
    h.commit(&d);
    assert_eq!(
        h.flush(),
        vec![Out::Plain(d.clone()), Out::Plain(z), Out::Plain(d)]
    );

    let v6: Vec<_> = (0..2).map(|_| udp(true, 9, &[5; 1200])).collect();
    for p in &v6 {
        h.commit(p);
    }
    let out = h.flush();
    assert_eq!(resegment(&out[0]), v6);

    // Without USO nothing is coalesced.
    let mut h = H::new(true, false);
    h.commit(&pkts[0]);
    h.commit(&pkts[1]);
    assert_eq!(h.flush().len(), 2);
}

#[test]
fn einval_disables_coalescing() {
    struct Refuse(RefCell<usize>);
    impl GsoSink for Refuse {
        fn writev(&self, iovs: &[libc::iovec]) -> io::Result<usize> {
            *self.0.borrow_mut() += 1;
            if iovs.len() > 2 {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                Ok(0)
            }
        }
    }
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    h.commit(&tcp4(1000, ACK, &pay));
    h.commit(&tcp4(2200, ACK, &pay));
    let s = Refuse(RefCell::new(0));
    assert!(h.c.flush(&h.buf, &s).is_err());
    h.buf.clear();
    h.commit(&tcp4(3400, ACK, &pay));
    h.commit(&tcp4(4600, ACK, &pay));
    assert!(h.c.flush(&h.buf, &s).is_ok());
    assert_eq!(*s.0.borrow(), 3);
}

#[test]
fn sort_restores_transmission_order() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    let p: Vec<_> = [1000, 2200, 3400]
        .iter()
        .map(|&s| tcp4(s, ACK, &pay))
        .collect();
    h.commit_key(&p[2], 1, 3);
    h.commit_key(&p[0], 1, 1);
    h.commit_key(&p[1], 1, 2);
    let out = h.flush();
    assert_eq!(out.len(), 1);
    assert_eq!(resegment(&out[0]), p);

    // A retransmit (old seq, newer counter) must not overtake in-flight data.
    let late = tcp4(4600, ACK, &pay);
    h.commit_key(&p[0], 1, 4);
    h.commit_key(&late, 1, 3);
    let out = h.flush();
    assert_eq!(out, vec![Out::Plain(late), Out::Plain(p[0].clone())]);
}

#[test]
fn sort_restores_order_across_flows() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    let a: Vec<_> = (0..3)
        .map(|i| tcp4_ports(1, 2, 100 + 1200 * i, ACK, &pay))
        .collect();
    let b: Vec<_> = (0..3)
        .map(|i| tcp4_ports(3, 4, 500 + 1200 * i, ACK, &pay))
        .collect();
    // Tunnel 1 carries flow a, tunnel 2 flow b; arrival scrambled.
    for (i, j) in [(2, 1), (0, 2), (1, 0)] {
        h.commit_key(&a[i], 1, i as u64);
        h.commit_key(&b[j], 2, j as u64);
    }
    let out = h.flush();
    assert_eq!(out.len(), 2);
    assert_eq!(resegment(&out[0]), a);
    assert_eq!(resegment(&out[1]), b);
}

#[test]
fn sort_epoch_before_counter() {
    let mut h = H::new(true, true);
    let pay = [0u8; 1200];
    let old = tcp4(1000, ACK, &pay);
    let new = tcp4(2200, ACK, &pay);
    h.commit_key(&new, 8, 1);
    h.commit_key(&old, 7, 9_000_000);
    let out = h.flush();
    assert_eq!(out.len(), 1);
    assert_eq!(resegment(&out[0]), vec![old, new]);
}

#[test]
fn keyless_packets_follow_their_predecessor() {
    let mut h = H::new(true, true);
    let mut icmp = vec![0u8; 28];
    icmp[0] = 0x45;
    icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
    icmp[9] = 1;
    let a = tcp4(1000, ACK | PSH, &[0; 10]);
    let b = tcp4(1010, ACK | PSH, &[0; 10]);
    h.commit_key(&b, 1, 2);
    h.commit(&icmp);
    h.commit_key(&a, 1, 1);
    assert_eq!(
        h.flush(),
        vec![Out::Plain(a), Out::Plain(b), Out::Plain(icmp)]
    );
}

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

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

struct Flow {
    v6: bool,
    tcp: bool,
    sport: u16,
    tos: u8,
    df: bool,
    id: u16,
    seq: u32,
    mss: usize,
    ts: Option<u8>,
}

impl Flow {
    fn packet(&mut self, flags: u8, pay: &[u8]) -> Vec<u8> {
        let ip = if self.v6 { 40 } else { 20 };
        let l4 = match (self.tcp, self.ts) {
            (false, _) => 8,
            (true, None) => 20,
            (true, Some(_)) => 32,
        };
        let mut p = vec![0u8; ip + l4 + pay.len()];
        let proto = if self.tcp { 6 } else { 17 };
        if self.v6 {
            p[0] = 0x60 | self.tos >> 4;
            p[1] = self.tos << 4;
            p[4..6].copy_from_slice(&((l4 + pay.len()) as u16).to_be_bytes());
            p[6] = proto;
            p[7] = 64;
            p[8] = 0xfd;
            p[23] = 1;
            p[24] = 0xfd;
            p[39] = 2;
        } else {
            p[0] = 0x45;
            p[1] = self.tos;
            let n = p.len() as u16;
            p[2..4].copy_from_slice(&n.to_be_bytes());
            // `resegment` normalizes IP ID to 0 when DF is set.
            let id = if self.df { 0 } else { self.id };
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[6] = if self.df { 0x40 } else { 0 };
            p[8] = 64;
            p[9] = proto;
            p[12..16].copy_from_slice(&[10, 0, 0, 1]);
            p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        }
        p[ip..ip + 2].copy_from_slice(&self.sport.to_be_bytes());
        p[ip + 2..ip + 4].copy_from_slice(&2000u16.to_be_bytes());
        if self.tcp {
            p[ip + 4..ip + 8].copy_from_slice(&self.seq.to_be_bytes());
            p[ip + 8..ip + 12].copy_from_slice(&12345u32.to_be_bytes());
            p[ip + 12] = ((l4 / 4) as u8) << 4;
            p[ip + 13] = flags;
            p[ip + 14..ip + 16].copy_from_slice(&0xffffu16.to_be_bytes());
            if let Some(ts) = self.ts {
                p[ip + 20..ip + 32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, ts, 0, 0, 0, 1]);
            }
            let syn_fin = (flags & (SYN | FIN) != 0) as u32;
            self.seq = self.seq.wrapping_add(pay.len() as u32 + syn_fin);
        } else {
            p[ip + 4..ip + 6].copy_from_slice(&((8 + pay.len()) as u16).to_be_bytes());
        }
        p[ip + l4..].copy_from_slice(pay);
        if self.v6 {
            set_transport_checksum(&mut p);
        } else {
            fix4(&mut p);
        }
        self.id = self.id.wrapping_add(1);
        p
    }
}

/// Coalesced random batches resegment back to the exact input packets,
/// preserving per-flow order (except pure ACKs, which may overtake data).
#[test]
fn fuzz_coalesce_resegments_to_the_input() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut coalesced, mut keyed_batches) = (0, 0);
    for _ in 0..600 {
        let mut h = H::new(!rng.one_in(8), !rng.one_in(8));
        let mut flows: Vec<Flow> = (0..1 + rng.below(4))
            .map(|i| Flow {
                v6: rng.one_in(2),
                tcp: !rng.one_in(3),
                sport: 1000 + (i as u16 % 3),
                tos: [0, 0, 1, 2, 0x20][rng.below(5)],
                df: !rng.one_in(3),
                id: rng.next() as u16,
                seq: if rng.one_in(4) {
                    u32::MAX - rng.below(3000) as u32
                } else {
                    rng.next() as u32
                },
                mss: [1, 100, 300, 536, 1200, 1448, 9000][rng.below(7)],
                ts: rng.one_in(3).then(|| rng.next() as u8),
            })
            .collect();
        // Unperturbed bursts reach the segment and byte caps.
        let calm = rng.one_in(6);
        let mut sent: Vec<(Vec<u8>, Option<usize>)> = Vec::new();
        for _ in 0..rng.below(80) {
            let i = rng.below(flows.len());
            let f = &mut flows[i];
            if !calm {
                match rng.below(30) {
                    0 => f.tos = [0, 1, 2, 0x20][rng.below(4)],
                    1 => f.ts = f.ts.map(|t| t.wrapping_add(1)),
                    2 => f.id = rng.next() as u16,
                    3 => f.seq = rng.next() as u32,
                    _ => {}
                }
            }
            let len = match rng.below(20) {
                _ if calm => f.mss,
                0 => 0,
                1 | 2 => rng.below(f.mss),
                3 => f.mss + 1 + rng.below(100),
                _ => f.mss,
            };
            let b = rng.next() as u8;
            let pay: Vec<u8> = (0..len).map(|j| b ^ j as u8).collect();
            let flags = match rng.below(20) {
                _ if calm => ACK,
                0 => [SYN, FIN | ACK, SYN | ACK, CWR | ACK, 0x04, 0x20 | ACK][rng.below(6)],
                1 | 2 => ACK | PSH,
                3 => ACK | ECE,
                _ => ACK,
            };
            let mut p = f.packet(flags, &pay);
            let mut flow = Some(i);
            if !calm && rng.one_in(15) {
                flow = None;
                let ip = if f.v6 { 40 } else { 20 };
                match rng.below(5) {
                    0 if !f.v6 => p[0] = 0x46,
                    0 => p[6] = 0,
                    1 if !f.v6 => p[6] |= 0x20,
                    1 => p[6] = 1,
                    2 => p.truncate(rng.below(ip + 8)),
                    3 => p.truncate(p.len() - 1),
                    _ => p = (0..rng.below(64)).map(|_| rng.next() as u8).collect(),
                }
            }
            sent.push((p, flow));
        }

        let mut arrival: Vec<usize> = (0..sent.len()).collect();
        let keyed = rng.one_in(2);
        if keyed {
            for k in 1..arrival.len() {
                if rng.one_in(3) {
                    arrival.swap(k - 1, k);
                }
            }
        }
        for &k in &arrival {
            if keyed {
                h.commit_key(&sent[k].0, 1, k as u64);
            } else {
                h.commit(&sent[k].0);
            }
        }
        let out: Vec<Vec<u8>> = h
            .flush()
            .iter()
            .flat_map(|o| match o {
                Out::Plain(p) => vec![p.clone()],
                o => {
                    coalesced += 1;
                    resegment(o)
                }
            })
            .collect();
        keyed_batches += keyed as usize;

        let pure_ack = |p: &[u8], i: usize| {
            let f = &flows[i];
            let ip = if f.v6 { 40 } else { 20 };
            let hdr = ip + 20 + 12 * f.ts.is_some() as usize;
            f.tcp && p.len() == hdr && p[ip + 13] & !(PSH | ECE) == ACK
        };
        let order = |pkts: &[&[u8]]| {
            let mut v: Vec<(usize, usize)> = pkts
                .iter()
                .filter_map(|p| {
                    let k = sent.iter().position(|(s, _)| s == p).unwrap();
                    match sent[k].1 {
                        Some(i) if pure_ack(p, i) => None,
                        Some(i) => Some((i, k)),
                        None => Some((flows.len(), k)),
                    }
                })
                .collect();
            v.sort_by_key(|&(flow, _)| flow);
            v
        };
        let want: Vec<&[u8]> = sent.iter().map(|(p, _)| p.as_slice()).collect();
        let got: Vec<&[u8]> = out.iter().map(Vec::as_slice).collect();
        let (mut w, mut g) = (want.clone(), got.clone());
        w.sort();
        g.sort();
        assert_eq!(g, w, "same packets out as in");
        assert_eq!(order(&got), order(&want), "per-flow order");
    }
    assert!(
        coalesced > 3000 && keyed_batches > 250,
        "{coalesced} {keyed_batches}"
    );
}
