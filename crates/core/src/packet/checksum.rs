//! RFC 1071 internet checksum helpers.

use super::{
    IP_PROTOCOL_TCP, IP_PROTOCOL_UDP, IPV4_HEADER_LEN, IPV6_HEADER_LEN, be16,
    ipv6_find_upper_protocol,
};

const UDP_HEADER_LEN: usize = 8;

#[inline(always)]
fn fold64(mut acc: u64) -> u16 {
    acc = (acc >> 32) + (acc & 0xffff_ffff);
    acc = (acc >> 32) + (acc & 0xffff_ffff);
    acc = (acc >> 16) + (acc & 0xffff);
    acc = (acc >> 16) + (acc & 0xffff);
    acc as u16
}

#[inline(always)]
pub(crate) fn fold(mut csum: u32) -> u16 {
    while csum > 0xffff {
        csum = (csum >> 16) + (csum & 0xffff);
    }
    csum as u16
}

/// One's complement sum of `buf` seeded with `initial`, not complemented,
/// as RFC 1071 defines it. Hot path (every TSO segment and NEEDS_CSUM packet):
/// it sums native-endian words into u64 lanes so the compiler vectorizes, and
/// byte-swaps once, since the sum is byte-order independent. A lane cannot
/// overflow below 16 GiB. On x86-64 an AVX2 build is picked at run time.
pub fn checksum(buf: &[u8], initial: u16) -> u16 {
    #[cfg(target_arch = "x86_64")]
    #[allow(unsafe_code)] // runtime-checked AVX2 target_feature call
    let acc = if buf.len() >= 128 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: the CPU supports AVX2.
        unsafe { sum_native_avx2(buf) }
    } else {
        sum_native(buf)
    };
    #[cfg(not(target_arch = "x86_64"))]
    let acc = sum_native(buf);
    let native = fold64(acc);
    let be = if cfg!(target_endian = "little") {
        native.swap_bytes()
    } else {
        native
    };
    fold64(be as u64 + initial as u64)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn sum_native_avx2(buf: &[u8]) -> u64 {
    sum_native(buf)
}

/// Sum of `buf` as native-endian 32-bit words (zero padded), unfolded.
#[inline(always)]
pub(crate) fn sum_native(buf: &[u8]) -> u64 {
    #[inline(always)]
    fn word(b: &[u8]) -> u64 {
        u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as u64
    }
    let mut lanes = [0u64; 16];
    let (blocks, rest) = buf.as_chunks::<64>();
    for c in blocks {
        for (k, lane) in lanes.iter_mut().enumerate() {
            *lane += word(&c[4 * k..]);
        }
    }
    let mut acc: u64 = lanes.iter().sum();
    let (words, tail) = rest.as_chunks::<4>();
    for w in words {
        acc += word(w);
    }
    // The last 0..3 bytes, zero padded to a word.
    let mut t = [0u8; 4];
    t[..tail.len()].copy_from_slice(tail);
    acc + word(&t)
}

/// The complemented checksum of `data` over an initial (pseudo-header) sum.
pub fn tcpip_checksum(data: &[u8], mut csum: u32) -> u16 {
    let (pairs, rest) = data.as_chunks::<2>();
    for p in pairs {
        csum = csum.wrapping_add(((p[0] as u32) << 8) | p[1] as u32);
    }
    if let [b] = rest {
        csum = csum.wrapping_add((*b as u32) << 8);
    }
    !fold(csum)
}

/// Unfolded one's complement sum of the IPv4 pseudo-header.
pub fn ipv4_pseudoheader_checksum(src: &[u8; 4], dst: &[u8; 4], proto: u32, length: u32) -> u32 {
    let mut csum = 0u32;
    csum += (src[0] as u32 + src[2] as u32) << 8;
    csum += src[1] as u32 + src[3] as u32;
    csum += (dst[0] as u32 + dst[2] as u32) << 8;
    csum += dst[1] as u32 + dst[3] as u32;
    csum = csum.wrapping_add(proto);
    csum = csum.wrapping_add(length & 0xffff);
    csum.wrapping_add(length >> 16)
}

/// Unfolded one's complement sum of the IPv6 pseudo-header.
pub fn ipv6_pseudoheader_checksum(src: &[u8; 16], dst: &[u8; 16], proto: u32, length: u32) -> u32 {
    let mut csum = 0u32;
    for i in (0..16).step_by(2) {
        csum += (src[i] as u32) << 8;
        csum += src[i + 1] as u32;
        csum += (dst[i] as u32) << 8;
        csum += dst[i + 1] as u32;
    }
    csum = csum.wrapping_add(proto);
    csum = csum.wrapping_add(length & 0xffff);
    csum.wrapping_add(length >> 16)
}

#[inline(always)]
pub(crate) fn arr4(b: &[u8], at: usize) -> &[u8; 4] {
    b[at..at + 4].try_into().expect("slice of length 4")
}

#[inline(always)]
pub(crate) fn arr16(b: &[u8], at: usize) -> &[u8; 16] {
    b[at..at + 16].try_into().expect("slice of length 16")
}

/// Completes the TCP or UDP checksum of an IPv4 or IPv6 packet in place. The
/// tun drops packets whose checksum is only the pseudo-header sum. ICMP and
/// packets whose transport header cannot be located are left alone.
pub fn set_transport_checksum(packet: &mut [u8]) {
    match packet.first().map(|b| b >> 4) {
        Some(4) => set_transport_checksum4(packet),
        Some(6) => set_transport_checksum6(packet),
        _ => {}
    }
}

fn set_transport_checksum4(packet: &mut [u8]) {
    if packet.len() < IPV4_HEADER_LEN {
        return;
    }
    let ihl = ((packet[0] & 0x0f) as usize) << 2;
    let end = be16(packet, 2) as usize;
    if ihl < IPV4_HEADER_LEN || end < ihl || end > packet.len() {
        return;
    }
    if be16(packet, 6) & 0x3fff != 0 {
        return;
    }
    let proto = packet[9];
    let (hdr, rest) = packet.split_at_mut(ihl);
    let Some(transport) = transport_extent(&mut rest[..end - ihl], proto) else {
        return;
    };
    let csum = ipv4_pseudoheader_checksum(
        arr4(hdr, 12),
        arr4(hdr, 16),
        proto as u32,
        transport.len() as u32,
    );
    write_transport_checksum(transport, proto, csum);
}

fn set_transport_checksum6(packet: &mut [u8]) {
    if packet.len() < IPV6_HEADER_LEN {
        return;
    }
    let end = IPV6_HEADER_LEN + be16(packet, 4) as usize;
    if end > packet.len() {
        return;
    }
    let Ok(up) = ipv6_find_upper_protocol(&packet[..end]) else {
        return;
    };
    if up.any_fragment || up.offset >= end {
        return;
    }
    let proto = up.next_header;
    let (hdr, rest) = packet.split_at_mut(up.offset);
    let Some(transport) = transport_extent(&mut rest[..end - up.offset], proto) else {
        return;
    };
    let csum = ipv6_pseudoheader_checksum(
        arr16(hdr, 8),
        arr16(hdr, 24),
        proto as u32,
        transport.len() as u32,
    );
    write_transport_checksum(transport, proto, csum);
}

/// Narrows a segment to the length its own header declares (UDP Length);
/// TCP runs to the end of the IP payload.
fn transport_extent(transport: &mut [u8], proto: u8) -> Option<&mut [u8]> {
    if proto != IP_PROTOCOL_UDP {
        return Some(transport);
    }
    if transport.len() < UDP_HEADER_LEN {
        return None;
    }
    let ulen = be16(transport, 4) as usize;
    if ulen < UDP_HEADER_LEN || ulen > transport.len() {
        return None;
    }
    Some(&mut transport[..ulen])
}

/// Stores the checksum of `transport` over the pseudo-header sum `csum`. A
/// UDP checksum of zero is sent as 0xffff.
fn write_transport_checksum(transport: &mut [u8], proto: u8, csum: u32) {
    let (at, min_len) = match proto {
        IP_PROTOCOL_TCP => (16, 20),
        IP_PROTOCOL_UDP => (6, UDP_HEADER_LEN),
        _ => return,
    };
    if transport.len() < min_len {
        return;
    }
    transport[at] = 0;
    transport[at + 1] = 0;
    let mut sum = !checksum(transport, fold(csum));
    if sum == 0 && proto == IP_PROTOCOL_UDP {
        sum = 0xffff;
    }
    transport[at..at + 2].copy_from_slice(&sum.to_be_bytes());
}
