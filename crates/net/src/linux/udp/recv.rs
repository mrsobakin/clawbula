//! Batched receive with `recvmmsg(2)` and UDP GRO splitting.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::RawFd;

use super::sockaddr::{RawSockaddr, from_raw};
use crate::linux::sys::{SOL_UDP, UDP_GRO, cmsg_len, cmsg_space};

/// Per-slot receive buffer size without GRO (max UDP payload).
pub const MTU: usize = 9001;

/// Per-slot receive buffer size with GRO (kernel coalesces same-flow datagrams
/// up to 64 KiB).
pub const GRO_BUFFER_SIZE: usize = 65535;

const GRO_CMSG_PAYLOAD: usize = 4;

const UNSPECIFIED: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

/// Reusable `recvmmsg` scratch buffers for one reader thread; no allocations
/// after construction.
pub struct RecvBatch {
    slot_size: usize,
    cmsg_space: usize,
    bufs: Box<[u8]>,
    names: Box<[RawSockaddr]>,
    iovs: Box<[libc::iovec]>,
    msgs: Box<[libc::mmsghdr]>,
    /// `u64` backing guarantees `cmsghdr` alignment.
    cmsgs: Box<[u64]>,
    srcs: Box<[SocketAddr]>,
    seg_sizes: Box<[usize]>,
    len: usize,
}

// Raw pointers inside `iovs`/`msgs` only point into this struct's own heap
// allocations and are rewired before every syscall.
unsafe impl Send for RecvBatch {}

/// One received datagram, or a kernel-coalesced GRO run from one source.
#[derive(Debug)]
pub struct RecvEntry<'a> {
    pub src: SocketAddr,
    pub payload: &'a [u8],
    /// GRO segment size, or 0 for a single datagram.
    pub segment_size: usize,
}

impl<'a> RecvEntry<'a> {
    pub fn segments(&self) -> std::slice::Chunks<'a, u8> {
        self.payload
            .chunks(segment_len(self.payload.len(), self.segment_size))
    }
}

/// Mutable view of one entry for in-place decryption.
#[derive(Debug)]
pub struct RecvEntryMut<'a> {
    pub src: SocketAddr,
    pub payload: &'a mut [u8],
    pub segment_size: usize,
}

impl RecvEntryMut<'_> {
    pub fn segments_mut(&mut self) -> std::slice::ChunksMut<'_, u8> {
        let n = segment_len(self.payload.len(), self.segment_size);
        self.payload.chunks_mut(n)
    }
}

/// Chunk length used to split a GRO payload of `len` bytes into datagrams.
/// A segment size of 0 or `>= len` treats the payload as a single datagram.
pub fn segment_len(len: usize, segment_size: usize) -> usize {
    if segment_size == 0 || segment_size >= len {
        len.max(1)
    } else {
        segment_size
    }
}

impl RecvBatch {
    /// Allocates `batch` slots (min 1). When `gro` is true, slots are sized for
    /// 64 KiB coalesced buffers with `UDP_GRO` cmsg space.
    pub fn new(batch: usize, gro: bool) -> RecvBatch {
        let batch = batch.max(1);
        let (slot_size, cmsg_space) = if gro {
            (GRO_BUFFER_SIZE, cmsg_space(GRO_CMSG_PAYLOAD))
        } else {
            (MTU, 0)
        };
        let iov = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        RecvBatch {
            slot_size,
            cmsg_space,
            bufs: vec![0u8; batch * slot_size].into_boxed_slice(),
            names: vec![RawSockaddr::default(); batch].into_boxed_slice(),
            iovs: vec![iov; batch].into_boxed_slice(),
            msgs: (0..batch)
                .map(|_| unsafe { std::mem::zeroed::<libc::mmsghdr>() })
                .collect(),
            cmsgs: vec![0u64; (batch * cmsg_space).div_ceil(8)].into_boxed_slice(),
            srcs: vec![UNSPECIFIED; batch].into_boxed_slice(),
            seg_sizes: vec![0; batch].into_boxed_slice(),
            len: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.msgs.len()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn gro(&self) -> bool {
        self.cmsg_space > 0
    }

    fn payload_len(&self, i: usize) -> usize {
        (self.msgs[i].msg_len as usize).min(self.slot_size)
    }

    pub fn get(&self, i: usize) -> Option<RecvEntry<'_>> {
        if i >= self.len {
            return None;
        }
        let start = i * self.slot_size;
        Some(RecvEntry {
            src: self.srcs[i],
            payload: &self.bufs[start..start + self.payload_len(i)],
            segment_size: self.seg_sizes[i],
        })
    }

    pub fn get_mut(&mut self, i: usize) -> Option<RecvEntryMut<'_>> {
        if i >= self.len {
            return None;
        }
        let start = i * self.slot_size;
        let n = self.payload_len(i);
        Some(RecvEntryMut {
            src: self.srcs[i],
            payload: &mut self.bufs[start..start + n],
            segment_size: self.seg_sizes[i],
        })
    }

    /// Backing buffer containing all slot payloads, used by the TUN coalescer
    /// to reference decrypted slices by offset.
    pub fn buffer(&self) -> &[u8] {
        &self.bufs
    }

    pub fn entries(&self) -> impl Iterator<Item = RecvEntry<'_>> {
        (0..self.len).filter_map(|i| self.get(i))
    }

    /// Iterates over all received datagrams as `(source, bytes)` with GRO runs
    /// split.
    pub fn packets(&self) -> impl Iterator<Item = (SocketAddr, &[u8])> {
        self.entries().flat_map(|e| {
            let src = e.src;
            e.segments().map(move |s| (src, s))
        })
    }

    /// Every received datagram as `(source, bytes)`, GRO runs split, with
    /// mutable payloads for in-place decryption, all at once (disjoint
    /// slices of the slots), appended to `out` in receive order.
    pub fn datagrams_mut<'a>(&'a mut self, out: &mut Vec<(SocketAddr, &'a mut [u8])>) {
        let slot_size = self.slot_size;
        let (bufs, srcs, msgs, segs) = (&mut self.bufs, &self.srcs, &self.msgs, &self.seg_sizes);
        for (i, slot) in bufs.chunks_mut(slot_size).take(self.len).enumerate() {
            let n = (msgs[i].msg_len as usize).min(slot_size);
            let chunk = segment_len(n, segs[i]);
            out.extend(slot[..n].chunks_mut(chunk).map(|c| (srcs[i], c)));
        }
    }

    /// Calls `f` on every received datagram with GRO runs split, exposing
    /// mutable payloads for in-place decryption.
    pub fn for_each_mut(&mut self, mut f: impl FnMut(SocketAddr, &mut [u8])) {
        for i in 0..self.len {
            let mut e = self.get_mut(i).unwrap();
            let src = e.src;
            for seg in e.segments_mut() {
                f(src, seg);
            }
        }
    }

    fn prepare(&mut self) {
        self.len = 0;
        let cmsg_base = self.cmsgs.as_mut_ptr().cast::<u8>();
        for i in 0..self.msgs.len() {
            self.iovs[i] = libc::iovec {
                iov_base: unsafe { self.bufs.as_mut_ptr().add(i * self.slot_size) }.cast(),
                iov_len: self.slot_size,
            };
            let m = &mut self.msgs[i];
            m.msg_len = 0;
            let h = &mut m.msg_hdr;
            h.msg_name = (&mut self.names[i] as *mut RawSockaddr).cast();
            h.msg_namelen = size_of::<RawSockaddr>() as libc::socklen_t;
            h.msg_iov = &mut self.iovs[i];
            h.msg_iovlen = 1;
            h.msg_flags = 0;
            if self.cmsg_space > 0 {
                h.msg_control = unsafe { cmsg_base.add(i * self.cmsg_space) }.cast();
                h.msg_controllen = self.cmsg_space as _;
            } else {
                h.msg_control = std::ptr::null_mut();
                h.msg_controllen = 0;
            }
        }
    }

    fn finish(&mut self, n: usize) {
        self.len = n;
        for i in 0..n {
            let h = &self.msgs[i].msg_hdr;
            self.srcs[i] = from_raw(&self.names[i], h.msg_namelen).unwrap_or(UNSPECIFIED);
            self.seg_sizes[i] = if self.cmsg_space > 0 && !h.msg_control.is_null() {
                #[allow(clippy::unnecessary_cast)] // socklen_t on musl
                let len = (h.msg_controllen as usize).min(self.cmsg_space);
                let ctrl = unsafe { std::slice::from_raw_parts(h.msg_control.cast::<u8>(), len) };
                parse_gro_cmsg(ctrl)
            } else {
                0
            };
        }
    }

    /// Runs a blocking `recvmmsg` with `MSG_WAITFORONE`. Caller handles `EINTR`.
    pub(crate) fn recvmmsg(&mut self, fd: RawFd) -> io::Result<usize> {
        self.recvmmsg_flags(fd, libc::MSG_WAITFORONE)
    }

    /// `recvmmsg` with `flags`. Caller handles `EINTR` and `EAGAIN`.
    pub(crate) fn recvmmsg_flags(&mut self, fd: RawFd, flags: libc::c_int) -> io::Result<usize> {
        self.prepare();
        let r = unsafe {
            libc::recvmmsg(
                fd,
                self.msgs.as_mut_ptr(),
                self.msgs.len() as _,
                flags as _,
                std::ptr::null_mut(),
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = r as usize;
        self.finish(n);
        Ok(n)
    }

    #[cfg(test)]
    pub(crate) fn fake_fill(&mut self, pkts: &[(SocketAddr, &[u8], usize)]) {
        self.prepare();
        for (i, (src, data, seg)) in pkts.iter().enumerate() {
            let start = i * self.slot_size;
            self.bufs[start..start + data.len()].copy_from_slice(data);
            self.msgs[i].msg_len = data.len() as _;
            self.srcs[i] = *src;
            self.seg_sizes[i] = *seg;
        }
        self.len = pkts.len();
    }
}

/// Parses a control buffer for a `UDP_GRO` segment size, returning 0 if absent
/// or if a malformed header is encountered.
pub(crate) fn parse_gro_cmsg(ctrl: &[u8]) -> usize {
    let hdr = size_of::<libc::cmsghdr>();
    let data_off = cmsg_len(0);
    let mut gso = 0usize;
    let mut off = 0usize;
    while off + hdr <= ctrl.len() {
        let h = unsafe { std::ptr::read_unaligned(ctrl.as_ptr().add(off).cast::<libc::cmsghdr>()) };
        let clen = h.cmsg_len as usize;
        if clen < data_off || clen > ctrl.len() - off {
            return gso;
        }
        if h.cmsg_level == SOL_UDP
            && h.cmsg_type == UDP_GRO
            && off + data_off + GRO_CMSG_PAYLOAD <= ctrl.len()
        {
            let d = off + data_off;
            let v = i32::from_ne_bytes(ctrl[d..d + 4].try_into().unwrap());
            gso = v.max(0) as usize;
        }
        off += cmsg_space(clen - data_off);
    }
    gso
}

#[cfg(test)]
pub(crate) fn build_cmsg(level: i32, ty: i32, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; cmsg_space(data.len())];
    let mut h: libc::cmsghdr = unsafe { std::mem::zeroed() };
    h.cmsg_len = cmsg_len(data.len()) as _;
    h.cmsg_level = level;
    h.cmsg_type = ty;
    unsafe { std::ptr::write_unaligned(buf.as_mut_ptr().cast::<libc::cmsghdr>(), h) };
    let off = cmsg_len(0);
    buf[off..off + data.len()].copy_from_slice(data);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gro_cmsg_parse() {
        let c = build_cmsg(SOL_UDP, UDP_GRO, &1372i32.to_ne_bytes());
        assert_eq!(parse_gro_cmsg(&c), 1372);
        let mut two = build_cmsg(libc::SOL_SOCKET, 1, &[0; 4]);
        two.extend(build_cmsg(SOL_UDP, UDP_GRO, &100i32.to_ne_bytes()));
        assert_eq!(parse_gro_cmsg(&two), 100);
        assert_eq!(parse_gro_cmsg(&[]), 0);
        assert_eq!(
            parse_gro_cmsg(&build_cmsg(SOL_UDP, UDP_GRO + 1, &[1, 0, 0, 0])),
            0
        );
    }

    #[test]
    fn gro_cmsg_corrupt_len() {
        let valid = build_cmsg(SOL_UDP, UDP_GRO, &0i32.to_ne_bytes());
        for bad_len in [usize::MAX, usize::MAX - 7, 1, 100_000] {
            let mut buf = valid.clone();
            let mut trailer = build_cmsg(SOL_UDP, UDP_GRO, &5i32.to_ne_bytes());
            let mut h =
                unsafe { std::ptr::read_unaligned(trailer.as_ptr().cast::<libc::cmsghdr>()) };
            h.cmsg_len = bad_len as _;
            unsafe { std::ptr::write_unaligned(trailer.as_mut_ptr().cast::<libc::cmsghdr>(), h) };
            buf.extend(trailer);
            assert_eq!(parse_gro_cmsg(&buf), 0, "len {bad_len}");
        }
        assert_eq!(parse_gro_cmsg(&valid[..valid.len() / 2]), 0);
    }

    #[test]
    fn segment_splitting() {
        let pay: Vec<u8> = (0..65500u32).map(|i| i as u8).collect();
        for (len, seg, want) in [
            (100usize, 0usize, vec![100usize]),
            (100, 100, vec![100]),
            (100, 250, vec![100]),
            (300, 100, vec![100, 100, 100]),
            (250, 100, vec![100, 100, 50]),
            (1, 1, vec![1]),
        ] {
            let e = RecvEntry {
                src: UNSPECIFIED,
                payload: &pay[..len],
                segment_size: seg,
            };
            let got: Vec<usize> = e.segments().map(|s| s.len()).collect();
            assert_eq!(got, want, "len {len} seg {seg}");
        }
        let e = RecvEntry {
            src: UNSPECIFIED,
            payload: &pay,
            segment_size: 1372,
        };
        let segs: Vec<&[u8]> = e.segments().collect();
        assert_eq!(segs.len(), 65500usize.div_ceil(1372));
        let mut off = 0;
        for s in segs {
            assert_eq!(s.as_ptr(), pay[off..].as_ptr());
            off += s.len();
        }
        assert_eq!(off, pay.len());
        let e = RecvEntry {
            src: UNSPECIFIED,
            payload: &[],
            segment_size: 0,
        };
        assert_eq!(e.segments().count(), 0);
    }

    #[test]
    fn batch_bookkeeping() {
        let mut b = RecvBatch::new(4, true);
        assert!(b.gro());
        assert_eq!(b.capacity(), 4);
        let a: SocketAddr = "10.0.0.1:1".parse().unwrap();
        let c: SocketAddr = "10.0.0.2:2".parse().unwrap();
        b.fake_fill(&[(a, &[1; 30], 10), (c, &[2; 5], 0)]);
        assert_eq!(b.len(), 2);
        let pkts: Vec<(SocketAddr, usize)> = b.packets().map(|(s, p)| (s, p.len())).collect();
        assert_eq!(pkts, vec![(a, 10), (a, 10), (a, 10), (c, 5)]);
        let mut n = 0;
        b.for_each_mut(|_, p| {
            p[0] = 9;
            n += 1;
        });
        assert_eq!(n, 4);
        assert_eq!(b.get(0).unwrap().payload[10], 9);
        assert!(b.get(2).is_none());

        let b = RecvBatch::new(0, false);
        assert_eq!(b.capacity(), 1);
        assert!(!b.gro());
    }
}
