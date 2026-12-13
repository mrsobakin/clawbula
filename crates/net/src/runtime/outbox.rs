//! What the core emits, recorded without a syscall while it holds a lock,
//! and written or sent once it holds none ([`Transmit::unlocked`], or after
//! the call returns).

use std::net::SocketAddr;

use clawbula_core::node::{SortKey, Transmit};
use clawbula_core::packet::create_icmp_echo_response;

use crate::linux::is_closed;
use crate::linux::tun::TunQueue;
use crate::linux::tun::coalesce::Coalescer;
use crate::linux::udp::{SendBatch, UdpSocket};

use super::FLUSH_SEGMENTS;

/// One thread's output buffers, reused across steps.
pub(super) struct Outbox {
    /// UDP datagrams, sent with `sendmmsg`/GSO. Data packets sealed after
    /// the step are appended behind what the step emitted, so fresh-flow
    /// junk still precedes the packet it was sent for.
    pub batch: SendBatch,
    /// Datagrams recorded while `batch` was full (a receive batch can
    /// unpack into more datagrams than it has slots, relay forwards among
    /// them): sent behind it, batched in turn.
    spill: Vec<(SocketAddr, Vec<u8>)>,
    /// Packets for the TUN from elsewhere (rejects, cached packets).
    tun: Vec<Vec<u8>>,
    /// ICMP echo answers of a disabled TUN, to send back through the node.
    pub echo: Vec<Vec<u8>>,
}

impl Outbox {
    pub fn new(slots: usize, slot_size: usize) -> Outbox {
        Outbox {
            batch: SendBatch::new(slots, slot_size),
            spill: Vec::new(),
            tun: Vec::new(),
            echo: Vec::new(),
        }
    }

    /// A sink recording into this outbox for one call into the core, which
    /// may send on `sock` and write to `q` once it holds no lock.
    pub fn rec<'a>(
        &'a mut self,
        sock: &'a UdpSocket,
        q: Option<&'a TunQueue>,
        epoch: u64,
        disabled_tun: bool,
    ) -> Rec<'a> {
        Rec {
            o: self,
            sock,
            q,
            epoch,
            disabled_tun,
            rx: None,
            unlocked: false,
        }
    }

    /// Writes what the steps left for the TUN in receive buffer `rbuf`
    /// (coalesced in `co`, or plain slices listed in `ranges`).
    pub fn write_rx(
        q: Option<&TunQueue>,
        co: Option<&mut Coalescer>,
        ranges: &mut Vec<(usize, usize)>,
        rbuf: &[u8],
    ) {
        let Some(q) = q else {
            ranges.clear();
            return;
        };
        if let Some(co) = co
            && !co.is_empty()
            && let Err(e) = co.flush(rbuf, q)
        {
            tun_error(&e);
        }
        for (off, len) in ranges.drain(..) {
            if let Some(p) = rbuf.get(off..off + len)
                && let Err(e) = q.write(p)
            {
                tun_error(&e);
            }
        }
    }

    /// Writes the TUN packets the steps copied (from outside a receive
    /// buffer).
    pub fn write_tun(&mut self, q: Option<&TunQueue>) {
        let Some(q) = q else {
            self.tun.clear();
            return;
        };
        for p in self.tun.drain(..) {
            if let Err(e) = q.write(&p) {
                tun_error(&e);
            }
        }
    }

    /// Sends the batch, then what spilled through it, batch by batch.
    pub fn send(&mut self, sock: &UdpSocket) {
        flush(sock, &mut self.batch);
        for (dst, d) in self.spill.drain(..) {
            send_batched(sock, &mut self.batch, dst, &d);
        }
        flush(sock, &mut self.batch);
    }

    /// Sends spilled datagrams (behind the batch, to keep their order)
    /// and writes TUN copies, leaving a batch without spills to fill on.
    fn send_side(&mut self, sock: &UdpSocket, q: Option<&TunQueue>) {
        if !self.spill.is_empty() {
            self.send(sock);
        }
        if !self.tun.is_empty() {
            self.write_tun(q);
        }
    }
}

fn tun_error(e: &std::io::Error) {
    if !is_closed(e) {
        clawbula_core::rate_limited!(ERROR, clawbula_core::time::Instant::now(), "", "failed to write to the tun device", error = %e);
    }
}

/// Appends a datagram to `batch`, sending a full batch first (or `data`
/// alone if it exceeds a slot).
fn send_batched(sock: &UdpSocket, batch: &mut SendBatch, dst: SocketAddr, data: &[u8]) {
    if data.len() > batch.slot_size() {
        if let Err(e) = sock.send_to(data, dst) {
            clawbula_core::rate_limited!(INFO, clawbula_core::time::Instant::now(), dst.ip(), "failed to send udp packets", to = %dst, error = %e);
        }
        return;
    }
    if batch.is_full() {
        flush(sock, batch);
    }
    batch.push(dst, data);
}

pub(super) fn flush(sock: &UdpSocket, batch: &mut SendBatch) {
    if batch.is_empty() {
        return;
    }
    if let Err(e) = sock.send_batch(batch)
        && !is_closed(&e)
    {
        clawbula_core::rate_limited!(INFO, clawbula_core::time::Instant::now(), "", "failed to send udp packets", error = %e);
    }
}

/// The [`Transmit`] of one call into the core: records into an [`Outbox`]
/// (or a coalescer) without a syscall until the core holds no lock. TUN
/// packets inside the receive buffer (`rx`) are recorded as offsets,
/// others copied.
pub(crate) struct Rec<'a> {
    o: &'a mut Outbox,
    sock: &'a UdpSocket,
    q: Option<&'a TunQueue>,
    epoch: u64,
    disabled_tun: bool,
    rx: Option<Rx<'a>>,
    /// The core holds no lock until the call returns: sends may flush.
    unlocked: bool,
}

/// The receive buffer `[base, base + len)` a step reads from, and where its
/// plaintext for the TUN is staged: the coalescer, or a list of slices.
struct Rx<'a> {
    base: usize,
    len: usize,
    co: Option<&'a mut Coalescer>,
    ranges: &'a mut Vec<(usize, usize)>,
}

impl<'a> Rec<'a> {
    /// Records TUN packets inside the receive buffer `[base, base + len)`
    /// by offset (into `co` if any, else `ranges`), until the next call.
    pub fn set_rx(
        &mut self,
        base: usize,
        len: usize,
        co: Option<&'a mut Coalescer>,
        ranges: &'a mut Vec<(usize, usize)>,
    ) {
        self.rx = Some(Rx {
            base,
            len,
            co,
            ranges,
        });
    }

    #[inline]
    fn tun_out(&mut self, packet: &[u8], key: Option<SortKey>) {
        if !self.disabled_tun
            && let Some(rx) = self.rx.as_mut()
        {
            let p = packet.as_ptr() as usize;
            if p >= rx.base && p + packet.len() <= rx.base + rx.len {
                let off = p - rx.base;
                match rx.co.as_deref_mut() {
                    Some(co) => co.commit(off, packet.len(), key),
                    None => rx.ranges.push((off, packet.len())),
                }
                return;
            }
        }
        if !self.disabled_tun {
            self.o.tun.push(packet.to_vec());
            return;
        }
        let mut out = vec![0u8; packet.len()];
        match create_icmp_echo_response(packet, &mut out) {
            Some(n) if self.o.echo.len() < 64 => {
                out.truncate(n);
                tracing::trace!("disabled tun answered an ICMP echo request");
                self.o.echo.push(out);
            }
            Some(_) => {}
            None => {
                tracing::trace!("disabled tun dropped a packet that is not an ICMP echo request")
            }
        }
    }
}

impl Transmit for Rec<'_> {
    #[inline]
    fn send_udp(&mut self, dst: SocketAddr, data: &[u8]) {
        if self.unlocked {
            send_batched(self.sock, &mut self.o.batch, dst, data);
        } else if !self.o.batch.push(dst, data) {
            self.o.spill.push((dst, data.to_vec()));
        }
    }

    #[inline]
    fn udp_buffer(&mut self) -> Option<&mut [u8]> {
        // None when full: the core then waits for `unlocked`.
        self.o.batch.next_slot()
    }

    #[inline]
    fn commit_udp_buffer(&mut self, dst: SocketAddr, start: usize, len: usize) {
        self.o.batch.commit(dst, start, len);
    }

    #[inline]
    fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Nothing to do under a lock: everything recorded goes out in order
    /// after it.
    fn flush(&mut self) {}

    /// Sends what is spilled and writes TUN copies; before `room` segments
    /// (one superpacket), sends the batch too if they would not fit in it,
    /// or if it already holds about a superpacket (several 64 KiB GSO sends
    /// in one `sendmmsg` overrun the peer's default receive buffer).
    fn unlocked(&mut self, room: usize) {
        self.unlocked = true;
        self.o.send_side(self.sock, self.q);
        let b = &self.o.batch;
        if room > 0 && (b.capacity() - b.len() < room || b.len() >= FLUSH_SEGMENTS) {
            flush(self.sock, &mut self.o.batch);
        }
    }

    #[inline]
    fn write_tun_ordered(&mut self, packet: &[u8], key: SortKey) {
        self.tun_out(packet, Some(key));
    }

    #[inline]
    fn write_tun(&mut self, packet: &[u8]) {
        self.tun_out(packet, None);
    }
}
