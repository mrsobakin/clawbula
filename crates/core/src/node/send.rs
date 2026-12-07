//! Outbound encryption and transmission helpers for control messages and the TUN fast path.

use clawbula_machines::node::{self, Dest};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

use super::conn_state::REJECT_AFTER;
use super::handshake_mgr::CachedPacket;
use super::path::{Remote, Snapshot};
use super::punch::IDLE_PUNCH_AFTER;
use super::relay::{RELAY_HEAD, RelayCache};
use super::session::{PeerTimers, Session};
use super::settings::RuntimeSettings;
use super::{Control, Node, Transmit, inc};
use crate::crypto::TAG_LEN;
use crate::obfs::{self, FRESH_FLOW_AFTER};
use crate::packet::create_reject_packet;
use crate::packet::gso::Segmenter;
use crate::time::Now;
use crate::wire::{FRAME_LEN, HEADER_LEN, Inner};

/// Anti-amplification: the largest test message to an unconfirmed remote,
/// a `TestReply` naming one address (count byte, longest candidate) with an
/// empty block, unpadded, fits
/// [`UNCONFIRMED_MAX`](super::path::UNCONFIRMED_MAX); a `TestRequest`
/// carries the empty block alone ([`Node::send_test`]).
const _: () = assert!(
    HEADER_LEN
        + FRAME_LEN
        + 1
        + crate::codec::CAND_MAX_LEN
        + crate::codec::book::EMPTY_BLOCK.len()
        + TAG_LEN
        <= super::path::UNCONFIRMED_MAX
);

/// Control traffic fits every path promoted to: the largest `TestReply`,
/// `Punch`, and book message, even at `MAX_PAD`, stay within
/// [`RELAY_FULL`](super::path::RELAY_FULL), which
/// [`FULL_MIN`](super::path::FULL_MIN) floors the full size at.
const _: () = {
    use crate::codec::book::{MAX_BLOCK, MAX_BOOK_BODY};
    let full = super::path::RELAY_FULL as usize;
    assert!(super::path::FULL_MIN as usize == full);
    assert!(
        HEADER_LEN
            + FRAME_LEN
            + 1
            + crate::codec::CAND_MAX_LEN
            + MAX_BLOCK
            + obfs::MAX_PAD
            + TAG_LEN
            <= full
    );
    assert!(
        HEADER_LEN
            + FRAME_LEN
            + 1
            + super::path::MAX_CANDIDATES * crate::codec::CAND_MAX_LEN
            + obfs::MAX_PAD
            + TAG_LEN
            <= full
    );
    assert!(HEADER_LEN + FRAME_LEN + MAX_BOOK_BODY + obfs::MAX_PAD + TAG_LEN <= full);
};

/// Outbound message payload before encryption. Framed types receive a frame
/// header and random padding ([`crate::wire`]); [`Inner::Ip`] is sent unframed.
#[derive(Clone, Copy)]
pub(crate) struct Msg<'a> {
    pub kind: Inner,
    pub payload: &'a [u8],
    /// The exact wire size of the session packet (zero padding instead of
    /// random; at least what the payload needs): path probes and replies
    /// measure a path by it, and sends to an unconfirmed remote stay small.
    size: Option<u16>,
}

impl<'a> Msg<'a> {
    #[inline]
    pub fn new(kind: Inner, payload: &'a [u8]) -> Msg<'a> {
        Msg {
            kind,
            payload,
            size: None,
        }
    }

    /// A framed message whose session packet is exactly `size` bytes on the
    /// wire (or as small as its payload allows, if larger).
    pub fn sized(kind: Inner, payload: &'a [u8], size: u16) -> Msg<'a> {
        debug_assert!(kind.is_framed());
        Msg {
            size: Some(size),
            ..Msg::new(kind, payload)
        }
    }

    /// The plaintext length of a sized message with a `body`-byte payload.
    fn sized_plain(size: u16, body: usize) -> usize {
        usize::from(size)
            .saturating_sub(HEADER_LEN + TAG_LEN)
            .max(FRAME_LEN + body)
    }

    pub fn ip(packet: &'a [u8]) -> Msg<'a> {
        Msg::new(Inner::Ip, packet)
    }

    /// Serializes plaintext into `out` (at least [`Msg::max_plain_len`] bytes)
    /// and returns the written length.
    fn write_plain(&self, out: &mut [u8]) -> usize {
        match self.kind.byte() {
            Some(t) if self.kind.is_framed() => {
                let body = self.payload.len();
                out[0] = t;
                out[1..FRAME_LEN].copy_from_slice(&(body as u16).to_be_bytes());
                out[FRAME_LEN..FRAME_LEN + body].copy_from_slice(self.payload);
                let pad = match self.size {
                    Some(n) => Self::sized_plain(n, body) - FRAME_LEN - body,
                    None => obfs::frame_pad(self.kind),
                };
                out[FRAME_LEN + body..FRAME_LEN + body + pad].fill(0);
                FRAME_LEN + body + pad
            }
            _ => {
                out[..self.payload.len()].copy_from_slice(self.payload);
                self.payload.len()
            }
        }
    }

    pub fn max_plain_len(&self) -> usize {
        match self.size {
            Some(n) => Self::sized_plain(n, self.payload.len()),
            None if self.kind.is_framed() => FRAME_LEN + self.payload.len() + obfs::MAX_PAD,
            None => self.payload.len(),
        }
    }

    /// Minimum buffer size needed to seal this message, including relay overhead.
    pub fn buf_len(&self) -> usize {
        RELAY_HEAD + HEADER_LEN + self.max_plain_len() + 2 * TAG_LEN
    }
}

impl Node {
    /// Encrypts and sends `msg` on `hi` by `snap`, to `to` or else the
    /// snapshot's remote: directly, or through the relay a relay path names.
    /// Side-lane packets (probes, replies, punch requests) carry no
    /// acknowledgement. Allocates a temporary buffer if `buf` is too small.
    /// Returns true if a datagram was sent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_to(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        to: Option<Remote>,
        msg: Msg<'_>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) -> bool {
        if hi.expired(now.mono) {
            tracing::trace!(peer = %hi.peer(), local_index = hi.local_index, "session expired, dropping packet");
            return false;
        }
        let target = to.unwrap_or_else(|| snap.remote());
        let kind = msg.kind.rule_kind();
        let dest = if target == snap.remote() {
            Dest::Remote
        } else {
            Dest::Elsewhere
        };
        let hop = match target {
            Remote::Direct(_) => None,
            Remote::Relay(r) => match self.relay_hop(r, now.mono) {
                Some(h) => Some(h),
                None => {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no session with the relay, dropping packets", peer = %hi.peer(), relay = %r);
                    if let Some(data) = node::sent(kind, dest) {
                        hi.timers.on_send(now.mono, data);
                    }
                    self.queue_relay_connect(now, r);
                    return false;
                }
            },
            Remote::None => {
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no path for the tunnel, dropping packets", peer = %hi.peer());
                if let Some(data) = node::sent(kind, Dest::Relay) {
                    hi.timers.on_send(now.mono, data);
                }
                self.request_rehandshake(now, hi);
                return false;
            }
        };
        let mut tmp;
        let buf = if buf.len() < msg.buf_len() {
            tmp = vec![0u8; msg.buf_len()];
            &mut tmp[..]
        } else {
            buf
        };
        // Reserve leading space for the relay hop header when relaying.
        let base = if hop.is_some() { RELAY_HEAD } else { 0 };
        let c = match hi.next_counter(snap.generation()) {
            Ok(c) => c,
            Err(c) => {
                self.drop_exhausted(
                    hi,
                    c,
                    "Dropping outbound packets, tunnel message counter is exhausted",
                );
                return false;
            }
        };
        let pkt = &mut buf[base..];
        let len = msg.write_plain(&mut pkt[HEADER_LEN..]);
        self.mark_out(now, hi);
        let roams = kind.roams();
        // Only emit fresh-flow junk for non-probe traffic to a direct remote.
        let probe = matches!(kind, node::Kind::Probe | node::Kind::ProbeReply);
        let fresh = dest == Dest::Remote
            && !probe
            && hop.is_none()
            && hi
                .timers
                .fresh_flow(now.mono, FRESH_FLOW_AFTER, out.epoch());
        if let Some(data) = node::sent(kind, dest) {
            hi.timers.on_send(now.mono, data);
        }
        let ack = if roams {
            hi.tx_mark(c);
            hi.ack()
        } else {
            0
        };
        let n = match hi.cs.seal(hi.remote_index, c, ack, snap.tag(), pkt, len) {
            Ok(n) => {
                hi.traffic.on_tx(n);
                if roams {
                    hi.timers.on_tx_size(now.mono, n);
                }
                n
            }
            Err(e) => {
                crate::rate_limited!(ERROR, now.mono, hi.vpn_addr(), "failed to encrypt an outgoing packet", peer = %hi.peer(), error = %e, counter = c);
                return false;
            }
        };
        #[cfg(test)]
        {
            if roams && dest == Dest::Remote {
                data_obs(hi, target);
            }
            let sealed = &buf[base..base + n];
            if msg.kind == Inner::Ip {
                crate::wiretap::data_sent(sealed);
            }
            match msg.kind {
                Inner::PathProbe => crate::wiretap::record(crate::wiretap::Sent::PathProbe, sealed),
                Inner::PathProbeReply => {
                    crate::wiretap::record(crate::wiretap::Sent::PathProbeReply, sealed)
                }
                Inner::BookList | Inner::BookSummary | Inner::BookGet | Inner::BookCerts => {
                    crate::wiretap::record(crate::wiretap::Sent::Book(msg.kind), sealed)
                }
                _ => {}
            }
        }
        match (target, hop) {
            (Remote::Direct(dst), _) => {
                if fresh {
                    self.fresh_flow_junk(&hi.timers, dst, out);
                }
                out.send_udp(dst, &buf[..n]);
                true
            }
            (_, Some(via)) => match via.hop(now.mono) {
                Some(via_hi) => {
                    self.send_via_in_place(now, &via, via_hi, hi.vpn_addrs[0], buf, n, out)
                }
                None => false,
            },
            _ => false,
        }
    }

    /// Zero-copy TUN send path: encrypts plaintext at `buf[packet]` in place,
    /// wrapping with session (and optional relay hop) headers and tags.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_inside(
        &self,
        now: Now,
        snap: &Snapshot,
        hi: &Session,
        relays: &mut RelayCache,
        buf: &mut [u8],
        packet: Range<usize>,
        out: &mut dyn Transmit,
    ) {
        let (off, len) = (packet.start, packet.len());
        if off < HEADER_LEN || buf.len() < off + len + TAG_LEN {
            crate::rate_limited!(
                ERROR,
                now.mono,
                "",
                "tun packet buffer lacks headroom or tailroom",
                off,
                len,
                cap = buf.len()
            );
            inc(&self.stats.tun_drops);
            return;
        }
        // Leave enough tailroom for both inner and relay hop tags.
        let room = buf.len().saturating_sub(off + len + 2 * TAG_LEN);
        let pad = self.data_pad.pick(len, room);
        buf[off + len..off + len + pad].fill(0);
        let len = len + pad;
        // Check rekey before path lookup so sessions still rekey when no path exists.
        self.mark_out(now, hi);
        let Some(dst) = snap.direct() else {
            hi.timers.on_send(now.mono, true);
            self.send_inside_relayed(now, snap, hi, relays, buf, off, len, out);
            return;
        };
        let fresh = hi
            .timers
            .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, out.epoch());
        let start = off - HEADER_LEN;
        let pkt = &mut buf[start..off + len + TAG_LEN];
        let Some(n) = self.seal_inside(now, snap, hi, pkt, len) else {
            return;
        };
        if fresh {
            self.fresh_flow_junk(&hi.timers, dst, out);
        }
        #[cfg(test)]
        {
            data_obs(hi, snap.remote());
            crate::wiretap::data_sent(&pkt[..n]);
        }
        out.send_udp(dst, &pkt[..n]);
    }

    /// Segments and encrypts a GSO superpacket, writing directly into
    /// [`Transmit::udp_buffer`] slots when available or falling back to `scratch`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_inside_segments(
        &self,
        now: Now,
        snap: &Snapshot,
        hi: &Session,
        relays: &mut RelayCache,
        scratch: &mut [u8],
        segs: &Segmenter<'_>,
        out: &mut dyn Transmit,
    ) {
        self.mark_out(now, hi);
        let dst = snap.direct();
        match dst {
            Some(dst) => {
                if hi
                    .timers
                    .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, out.epoch())
                {
                    self.fresh_flow_junk(&hi.timers, dst, out);
                }
            }
            None => hi.timers.on_send(now.mono, true),
        }
        #[cfg(test)]
        if dst.is_some() {
            data_obs(hi, snap.remote());
        }
        let at = super::HEADROOM;
        // Use a single pad length across all segments (based on the first,
        // longest segment) so UDP GSO batches keep uniform segment size.
        let pad = self.data_pad.pick(segs.segment_len(0), usize::MAX);
        for i in 0..segs.count() {
            if let Some(dst) = dst {
                let need = at + segs.segment_len(i) + pad + TAG_LEN;
                if let Some(slot) = out.udp_buffer()
                    && slot.len() >= need
                {
                    let len = segs
                        .write(i, &mut slot[at..])
                        .expect("slot fits the segment");
                    slot[at + len..at + len + pad].fill(0);
                    let len = len + pad;
                    let start = at - HEADER_LEN;
                    let Some(n) = self.seal_inside(now, snap, hi, &mut slot[start..], len) else {
                        return;
                    };
                    #[cfg(test)]
                    crate::wiretap::data_sent(&slot[start..start + n]);
                    out.commit_udp_buffer(dst, start, n);
                    continue;
                }
            }
            let Some(len) = segs.write(i, scratch.get_mut(at..).unwrap_or_default()) else {
                crate::rate_limited!(
                    ERROR,
                    now.mono,
                    "",
                    "tun segment larger than the scratch buffer",
                    len = segs.segment_len(i)
                );
                inc(&self.stats.tun_drops);
                return;
            };
            if scratch.len() < at + len + pad + 2 * TAG_LEN {
                inc(&self.stats.tun_drops);
                return;
            }
            scratch[at + len..at + len + pad].fill(0);
            let len = len + pad;
            match dst {
                Some(dst) => {
                    let start = at - HEADER_LEN;
                    let Some(n) = self.seal_inside(now, snap, hi, &mut scratch[start..], len)
                    else {
                        return;
                    };
                    #[cfg(test)]
                    crate::wiretap::data_sent(&scratch[start..start + n]);
                    out.send_udp(dst, &scratch[start..start + n]);
                }
                None => self.send_inside_relayed(now, snap, hi, relays, scratch, at, len, out),
            }
        }
    }

    /// Sends configured obfuscation junk before the first packet on a fresh flow
    /// ([`PeerTimers::fresh_flow`]), flushing immediately before marking the flow
    /// open so subsequent packets cannot overtake it.
    #[cold]
    pub(crate) fn fresh_flow_junk(
        &self,
        timers: &PeerTimers,
        dst: SocketAddr,
        out: &mut dyn Transmit,
    ) {
        let settings = &self.settings;
        if settings.junk.count > 0 {
            tracing::trace!(udp_addr = %dst, "probably a new flow, junk first");
            settings.junk.send(|d| out.send_udp(dst, d));
            out.flush();
        }
        timers.opened(out.epoch());
    }

    #[inline]
    fn seal_inside(
        &self,
        now: Now,
        snap: &Snapshot,
        hi: &Session,
        pkt: &mut [u8],
        len: usize,
    ) -> Option<usize> {
        let c = match hi.next_counter(snap.generation()) {
            Ok(c) => c,
            Err(c) => {
                self.drop_exhausted(
                    hi,
                    c,
                    "Dropping outbound packets, tunnel message counter is exhausted",
                );
                return None;
            }
        };
        hi.tx_mark(c);
        match hi
            .cs
            .seal(hi.remote_index, c, hi.ack(), snap.tag(), pkt, len)
        {
            Ok(n) => {
                hi.traffic.on_tx(n);
                hi.timers.on_tx_size(now.mono, n);
                Some(n)
            }
            Err(e) => {
                tracing::error!(peer = %hi.peer(), error = %e, counter = c, "failed to encrypt an outgoing packet");
                None
            }
        }
    }

    #[cold]
    #[allow(clippy::too_many_arguments)]
    fn send_inside_relayed(
        &self,
        now: Now,
        snap: &Snapshot,
        hi: &Session,
        relays: &mut RelayCache,
        buf: &mut [u8],
        off: usize,
        len: usize,
        out: &mut dyn Transmit,
    ) {
        let peer = hi.vpn_addrs[0];
        let inner_at = RELAY_HEAD;
        let head = inner_at + HEADER_LEN;
        if off < head || buf.len() < off + len + 2 * TAG_LEN {
            crate::rate_limited!(
                ERROR,
                now.mono,
                "",
                "tun packet buffer lacks headroom or tailroom for a relay",
                off,
                len,
                cap = buf.len()
            );
            inc(&self.stats.tun_drops);
            return;
        }
        let Remote::Relay(relay) = snap.remote() else {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no path for the tunnel, dropping packets", peer = %hi.peer());
            inc(&self.stats.tun_drops);
            self.request_rehandshake(now, hi);
            return;
        };
        let via = relays.hop(&self.hostmap, relay, now.mono);
        let Some((via, via_hi)) = via.as_ref().and_then(|v| Some((v, v.hop(now.mono)?))) else {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no session with the relay, dropping packets", peer = %hi.peer(), %relay);
            inc(&self.stats.relay_drops);
            self.queue_relay_connect(now, relay);
            return;
        };
        let start = off - head;
        let frame = &mut buf[start..off + len + 2 * TAG_LEN];
        let Some(n) = self.seal_inside(now, snap, hi, &mut frame[inner_at..], len) else {
            return;
        };
        #[cfg(test)]
        data_obs(hi, snap.remote());
        self.send_via_in_place(now, via, via_hi, peer, frame, n, out);
    }

    #[inline]
    pub(crate) fn mark_out(&self, now: Now, hi: &Session) {
        if hi.rekey_due(now.mono) {
            self.request_rekey(now, hi);
        }
    }

    #[cold]
    pub(crate) fn on_first_rx(&self, now: Now, hi: &Arc<Session>, out: &mut dyn Transmit) {
        self.note_now(now);
        let mut ctl = self.control.lock();
        self.confirm_session(&mut ctl, now, hi, out);
    }

    /// Requests a time-based rekey for an initiator session (rate-limited per handshake timeout).
    #[cold]
    pub(crate) fn request_rekey(&self, now: Now, hi: &Session) {
        if hi.cs.initiator {
            self.queue_rekey(now, hi, super::tunnel::Why::Age);
        }
    }

    /// Requests a re-handshake from either side when a tunnel has neither remote nor relay.
    #[cold]
    pub(crate) fn request_rehandshake(&self, now: Now, hi: &Session) {
        self.queue_rekey(now, hi, super::tunnel::Why::NoPath);
    }

    fn queue_rekey(&self, now: Now, hi: &Session, why: super::tunnel::Why) {
        if !hi.take_rekey_try(now.mono, self.settings.rekey_retry) {
            return;
        }
        let mut q = self.rekeys.lock();
        if !q.iter().any(|r| r.0 == hi.local_index) {
            q.push((hi.local_index, why));
        }
        drop(q);
        self.wake_at(now.mono);
    }

    pub(crate) fn run_rekey_requests(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let requests = std::mem::take(&mut *self.rekeys.lock());
        for (idx, why) in requests {
            let Some(hi) = self.hostmap.by_index(idx) else {
                continue;
            };
            self.start_rekey(ctl, now, &hi, why, out);
        }
    }

    pub(crate) fn drop_exhausted(&self, hi: &Session, c: u64, msg: &'static str) {
        inc(&self.stats.tx_exhausted);
        if c == REJECT_AFTER {
            tracing::warn!(peer = %hi.peer(), local_index = hi.local_index, "{msg}");
        }
    }

    pub(crate) fn send_test_request(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        self.send_test(now, hi, snap, Inner::TestRequest, None, buf, out);
    }

    /// Sends a keepalive (`TestRequest` while our route word polls, else
    /// `TestReply`; see [`clawbula_machines::node::keepalive`]).
    pub(crate) fn send_keepalive(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        let kind = test_kind(clawbula_machines::node::keepalive(snap.tag().poll));
        self.send_test(now, hi, snap, kind, None, buf, out);
    }

    /// Sends a `TestRequest` (carrying our `book_block`) or a `TestReply`
    /// (carrying `seen`, the address we see the peer at, and the block). To
    /// a remote that has not answered since we moved to it (see
    /// `Gates::confirmed`; it may be a victim's address), the block is empty and the packet unpadded,
    /// within [`UNCONFIRMED_MAX`](super::path::UNCONFIRMED_MAX) bytes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_test(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        kind: Inner,
        seen: Option<SocketAddr>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) -> bool {
        let small = !snap.gates.confirmed;
        let block = if small {
            crate::codec::book::EMPTY_BLOCK.to_vec()
        } else {
            self.book_block()
        };
        let body = if kind == Inner::TestRequest {
            block
        } else {
            let mut b = Vec::with_capacity(32 + block.len());
            crate::codec::book::encode_test_reply(&mut b, seen.as_slice(), &block);
            b
        };
        let msg = if small {
            Msg::sized(kind, &body, 0)
        } else {
            Msg::new(kind, &body)
        };
        self.send_to(now, hi, snap, None, msg, buf, out)
    }

    /// Sends `msg` on the primary session for `vpn`, or starts a handshake and
    /// queues it if no unexpired session exists.
    pub(crate) fn send_or_queue(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        msg: Msg<'_>,
        out: &mut dyn Transmit,
    ) {
        let stats = &self.stats;
        let packet = CachedPacket {
            kind: msg.kind,
            packet: msg.payload.to_vec(),
            firewall: false,
        };
        let live = match self
            .hostmap
            .by_vpn_addr(vpn)
            .filter(|h| !h.expired(now.mono))
        {
            Some(hi) => Some(hi),
            None => self.start_handshake(ctl, now, vpn, out, |p| p.cache_packet(packet, stats)),
        };
        if let Some(hi) = live {
            let mut buf = vec![0u8; msg.buf_len()];
            let snap = hi.path.load();
            self.on_tunnel_send(now, &self.settings, &hi, &snap);
            self.send_to(now, &hi, &snap, None, msg, &mut buf, out);
        }
    }

    /// Outbound data-path hook: triggers path promotion checks, queues the path
    /// machine when suspicion arms, and requests a punch when resuming after
    /// [`IDLE_PUNCH_AFTER`]. No-op on lighthouses.
    #[inline]
    pub(crate) fn on_tunnel_send(
        &self,
        now: Now,
        settings: &RuntimeSettings,
        hi: &Session,
        snap: &Snapshot,
    ) {
        if settings.am_lighthouse {
            return;
        }
        self.promote_check(now, hi, snap);
        if hi.timers.take_armed() {
            self.queue_path(now, hi);
        }
        if hi.timers.take_idle_resume(now.mono, IDLE_PUNCH_AFTER) {
            self.idle_resume(now, hi);
        }
    }

    pub(crate) fn reject_inside(&self, packet: &[u8], reject: &mut [u8], out: &mut dyn Transmit) {
        if !self.firewall.outbound_send_reject() {
            return;
        }
        if let Some(n) = create_reject_packet(packet, reject) {
            out.write_tun(&reject[..n]);
        }
    }

    /// Always writes an ICMP/TCP reject back to TUN regardless of
    /// `firewall.outbound_action`.
    pub(crate) fn reject_unroutable(
        &self,
        packet: &[u8],
        reject: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        if let Some(n) = create_reject_packet(packet, reject) {
            out.write_tun(&reject[..n]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reject_outside(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        packet: &[u8],
        reject: &mut [u8],
        scratch: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        // A remote that has not answered since we moved to it may be a
        // victim's address: it gets nothing of ours beyond
        // `UNCONFIRMED_MAX`, so no reject (an ICMP reject can exceed it).
        if !self.firewall.inbound_send_reject() || !snap.gates.confirmed {
            return;
        }
        let Some(n) = create_reject_packet(packet, reject) else {
            return;
        };
        self.send_to(now, hi, snap, None, Msg::ip(&reject[..n]), scratch, out);
    }
}

#[cfg(test)]
fn data_obs(hi: &Session, to: Remote) {
    crate::wiretap::path(hi.vpn_addrs[0], crate::wiretap::PathObs::Data { to });
}

pub(crate) fn test_kind(p: clawbula_machines::node::Packet) -> Inner {
    match p {
        clawbula_machines::node::Packet::TestReply => Inner::TestReply,
        _ => Inner::TestRequest,
    }
}
