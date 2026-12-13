//! Outbound encryption and transmission helpers for control messages and the TUN fast path.

use super::inside::Payload;
use clawbula_machines::node::{self, Dest};
use std::net::{IpAddr, SocketAddr};

use super::handshake_mgr::CachedPacket;
use super::path::{Remote, Snapshot};
use super::punch::IDLE_PUNCH_AFTER;
use super::relay::RELAY_HEAD;
use super::session::{PeerShared, Session};
use super::{Control, Env, Transmit};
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

impl Env {
    /// Encrypts and sends `msg` on session `hid` by `snap`, to `to` or else
    /// the snapshot's remote: directly, or through the relay a relay path
    /// names. Side-lane packets (probes, replies, punch requests) carry no
    /// acknowledgement. Grows `buf` if it is too small. Returns true if a
    /// datagram was sent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_to(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &Snapshot,
        to: Option<Remote>,
        msg: Msg<'_>,
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) -> bool {
        let Some(hi) = ctl.hostmap.get(hid) else {
            return false;
        };
        if hi.expired(now.mono) {
            tracing::trace!(peer = %hi.peer(), local_index = hi.local_index, "session expired, dropping packet");
            return false;
        }
        let vpn = hi.vpn_addrs[0];
        let target = to.unwrap_or_else(|| snap.remote());
        let kind = msg.kind.rule_kind();
        let dest = if target == snap.remote() {
            Dest::Remote
        } else {
            Dest::Elsewhere
        };
        let hop = match target {
            Remote::Direct(_) => None,
            Remote::Relay(r) => match self.relay_hop(ctl, r, now.mono) {
                Some(h) => Some(h),
                None => {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no session with the relay, dropping packets", peer = %hi.peer(), relay = %r);
                    if let Some(data) = node::sent(kind, dest)
                        && let Some(sh) = ctl.shared_of_mut(hid)
                    {
                        sh.timers.on_send(now.mono, data);
                    }
                    self.queue_relay_connect(ctl, now, r);
                    return false;
                }
            },
            Remote::None => {
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no path for the tunnel, dropping packets", peer = %hi.peer());
                if let Some(data) = node::sent(kind, Dest::Relay)
                    && let Some(sh) = ctl.shared_of_mut(hid)
                {
                    sh.timers.on_send(now.mono, data);
                }
                self.request_rehandshake(ctl, now, hid);
                return false;
            }
        };
        if buf.len() < msg.buf_len() {
            buf.resize(msg.buf_len(), 0);
        }
        // Reserve leading space for the relay hop header when relaying.
        let base = if hop.is_some() { RELAY_HEAD } else { 0 };
        let Control { hostmap, stats, .. } = ctl;
        let Some((hi, sh)) = hostmap.sp(hid) else {
            return false;
        };
        let pkt = &mut buf[base..];
        let len = msg.write_plain(&mut pkt[HEADER_LEN..]);
        let roams = kind.roams();
        // Only emit fresh-flow junk for non-probe traffic to a direct remote.
        let probe = matches!(kind, node::Kind::Probe | node::Kind::ProbeReply);
        let fresh = dest == Dest::Remote
            && !probe
            && hop.is_none()
            && sh
                .timers
                .fresh_flow(now.mono, FRESH_FLOW_AFTER, out.epoch());
        if let Some(data) = node::sent(kind, dest) {
            sh.timers.on_send(now.mono, data);
        }
        let rekey = self.rekey_on_send(hi, sh, now);
        let Some(counted) = count_frame(hi, sh, snap, now, len, roams, stats) else {
            if rekey {
                self.push_rekey(ctl, hid, super::tunnel::Why::Age);
            }
            return false;
        };
        let n = match counted.seal(pkt, len) {
            Ok(n) => n,
            Err(e) => {
                crate::rate_limited!(ERROR, now.mono, hi.vpn_addr(), "failed to encrypt an outgoing packet", peer = %hi.peer(), error = %e, counter = counted.counter);
                if rekey {
                    self.push_rekey(ctl, hid, super::tunnel::Why::Age);
                }
                return false;
            }
        };
        #[cfg(test)]
        {
            if roams && dest == Dest::Remote {
                data_obs(vpn, target);
            }
            let sealed = &buf[base..base + n];
            if msg.kind == Inner::Ip {
                crate::wiretap::data_sent(sealed, hi.cs.keys().sent_on(hi.remote_index));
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
        if rekey {
            self.push_rekey(ctl, hid, super::tunnel::Why::Age);
        }
        match (target, hop) {
            (Remote::Direct(dst), _) => {
                if fresh && let Some(sh) = ctl.shared_of_mut(hid) {
                    self.fresh_flow_junk(sh, dst, out);
                }
                out.send_udp(dst, &buf[..n]);
                true
            }
            (_, Some(via)) => self.send_via_in_place(ctl, now, &via, vpn, buf, n, out),
            _ => false,
        }
    }

    /// Pad an ordinary packet in place. For GSO use one padding count
    /// across all segments so their wire lengths stay uniform.
    pub(super) fn pad_inside<'a>(
        &self,
        input: Payload<'a>,
        now: Now,
        stats: &mut super::Stats,
    ) -> Option<Padded<'a>> {
        let (buf, packet) = match input {
            Payload::Packet(buf, packet) => (buf, packet),
            Payload::Segments(segs) => {
                let pad = self.data_pad.pick(segs.segment_len(0), usize::MAX);
                return Some(Padded::Segments(segs, pad));
            }
        };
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
            stats.tun_drops += 1;
            return None;
        }
        // Leave enough tailroom for both inner and relay hop tags.
        let room = buf.len().saturating_sub(off + len + 2 * TAG_LEN);
        let pad = self.data_pad.pick(len, room);
        buf[off + len..off + len + pad].fill(0);
        Some(Padded::Packet(buf, off, len + pad))
    }

    /// Whether a send on session `hi` wants a rekey: an initiator's
    /// session past its age, at most once per `rekey_retry`.
    pub(crate) fn rekey_on_send(&self, hi: &Session, sh: &mut PeerShared, now: Now) -> bool {
        hi.rekey_due(now.mono)
            && hi.cs.initiator
            && sh.take_rekey_try(now.mono, self.settings.rekey_retry)
    }

    /// Both lock paths reserve counters and account for the whole send
    /// under the peer lock. The job carries everything needed to seal later.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_direct<'a>(
        &self,
        _: Clear,
        hi: &mut Session,
        sh: &mut PeerShared,
        snap: &Snapshot,
        dst: SocketAddr,
        input: Padded<'a>,
        now: Now,
        stats: &mut super::Stats,
        out: &mut dyn Transmit,
    ) -> Option<TunJob<'a>> {
        if sh
            .timers
            .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, out.epoch())
        {
            self.fresh_flow_junk(sh, dst, out);
        }
        #[cfg(test)]
        data_obs(hi.vpn_addrs[0], snap.remote());
        match input {
            Padded::Packet(buf, off, len) => {
                let c = count(hi, sh, snap, now, len, stats)?;
                Some(TunJob::One(c.job(
                    dst,
                    &mut buf[off - HEADER_LEN..off + len + TAG_LEN],
                    len,
                )))
            }
            Padded::Segments(segs, pad) => {
                let first = count(hi, sh, snap, now, segs.segment_len(0) + pad, stats)?;
                let mut n = 1;
                while n < segs.count() {
                    let Some(c) =
                        reserve(hi, sh, snap, now, segs.segment_len(n) + pad, true, stats)
                    else {
                        break;
                    };
                    debug_assert_eq!(c, first.counter + n as u64);
                    n += 1;
                }
                Some(TunJob::Segments {
                    first,
                    dst,
                    segs,
                    pad,
                    count: n,
                })
            }
        }
    }

    #[cold]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_relayed(
        &self,
        ctl: &mut Control,
        now: Now,
        snap: &Snapshot,
        hid: u32,
        input: Padded<'_>,
        scratch: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        let (segs, pad) = match input {
            Padded::Packet(buf, off, len) => {
                return self.send_inside_relayed(ctl, now, snap, hid, buf, off, len, out);
            }
            Padded::Segments(segs, pad) => (segs, pad),
        };
        let at = super::HEADROOM;
        for i in 0..segs.count() {
            let Some(len) = segs.write(i, scratch.get_mut(at..).unwrap_or_default()) else {
                crate::rate_limited!(
                    ERROR,
                    now.mono,
                    "",
                    "tun segment larger than the scratch buffer",
                    len = segs.segment_len(i)
                );
                ctl.stats.tun_drops += 1;
                return;
            };
            if scratch.len() < at + len + pad + 2 * TAG_LEN {
                ctl.stats.tun_drops += 1;
                return;
            }
            scratch[at + len..at + len + pad].fill(0);
            self.send_inside_relayed(ctl, now, snap, hid, scratch, at, len + pad, out);
        }
    }

    /// Sends configured obfuscation junk before the first packet on a fresh flow
    /// ([`PeerTimers::fresh_flow`](super::session::PeerTimers::fresh_flow)),
    /// flushing immediately before marking the flow open so subsequent
    /// packets cannot overtake it.
    #[cold]
    pub(crate) fn fresh_flow_junk(
        &self,
        sh: &mut PeerShared,
        dst: SocketAddr,
        out: &mut dyn Transmit,
    ) {
        let settings = &self.settings;
        if settings.junk.count > 0 {
            tracing::trace!(udp_addr = %dst, "probably a new flow, junk first");
            settings.junk.send(|d| out.send_udp(dst, d));
            out.flush();
        }
        sh.timers.opened(out.epoch());
    }

    /// [`count`], then seals the plaintext at
    /// `pkt[HEADER_LEN..HEADER_LEN + len]` in place: the wire length.
    #[inline]
    fn seal_inside(
        &self,
        ctl: &mut Control,
        now: Now,
        snap: &Snapshot,
        hid: u32,
        pkt: &mut [u8],
        len: usize,
    ) -> Option<usize> {
        if pkt.len() < HEADER_LEN + len + TAG_LEN {
            return None;
        }
        let Control { hostmap, stats, .. } = ctl;
        let (hi, sh) = hostmap.sp(hid)?;
        let c = count(hi, sh, snap, now, len, stats)?;
        match c.seal(pkt, len) {
            Ok(n) => Some(n),
            Err(e) => {
                tracing::error!(error = %e, counter = c.counter, "failed to encrypt an outgoing packet");
                None
            }
        }
    }

    #[cold]
    #[allow(clippy::too_many_arguments)]
    fn send_inside_relayed(
        &self,
        ctl: &mut Control,
        now: Now,
        snap: &Snapshot,
        hid: u32,
        buf: &mut [u8],
        off: usize,
        len: usize,
        out: &mut dyn Transmit,
    ) {
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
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
            ctl.stats.tun_drops += 1;
            return;
        }
        let Remote::Relay(relay) = snap.remote() else {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no path for the tunnel, dropping packets", peer = %hi.peer());
            ctl.stats.tun_drops += 1;
            self.request_rehandshake(ctl, now, hid);
            return;
        };
        let Some(via) = self.relay_hop(ctl, relay, now.mono) else {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no session with the relay, dropping packets", peer = %hi.peer(), %relay);
            ctl.stats.relay_drops += 1;
            self.queue_relay_connect(ctl, now, relay);
            return;
        };
        let start = off - head;
        let frame = &mut buf[start..off + len + 2 * TAG_LEN];
        let Some(n) = self.seal_inside(ctl, now, snap, hid, &mut frame[inner_at..], len) else {
            return;
        };
        #[cfg(test)]
        data_obs(peer, snap.remote());
        self.send_via_in_place(ctl, now, &via, peer, frame, n, out);
    }

    /// Requests a time-based rekey for an initiator session (rate-limited per handshake timeout).
    #[cfg(test)]
    pub(crate) fn request_rekey(&self, ctl: &mut Control, now: Now, hid: u32) {
        if ctl.hostmap.get(hid).is_some_and(|h| h.cs.initiator) {
            self.queue_rekey(ctl, now, hid, super::tunnel::Why::Age);
        }
    }

    /// Requests a re-handshake from either side when a tunnel has neither remote nor relay.
    #[cold]
    pub(crate) fn request_rehandshake(&self, ctl: &mut Control, now: Now, hid: u32) {
        self.queue_rekey(ctl, now, hid, super::tunnel::Why::NoPath);
    }

    fn queue_rekey(&self, ctl: &mut Control, now: Now, hid: u32, why: super::tunnel::Why) {
        let gap = self.settings.rekey_retry;
        if !ctl
            .shared_of_mut(hid)
            .is_some_and(|sh| sh.take_rekey_try(now.mono, gap))
        {
            return;
        }
        self.push_rekey(ctl, hid, why);
    }

    /// Queues a rekey of `hid` for the next timeout (once).
    pub(crate) fn push_rekey(&self, ctl: &mut Control, hid: u32, why: super::tunnel::Why) {
        if !ctl.rekeys.iter().any(|r| r.0 == hid) {
            ctl.rekeys.push((hid, why));
            ctl.deadline_moved();
        }
    }

    pub(crate) fn run_rekey_requests(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let requests = std::mem::take(&mut ctl.rekeys);
        for (idx, why) in requests {
            if ctl.hostmap.by_index(idx).is_none() {
                continue;
            }
            self.start_rekey(ctl, now, idx, why, out);
        }
    }

    pub(crate) fn send_test_request(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &Snapshot,
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        self.send_test(ctl, now, hid, snap, Inner::TestRequest, None, buf, out);
    }

    /// Sends a keepalive (`TestRequest` while our route word polls, else
    /// `TestReply`; see [`clawbula_machines::node::keepalive`]).
    pub(crate) fn send_keepalive(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &Snapshot,
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        let kind = test_kind(clawbula_machines::node::keepalive(snap.tag().poll));
        self.send_test(ctl, now, hid, snap, kind, None, buf, out);
    }

    /// Sends a `TestRequest` (carrying our `book_block`) or a `TestReply`
    /// (carrying `seen`, the address we see the peer at, and the block). To
    /// a remote that has not answered since we moved to it (see
    /// `Gates::confirmed`; it may be a victim's address), the block is empty and the packet unpadded,
    /// within [`UNCONFIRMED_MAX`](super::path::UNCONFIRMED_MAX) bytes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_test(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &Snapshot,
        kind: Inner,
        seen: Option<SocketAddr>,
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) -> bool {
        let small = !snap.gates.confirmed;
        let block = if small {
            crate::codec::book::EMPTY_BLOCK.to_vec()
        } else {
            self.book_block(ctl)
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
        self.send_to(ctl, now, hid, snap, None, msg, buf, out)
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
        let packet = CachedPacket {
            kind: msg.kind,
            packet: msg.payload.to_vec(),
            firewall: false,
        };
        let live = match ctl
            .hostmap
            .session_by_vpn(vpn)
            .filter(|h| !h.expired(now.mono))
        {
            Some(hi) => Some(hi.local_index),
            None => {
                self.start_handshake(ctl, now, vpn, out, |p, stats| p.cache_packet(packet, stats))
            }
        };
        if let Some(hid) = live
            && let Some(snap) = ctl.snap_of(hid)
        {
            let mut buf = vec![0u8; msg.buf_len()];
            let _: Clear = self.on_tunnel_send(ctl, now, hid, &snap, out);
            self.send_to(ctl, now, hid, &snap, None, msg, &mut buf, out);
        }
    }

    /// Outbound data-path hook: runs what the send wants of the peer's
    /// machines ([`Env::send_wants`]: a promotion check, a punch when
    /// traffic resumes after [`IDLE_PUNCH_AFTER`]) and queues the path
    /// machine when suspicion arms. No-op on lighthouses. Returns the proof
    /// that nothing is wanted any more, which a direct send needs.
    #[inline]
    pub(crate) fn on_tunnel_send(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &Snapshot,
        out: &mut dyn Transmit,
    ) -> Clear {
        let wants = match ctl
            .shared_of_mut(hid)
            .map(|sh| self.send_wants(sh, snap, now))
        {
            Some(Wants::Steps(w)) => w,
            _ => SendWants::default(),
        };
        if self.settings.am_lighthouse {
            return Clear(());
        }
        let SendWants { promote, idle } = wants;
        if promote {
            self.promote_check(ctl, now, hid, snap, out);
        }
        let Some(sh) = ctl.shared_of_mut(hid) else {
            return Clear(());
        };
        let armed = sh.timers.take_armed();
        let idle = idle && sh.timers.take_idle_resume(now.mono, IDLE_PUNCH_AFTER);
        if armed {
            self.queue_path(ctl, now, hid);
        }
        if idle {
            self.idle_resume(ctl, now, hid, out);
        }
        Clear(())
    }

    /// What a data send asks of the peer's machines, read before anything
    /// changes: a promotion check due ([`Env::promote_check`]), or traffic
    /// resuming after [`IDLE_PUNCH_AFTER`] (a punch request). Both are peer
    /// steps; nothing on lighthouses. A step on the peer's cell may send
    /// only on [`Wants::Clear`].
    pub(crate) fn send_wants(&self, sh: &PeerShared, snap: &Snapshot, now: Now) -> Wants {
        if self.settings.am_lighthouse {
            return Wants::Clear(Clear(()));
        }
        let w = SendWants {
            promote: sh.path.is_check_due(snap, now.mono),
            idle: sh.timers.idle_resume_due(now.mono, IDLE_PUNCH_AFTER),
        };
        if w.none() {
            Wants::Clear(Clear(()))
        } else {
            Wants::Steps(w)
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
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &Snapshot,
        packet: &[u8],
        reject: &mut [u8],
        scratch: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        // A remote that has not answered since we moved to it may be a
        // victim's address: it gets nothing of ours beyond
        // `UNCONFIRMED_MAX`, so no reject (an ICMP reject can exceed it).
        if !self.firewall.inbound_send_reject() || !snap.gates.confirmed {
            return;
        }
        if let Remote::Direct(_) = snap.remote() {
            // As a step on the peer's cell sends it ([`Env::reply`]).
            let Control { hostmap, stats, .. } = &mut *ctl;
            let Some((hi, sh)) = hostmap.sp(hid) else {
                return;
            };
            if let Some((reply, rekey)) = self.reply(hi, sh, snap, packet, now, stats, out) {
                reply.send(out);
                if rekey {
                    self.push_rekey(ctl, hid, super::tunnel::Why::Age);
                }
            }
            return;
        }
        let Some(n) = create_reject_packet(packet, reject) else {
            return;
        };
        self.send_to(
            ctl,
            now,
            hid,
            snap,
            None,
            Msg::ip(&reject[..n]),
            scratch,
            out,
        );
    }

    /// A reject of `packet` (an inbound packet the firewall dropped) back
    /// on session `hi` to its peer's confirmed direct remote, for both sides
    /// of the locks: as [`Env::send_to`] sends an IP message there (the
    /// flow's timers, fresh-flow junk first, its counter and accounting),
    /// to seal later. With whether the session wants a rekey. `None`: no
    /// reject (not configured, or no confirmed direct remote: a relayed
    /// reject is the node's, [`Env::reject_outside`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reply(
        &self,
        hi: &mut Session,
        sh: &mut PeerShared,
        snap: &Snapshot,
        packet: &[u8],
        now: Now,
        stats: &mut super::Stats,
        out: &mut dyn Transmit,
    ) -> Option<(Reply, bool)> {
        let Remote::Direct(dst) = snap.remote() else {
            return None;
        };
        if !self.firewall.inbound_send_reject() || !snap.gates.confirmed || hi.expired(now.mono) {
            return None;
        }
        let max = crate::packet::MAX_REJECT_PACKET_SIZE;
        let mut buf = vec![0u8; HEADER_LEN + max + TAG_LEN];
        let len = create_reject_packet(packet, &mut buf[HEADER_LEN..HEADER_LEN + max])?;
        buf.truncate(HEADER_LEN + len + TAG_LEN);
        let rekey = self.rekey_on_send(hi, sh, now);
        if sh
            .timers
            .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, out.epoch())
        {
            self.fresh_flow_junk(sh, dst, out);
        }
        let counted = count(hi, sh, snap, now, len, stats)?;
        Some((
            Reply {
                dst,
                counted,
                buf,
                len,
            },
            rekey,
        ))
    }
}

/// A reply planned ([`Env::reply`]) and owned, to seal after every lock.
pub(crate) struct Reply {
    dst: SocketAddr,
    counted: Counted,
    buf: Vec<u8>,
    len: usize,
}

impl Reply {
    /// Seals and sends it.
    pub(crate) fn send(mut self, out: &mut dyn Transmit) {
        self.counted
            .job(self.dst, &mut self.buf, self.len)
            .send(out);
    }
}

/// What a data send asks of the peer's machines ([`Env::send_wants`]).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SendWants {
    pub promote: bool,
    pub idle: bool,
}

impl SendWants {
    /// Whether nothing is wanted. Every field is bound by name, so a want
    /// left out of the decision does not compile (an unused binding,
    /// denied), and neither does a new want until it is decided.
    fn none(&self) -> bool {
        let SendWants { promote, idle } = self;
        !(*promote || *idle)
    }
}

/// What a send wants of the peer's machines ([`Env::send_wants`]).
pub(crate) enum Wants {
    /// Nothing: a direct send may go.
    Clear(Clear),
    /// Steps only the node can run ([`Env::on_tunnel_send`]).
    Steps(SendWants),
}

/// Proof that a direct data send wants nothing of the peer's machines (or
/// that the node ran what it wanted): only [`Env::send_wants`] and
/// [`Env::on_tunnel_send`] make one, and [`Env::send_direct`] takes one.
pub(crate) struct Clear(());

/// Allocates the counter of a frame on session `hi` (of `len` plaintext bytes)
/// and accounts it as sent. `roams` is false for side-lane packets (probes,
/// replies, punch requests), which carry no acknowledgement and do not arm
/// dead-peer marks or big-packet sizing.
#[inline]
fn reserve(
    hi: &mut Session,
    sh: &mut PeerShared,
    snap: &Snapshot,
    now: Now,
    len: usize,
    roams: bool,
    stats: &mut super::Stats,
) -> Option<u64> {
    let c = match hi.next_counter(snap.generation()) {
        Ok(c) => c,
        Err(c) => {
            stats.tx_exhausted += 1;
            if c == super::conn_state::REJECT_AFTER {
                tracing::warn!(
                    peer = %hi.peer(),
                    local_index = hi.local_index,
                    "Dropping outbound packets, tunnel message counter is exhausted"
                );
            }
            return None;
        }
    };
    if roams {
        hi.tx_mark(sh.timers.armed_at(), c);
    }
    let n = HEADER_LEN + len + TAG_LEN;
    sh.traffic.on_tx(n);
    if roams {
        sh.timers.on_tx_size(now.mono, n);
    }
    Some(c)
}

#[inline]
pub(super) fn count(
    hi: &mut Session,
    sh: &mut PeerShared,
    snap: &Snapshot,
    now: Now,
    len: usize,
    stats: &mut super::Stats,
) -> Option<Counted> {
    count_frame(hi, sh, snap, now, len, true, stats)
}

#[inline]
fn count_frame(
    hi: &mut Session,
    sh: &mut PeerShared,
    snap: &Snapshot,
    now: Now,
    len: usize,
    roams: bool,
    stats: &mut super::Stats,
) -> Option<Counted> {
    let c = reserve(hi, sh, snap, now, len, roams, stats)?;
    Some(Counted::new(hi, snap, c, roams))
}

/// A counter and the immutable session state that must accompany it.
pub(super) struct Counted {
    keys: std::sync::Arc<super::SessionKeys>,
    remote_index: u32,
    counter: u64,
    ack: u64,
    tag: crate::wire::RouteTag,
}

impl Counted {
    fn new(hi: &Session, snap: &Snapshot, counter: u64, roams: bool) -> Self {
        Self {
            keys: hi.cs.keys().clone(),
            remote_index: hi.remote_index,
            counter,
            ack: if roams { hi.ack() } else { 0 },
            tag: snap.tag(),
        }
    }

    pub(super) fn seal(
        &self,
        buf: &mut [u8],
        len: usize,
    ) -> Result<usize, crate::crypto::CryptoError> {
        self.keys.seal(
            self.remote_index,
            self.counter,
            self.ack,
            self.tag,
            buf,
            len,
        )
    }

    /// The packet as a job to seal later.
    fn job(self, dst: SocketAddr, pkt: &mut [u8], len: usize) -> SealJob<'_> {
        SealJob {
            counted: self,
            dst,
            pkt,
            len,
            #[cfg(test)]
            data: true,
        }
    }

    /// A relay hop's frame (plaintext of `len` bytes) as a job to seal
    /// later.
    pub(super) fn hop_job(self, dst: SocketAddr, pkt: &mut [u8], len: usize) -> SealJob<'_> {
        SealJob {
            #[cfg(test)]
            data: false,
            ..self.job(dst, pkt, len)
        }
    }
}

#[cfg(test)]
fn data_obs(vpn: IpAddr, to: Remote) {
    crate::wiretap::path(vpn, crate::wiretap::PathObs::Data { to });
}

pub(crate) fn test_kind(p: clawbula_machines::node::Packet) -> Inner {
    match p {
        clawbula_machines::node::Packet::TestReply => Inner::TestReply,
        _ => Inner::TestRequest,
    }
}

/// Packet length includes its padding. Segments carry just the padding
/// count until the sink lends us a buffer for each one.
pub(super) enum Padded<'a> {
    Packet(&'a mut [u8], usize, usize),
    Segments(Segmenter<'a>, usize),
}

/// The job owns the only use of its reserved counters and the plaintext
/// they belong to. It carries the original keys across rekeys and reloads.
/// Dropping the job or failing to seal spends the counters all the same.
#[must_use]
pub(super) struct SealJob<'a> {
    counted: Counted,
    dst: SocketAddr,
    pkt: &'a mut [u8],
    len: usize,
    #[cfg(test)]
    data: bool,
}

impl<'a> SealJob<'a> {
    #[cfg(test)]
    pub(super) fn dst(&self) -> SocketAddr {
        self.dst
    }

    pub(super) fn seal(self) -> Option<&'a [u8]> {
        let c = self.counted;
        match c.seal(self.pkt, self.len) {
            Ok(n) => {
                #[cfg(test)]
                if self.data {
                    crate::wiretap::data_sent(&self.pkt[..n], c.keys.sent_on(c.remote_index));
                }
                Some(&self.pkt[..n])
            }
            Err(e) => {
                crate::rate_limited!(ERROR, crate::time::Instant::now(), "", "failed to encrypt an outgoing packet", error = %e, counter = c.counter);
                None
            }
        }
    }

    pub(super) fn send(self, out: &mut dyn Transmit) {
        let dst = self.dst;
        if let Some(bytes) = self.seal() {
            out.send_udp(dst, bytes);
        }
    }
}

#[must_use]
pub(super) enum TunJob<'a> {
    One(SealJob<'a>),
    /// The reserved prefix may be shorter than the input on exhaustion.
    Segments {
        first: Counted,
        dst: SocketAddr,
        segs: Segmenter<'a>,
        pad: usize,
        count: usize,
    },
}

impl TunJob<'_> {
    pub(super) fn send(self, scratch: &mut [u8], out: &mut impl Transmit) {
        let (mut c, dst, segs, pad, count) = match self {
            Self::One(job) => return job.send(out),
            Self::Segments {
                first,
                dst,
                segs,
                pad,
                count,
            } => (first, dst, segs, pad, count),
        };
        out.unlocked(count);
        let first = c.counter;
        for i in 0..count {
            let need = HEADER_LEN + segs.segment_len(i) + pad + TAG_LEN;
            if out.udp_buffer().is_none_or(|s| s.len() < need) {
                out.unlocked(count - i);
            }
            let slot = out.udp_buffer().filter(|s| s.len() >= need);
            let borrowed = slot.is_some();
            let buf = slot.unwrap_or(scratch);
            c.counter = first + i as u64;
            let result = buf
                .get_mut(HEADER_LEN..need)
                .and_then(|b| segs.write(i, b))
                .ok_or(crate::crypto::CryptoError::BufferTooSmall)
                .and_then(|len| {
                    buf[HEADER_LEN + len..HEADER_LEN + len + pad].fill(0);
                    c.seal(buf, len + pad)
                });
            match result {
                Ok(n) => {
                    #[cfg(test)]
                    crate::wiretap::data_sent(&buf[..n], c.keys.sent_on(c.remote_index));
                    if borrowed {
                        out.commit_udp_buffer(dst, 0, n);
                    } else {
                        out.send_udp(dst, &scratch[..n]);
                    }
                }
                Err(e) => {
                    crate::rate_limited!(ERROR, crate::time::Instant::now(), "", "failed to encrypt an outgoing segment", error = %e);
                }
            }
        }
    }
}
