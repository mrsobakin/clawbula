//! Outbound encryption and transmission helpers for control messages and the TUN fast path.

use clawbula_machines::node::{self, Dest, Route};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

use super::conn_state::REJECT_AFTER;
use super::handshake_mgr::CachedPacket;
use super::path::Snapshot;
use super::punch::IDLE_PUNCH_AFTER;
use super::relay::{RELAY_HEAD, RelayCache, pick_hop};
use super::session::{PeerTimers, Session};
use super::settings::RuntimeSettings;
use super::{Control, Node, Transmit, inc};
use crate::crypto::TAG_LEN;
use crate::obfs::{self, FRESH_FLOW_AFTER};
use crate::packet::create_reject_packet;
use crate::packet::gso::Segmenter;
use crate::time::Now;
use crate::wire::{FRAME_LEN, HEADER_LEN, Inner};

/// Outbound message payload before encryption. Framed types receive a frame
/// header and random padding ([`crate::wire`]); [`Inner::Ip`] is sent unframed.
#[derive(Clone, Copy)]
pub(crate) struct Msg<'a> {
    pub kind: Inner,
    pub payload: &'a [u8],
    /// Caps wire size to [`obfs::FIRST_MAX_LEN`] for messages that may open a flow.
    first: bool,
}

impl<'a> Msg<'a> {
    #[inline]
    pub fn new(kind: Inner, payload: &'a [u8]) -> Msg<'a> {
        Msg {
            kind,
            payload,
            first: false,
        }
    }

    /// Marks the message as a potential flow opener (e.g. path probes), capping
    /// its padded wire length to [`obfs::FIRST_MAX_LEN`].
    pub fn first(kind: Inner, payload: &'a [u8]) -> Msg<'a> {
        Msg {
            kind,
            payload,
            first: true,
        }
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
                let pad = obfs::frame_pad(self.kind, self.first, body);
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
        if self.kind.is_framed() {
            FRAME_LEN + self.payload.len() + obfs::MAX_PAD
        } else {
            self.payload.len()
        }
    }

    /// Minimum buffer size needed to seal this message, including relay overhead.
    pub fn buf_len(&self) -> usize {
        RELAY_HEAD + HEADER_LEN + self.max_plain_len() + 2 * TAG_LEN
    }
}

impl Node {
    /// Encrypts and sends `msg` on `hi` using `snap`'s path clock, targeting
    /// `remote`, `snap.remote()`, or a relay hop. Allocates a temporary buffer
    /// if `buf` is too small. Returns true if a datagram was sent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_to(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        remote: Option<SocketAddr>,
        msg: Msg<'_>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) -> bool {
        self.send_session(now, hi, snap, remote, false, msg, buf, out)
    }

    /// Like [`Node::send_to`], but forces transmission through a relay hop even
    /// when a direct remote exists.
    pub(crate) fn send_relayed(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        msg: Msg<'_>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) -> bool {
        self.find_relay(hi, now.mono).is_some()
            && self.send_session(now, hi, snap, None, true, msg, buf, out)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_session(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        remote: Option<SocketAddr>,
        relayed: bool,
        msg: Msg<'_>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) -> bool {
        if hi.expired(now.mono) {
            tracing::trace!(peer = %hi.peer(), local_index = hi.local_index, "session expired, dropping packet");
            return false;
        }
        let dst = if relayed {
            None
        } else {
            remote.or_else(|| snap.remote())
        };
        let relay = match node::route(dst, || self.find_relay(hi, now.mono)) {
            Route::To(_) => None,
            Route::Relay(r) => Some(r),
            Route::Nowhere => {
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no remote and no relay for the tunnel, dropping packets", peer = %hi.peer());
                if let Some(data) = node::sent(msg.kind.rule_kind(), Dest::Relay) {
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
        let base = if relay.is_some() { RELAY_HEAD } else { 0 };
        let c = match hi.cs.next_message_counter() {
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
        // Only emit fresh-flow junk for non-probe traffic to the active remote.
        let dest = match dst {
            Some(d) if snap.remote() == Some(d) => Dest::Remote,
            Some(_) => Dest::Elsewhere,
            None => Dest::Relay,
        };
        let kind = msg.kind.rule_kind();
        let probe = matches!(kind, node::Kind::Probe | node::Kind::ProbeReply);
        let fresh = dest == Dest::Remote
            && !probe
            && hi
                .timers
                .fresh_flow(now.mono, FRESH_FLOW_AFTER, out.epoch());
        if let Some(data) = node::sent(kind, dest) {
            hi.timers.on_send(now.mono, data);
        }
        hi.tx_mark(c);
        let n = match hi
            .cs
            .seal(hi.remote_index, c, hi.ack(), snap.clock(), pkt, len)
        {
            Ok(n) => {
                hi.traffic.on_tx(n);
                n
            }
            Err(e) => {
                crate::rate_limited!(ERROR, now.mono, hi.vpn_addr(), "failed to encrypt an outgoing packet", peer = %hi.peer(), error = %e, counter = c);
                return false;
            }
        };
        match (dst, relay) {
            (Some(dst), _) => {
                #[cfg(test)]
                if !msg.kind.is_path_probe() && dest == Dest::Remote {
                    data_obs(hi, dst);
                }
                #[cfg(test)]
                if msg.kind == Inner::Ip {
                    crate::wiretap::data_sent(&buf[..n]);
                }
                #[cfg(test)]
                match msg.kind {
                    Inner::PathProbe => {
                        crate::wiretap::record(crate::wiretap::Sent::PathProbe, &buf[..n])
                    }
                    Inner::PathProbeReply => {
                        crate::wiretap::record(crate::wiretap::Sent::PathProbeReply, &buf[..n])
                    }
                    Inner::BookList | Inner::BookSummary | Inner::BookGet | Inner::BookCerts => {
                        crate::wiretap::record(crate::wiretap::Sent::Book(msg.kind), &buf[..n])
                    }
                    _ => {}
                }
                if fresh {
                    self.fresh_flow_junk(&hi.timers, dst, out);
                }
                out.send_udp(dst, &buf[..n]);
                true
            }
            (None, Some(via)) => match via.hop(now.mono) {
                Some(via_hi) => {
                    self.send_via_in_place(now, &via, via_hi, hi.vpn_addrs[0], buf, n, out)
                }
                None => false,
            },
            (None, None) => false,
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
        let Some(dst) = snap.remote() else {
            hi.timers.on_send(now.mono, true);
            self.send_inside_relayed(now, snap, hi, relays, buf, off, len, out);
            return;
        };
        let fresh = hi
            .timers
            .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, out.epoch());
        let start = off - HEADER_LEN;
        let pkt = &mut buf[start..off + len + TAG_LEN];
        let Some(n) = self.seal_inside(snap, hi, pkt, len) else {
            return;
        };
        if fresh {
            self.fresh_flow_junk(&hi.timers, dst, out);
        }
        #[cfg(test)]
        {
            data_obs(hi, dst);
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
        let dst = snap.remote();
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
        if let Some(dst) = dst {
            data_obs(hi, dst);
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
                    let Some(n) = self.seal_inside(snap, hi, &mut slot[start..], len) else {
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
                    let Some(n) = self.seal_inside(snap, hi, &mut scratch[start..], len) else {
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
        let settings = self.settings.load();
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
        snap: &Snapshot,
        hi: &Session,
        pkt: &mut [u8],
        len: usize,
    ) -> Option<usize> {
        let c = match hi.cs.next_message_counter() {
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
            .seal(hi.remote_index, c, hi.ack(), snap.clock(), pkt, len)
        {
            Ok(n) => {
                hi.traffic.on_tx(n);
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
        let via = pick_hop(&hi.relay_state.load(), now.mono, |r| {
            relays.hop(&self.hostmap, r, now.mono)
        });
        let Some((via, via_hi)) = via.as_ref().and_then(|v| Some((v, v.hop(now.mono)?))) else {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "no remote and no relay for the tunnel, dropping packets", peer = %hi.peer());
            inc(&self.stats.relay_drops);
            self.request_rehandshake(now, hi);
            return;
        };
        let start = off - head;
        let frame = &mut buf[start..off + len + 2 * TAG_LEN];
        let Some(n) = self.seal_inside(snap, hi, &mut frame[inner_at..], len) else {
            return;
        };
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
        if !hi.take_rekey_try(now.mono, self.settings.load().rekey_retry) {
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
        let (body, generation) = self.test_request_body();
        let msg = Msg::new(Inner::TestRequest, &body);
        if self.send_to(now, hi, snap, None, msg, buf, out) {
            hi.advert_sent(generation);
        }
    }

    /// Sends a keepalive (`TestRequest` if our latest move is still unheard, else
    /// `TestReply`; see [`clawbula_machines::node::keepalive`]). A request
    /// carries our `book_block`; a reply carries `0x00 | book_block` only
    /// while the advert is due on this session ([`Session::advert_due`]).
    /// The session counts the advert sent only if the packet went out.
    pub(crate) fn send_keepalive(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        heard: bool,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        let kind = test_kind(clawbula_machines::node::keepalive(heard));
        let (body, generation) = match kind {
            Inner::TestRequest => {
                let (b, g) = self.test_request_body();
                (b, Some(g))
            }
            _ => self.keepalive_body(hi),
        };
        if self.send_to(now, hi, snap, None, Msg::new(kind, &body), buf, out)
            && let Some(g) = generation
        {
            hi.advert_sent(g);
        }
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
            self.on_tunnel_send(now, &self.settings.load(), &hi, &snap);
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
        if !self.firewall.load().outbound_send_reject() {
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
        if !self.firewall.load().inbound_send_reject() {
            return;
        }
        let Some(n) = create_reject_packet(packet, reject) else {
            return;
        };
        self.send_to(now, hi, snap, None, Msg::ip(&reject[..n]), scratch, out);
    }
}

#[cfg(test)]
fn data_obs(hi: &Session, dst: SocketAddr) {
    crate::wiretap::path(
        hi.vpn_addrs[0],
        crate::wiretap::PathObs::Data {
            to: super::path::Remote::Direct(dst),
        },
    );
}

pub(crate) fn test_kind(p: clawbula_machines::node::Packet) -> Inner {
    match p {
        clawbula_machines::node::Packet::TestReply => Inner::TestReply,
        _ => Inner::TestRequest,
    }
}
