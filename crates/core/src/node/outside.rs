//! Inbound UDP datagram classification, session decryption, relay forwarding,
//! and handshake entry points.

use std::net::SocketAddr;
use std::sync::Arc;

use clawbula_machines::node::{Body, Kind, Packet, Probed};

use super::halves::{OrphanVia, PendingKind, fingerprint};
use super::path::{Clock, Event as PathEvent, Snapshot};
use super::peer::{Event, PeerEntry};
use super::peer_io::Step;
use super::relay::{RelayCache, Relayed, Via};
use super::send::Msg;
use super::session::Session;
use super::tunnel::Event as TunnelEvent;
use super::worker::{Bufs, HostCache, WorkerState};
use super::{Node, SortKey, Transmit, inc};
use crate::handshake::{cert_request, head_mac};
use crate::packet::ParsedPacket;
use crate::time::{Instant, Now};
use crate::wire::{self, HEADER_LEN, Inner};

/// How soon a second unopenable datagram from the same source makes a lone
/// PSK miss worth reporting.
const PSK_MISS_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);
/// Sources whose last PSK miss is remembered.
const MAX_PSK_MISSES: usize = 64;

/// The last datagram of message 1 length no PSK opened, per source: when,
/// and its first four bytes. Bounded at [`MAX_PSK_MISSES`] (expired entries
/// go first, then the oldest). A leaf lock.
#[derive(Default)]
pub(crate) struct PskMisses(std::collections::HashMap<std::net::IpAddr, (Instant, u32)>);

impl PskMisses {
    /// Records a miss from `source` on a datagram starting with `prefix`.
    /// True if a different datagram from the same source missed within
    /// [`PSK_MISS_WINDOW`] (a round's head and tail: the likely PSK
    /// mismatch); copies of one datagram (a tail along several paths) are
    /// not a repeat.
    fn note(&mut self, source: std::net::IpAddr, prefix: u32, now: Instant) -> bool {
        let recent = |t: Instant| now.saturating_duration_since(t) < PSK_MISS_WINDOW;
        let repeated = self
            .0
            .get(&source)
            .is_some_and(|&(t, p)| recent(t) && p != prefix);
        if !self.0.contains_key(&source) && self.0.len() >= MAX_PSK_MISSES {
            self.0.retain(|_, (t, _)| recent(*t));
            let oldest = self.0.iter().min_by_key(|(_, (t, _))| *t).map(|(a, _)| *a);
            if self.0.len() >= MAX_PSK_MISSES
                && let Some(a) = oldest
            {
                self.0.remove(&a);
            }
        }
        self.0.insert(source, (now, prefix));
        repeated
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Node {
    /// Processes a raw UDP datagram. `unmasked` carries a precomputed
    /// [`Node::unmasked_index`] if the caller already computed it.
    #[inline]
    pub(crate) fn handle_udp(
        &self,
        st: &mut WorkerState,
        now: Now,
        from: SocketAddr,
        unmasked: Option<Option<u32>>,
        buf: &mut [u8],
        out: &mut impl Transmit,
    ) {
        let WorkerState {
            cache,
            relays,
            bufs,
        } = st;
        let via = Via::direct(from);
        self.handle_outside(cache, Some(relays), bufs, now, via, unmasked, buf, out);
    }

    /// Computes the unmasked index without modifying `buf`.
    #[inline]
    pub(crate) fn unmasked_index(&self, buf: &[u8]) -> Option<u32> {
        wire::unmasked_index(&self.index_key, buf)
    }

    /// Classifies an inbound datagram by index or length and dispatches it.
    /// `relays` is `None` for packets unwrapped from a relay (nested relays are rejected).
    #[inline]
    #[allow(clippy::too_many_arguments)] // split borrows of worker state
    fn handle_outside(
        &self,
        cache: &mut HostCache,
        relays: Option<&mut RelayCache>,
        bufs: &mut Bufs,
        now: Now,
        via: Via<'_>,
        mut unmasked: Option<Option<u32>>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        let Some(raw) = wire::index(buf) else {
            inc(&self.stats.rx_junk);
            return;
        };
        // A derived alias of our network is just as much an overlay address.
        if !via.is_relayed()
            && self
                .pki
                .load()
                .state
                .in_vpn_networks_canonical(via.addr.ip())
        {
            inc(&self.stats.rx_invalid);
            crate::rate_limited!(DEBUG, now.mono, via.addr.ip(), "dropping packets from an overlay address on the underlay", from = %via);
            return;
        }
        // Senders may or may not mask indexes (`obfuscation.mask_index`). Try
        // our own send mode first, then fall back to the other; leave `buf`
        // untouched until a session matches.
        let mut read = |masked: bool, buf: &[u8]| {
            if masked {
                *unmasked.get_or_insert_with(|| self.unmasked_index(buf))
            } else {
                Some(raw)
            }
        };
        let first = read(self.mask_index, buf);
        let mut idx = first;
        let mut hi = idx.and_then(|i| cache.by_index(&self.hostmap, i).cloned());
        if hi.is_none() {
            idx = read(!self.mask_index, buf);
            hi = idx.and_then(|i| cache.by_index(&self.hostmap, i).cloned());
        }
        #[cfg(test)]
        if crate::wiretap::is_data(buf) {
            crate::wiretap::session(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                crate::wiretap::SessionObs::DataArrived {
                    index: hi.as_ref().map_or(first.unwrap_or(raw), |h| h.local_index),
                },
            );
        }
        if let (Some(hi), Some(idx)) = (hi, idx) {
            // `idx` was read from `buf`, so it fits back.
            if wire::put_index(buf, idx) {
                self.handle_session(cache, relays, bufs, now, via, &hi, buf, out);
            }
            return;
        }
        // A pending index: our round's message 2 parts (masked or not), or,
        // never masked, a cert reply, a tail, or a refused head's tail. A
        // datagram failing its index's checks may still be a head.
        let pending: [Option<(u32, PendingKind)>; 2] = {
            let p = self.pending_indexes.read();
            let masked = [first, idx]
                .into_iter()
                .flatten()
                .find(|&i| i != raw && matches!(p.get(&i), Some(PendingKind::Round(_))));
            [
                p.get(&raw).map(|k| (raw, k.clone())),
                masked.and_then(|i| Some((i, p.get(&i)?.clone()))),
            ]
        };
        // Only a datagram whose index stands for nothing may be a tail that
        // overtook its head.
        let unmatched = pending[0].is_none();
        for (index, kind) in pending.into_iter().flatten() {
            let handled = match kind {
                PendingKind::Drop => return,
                PendingKind::Round(_) | PendingKind::CertReply => {
                    self.handle_msg2(now, via, index, buf, out)
                }
                PendingKind::Tail(crypto) => self.handle_tail(now, via, index, crypto, buf, out),
                PendingKind::Reply(session) => self.handle_tail_copy(now, via, session, buf, out),
            };
            if handled {
                return;
            }
        }
        if wire::is_msg1_len(buf.len()) {
            self.handle_msg1(now, via, buf, unmatched, out);
            return;
        }
        inc(&self.stats.rx_junk);
    }

    /// Authenticates a session packet for `hi` and dispatches on its inner type.
    /// No state is mutated before AEAD authentication succeeds.
    #[inline]
    #[allow(clippy::too_many_arguments)] // split borrows of worker state
    fn handle_session(
        &self,
        cache: &mut HostCache,
        relays: Option<&mut RelayCache>,
        bufs: &mut Bufs,
        now: Now,
        via: Via<'_>,
        hi: &Arc<Session>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        if hi.expired(now.mono) {
            tracing::trace!(peer = %hi.peer(), from = %via, local_index = hi.local_index, "dropping a packet for an expired session");
            return;
        }
        let wire_len = buf.len();
        let (counter, ack, clock, newest, plain_len) = match hi.cs.decrypt(buf) {
            Ok(o) => {
                hi.traffic.on_rx(wire_len);
                (o.counter, o.ack, o.clock, o.newest, o.plain.len())
            }
            Err(e) => {
                inc(&self.stats.rx_auth_failed);
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping packets that fail to authenticate", peer = %hi.peer(), from = %via, error = %e, len = buf.len());
                return;
            }
        };
        if !clawbula_machines::isolation::takes(hi.level, via.is_relayed()) {
            inc(&self.stats.rx_invalid);
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping direct packets of a peer isolated to the lighthouses", peer = %hi.peer(), from = %via);
            return;
        }
        // Relayed packets must come from an accepted relay naming this peer.
        if !via.accepts(&hi.vpn_addrs, hi.relay_state.load().relays()) {
            inc(&self.stats.relay_drops);
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relayed packets: not through one of our relays, or not from the peer the relay names", peer = %hi.peer(), from = %via);
            return;
        }
        #[cfg(test)]
        if let Some(r) = via.relay {
            let snap = hi.relay_state.load();
            let used = r.hop.vpn_addrs.iter().any(|a| snap.relays().contains(a));
            crate::wiretap::relay(crate::wiretap::RelayObs::Accepted {
                stamp: r.stamp,
                ours: r.own || used,
                origin: hi.vpn_addrs[0],
            });
        }
        let plain = HEADER_LEN..HEADER_LEN + plain_len;
        let Some(kind) = Inner::from_byte(buf[HEADER_LEN]) else {
            inc(&self.stats.rx_invalid);
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping packets with a reserved inner type", peer = %hi.peer(), from = %via, inner_type = buf[HEADER_LEN]);
            return;
        };
        if kind == Inner::RelayForward && relays.is_none() {
            inc(&self.stats.rx_invalid);
            tracing::trace!(from = %via, "dropping a relay packet nested in a relay packet");
            return;
        }
        let body = if kind.is_framed() {
            let Some(b) = wire::frame_body(&buf[plain.clone()]) else {
                inc(&self.stats.rx_invalid);
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping framed messages longer than their packet", peer = %hi.peer(), from = %via, inner_type = kind.name());
                return;
            };
            let start = HEADER_LEN + wire::FRAME_LEN;
            start..start + b.len()
        } else {
            plain.clone()
        };

        let from = via.direct_addr();
        #[cfg(test)]
        if let Some(from) = from
            && !kind.is_path_probe()
        {
            crate::wiretap::path(
                hi.vpn_addrs[0],
                crate::wiretap::PathObs::Authenticated { from },
            );
        }
        // Dry-run `rules::receive` with `Peek` on the current snapshot to check
        // whether this packet needs the peer lock (`Rx`, `FirstRx`, or probe
        // lookup). If so, run the full receive atomically inside `receive_step`;
        // otherwise apply only lock-free atomic updates (timers, move echo,
        // newest counter) directly against `snap`.
        let rule = kind.rule_kind();
        let token = if kind == Inner::PathProbeReply {
            super::path::parse_probe(&buf[body.clone()])
        } else {
            None
        };
        let snap = hi.path.load();
        let mut peek = Peek {
            snap: &snap,
            hi,
            counter,
            machines: false,
            first: false,
        };
        clawbula_machines::node::receive(&mut peek, rule, from, clock, newest);
        let entry = if peek.machines || peek.first {
            hi.peer.upgrade()
        } else {
            None
        };
        let after = match entry {
            Some(e) => self.receive_step(
                now, hi, &e, peek.first, rule, from, clock, newest, counter, ack, token, out,
            ),
            None => {
                let mut rx = SessionRx {
                    node: self,
                    now,
                    hi,
                    snap: &snap,
                    counter,
                    ack,
                    token,
                    machines: Machines::Apart(out),
                    first: false,
                };
                clawbula_machines::node::receive(&mut rx, rule, from, clock, newest);
                None
            }
        };
        let snap: &Snapshot = after.as_deref().unwrap_or(&snap);
        if hi.rx_rekey_due(now.mono) {
            self.request_rekey(now, hi);
        }
        // Trigger promotion checks on inbound IP traffic so receive-only flows promote too.
        if kind == Inner::Ip {
            self.promote_check(now, hi, snap);
        }

        let ask = match kind {
            Inner::Ip => {
                let plain = &buf[plain];
                self.handle_outside_message_packet(now, hi, snap, counter, plain, bufs, out);
                return;
            }
            Inner::TestRequest | Inner::PathProbe if !hi.reply_allowed(now.mono) => {
                inc(&self.stats.replies_limited);
                return;
            }
            Inner::TestRequest => {
                match crate::codec::book::decode_test_request(&buf[body.clone()]) {
                    Ok(Some(block)) => self.on_book_block(now, hi, &block, out),
                    Ok(None) => {}
                    Err(_) => inc(&self.stats.rx_invalid),
                }
                Body::Session(Packet::TestRequest)
            }
            Inner::PathProbe | Inner::PathProbeReply => {
                let Some(token) = super::path::parse_probe(&buf[body]) else {
                    inc(&self.stats.rx_invalid);
                    return;
                };
                if kind == Inner::PathProbe {
                    Body::Probe(token)
                } else {
                    Body::ProbeReply(token)
                }
            }
            Inner::Punch => {
                let Ok((cands, _)) = crate::codec::decode_cands(&buf[body]) else {
                    inc(&self.stats.rx_invalid);
                    return;
                };
                Body::Punch(super::path::Candidates::new(&cands))
            }
            Inner::TestReply => {
                let Ok((seen, block)) = crate::codec::book::decode_test_reply(&buf[body]) else {
                    inc(&self.stats.rx_invalid);
                    return;
                };
                if let Some(block) = block {
                    self.on_book_block(now, hi, &block, out);
                }
                if let Some(&seen) = seen.first() {
                    self.note_now(now);
                    let mut ctl = self.control.lock();
                    if let Some(&lh) = hi
                        .vpn_addrs
                        .iter()
                        .find(|&&a| ctl.lighthouse.is_lighthouse_addr(a))
                        && ctl.lighthouse.seen(lh, seen)
                    {
                        tracing::debug!(lighthouse = %hi.peer(), %seen, "the lighthouse sees us elsewhere");
                        let event = super::path::Event::OwnCandidates;
                        self.path_event_all(&mut ctl, now, out, event);
                    }
                }
                return;
            }
            Inner::RelayControl => {
                let body = &buf[body];
                if !hi.relay_control_allowed(now.mono) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay control messages: rate limited", peer = %hi.peer());
                    return;
                }
                self.note_now(now);
                let mut ctl = self.control.lock();
                self.handle_control_msg(&mut ctl, now, hi, body, out);
                return;
            }
            Inner::BookList => {
                self.answer_book_list(now, hi, &buf[body], &mut bufs.scratch, out);
                return;
            }
            Inner::BookGet => {
                self.answer_book_get(now, hi, &buf[body], &mut bufs.scratch, out);
                return;
            }
            Inner::BookSummary => {
                self.on_book_summary(now, hi, &buf[body], out);
                return;
            }
            Inner::BookCerts => {
                self.on_book_certs(now, hi, &buf[body], out);
                return;
            }
            Inner::RelayForward => {
                if relays.is_some() {
                    self.handle_relay_forward(cache, bufs, now, via, hi, buf, plain_len, out);
                }
                return;
            }
        };
        let lighthouse = self.settings.load().am_lighthouse;
        let move_heard = hi.path.move_heard(snap);
        let then = clawbula_machines::node::then(ask, from, hi.level, move_heard, lighthouse);
        if let Some(p) = then.answer {
            // Send on the primary session (not `hi` when superseded) so we do not
            // inadvertently confirm an orphaned pending session on the peer.
            let on = clawbula_machines::node::session(snap.primary.as_deref(), hi, hi.usable());
            if let Some(on) = on {
                // A reply carries the observed candidates and our book
                // digests; a request (answering a request whose sender has
                // not heard our latest move) carries only the digests.
                // One load of the advert gives both the block and its
                // generation, so a concurrent publish cannot mark a newer
                // advert sent with an older block.
                let (block, generation) = self.test_request_body();
                let body = if p == Packet::TestReply {
                    let mut body = Vec::new();
                    crate::codec::encode_cands(&mut body, via.direct_addr().as_slice());
                    body.extend(block);
                    body
                } else {
                    block
                };
                let msg = Msg::new(super::send::test_kind(p), &body);
                if self.send_to(now, on, snap, None, msg, &mut bufs.scratch, out) {
                    on.advert_sent(generation);
                }
            }
        }
        if let Some(ev) = then.path {
            self.path_event(None, now, hi, out, ev.event());
        }
    }

    /// Unwraps an inbound `RelayForward` destined for this node or forwards it in
    /// place when acting as a relay ([`Node::relay_forward`]).
    #[allow(clippy::too_many_arguments)] // split borrows of worker state
    fn handle_relay_forward(
        &self,
        cache: &mut HostCache,
        bufs: &mut Bufs,
        now: Now,
        via: Via<'_>,
        hi: &Arc<Session>,
        buf: &mut [u8],
        plain_len: usize,
        out: &mut dyn Transmit,
    ) {
        let Some((stamp, start, inner_len)) =
            self.relay_forward(cache, now, hi, buf, plain_len, out)
        else {
            return;
        };
        let settings = self.settings.load();
        let own = hi.vpn_addrs.iter().any(|a| settings.relays.contains(a));
        let relayed = Via {
            addr: via.addr,
            relay: Some(Relayed {
                hop: hi,
                stamp,
                own,
            }),
        };
        let inner = &mut buf[start..start + inner_len];
        self.handle_outside(cache, None, bufs, now, relayed, None, inner, out);
    }

    /// Handles an unclassified datagram of message 1 length: rate-limits, tries
    /// accepted PSKs, and acquires `control` only if authentication succeeds.
    /// Certificate requests are answered statelessly by public/lighthouse nodes
    /// or when forwarded by one of our own hubs. `unmatched` if its index
    /// stands for nothing (so it may be an early tail).
    #[cold]
    fn handle_msg1(
        &self,
        now: Now,
        via: Via<'_>,
        buf: &[u8],
        unmatched: bool,
        out: &mut dyn Transmit,
    ) {
        if let Some(addr) = via.direct_addr()
            && !self.remote_allow.load().allow(addr.ip())
        {
            crate::rate_limited!(DEBUG, now.mono, addr.ip(), "handshake refused: lighthouse.remote_allow_list denies the address", from = %via);
            return;
        }
        // Rate-limit relayed handshakes by the stamped sender VPN address rather
        // than the lighthouse's underlay IP.
        let source = via.relay.map_or(via.addr.ip(), |r| r.stamp);
        if let Err(why) = self.msg1_limit.lock().check(now.mono, source) {
            inc(&self.stats.handshakes_rate_limited);
            crate::rate_limited!(DEBUG, now.mono, source, "handshake refused: rate limited", from = %via, ?why);
            return;
        }
        let pki = self.pki.load_full();
        // `mac1` first (no DH), once: an exact copy of a known head needs
        // nothing more, and a head is then read under that PSK alone.
        let Some(maced) = head_mac(&pki.credential, buf) else {
            self.unopened(now, via, &pki, buf, unmatched, out);
            return;
        };
        let fp = fingerprint(buf);
        {
            self.note_now(now);
            let mut ctl = self.control.lock();
            if self.head_copy(&mut ctl, now, via, maced.ephemeral(), &fp, out) {
                return;
            }
        }
        let head = match maced.read() {
            Ok(h) => h,
            Err(e) => {
                inc(&self.stats.handshakes_psk_rejected);
                tracing::trace!(from = %via, error = %e, "dropping a datagram of message 1 length");
                return;
            }
        };
        // The certificate's signature is checked before `control` is taken.
        let checked = super::book_io::verify_peer_cert(
            &pki,
            now.unix_secs(),
            &head.payload().cert,
            Some(head.peer_static()),
        );
        self.note_now(now);
        let taken = {
            let mut ctl = self.control.lock();
            self.accept_head(&mut ctl, now, via, (head, fp), checked, out)
        };
        // Tails that overtook the head, opened with `control` released.
        if let Some((id, orphans)) = taken {
            self.feed_orphans(now, id, orphans, out);
        }
    }

    /// A datagram of message 1 length whose MAC no accepted PSK verifies: a
    /// certificate request, a tail that overtook its head (held briefly), or
    /// a PSK mismatch.
    pub(super) fn unopened(
        &self,
        now: Now,
        via: Via<'_>,
        pki: &super::PkiSnapshot,
        buf: &[u8],
        unmatched: bool,
        out: &mut dyn Transmit,
    ) {
        if clawbula_machines::node::answers_cert_request(
            self.settings.load().public,
            via.relay.is_some_and(|r| r.own),
        ) && self.answer_cert_request(now, via, pki, buf, out)
        {
            return;
        }
        inc(&self.stats.handshakes_psk_rejected);
        if unmatched
            && (wire::HS_FLOOR..=wire::HS_MAX).contains(&buf.len())
            && let Some(id) = wire::index(buf)
        {
            let held = self
                .orphan_tails
                .lock()
                .hold(buf, OrphanVia::of(via), now.mono);
            if let Some(t) = held {
                self.wake_at(t);
            }
            // A head for `id` stored since this datagram was classified took
            // the orphans before this one was held; pick it up here. This
            // read after the hold is the commit point of the race (see
            // `Node::feed_orphans`).
            let stored = matches!(
                self.pending_indexes.read().get(&id),
                Some(PendingKind::Tail(_))
            );
            if stored {
                let orphans = self.orphan_tails.lock().take(id, now.mono);
                self.feed_orphans(now, id, orphans, out);
                return;
            }
        }
        self.psk_miss(now, via, buf, pki);
    }

    /// Logs a datagram of message 1 length that no PSK opens. Stray tails
    /// and late `p2`s share the head's length range, so a lone miss is only
    /// a debug message; a different datagram from the same source missing
    /// soon after (a round's head and tail) is the likely PSK mismatch, at
    /// info.
    fn psk_miss(&self, now: Now, via: Via<'_>, buf: &[u8], pki: &super::PkiSnapshot) {
        let source = via.relay.map_or_else(|| via.addr.ip(), |r| r.stamp);
        let prefix = wire::index(buf).unwrap_or(0);
        let repeated = self.psk_misses.lock().note(source, prefix, now.mono);
        let network_id = pki.credential.psks.network_id();
        if repeated {
            crate::rate_limited!(
                INFO,
                now.mono,
                source,
                "handshake refused: no pre-shared key matched",
                from = %via,
                network_id = %network_id
            );
        } else {
            tracing::debug!(from = %via, network_id = %network_id, "no pre-shared key opens a datagram of message 1 length (or it is not a handshake)");
        }
    }

    /// Statelessly replies to a valid certificate request along its arrival path.
    /// Returns true if `buf` was a valid certificate request.
    fn answer_cert_request(
        &self,
        now: Now,
        via: Via<'_>,
        pki: &super::PkiSnapshot,
        buf: &[u8],
        out: &mut dyn Transmit,
    ) -> bool {
        let Some(psk) = cert_request::is_request(
            &pki.credential.psks,
            buf,
            pki.state.vpn_addrs(),
            now.unix_secs(),
        ) else {
            return false;
        };
        match cert_request::reply(psk, buf, &pki.cert.marshal()) {
            Some(reply) => {
                #[cfg(test)]
                crate::wiretap::record(crate::wiretap::Sent::CertReply, &reply);
                inc(&self.stats.cert_requests_answered);
                tracing::debug!(from = %via, "certificate request answered");
                match via.relay {
                    None => out.send_udp(via.addr, &reply),
                    Some(r) => self.send_via(now, &r.hop.path.load(), r.hop, r.stamp, &reply, out),
                }
            }
            None => {
                crate::rate_limited!(DEBUG, now.mono, via.addr.ip(), "certificate request too short for our certificate", from = %via);
            }
        }
        true
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn handle_outside_message_packet(
        &self,
        now: Now,
        hi: &Session,
        snap: &Snapshot,
        counter: u64,
        plaintext: &[u8],
        bufs: &mut Bufs,
        out: &mut dyn Transmit,
    ) {
        // Trim trailing data padding using the IP header's payload length.
        let plaintext = match crate::packet::ip_len(plaintext) {
            Some(n) => &plaintext[..n],
            None => plaintext,
        };
        let fw = match ParsedPacket::parse(plaintext, true) {
            Ok(p) => p,
            Err(e) => {
                inc(&self.stats.rx_invalid);
                tracing::trace!(peer = %hi.peer(), error = %e, "dropping an invalid inbound packet");
                return;
            }
        };
        let firewall = self.firewall.load();
        if let Err(reason) = firewall.check(
            now.mono,
            &fw,
            true,
            &hi.cs.peer_info(&hi.vpn_addrs),
            bufs.conntrack.as_mut(),
        ) {
            inc(&self.stats.fw_drops_in);
            let (reject, scratch) = (&mut bufs.reject, &mut bufs.scratch);
            self.reject_outside(now, hi, snap, plaintext, reject, scratch, out);
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "firewall dropped inbound packets", peer = %hi.peer(), packet = %fw, %reason);
            return;
        }
        out.write_tun_ordered(
            plaintext,
            SortKey {
                epoch: hi.cs.epoch,
                counter,
            },
        );
    }

    /// Runs a receive that touches state machines atomically under one peer-lock
    /// acquisition (acquiring `control` first if `first` is set for `FirstRx`).
    /// Returns the snapshot published at the end of the step.
    #[cold]
    #[allow(clippy::too_many_arguments)]
    fn receive_step(
        &self,
        now: Now,
        hi: &Arc<Session>,
        entry: &Arc<PeerEntry>,
        first: bool,
        rule: Kind,
        from: Option<SocketAddr>,
        clock: Clock,
        newest: bool,
        counter: u64,
        ack: u32,
        token: Option<super::path::Token>,
        out: &mut dyn Transmit,
    ) -> Option<Arc<Snapshot>> {
        let mut ctl = first.then(|| {
            self.note_now(now);
            self.control.lock()
        });
        let key = hi.vpn_addrs[0];
        let ctl_ref = ctl.as_deref_mut();
        let ((after, took), _) = self.peer_step(ctl_ref, now, key, entry, Some(hi), out, |step| {
            let snap = hi.path.load();
            let mut rx = SessionRx {
                node: self,
                now,
                hi,
                snap: &snap,
                counter,
                ack,
                token,
                machines: Machines::Step(&mut *step),
                first: false,
            };
            clawbula_machines::node::receive(&mut rx, rule, from, clock, newest);
            let took = rx.first;
            (step.snapshot(), took)
        });
        if let Some(c) = ctl.as_deref_mut()
            && took
        {
            // Confirmed: its cached reply's tail id is no longer pending.
            self.settle_reply(c, hi);
            if self.hostmap.read().contains(hi) {
                self.log_tunnel_up(c, now, hi);
            }
        }
        after
    }
}

/// Side-effect-free probe of [`clawbula_machines::node::receive`] on `snap` to
/// determine whether the packet requires the peer lock (`machines`) or `control`
/// (`first`). Because the inspected session atomics are monotonic, a negative
/// result remains valid for `snap`.
struct Peek<'a> {
    snap: &'a Snapshot,
    hi: &'a Session,
    counter: u64,
    machines: bool,
    first: bool,
}

impl clawbula_machines::node::Receive for Peek<'_> {
    type Addr = SocketAddr;

    fn peer_data(&mut self) {}

    fn roam_newest(&mut self) -> bool {
        self.hi.roam_newer(self.counter)
    }

    fn rx_needed(&mut self, from: Option<SocketAddr>, roams: bool, clock: Clock) -> bool {
        let hi = self.hi;
        self.snap
            .rx_needed(from, hi.local_index, hi.seq, roams, clock)
    }

    fn path_rx(&mut self, _from: Option<SocketAddr>, _clock: Clock) {
        self.machines = true;
    }

    fn acked(&mut self) -> bool {
        false
    }

    fn echoed(&mut self, _echo: u16) {}

    // Looking up an in-flight probe requires the peer lock.
    fn probed(&mut self) -> Option<Probed<SocketAddr>> {
        self.machines = true;
        None
    }

    fn received(&mut self, _data: bool, _answer: bool) {}

    fn take_first_rx(&mut self) -> bool {
        !self.hi.rx_seen()
    }

    fn first_rx(&mut self) {
        self.first = true;
    }
}

enum Machines<'a, 's, 'n> {
    /// Peer lock already held for the whole receive step.
    Step(&'a mut Step<'s, 'n>),
    /// Lock-free path when `Peek` determined no machine step is needed (or peer is gone).
    Apart(&'a mut dyn Transmit),
}

struct SessionRx<'a, 's, 'n> {
    node: &'a Node,
    now: Now,
    hi: &'a Arc<Session>,
    snap: &'a Snapshot,
    counter: u64,
    ack: u32,
    token: Option<super::path::Token>,
    machines: Machines<'a, 's, 'n>,
    first: bool,
}

impl clawbula_machines::node::Receive for SessionRx<'_, '_, '_> {
    type Addr = SocketAddr;

    fn peer_data(&mut self) {
        self.hi.timers.on_peer_data(self.now.mono);
    }

    fn roam_newest(&mut self) -> bool {
        self.hi.roam_newest(self.counter)
    }

    fn rx_needed(&mut self, from: Option<SocketAddr>, roams: bool, clock: Clock) -> bool {
        let hi = self.hi;
        self.snap
            .rx_needed(from, hi.local_index, hi.seq, roams, clock)
    }

    fn path_rx(&mut self, from: Option<SocketAddr>, clock: Clock) {
        match &mut self.machines {
            Machines::Step(s) => s.event(Event::Path(PathEvent::Rx { from, clock })),
            Machines::Apart(out) => self.node.path_rx(self.now, self.hi, from, clock, *out),
        }
    }

    fn acked(&mut self) -> bool {
        self.hi.acked(self.ack)
    }

    fn echoed(&mut self, echo: u16) {
        self.hi.path.echoed(self.snap, echo);
    }

    fn probed(&mut self) -> Option<Probed<SocketAddr>> {
        match (&self.machines, &self.token) {
            (Machines::Step(s), Some(t)) => s.probed(t),
            _ => None,
        }
    }

    fn received(&mut self, data: bool, answer: bool) {
        self.hi.on_receive(self.now.mono, data, answer);
    }

    fn take_first_rx(&mut self) -> bool {
        !self.hi.rx_seen() && self.hi.take_first_rx()
    }

    fn first_rx(&mut self) {
        self.first = true;
        let (now, hi) = (self.now, self.hi);
        match &mut self.machines {
            Machines::Step(s) => s.event(Event::Tunnel(TunnelEvent::FirstRx(hi.local_index))),
            Machines::Apart(out) => self.node.on_first_rx(now, hi, *out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn psk_misses_repeat_only_for_another_datagram_and_stay_bounded() {
        let now = Instant::now();
        let soon = now + Duration::from_millis(500);
        let late = now + PSK_MISS_WINDOW;
        let a: std::net::IpAddr = "198.51.100.1".parse().unwrap();
        let mut m = PskMisses::default();
        assert!(!m.note(a, 7, now), "a lone miss");
        assert!(!m.note(a, 7, soon), "a copy of it along another path");
        assert!(m.note(a, 8, soon), "another datagram: a head and its tail");
        assert!(!m.note(a, 9, late + Duration::from_millis(500)), "too late");
        // Busy nodes keep other sources' misses, within the bound.
        for i in 0..200u32 {
            let src = std::net::IpAddr::from(std::net::Ipv4Addr::from(0xcb00_7100 + i));
            m.note(src, 1, soon);
            assert!(m.len() <= MAX_PSK_MISSES);
        }
        let b: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        m.note(b, 1, soon);
        assert!(m.note(b, 2, soon), "a fresh source after eviction");
        assert_eq!(m.len(), MAX_PSK_MISSES);
    }
}
