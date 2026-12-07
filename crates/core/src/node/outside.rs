//! Inbound UDP datagram classification, session decryption, relay forwarding,
//! and handshake entry points.

use std::net::SocketAddr;
use std::sync::Arc;

use clawbula_machines::node::{Body, Kind, Packet, Probed};

use super::halves::{OrphanVia, PendingKind, fingerprint};
use super::path::{Event as PathEvent, Remote, RouteTag, Snapshot};
use super::peer::{Event, PeerEntry};
use super::peer_io::Step;
use super::relay::{RelayCache, Relayed, Via};
use super::session::Session;
use super::tunnel::Event as TunnelEvent;
use super::worker::{Bufs, HostCache, WorkerState};
use super::{Node, SortKey, Transmit, inc};
use crate::handshake::{cert_request, head_mac};
use crate::packet::ParsedPacket;
use crate::time::Now;
use crate::wire::{self, HEADER_LEN, Inner};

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
        unmasked: Option<Option<u32>>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        let Some(raw) = wire::index(buf) else {
            inc(&self.stats.rx_junk);
            return;
        };
        // A derived alias of our network is just as much an overlay address.
        if !via.is_relayed() && self.pki.state.in_vpn_networks_canonical(via.addr.ip()) {
            inc(&self.stats.rx_invalid);
            crate::rate_limited!(DEBUG, now.mono, via.addr.ip(), "dropping packets from an overlay address on the underlay", from = %via);
            return;
        }
        // Session packets and our rounds' message 2 parts carry masked
        // indexes; leave `buf` untouched until a session matches.
        let idx = unmasked.unwrap_or_else(|| self.unmasked_index(buf));
        let hi = idx.and_then(|i| cache.by_index(&self.hostmap, i).cloned());
        #[cfg(test)]
        if crate::wiretap::is_data(buf) {
            crate::wiretap::session(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                crate::wiretap::SessionObs::DataArrived {
                    index: hi.as_ref().map_or(idx.unwrap_or(raw), |h| h.local_index),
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
        // A pending index: our round's message 2 parts (masked), or a cert
        // reply, a tail or a copy of an answered tail (single-use ids, never
        // masked). A datagram failing its index's checks may still be a head.
        let pending: [Option<(u32, PendingKind)>; 2] = {
            let p = self.pending_indexes.read();
            let round = idx.and_then(|i| match p.get(&i) {
                Some(k @ PendingKind::Round(_)) => Some((i, k.clone())),
                _ => None,
            });
            let single = match p.get(&raw) {
                Some(PendingKind::Round(_)) | None => None,
                Some(k) => Some((raw, k.clone())),
            };
            [round, single]
        };
        // Only a datagram whose index stands for nothing may be a tail that
        // overtook its head.
        let unmatched = pending.iter().all(Option::is_none);
        for (index, kind) in pending.into_iter().flatten() {
            let handled = match kind {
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
        let (counter, ack, tag, plain_len) = match hi.cs.decrypt(buf) {
            Ok(o) => {
                hi.traffic.on_rx(wire_len);
                (o.counter, o.ack, o.tag, o.plain.len())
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
        // The path the packet arrived on: a relay path is named by its relay.
        let from = self.via_remote(via);
        let snap = hi.path.load();
        // Relayed packets must come from a trusted relay naming this peer:
        // one of ours, or the relay the peer's path already uses.
        let path =
            |_: &super::relay::Relayed<'_>| from == snap.remote() || from == snap.gates.heard;
        if !via.accepts(&hi.vpn_addrs, path) {
            inc(&self.stats.relay_drops);
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relayed packets: not through one of our relays or the peer's path, or not from the peer the relay names", peer = %hi.peer(), from = %via);
            return;
        }
        #[cfg(test)]
        if let Some(r) = via.relay {
            crate::wiretap::relay(crate::wiretap::RelayObs::Accepted {
                stamp: r.stamp,
                ours: r.own || path(&r),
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

        #[cfg(test)]
        if !kind.is_path_probe() {
            crate::wiretap::path(
                hi.vpn_addrs[0],
                crate::wiretap::PathObs::Authenticated { from },
            );
        }
        // Dry-run `rules::receive` with `Peek` on the current snapshot to check
        // whether this packet needs the peer lock (`Rx`, `FirstRx`, or probe
        // lookup). If so, run the full receive atomically inside `receive_step`;
        // otherwise apply only lock-free atomic updates (timers, newest
        // counter) directly against `snap`.
        let rule = kind.rule_kind();
        let token = if kind == Inner::PathProbeReply {
            super::path::parse_probe(&buf[body.clone()])
        } else {
            None
        };
        let mut peek = Peek {
            snap: &snap,
            hi,
            counter,
            ack,
            machines: false,
            first: false,
        };
        clawbula_machines::node::receive(&mut peek, rule, from, tag);
        let entry = if peek.machines || peek.first {
            hi.peer.upgrade()
        } else {
            None
        };
        let after = match entry {
            Some(e) => self.receive_step(
                now, hi, &e, peek.first, rule, from, tag, counter, ack, token, out,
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
                clawbula_machines::node::receive(&mut rx, rule, from, tag);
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

        // The probe's size: its session packet's on the wire (relayed: the
        // inner packet's, as the sender sized it).
        let size = u16::try_from(wire_len).unwrap_or(u16::MAX);
        // Packets with nothing to answer of their own still answer a poll.
        let quiet = Body::Session(Packet::TestReply);
        let ask = match kind {
            Inner::Ip => {
                let plain = &buf[plain];
                self.handle_outside_message_packet(now, hi, snap, counter, plain, bufs, out);
                Body::Session(Packet::Data)
            }
            Inner::TestRequest | Inner::PathProbe if !hi.reply_allowed(now.mono) => {
                inc(&self.stats.replies_limited);
                return;
            }
            Inner::TestRequest => {
                match crate::codec::book::decode_block(&buf[body.clone()]) {
                    Ok(block) => self.on_book_block(now, hi, &block, out),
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
                    Body::Probe(token, size)
                } else {
                    Body::ProbeReply(token, size)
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
                self.on_book_block(now, hi, &block, out);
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
                quiet
            }
            Inner::BookList => {
                self.answer_book_list(now, hi, &buf[body], &mut bufs.scratch, out);
                quiet
            }
            Inner::BookGet => {
                self.answer_book_get(now, hi, &buf[body], &mut bufs.scratch, out);
                quiet
            }
            Inner::BookSummary => {
                self.on_book_summary(now, hi, &buf[body], out);
                quiet
            }
            Inner::BookCerts => {
                self.on_book_certs(now, hi, &buf[body], out);
                quiet
            }
            Inner::RelayForward => {
                if relays.is_none() {
                    return;
                }
                self.handle_relay_forward(cache, bufs, now, via, hi, buf, plain_len, out);
                quiet
            }
        };
        // A main-lane packet with the `P` bit asks for an answer now; the
        // peer's answers are spaced by `POLL_GAP` across all its sessions.
        let poll = tag.poll
            && matches!(ask, Body::Session(p) if p != Packet::TestRequest)
            && hi.timers.take_poll(now.mono);
        let then = clawbula_machines::node::then(ask, from, hi.level, poll);
        if then.answer.is_some() {
            // Send on the primary session (not `hi` when superseded) so we do not
            // inadvertently confirm an orphaned pending session on the peer.
            let on = clawbula_machines::node::session(snap.primary.as_deref(), hi, hi.usable());
            if let Some(on) = on {
                // The reply carries the address we see the peer at and our
                // book digests.
                let seen = via.direct_addr();
                let kind = Inner::TestReply;
                self.send_test(now, on, snap, kind, seen, &mut bufs.scratch, out);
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
        let settings = &self.settings;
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
            && !self.remote_allow.allow(addr.ip())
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
        let pki = self.pki.clone();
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
    /// certificate request, a tail that overtook its head (held briefly), a
    /// stray tail or late `p2`, or a PSK mismatch.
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
            self.settings.public,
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
        // Stray tails and late `p2`s share the head's length range, so this
        // is not evidence of a PSK mismatch on its own.
        let source = via.relay.map_or_else(|| via.addr.ip(), |r| r.stamp);
        crate::rate_limited!(DEBUG, now.mono, source, "no pre-shared key opens a datagram of message 1 length (or it is not a handshake)", from = %via, network_id = %pki.credential.psks.network_id());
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
        let firewall = &self.firewall;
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
        from: Remote,
        tag: RouteTag,
        counter: u64,
        ack: u64,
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
            clawbula_machines::node::receive(&mut rx, rule, from, tag);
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
///
/// `snap` may be stale by the time the packet is handled: a step can
/// publish a newer snapshot concurrently. That is safe because a positive
/// result reruns the whole receive under the peer lock against the same
/// `snap` (whose `rx_needed` merely asks for the step; the path machine
/// decides on its own state), and a negative one leaves only lock-free
/// atomic updates, each monotonic on its own word (`roam_ctr`, the timer
/// stamps, `rx_seen`).
struct Peek<'a> {
    snap: &'a Snapshot,
    hi: &'a Session,
    counter: u64,
    ack: u64,
    machines: bool,
    first: bool,
}

impl clawbula_machines::node::Receive for Peek<'_> {
    type Addr = Remote;

    fn peer_data(&mut self) {}

    fn roam_newest(&mut self) -> bool {
        self.hi.roam_newer(self.counter)
    }

    fn rx_needed(&mut self, from: Remote, roams: bool, tag: RouteTag, first_ack: bool) -> bool {
        let hi = self.hi;
        self.snap
            .rx_needed(from, hi.local_index, hi.seq, roams, tag, first_ack)
    }

    fn path_rx(&mut self, _from: Remote, _tag: RouteTag, _first_ack: bool) {
        self.machines = true;
    }

    fn acked(&mut self, _tag: RouteTag) -> bool {
        false
    }

    fn first_ack(&mut self) -> bool {
        self.hi.first_ack(self.snap.generation(), self.ack)
    }

    // Looking up an in-flight probe requires the peer lock.
    fn probed(&mut self) -> Option<Probed> {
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
    ack: u64,
    token: Option<super::path::Token>,
    machines: Machines<'a, 's, 'n>,
    first: bool,
}

impl clawbula_machines::node::Receive for SessionRx<'_, '_, '_> {
    type Addr = Remote;

    fn peer_data(&mut self) {
        self.hi.timers.on_peer_data(self.now.mono);
    }

    fn roam_newest(&mut self) -> bool {
        self.hi.roam_newest(self.counter)
    }

    fn rx_needed(&mut self, from: Remote, roams: bool, tag: RouteTag, first_ack: bool) -> bool {
        let hi = self.hi;
        self.snap
            .rx_needed(from, hi.local_index, hi.seq, roams, tag, first_ack)
    }

    fn path_rx(&mut self, from: Remote, tag: RouteTag, first_ack: bool) {
        match &mut self.machines {
            Machines::Step(s) => s.event(Event::Path(PathEvent::Rx {
                from,
                tag,
                first_ack,
            })),
            // `Apart` runs only when `Peek` found no step needed on this
            // same snapshot, or the peer entry is gone (no machine to step).
            // `rx_needed` is monotone in `roams` and `first_ack`. `roams`
            // only moves toward false (`roam_ctr` only grows), and so does
            // `first_ack` (the mark for `snap`'s generation only rises),
            // but for one window: the worker that lifts the counter word to
            // `snap`'s generation arms the move mark just after its
            // allocation, so another worker's later counter may leave and
            // be acknowledged first. A first ack `Peek` missed in that
            // window is dropped here; acks are cumulative, so a later
            // packet confirms the move instead. A path event built from
            // these lock-free reads would be stale under the lock anyway.
            // So nothing is applied.
            Machines::Apart(_) => {}
        }
    }

    /// An acknowledgement counts only from a peer not behind our epoch. A
    /// peer behind it has not taken our last decision, so its ack may cover
    /// only packets sent along the path we left. A peer follows
    /// a move on the first packet that brings it, so it is behind only
    /// until one lands, or for as long as its policy refuses our new source
    /// (it then stays put, epoch and all); its data still clears quiet
    /// grace (`peer_data`) meanwhile.
    ///
    /// Reads `snap`'s epoch and the session's arming mark (`Session::acked`)
    /// without the lock. The mark and `armed_at` only advance (the mark's
    /// commit point is its CAS), and a mark of another arming never
    /// matches, so a stale pair can only miss an answer a later packet
    /// sees. A snapshot older than a concurrent move may credit a packet
    /// racing that move by the epoch before it: the answer the step would
    /// have taken had the packet arrived an instant earlier.
    fn acked(&mut self, tag: RouteTag) -> bool {
        let ours = self.snap.tag().epoch;
        !super::path::serial_gt(ours, tag.epoch) && self.hi.acked(self.ack)
    }

    fn first_ack(&mut self) -> bool {
        self.hi.first_ack(self.snap.generation(), self.ack)
    }

    fn probed(&mut self) -> Option<Probed> {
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
