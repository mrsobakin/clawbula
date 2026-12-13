//! Inbound UDP datagram classification, session decryption, relay forwarding,
//! and handshake entry points.

pub(crate) mod receive;

use std::net::SocketAddr;

use clawbula_machines::node::{Body, Packet, Probed};

use super::book_io::PeerCert;
use super::conn_state::OpenedHeader;
use super::halves::Fingerprint;
use super::halves::{OrphanVia, PendingKind, fingerprint};
use super::path::Event as PathEvent;
use super::peer::Event;
use super::peer_io::{Brought, Step};
use super::relay::{Hop, Relayed, Via};
use super::tunnel::Event as TunnelEvent;
use super::WorkerState;
use super::{Control, Env, Transmit};
use crate::cert::CertError;
use crate::handshake::{HandshakeError, Head, cert_request, head_mac};
use crate::time::Now;
use crate::wire::{self, Inner};

impl Env {
    /// Processes a raw UDP datagram. `unmasked` carries a precomputed
    /// [`Env::unmasked_index`] if the caller already computed it.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_udp(
        &self,
        ctl: &mut Control,
        ws: &mut WorkerState,
        now: Now,
        from: SocketAddr,
        unmasked: Option<Option<u32>>,
        buf: &mut [u8],
        out: &mut impl Transmit,
    ) {
        let via = Via::direct(from);
        self.handle_outside(ctl, ws, true, now, via, unmasked, buf, out);
    }

    /// A session packet a worker opened with session `opened.session`'s
    /// keys.
    #[inline]
    pub(crate) fn handle_opened(
        &self,
        ctl: &mut Control,
        ws: &mut WorkerState,
        now: Now,
        opened: super::Opened<'_>,
        out: &mut impl Transmit,
    ) {
        let super::Opened {
            cell,
            local_index: hid,
            session,
            header,
            from,
            buf,
        } = opened;
        let via = Via::direct(from);
        if self.is_overlay_source(from) {
            ctl.stats.rx_invalid += 1;
            crate::rate_limited!(DEBUG, now.mono, from.ip(), "dropping packets from an overlay address on the underlay", from = %via);
            return;
        }
        let ours = ctl.hostmap.entry(hid).is_some_and(|e| {
            e.installed
                && e.keys.epoch() == session
                && ctl
                    .hostmap
                    .cell(e.vpn)
                    .is_some_and(|c| super::cells::PeerCell::same(c, cell))
        });
        if !ours {
            // Removed since the worker's key table was published, its index
            // now names another session, or the cell is another node's.
            #[cfg(test)]
            crate::wiretap::seam_dropped(match ctl.hostmap.entry(hid) {
                Some(_) => "index reused on the node",
                None => "session gone from the node",
            });
            ctl.stats.rx_junk += 1;
            return;
        }
        #[cfg(test)]
        {
            let held = ctl.hostmap.entry(hid).map(|e| e.keys.epoch());
            crate::wiretap::seam_commit(held == Some(session), "handed to another session");
        }
        self.handle_session(ctl, ws, true, now, via, hid, buf, Some(header), out);
    }

    /// Computes the unmasked index without modifying `buf`.
    #[inline]
    pub(crate) fn unmasked_index(&self, buf: &[u8]) -> Option<u32> {
        wire::unmasked_index(&self.index_key, buf)
    }

    /// Classifies an inbound datagram by index or length and dispatches it.
    /// `relays` is false for packets unwrapped from a relay (nested relays are rejected).
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn handle_outside(
        &self,
        ctl: &mut Control,
        ws: &mut WorkerState,
        relays: bool,
        now: Now,
        via: Via,
        unmasked: Option<Option<u32>>,
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        let Some(raw) = wire::index(buf) else {
            ctl.stats.rx_junk += 1;
            return;
        };
        // A derived alias of our network is just as much an overlay address.
        if !via.is_relayed() && self.is_overlay_source(via.addr) {
            ctl.stats.rx_invalid += 1;
            crate::rate_limited!(DEBUG, now.mono, via.addr.ip(), "dropping packets from an overlay address on the underlay", from = %via);
            return;
        }
        // Session packets and our rounds' message 2 parts carry masked
        // indexes; leave `buf` untouched until a session matches.
        let idx = unmasked.unwrap_or_else(|| self.unmasked_index(buf));
        let hi = idx.filter(|i| ctl.hostmap.by_index(*i).is_some());
        #[cfg(test)]
        if !ws.observed {
            crate::wiretap::data_arrived(buf);
        }
        if let Some(hid) = hi {
            // `hid` was read from `buf`, so it fits back.
            if wire::put_index(buf, hid) {
                self.handle_session(ctl, ws, relays, now, via, hid, buf, None, out);
            }
            return;
        }
        // A pending index: our round's message 2 parts (masked), or a cert
        // reply, a tail or a copy of an answered tail (single-use ids, never
        // masked). A datagram failing its index's checks may still be a head.
        let p = &ctl.hs.by_index;
        let round = idx.and_then(|i| match p.kind(i)? {
            PendingKind::Round(vpn) => Some((i, *vpn)),
            _ => None,
        });
        let single = p
            .kind(raw)
            .filter(|k| !matches!(k, PendingKind::Round(_)))
            .cloned();
        // Only a datagram whose index stands for nothing may be a tail that
        // overtook its head.
        let unmatched = round.is_none() && single.is_none();
        if let Some(round) = round
            && self.handle_msg2(ctl, now, via, round, buf)
        {
            return;
        }
        match single {
            Some(PendingKind::CertReply(vpn))
                if self.handle_msg2(ctl, now, via, (raw, vpn), buf) =>
            {
                return;
            }
            Some(PendingKind::Tail) => {
                let admitted = std::mem::take(&mut ws.admitted);
                self.handle_tail(ctl, now, via, raw, buf, Some(admitted));
                return;
            }
            Some(PendingKind::Reply(r))
                if self.handle_tail_copy(ctl, now, via, r.session, buf, out) =>
            {
                return;
            }
            _ => {}
        }
        if wire::is_msg1_len(buf.len()) {
            let admitted = std::mem::take(&mut ws.admitted);
            self.handle_msg1(ctl, now, via, buf, unmatched, admitted, out);
            return;
        }
        ctl.stats.rx_junk += 1;
    }

    /// Authenticates a session packet for `hid` (or takes the header a
    /// worker authenticated), runs its receive ([`receive::plan`],
    /// [`receive::Rx::commit`]) and then the control work the plan names: peer
    /// steps, a rekey, a promotion check, and dispatch on the inner type.
    /// No state is mutated before authentication succeeds.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn handle_session(
        &self,
        ctl: &mut Control,
        ws: &mut WorkerState,
        relays: bool,
        now: Now,
        via: Via,
        hid: u32,
        buf: &mut [u8],
        opened: Option<OpenedHeader>,
        out: &mut dyn Transmit,
    ) {
        let Control {
            hostmap,
            tunnels,
            stats,
            ..
        } = &mut *ctl;
        let Some((hi, sh)) = hostmap.sp(hid) else {
            return;
        };
        if hi.expired(now.mono) {
            tracing::trace!(peer = %hi.peer(), from = %via, local_index = hi.local_index, "dropping a packet for an expired session");
            return;
        }
        let h = match opened {
            Some(h) => h,
            None => match hi.cs.keys().open(buf) {
                Ok(h) => h,
                Err(e) => {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping packets that fail to authenticate", peer = %hi.peer(), from = %via, error = %e, len = buf.len());
                    stats.rx_auth_failed += 1;
                    return;
                }
            },
        };
        let key = hi.vpn_addr();
        let probe = |t: &super::path::Token| {
            let p = tunnels.get(key)?.peer.path()?.sent(t)?;
            Some(Probed {
                challenge: p.challenge,
            })
        };
        let rx = receive::plan(self, hi, sh, via, relays, now, buf, h, probe, true).into_rx();
        if !rx.commit(hi, sh, via, now, stats) {
            return;
        }
        let (kind, from, tag) = (rx.kept.kind, rx.kept.from, rx.kept.h.tag);
        let (wire_len, plain_len) = (rx.kept.wire_len, rx.kept.h.plain_len);
        let body = rx.body.clone();
        if !matches!(kind, Inner::Ip | Inner::RelayForward) {
            // Control messages (book sync, lighthouse, path tests) may move
            // any deadline; data, and relay packets (a forward, or an inner
            // packet with its own step), do only through marked sites.
            ctl.deadline_moved();
        }
        // The peer steps the rules asked for, in their order.
        let mut snap = rx.kept.snap;
        if rx.steps.machines() {
            let mut step = Step::begin(self, ctl, now, key, Some(hid), Brought::default());
            // Punch requests a receive triggers go out with the next timeout.
            step.defer_punches();
            if let Some((from, tag, first_ack)) = rx.steps.path_rx {
                let ev = PathEvent::Rx {
                    from,
                    tag,
                    first_ack,
                };
                step.event(ctl, Event::Path(ev));
            }
            if rx.steps.first_rx {
                step.event(ctl, Event::Tunnel(TunnelEvent::FirstRx(hid)));
            }
            if let Some(after) = ctl.snap_of(hid) {
                snap = after;
            }
            self.finish_step(ctl, step, out);
            if rx.steps.first_rx {
                // Confirmed: its cached reply's tail id is no longer pending.
                self.settle_reply(ctl, hid);
                if ctl.hostmap.contains(hid) {
                    self.log_tunnel_up(ctl, now, hid);
                }
            }
        }
        if let Some((hi, sh)) = ctl.hostmap.sp(hid)
            && receive::rekey_wanted(self, hi, sh, now)
        {
            self.push_rekey(ctl, hid, super::tunnel::Why::Age);
        }
        if kind == Inner::Ip {
            self.promote_check(ctl, now, hid, &snap, out);
        }

        // The probe's size: its session packet's on the wire (relayed: the
        // inner packet's, as the sender sized it).
        let size = u16::try_from(wire_len).unwrap_or(u16::MAX);
        // Packets with nothing to answer of their own still answer a poll.
        let quiet = Body::Session(Packet::TestReply);
        let replies_ok = |ctl: &mut Control| {
            ctl.shared_of_mut(hid)
                .is_some_and(|sh| sh.reply_allowed(now.mono))
        };
        let ask = match kind {
            Inner::Ip => {
                let Control { hostmap, stats, .. } = &mut *ctl;
                let cache = ws.bufs.conntrack.as_mut();
                let dropped = hostmap.get(hid).map(|hi| {
                    receive::deliver(self, hi, cache, stats, &rx.kept, buf, now, out).is_err()
                });
                if dropped == Some(true) {
                    let plain = receive::plaintext(&rx.kept, buf);
                    let bufs = &mut ws.bufs;
                    let (reject, scratch) = (&mut bufs.reject, &mut bufs.scratch);
                    self.reject_outside(ctl, now, hid, &snap, plain, reject, scratch, out);
                }
                Body::Session(Packet::Data)
            }
            Inner::TestRequest | Inner::PathProbe if !replies_ok(ctl) => {
                ctl.stats.replies_limited += 1;
                return;
            }
            Inner::TestRequest => {
                match crate::codec::book::decode_block(&buf[body.clone()]) {
                    Ok(block) => self.on_book_block(ctl, now, hid, &block, out),
                    Err(_) => ctl.stats.rx_invalid += 1,
                }
                Body::Session(Packet::TestRequest)
            }
            Inner::PathProbe | Inner::PathProbeReply => {
                let Some(token) = super::path::parse_probe(&buf[body]) else {
                    ctl.stats.rx_invalid += 1;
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
                    ctl.stats.rx_invalid += 1;
                    return;
                };
                Body::Punch(super::path::Candidates::new(&cands))
            }
            Inner::TestReply => {
                let Ok((seen, block)) = crate::codec::book::decode_test_reply(&buf[body]) else {
                    ctl.stats.rx_invalid += 1;
                    return;
                };
                self.on_book_block(ctl, now, hid, &block, out);
                if let Some(&seen) = seen.first() {
                    self.note_now(ctl, now);
                    let lh = ctl.hostmap.get(hid).and_then(|hi| {
                        hi.vpn_addrs
                            .iter()
                            .copied()
                            .find(|&a| ctl.lighthouse.is_lighthouse_addr(a))
                    });
                    if let Some(lh) = lh
                        && ctl.lighthouse.seen(lh, seen)
                    {
                        if let Some(hi) = ctl.hostmap.get(hid) {
                            tracing::debug!(lighthouse = %hi.peer(), %seen, "the lighthouse sees us elsewhere");
                        }
                        let event = super::path::Event::OwnCandidates;
                        self.path_event_all(ctl, now, out, event);
                    }
                }
                quiet
            }
            Inner::BookList | Inner::BookGet => {
                self.answer_book(ctl, now, hid, kind, &buf[body], &mut ws.bufs.scratch, out);
                quiet
            }
            Inner::BookSummary => {
                self.on_book_summary(ctl, now, hid, &buf[body], out);
                quiet
            }
            Inner::BookCerts => {
                self.on_book_certs(ctl, now, hid, &buf[body], out);
                quiet
            }
            Inner::RelayForward => {
                if !relays {
                    return;
                }
                self.handle_relay_forward(ctl, ws, now, via, hid, buf, plain_len, out);
                quiet
            }
        };
        let Some((hi, sh)) = ctl.sp(hid) else {
            return;
        };
        // A main-lane packet with the `P` bit asks for an answer now; the
        // peer's answers are spaced by `POLL_GAP` across all its sessions.
        let poll = tag.poll
            && matches!(ask, Body::Session(p) if p != Packet::TestRequest)
            && sh.timers.take_poll(now.mono);
        let then = clawbula_machines::node::then(ask, from, hi.level, poll);
        let usable = hi.usable();
        if then.answer.is_some() {
            // Send on the primary session (not `hid` when superseded) so we do not
            // inadvertently confirm an orphaned pending session on the peer.
            let on = clawbula_machines::node::session(snap.primary.map(|p| p.id), hid, usable);
            if let Some(on) = on {
                // The reply carries the address we see the peer at and our
                // book digests.
                let seen = via.direct_addr();
                let kind = Inner::TestReply;
                self.send_test(ctl, now, on, &snap, kind, seen, &mut ws.bufs.scratch, out);
            }
        }
        if let Some(ev) = then.path {
            self.path_event_data(ctl, now, hid, out, ev.event());
        }
    }

    /// Unwraps an inbound `RelayForward` destined for this node or forwards it in
    /// place when acting as a relay ([`Env::relay_forward`]).
    #[allow(clippy::too_many_arguments)]
    fn handle_relay_forward(
        &self,
        ctl: &mut Control,
        ws: &mut WorkerState,
        now: Now,
        via: Via,
        hid: u32,
        buf: &mut [u8],
        plain_len: usize,
        out: &mut dyn Transmit,
    ) {
        let Some((stamp, start, inner_len)) =
            self.relay_forward(ctl, now, hid, buf, plain_len, out)
        else {
            return;
        };
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
        let settings = &self.settings;
        let own = hi.vpn_addrs.iter().any(|a| settings.relays.contains(a));
        let relayed = Via {
            addr: via.addr,
            relay: Some(Relayed {
                hop: hid,
                hop_vpn: hi.vpn_addrs[0],
                relay_id: self.relay_id(hi),
                stamp,
                own,
            }),
        };
        let inner = &mut buf[start..start + inner_len];
        self.handle_outside(ctl, ws, false, now, relayed, None, inner, out);
    }

    /// Handles an unclassified datagram of message 1 length: rate-limits, tries
    /// accepted PSKs, and verifies before touching handshake state.
    /// Certificate requests are answered statelessly by public/lighthouse nodes
    /// or when forwarded by one of our own hubs. `unmatched` if its index
    /// stands for nothing (so it may be an early tail).
    #[cold]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_msg1(
        &self,
        ctl: &mut Control,
        now: Now,
        via: Via,
        buf: &[u8],
        unmatched: bool,
        admitted: bool,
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
        let admitted = admitted && via.relay.is_none();
        if !admitted && let Err(why) = self.msg1_gate.check(now.mono, source) {
            ctl.stats.handshakes_rate_limited += 1;
            crate::rate_limited!(DEBUG, now.mono, source, "handshake refused: rate limited", from = %via, ?why);
            return;
        }
        let pki = self.pki.clone();
        // `mac1` first (no DH), once: an exact copy of a known head needs
        // nothing more, and a head is then read under that PSK alone.
        let Some(maced) = head_mac(&pki.credential, buf) else {
            self.unopened(ctl, now, via, &pki, buf, unmatched, out);
            return;
        };
        let fp = fingerprint(buf);
        self.note_now(ctl, now);
        if self.head_copy(ctl, now, via, maced.ephemeral(), &fp, out) {
            return;
        }
        // Reading the head (DHs, payload) and verifying its certificate run
        // with the control lock released ([`super::released`]); the commit
        // takes it through `accept_head`, which checks everything again.
        let job = super::released::HeadJob {
            via: via.to_owned(),
            buf: buf.to_vec(),
            fp,
            pki,
            now_secs: now.unix_secs(),
        };
        ctl.released.push(super::released::Job::Head(Box::new(job)));
    }

    /// Commits a head read with the control lock released: as a new head,
    /// unless a copy of it was taken meanwhile (`accept_head` checks
    /// again), then the tails that overtook it.
    pub(crate) fn read_head(
        &self,
        ctl: &mut Control,
        now: Now,
        via: Via,
        fp: Fingerprint,
        read: Result<(Head, Result<PeerCert, CertError>), HandshakeError>,
        out: &mut dyn Transmit,
    ) {
        let (head, checked) = match read {
            Ok(x) => x,
            Err(e) => {
                ctl.stats.handshakes_psk_rejected += 1;
                tracing::trace!(from = %via, error = %e, "dropping a datagram of message 1 length");
                return;
            }
        };
        let taken = self.accept_head(ctl, now, via, (head, fp), checked, out);
        // Tails that overtook the head.
        if let Some((id, orphans)) = taken {
            self.feed_orphans(ctl, now, id, orphans, out);
        }
    }

    /// A datagram of message 1 length whose MAC no accepted PSK verifies: a
    /// certificate request, a tail that overtook its head (held briefly), a
    /// stray tail or late `p2`, or a PSK mismatch.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn unopened(
        &self,
        ctl: &mut Control,
        now: Now,
        via: Via,
        pki: &super::PkiSnapshot,
        buf: &[u8],
        unmatched: bool,
        out: &mut dyn Transmit,
    ) {
        if clawbula_machines::node::answers_cert_request(
            self.settings.public,
            via.relay.is_some_and(|r| r.own),
        ) && self.answer_cert_request(ctl, now, via, pki, buf, out)
        {
            return;
        }
        ctl.stats.handshakes_psk_rejected += 1;
        if unmatched
            && (wire::HS_FLOOR..=wire::HS_MAX).contains(&buf.len())
            && let Some(id) = wire::index(buf)
        {
            // A copy of a tail whose message 2 is being built.
            if ctl.hs.hold_copy(id, via, buf) {
                return;
            }
            ctl.orphan_tails.hold(buf, OrphanVia::of(via), now.mono);
            ctl.deadline_moved();
            // A head for `id` stored since this datagram was classified takes
            // the orphans here.
            let stored = matches!(ctl.hs.by_index.kind(id), Some(PendingKind::Tail));
            if stored {
                let orphans = ctl.orphan_tails.take(id, now.mono);
                self.feed_orphans(ctl, now, id, orphans, out);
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
        ctl: &mut Control,
        now: Now,
        via: Via,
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
                ctl.stats.cert_requests_answered += 1;
                tracing::debug!(from = %via, "certificate request answered");
                match via.relay {
                    None => out.send_udp(via.addr, &reply),
                    Some(r) => {
                        if let Some(snap) = ctl.snap_of(r.hop) {
                            let hop = Hop { snap, id: r.hop };
                            self.send_via(ctl, now, &hop, r.stamp, &reply, out);
                        }
                    }
                }
            }
            None => {
                crate::rate_limited!(DEBUG, now.mono, via.addr.ip(), "certificate request too short for our certificate", from = %via);
            }
        }
        true
    }
}
