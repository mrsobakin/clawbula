//! Responder side of the handshake: receiving message 1 heads and tails,
//! holding orphans, answering with message 2, and resending cached parts.

use std::sync::Arc;

use clawbula_machines::isolation;

use super::halves::{
    Fingerprint, HALF_TTL, HeadCrypto, Known, Orphan, OrphanVia, PendingHead, PendingKind,
    ReplyRef, Unstored, fingerprint, same_bytes,
};
use super::{peer_label, refuse_cert};
use crate::cert::CertError;
use crate::crypto::dh::PublicKey;
use crate::handshake::{HandshakeError, Head};
use crate::node::book_io::PeerCert;
use crate::node::path::{Remote, role_preference};
use crate::node::relay::{OwnedVia, Via};
use crate::node::replay::Stale;
use crate::node::session::Reply;
use crate::node::tunnel::{Event, Message1, Order, message1};
use crate::node::{Control, Env, Transmit};
use crate::time::Now;

impl Env {
    /// Handles a datagram under the ephemeral key `e` of a head that already
    /// waits for its tail or was answered, arriving along `from`. Only an
    /// exact copy (length and SHA-256 `fp` of the head) is a copy: the
    /// initiator sends one head per `e`, so anything else is dropped and a
    /// PSK holder cannot reflect `p1` with short forgeries. An exact copy's
    /// path is checked against the authenticated peer, then recorded
    /// (waiting: it gets `p1` too) or sent the cached `p1`. Returns false if
    /// `e` is unknown.
    pub(crate) fn head_copy(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        e: &PublicKey,
        fp: &Fingerprint,
        out: &mut dyn Transmit,
    ) -> bool {
        match ctl.hs.by_index.known(e, now.mono) {
            None => false,
            Some(Known::Head(h)) => {
                let c = &h.crypto;
                if !same_bytes(&c.head_fp, fp) {
                    crate::rate_limited!(DEBUG, now.mono, c.vpn_addrs[0], "handshake copy refused: not the head it names", %from, peer = %peer_label(&c.peer));
                } else if !self.path_ok(&ctl.hostmap, from, &c.vpn_addrs, c.level) {
                    crate::rate_limited!(DEBUG, now.mono, c.vpn_addrs[0], "handshake copy refused: path not allowed for the peer", %from, peer = %peer_label(&c.peer));
                } else if h.vias.len() < super::halves::MAX_HEAD_VIAS
                    && !h.vias.iter().any(|v| v.same(from))
                {
                    h.vias.push(from.to_owned());
                }
                true
            }
            Some(Known::Reply(r)) => {
                let Some(hid) = ctl.tunnels.answered(r.vpn).filter(|s| *s == r.session) else {
                    return false;
                };
                let Some(hi) = ctl.hostmap.get(hid) else {
                    return false;
                };
                let Some(reply) = hi.reply.as_ref().filter(|x| x.ephemeral == *e) else {
                    return false;
                };
                if !same_bytes(&reply.head_fp, fp) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: not the head it names", %from, peer = %hi.peer());
                } else if !self.path_ok(&ctl.hostmap, from, &hi.vpn_addrs, hi.level) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: path not allowed for the peer", %from, peer = %hi.peer());
                } else if reply.p1.len() <= fp.0 {
                    self.resend(ctl, now, from, hid, |r| &r.p1, out);
                }
                true
            }
        }
    }

    /// Responder handling for a head read (DHs, payload), with its
    /// datagram's fingerprint and its certificate checked
    /// ([`verify_peer_cert`]). A head that passes waits for its tail; one
    /// refused is dropped. Never touches replay state, keys or the session
    /// machine.
    pub(crate) fn accept_head(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        (head, fp): (Head, Fingerprint),
        checked: Result<PeerCert, CertError>,
        out: &mut dyn Transmit,
    ) -> Option<(u32, Vec<Orphan>)> {
        if self.head_copy(ctl, now, from, head.ephemeral(), &fp, out) {
            return None;
        }
        let id = head.tail_id();
        let peer_static = *head.peer_static();
        let stamp = head.stamp();
        match ctl.hs.replay.judge(&peer_static, stamp, now.unix_nanos) {
            Ok(false) => {}
            // A copy of an accepted stamp under another ephemeral key, or older.
            Ok(true) | Err(Stale::Replayed) => {
                self.replayed(ctl, from);
                return None;
            }
            Err(Stale::Skewed(skew)) => {
                ctl.stats.handshakes_stale += 1;
                crate::rate_limited!(INFO, now.mono, from.addr.ip(), "handshake refused: clock skew", %from, error = %skew);
                return None;
            }
        }
        let checked = match checked {
            Ok(c) => c,
            Err(e) => {
                refuse_cert(now.mono, from, &head.payload().cert, &e);
                return None;
            }
        };
        let peer = &checked.peer;
        let addrs = Self::validate_peer_cert(&self.pki, now.mono, from, peer)?;
        // Checked again, and merged, when the tail comes.
        if self.book_outranks(ctl, &checked.book) {
            ctl.stats.handshakes_superseded += 1;
            crate::rate_limited!(INFO, now.mono, addrs.0[0], "handshake refused: the address book holds a newer certificate or a revocation for the peer", %from, peer = %peer_label(peer), fingerprint = %peer.fingerprint);
            return None;
        }
        if self.sync_holds(ctl, addrs.0[0]) {
            ctl.stats.handshakes_held += 1;
            crate::rate_limited!(DEBUG, now.mono, addrs.0[0], "handshake held: waiting for the initial address book sync", %from, peer = %peer_label(peer));
            return None;
        }
        let level = self.level_of(&peer.certificate);
        // Relayed heads must arrive via an accepted relay naming this sender
        // (the same head may still come along an allowed path).
        if !self.path_ok(&ctl.hostmap, from, &addrs.0, level) {
            crate::rate_limited!(DEBUG, now.mono, addrs.0[0], "handshake refused: isolation, or not through one of our relays naming the peer", %from, peer = %peer_label(peer), ?level);
            return None;
        }
        let crypto = Arc::new(HeadCrypto::new((head, fp), checked, addrs, level));
        let expires = now.mono + HALF_TTL;
        let pending = PendingHead {
            crypto,
            vias: vec![from.to_owned()],
            expires,
        };
        match ctl
            .hs
            .by_index
            .add_head((peer_static, stamp), pending, now.mono)
        {
            Ok(()) => {
                ctl.deadline_moved();
                tracing::trace!(%from, tail_id = id, "handshake head waits for its tail");
                // Its tail may have overtaken it.
                let orphans = ctl.hs.orphan_tails.take(id, now.mono);
                Some((id, orphans))
            }
            // Never replace a live index; the initiator's next round draws another.
            Err(Unstored::Taken) => {
                tracing::debug!(%from, tail_id = id, "handshake head dropped: its tail id is taken");
                None
            }
            Err(why) => {
                crate::rate_limited!(DEBUG, now.mono, from.addr.ip(), "handshake head refused", %from, ?why);
                None
            }
        }
    }

    /// Feeds datagrams held under tail id `id` (taken once a head for `id`
    /// was stored) through the normal tail paths. Each goes where the
    /// classification sends `id` at that moment: the waiting head's tail
    /// path until one opens, then the answered message 1's copy path (`p2`
    /// again only for a byte-identical copy); anything else drops the rest.
    /// So a forged datagram held under a real tail id never shadows the real
    /// tail. A relayed one whose hop session is gone is dropped.
    pub(crate) fn feed_orphans(
        &self,
        ctl: &mut Control,
        now: Now,
        id: u32,
        orphans: Vec<Orphan>,
        out: &mut dyn Transmit,
    ) {
        for o in orphans {
            let Some(via) = self.orphan_via(ctl, now, o.via) else {
                continue;
            };
            let kind = ctl.hs.by_index.kind(id).cloned();
            match kind {
                Some(PendingKind::Tail) => {
                    self.handle_tail(ctl, now, via, id, &o.bytes, None);
                }
                Some(PendingKind::Reply(r)) => {
                    self.handle_tail_copy(ctl, now, via, r.session, &o.bytes, out);
                }
                _ => return,
            }
        }
    }

    /// The path an orphan came by, its relay hop re-resolved: `None` if that
    /// session is gone or expired.
    fn orphan_via(&self, ctl: &Control, now: Now, via: OrphanVia) -> Option<OwnedVia> {
        match via {
            OrphanVia::Direct(addr) => Some(OwnedVia { addr, relay: None }),
            OrphanVia::Relayed {
                addr,
                hop,
                hop_vpn,
                stamp,
                own,
            } => {
                let s = ctl
                    .hostmap
                    .by_index(hop)
                    .filter(|s| s.vpn_addrs[0] == hop_vpn && !s.expired(now.mono))?;
                Some(OwnedVia {
                    addr,
                    relay: Some(crate::node::relay::Relayed {
                        hop,
                        hop_vpn,
                        relay_id: self.relay_id(s),
                        stamp,
                        own,
                    }),
                })
            }
        }
    }

    fn replayed(&self, ctl: &mut Control, from: Via) {
        ctl.stats.handshakes_replayed += 1;
        tracing::debug!(%from, "handshake refused: timestamp is not newer than the last accepted handshake");
    }

    /// A datagram starting with the tail id `id` of a waiting head. Checks
    /// the path and reserves a local session index, then opens the tail and
    /// builds message 2 with the control lock released ([`Env::answered`]
    /// commits it). Forged tails stop at AEAD before ML-KEM and never take
    /// the head. `or_head`: one that does not open is then tried as a head
    /// (a datagram, not an orphan), its message 1 rate limit spent if so.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_tail(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        id: u32,
        buf: &[u8],
        or_head: Option<bool>,
    ) {
        let crypto = ctl.hs.by_index.head(id).expect("pending tail").clone();
        if !self.path_ok(&ctl.hostmap, from, &crypto.vpn_addrs, crypto.level) {
            crate::rate_limited!(DEBUG, now.mono, crypto.vpn_addrs[0], "handshake tail refused: path not allowed for the peer", %from, peer = %peer_label(&crypto.peer));
            return;
        }
        let Some(local_index) = self.allocate_index(ctl) else {
            return;
        };
        let vpn_addrs = &crypto.vpn_addrs;
        let cands = if isolation::shares_candidates(crypto.level) {
            ctl.lighthouse.own_candidates()
        } else {
            Vec::new()
        };
        let role = role_preference(
            self.settings.am_lighthouse,
            vpn_addrs.iter().any(|a| ctl.lighthouse.is_static_host(*a)),
        );
        let reserved = ctl.hs.by_index.reserve(local_index);
        let hello = (
            reserved,
            role,
            self.answer_epoch(ctl, vpn_addrs[0], crypto.head.payload().epoch),
        );
        let job = super::released::TailJob {
            id,
            crypto,
            pki: self.pki.clone(),
            hello,
            cands,
            via: from.to_owned(),
            buf: buf.to_vec(),
            or_head,
            now_mono: now.mono,
        };
        ctl.released.push(super::released::Job::Tail(Box::new(job)));
    }

    /// Commits a tail opened and answered with the control lock released,
    /// atomically taking the waiting head and registering its reply under the
    /// same lock hold. One that did not open is tried as a head if it may be
    /// one; a copy whose head was already answered gets the cached `p2`.
    pub(crate) fn answered(
        &self,
        ctl: &mut Control,
        now: Now,
        j: super::released::TailJob,
        outcome: super::released::TailOutcome,
        out: &mut dyn Transmit,
    ) {
        let super::released::TailJob {
            id,
            crypto,
            hello: (reserved, ..),
            via,
            buf,
            or_head,
            ..
        } = j;
        let from = via.as_via();
        let local_index = ctl.hs.by_index.unreserve(reserved);
        let answer = match outcome {
            super::released::TailOutcome::Answered(a) => Ok(*a),
            super::released::TailOutcome::RespondFailed(e) => Err(e),
            super::released::TailOutcome::ReadFailed(HandshakeError::BadKemKey) => {
                // The tail opened: the initiator itself sent an invalid key.
                ctl.stats.handshakes_bad_kem_key += 1;
                crate::rate_limited!(INFO, now.mono, crypto.vpn_addrs[0], "handshake refused: invalid ML-KEM key", %from, peer = %peer_label(&crypto.peer));
                self.note_now(ctl, now);
                ctl.hs.by_index.take_head(id, &crypto, now.mono);
                return;
            }
            super::released::TailOutcome::ReadFailed(e) => {
                tracing::trace!(%from, error = %e, "a datagram for a waiting head is not its tail");
                if let Some(admitted) = or_head
                    && crate::wire::is_msg1_len(buf.len())
                {
                    self.handle_msg1(ctl, now, from, &buf, false, admitted, out);
                }
                return;
            }
        };
        self.note_now(ctl, now);
        // Gone if a newer head replaced it, or it expired; or answered
        // meanwhile (a copy of the tail read on another worker): the copy
        // path then, as for any copy of an answered tail.
        let Some(pending) = ctl.hs.by_index.take_head(id, &crypto, now.mono) else {
            if let Some(PendingKind::Reply(r)) = ctl.hs.by_index.kind(id).cloned() {
                self.handle_tail_copy(ctl, now, from, r.session, &buf, out);
            }
            return;
        };
        let (peer, vpn_addrs, level) = (&crypto.peer, &crypto.vpn_addrs, crypto.level);
        let peer_static = *crypto.head.peer_static();
        let stamp = crypto.head.stamp();
        let copy = match ctl.hs.replay.judge(&peer_static, stamp, now.unix_nanos) {
            Ok(copy) => copy,
            Err(Stale::Replayed) => {
                self.replayed(ctl, from);
                return;
            }
            Err(Stale::Skewed(skew)) => {
                ctl.stats.handshakes_stale += 1;
                crate::rate_limited!(INFO, now.mono, from.addr.ip(), "handshake refused: clock skew", %from, error = %skew);
                return;
            }
        };
        if self.sync_holds(ctl, vpn_addrs[0]) {
            ctl.stats.handshakes_held += 1;
            return;
        }
        // A waiting session for this ephemeral key would have caught the head
        // as a copy, so this is a new message 1 (or a replay of one).
        let order = Order {
            time: stamp,
            initiator: peer_static,
        };
        let ours_wins = !vpn_addrs.iter().all(|a| ctl.tunnels.answers(*a, order));
        let verdict = message1(copy, false, ours_wins);
        match verdict {
            Message1::Replayed | Message1::Again => {
                self.replayed(ctl, from);
                return;
            }
            // Record the timestamp even when crossed so copies are still rejected.
            Message1::Crossed | Message1::Answer => {
                let not_after = peer.certificate.not_after();
                ctl.hs
                    .replay
                    .accept(&peer_static, stamp, not_after, now.unix_secs());
            }
        }
        if verdict == Message1::Crossed {
            ctl.stats.handshakes_crossed += 1;
            #[cfg(test)]
            crate::wiretap::seam_dropped("message 2 crossed by our own handshake");
            tracing::debug!(%from, peer = %peer_label(peer), "handshake not answered: ours crosses it and wins");
            return;
        }
        // Re-checked against the book it installs under: the certificate
        // must be the winner for its address once merged (older sessions it
        // supersedes are evicted here).
        if !self.admit_handshake_cert(ctl, now, &crypto.book, out) {
            #[cfg(test)]
            crate::wiretap::seam_dropped("message 2 for a certificate the book outranks now");
            return;
        }
        let (p1, p2, completed) = match answer {
            Ok(x) => x,
            Err(e) => {
                crate::rate_limited!(WARN, now.mono, from.addr.ip(), "cannot answer a handshake", %from, peer = %peer_label(peer), error = %e);
                return;
            }
        };
        #[cfg(test)]
        {
            crate::wiretap::record(crate::wiretap::Sent::Msg2, &p1);
            crate::wiretap::record(crate::wiretap::Sent::Msg2Tail, &p2);
        }
        debug_assert_eq!(completed.local_index, local_index);
        // Prefer a direct path: the first head's, else the tail's.
        let remote = pending
            .vias
            .iter()
            .find_map(|v| v.as_via().direct_addr())
            .map_or_else(|| self.via_remote(from), Remote::Direct);
        let key = vpn_addrs[0];
        let e = *crypto.head.ephemeral();
        let reply = Reply {
            ephemeral: e,
            tail_id: id,
            head_fp: crypto.head_fp,
            tail_fp: fingerprint(&buf),
            p1: p1.clone().into_boxed_slice(),
            p2: p2.clone().into_boxed_slice(),
            resends: 0,
        };
        let init =
            completed.into_init(vpn_addrs, level, remote, Some(reply), now.mono, out.epoch());
        let hid = self.new_session(ctl, init);
        if let Some(hi) = ctl.hostmap.get(hid) {
            tracing::debug!(
                peer = %hi.peer(), %from,
                fingerprint = %hi.cs.peer_cert.fingerprint,
                psk = %crate::logging::Opt(&hi.cs.psk_id),
                common_networks = crypto.any_common,
                "handshake answered"
            );
        }
        ctl.deadline_moved();
        ctl.hs.by_index.add_reply(
            id,
            ReplyRef {
                vpn: key,
                session: local_index,
                ephemeral: e,
            },
        );
        // Answered can move the path immediately. Record the authenticated
        // source before the machine uses it, just as on the initiator.
        #[cfg(test)]
        {
            let obs = crate::wiretap::PathObs::Handshake { from: remote };
            crate::wiretap::path(key, obs);
        }
        let ev = Event::Answered(hid);
        self.tunnel_event_on(ctl, now, key, ev, hid, out);
        if ctl.tunnels.answered(key) != Some(hid) {
            ctl.hs.by_index.forget_reply(id, local_index);
        }
        for v in &pending.vias {
            self.send_handshake_response(ctl, now, v.as_via(), &p1, hid, out);
        }
        self.send_handshake_response(ctl, now, from, &p2, hid, out);
        ctl.lighthouse.refresh_remote(vpn_addrs);
        ctl.stats.handshakes_completed += 1;
        if ctl.lighthouse.is_any_lighthouse_addr(vpn_addrs) {
            // Immediately query the lighthouse so it reports our observed address.
            self.with_lighthouse(ctl, now, out, |lh, io| lh.keepalive(now, io));
        }
    }

    /// A datagram starting with the tail id of an answered message 1 whose
    /// session `session` waits: an exact copy of the tail (same length and
    /// SHA-256, so a truncated or altered one never amplifies) gets the
    /// cached `p2` along its path. Returns false if it is not that tail (the
    /// caller tries it as a head).
    pub(crate) fn handle_tail_copy(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        session: u32,
        buf: &[u8],
        out: &mut dyn Transmit,
    ) -> bool {
        let Some(hi) = ctl.hostmap.by_index(session) else {
            return false;
        };
        let Some(reply) = hi.reply.as_ref() else {
            return false;
        };
        if buf.len() != reply.tail_fp.0 || !same_bytes(&reply.tail_fp, &fingerprint(buf)) {
            return false;
        }
        if !self.path_ok(&ctl.hostmap, from, &hi.vpn_addrs, hi.level) {
            crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "handshake copy refused: path not allowed for the peer", %from, peer = %hi.peer());
            return true;
        }
        self.resend(ctl, now, from, session, |r| &r.p2, out);
        true
    }

    fn resend(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        session: u32,
        part: impl FnOnce(&Reply) -> &[u8],
        out: &mut dyn Transmit,
    ) {
        if let Some(reply) = ctl.hostmap.get_mut(session).and_then(|h| h.reply.as_mut())
            && reply.take_resend()
        {
            let packet = part(reply).to_vec();
            ctl.stats.handshakes_resent += 1;
            self.send_handshake_response(ctl, now, from, &packet, session, out);
        }
    }

    /// Deregisters session `hid`'s cached reply (its tail id) once it is no
    /// longer the waiting session: confirmed, expired or evicted.
    pub(crate) fn settle_reply(&self, ctl: &mut Control, hid: u32) {
        let Some(hi) = ctl.hostmap.get(hid) else {
            return;
        };
        let Some(r) = hi.reply.as_ref() else {
            return;
        };
        let tail_id = r.tail_id;
        let waiting = ctl.tunnels.answered(hi.vpn_addrs[0]) == Some(hid);
        if !waiting {
            ctl.hs.by_index.forget_reply(tail_id, hid);
        }
    }

    fn send_handshake_response(
        &self,
        ctl: &mut Control,
        now: Now,
        to: Via,
        msg: &[u8],
        hid: u32,
        out: &mut dyn Transmit,
    ) {
        match to.relay {
            None => out.send_udp(to.addr, msg),
            Some(r) => {
                if let Some(snap) = ctl.snap_of(r.hop) {
                    let hop = crate::node::relay::Hop { snap, id: r.hop };
                    self.send_via(ctl, now, &hop, r.stamp, msg, out);
                }
            }
        }
        if let Some(hi) = ctl.hostmap.get(hid) {
            tracing::trace!(peer = %hi.peer(), to = %to, "handshake answer sent");
        }
    }
}
