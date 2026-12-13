//! Initiator side of the handshake: receiving certificate replies and
//! message 2 halves, completing the session, and flushing cached packets.

use std::net::IpAddr;
use std::sync::Arc;

use clawbula_machines::isolation;

use super::{CachedPacket, Hello, peer_label, refuse_cert};
use crate::cert::CertError;
use crate::handshake::Part;
use crate::node::book_io::PeerCert;
use crate::node::relay::Via;
use crate::node::released::{Msg2Error, Msg2Job, Msg2Result};
use crate::node::send::Msg;
use crate::node::tunnel::{Answer, Event};
use crate::node::{Control, Env, Transmit};
use crate::packet::ParsedPacket;
use crate::time::Now;

/// What a datagram at a round's pending index produced under `control`.
enum Got {
    /// A certificate reply to verify with the control lock released.
    Cert(Vec<u8>),
    /// Both parts of message 2, to read and verify released.
    Pair(Box<super::released::Msg2Pair>),
    /// Stored as the first part (or a duplicate).
    Held,
}

impl Env {
    /// Processes a certificate-request reply for `vpn`, verified
    /// ([`verify_peer_cert`]): merges it into the address book and acts on
    /// the outcome ([`Env::merge_offered`]); a newly known key retries a
    /// waiting attempt at once.
    pub(crate) fn offered_cert(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        checked: Result<PeerCert, CertError>,
        out: &mut dyn Transmit,
    ) {
        let checked = match checked {
            Ok(c) => c,
            Err(e) => {
                crate::rate_limited!(DEBUG, now.mono, vpn, "ignoring a certificate reply that does not verify", peer = %vpn, error = %e);
                return;
            }
        };
        let addr = checked.book.addr();
        if addr != vpn {
            crate::rate_limited!(DEBUG, now.mono, vpn, "ignoring a certificate reply for another host", peer = %vpn);
            return;
        }
        if self.pki.state.is_vpn_addr(addr) {
            return;
        }
        self.merge_offered(ctl, now, checked.book, out);
    }

    /// Handles a datagram matching our round or certificate request `index`
    /// (a part of message 2 or a certificate reply). Returns false if it does
    /// not authenticate, so the caller can try it as a head.
    pub(crate) fn handle_msg2(
        &self,
        ctl: &mut Control,
        now: Now,
        from: Via,
        (index, vpn): (u32, IpAddr),
        packet: &[u8],
    ) -> bool {
        if let Some(addr) = from.direct_addr()
            && !self.remote_allow.allow(addr.ip())
        {
            crate::rate_limited!(DEBUG, now.mono, addr.ip(), "handshake refused: lighthouse.remote_allow_list denies the address", %from);
            return true;
        }
        self.note_now(ctl, now);
        let Some(got) = self.read_reply(ctl, from, vpn, index, packet) else {
            return false;
        };
        // Reading message 2 (DHs, decapsulation) and verifying a
        // certificate run with the control lock released ([`crate::node::released`]).
        let (pki, now_secs) = (self.pki.clone(), now.unix_secs());
        match got {
            Got::Held => {}
            Got::Cert(der) => {
                let job = super::released::CertJob {
                    vpn,
                    der,
                    pki,
                    now_secs,
                };
                ctl.released.push(super::released::Job::Cert(Box::new(job)));
            }
            Got::Pair(pair) => {
                let job = super::released::Msg2Job {
                    vpn,
                    index,
                    pair: *pair,
                    pki,
                    now_secs,
                    now_mono: now.mono,
                };
                ctl.released.push(super::released::Job::Msg2(Box::new(job)));
            }
        }
        true
    }

    /// Reads a datagram for round (or certificate request) `index` of the
    /// attempt for `vpn`: `None` if it does not authenticate.
    fn read_reply(
        &self,
        ctl: &mut Control,
        from: Via,
        vpn: IpAddr,
        index: u32,
        packet: &[u8],
    ) -> Option<Got> {
        let st = ctl.tunnels.get_mut(vpn)?;
        let open = st.peer.tunnel().open_round()?;
        // Relayed replies must arrive via one of our relays or one we sent
        // message 1 through; the relay stamp is verified after cert parsing.
        let last_relays = st.payload().map_or(&[][..], |p| &p.last_relays[..]);
        let relay_ok = match from.relay {
            Some(r) if !r.own => ctl
                .hostmap
                .get(r.hop)
                .is_some_and(|h| h.vpn_addrs.iter().any(|a| last_relays.contains(a))),
            _ => true,
        };
        let round = st.round_mut(open)?;
        let req = if index == open {
            match &round.hello {
                Hello::CertRequest(req) => Some(req),
                Hello::Msg1 { .. } => None,
            }
        } else {
            Some(&round.ask.as_ref().filter(|(req, _)| req.id == index)?.0)
        };
        if let Some(req) = req {
            let cert = req.read(packet)?;
            if !relay_ok {
                tracing::debug!(peer = %vpn, %from, "dropping a certificate reply: not through a relay we use");
                return Some(Got::Held);
            }
            return Some(Got::Cert(cert));
        }
        let Hello::Msg1 { init, my_cert } = &round.hello else {
            return None;
        };
        // Unauthenticated datagrams never change the round.
        let part = init.part(packet)?;
        if !relay_ok {
            tracing::debug!(peer = %vpn, %from, "dropping handshake message 2: not through a relay we use");
            return Some(Got::Held);
        }
        let other = match round.half.take() {
            Some((p, b, v)) if p != part => (b, v),
            kept => {
                // The first of its part, or another copy (or reply) of
                // the part already held: hold the newer, unless that only
                // trades a direct path for a relayed one.
                let keep_old = kept.as_ref().is_some_and(|(_, b, v)| {
                    b[..] == *packet && v.relay.is_none() && from.is_relayed()
                });
                round.half = match keep_old {
                    true => kept,
                    false => Some((part, packet.to_vec(), from.to_owned())),
                };
                return Some(Got::Held);
            }
        };
        let (b, v) = other;
        let (p1, p2, vias) = match part {
            Part::P1 => (packet.to_vec(), b, [from.to_owned(), v]),
            Part::P2 => (b, packet.to_vec(), [v, from.to_owned()]),
        };
        Some(Got::Pair(Box::new(super::released::Msg2Pair {
            init: init.clone(),
            p1,
            p2,
            my_cert: my_cert.clone(),
            vias,
            newer: part,
        })))
    }

    /// Commit only to the same open round. A later round may reuse
    /// its index, so also check the identity of the initiator.
    pub(crate) fn complete_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        job: Msg2Job,
        result: Msg2Result,
        out: &mut dyn Transmit,
    ) {
        let Msg2Job {
            vpn, index, pair, ..
        } = job;
        let round = ctl
            .tunnels
            .get_mut(vpn)
            .filter(|st| st.peer.tunnel().open_round() == Some(index))
            .and_then(|st| st.round_mut(index));
        let Some(round) = round.filter(
            |r| matches!(&r.hello, Hello::Msg1 { init, .. } if Arc::ptr_eq(init, &pair.init)),
        ) else {
            #[cfg(test)]
            crate::wiretap::seam_dropped("message 2 for a round that ended");
            return;
        };
        let vias = pair.vias;
        // Prefer the direct path for the session: `p1`'s, else `p2`'s.
        let via = vias
            .iter()
            .find(|v| v.relay.is_none())
            .unwrap_or(&vias[0])
            .as_via();
        let (completed, book) = match result {
            Ok(x) => x,
            Err(Msg2Error::Parts(e)) => {
                // A restart between halves can mix replies. Keep only the newer half.
                let [a, b] = vias;
                round.half = Some(match pair.newer {
                    Part::P1 => (Part::P1, pair.p1, a),
                    Part::P2 => (Part::P2, pair.p2, b),
                });
                ctl.stats.handshakes_msg2_rejected += 1;
                tracing::debug!(peer = %vpn, error = %e, "handshake message 2 parts do not match; keeping the newer");
                return;
            }
            Err(Msg2Error::Cert(e, cert)) => {
                ctl.stats.handshakes_msg2_rejected += 1;
                refuse_cert(now.mono, via, &cert, &e);
                return;
            }
        };
        debug_assert_eq!(completed.local_index, index);
        let peer = &completed.cs.peer_cert;
        let level = self.level_of(&peer.certificate);
        if let Some(v) = vias
            .iter()
            .find(|v| !isolation::takes(level, v.relay.is_some()))
        {
            tracing::debug!(peer = %vpn, from = %v.as_via(), ?level, "dropping handshake message 2: isolation");
            return;
        }
        let Some((vpn_addrs, any_common)) =
            Self::validate_peer_cert(&self.pki, now.mono, via, peer)
        else {
            return;
        };
        // Reject if the responder's certificate no longer includes the target
        // address; the attempt will time out and re-query the key.
        if !vpn_addrs.contains(&vpn) {
            ctl.stats.handshakes_msg2_rejected += 1;
            crate::rate_limited!(INFO, now.mono, vpn, "handshake answered with a certificate for other addresses", peer = %vpn, answered_by = %peer_label(peer), from = %via);
            return;
        }
        if let Some(v) = vias.iter().find(|v| {
            v.relay
                .as_ref()
                .is_some_and(|r| !vpn_addrs.contains(&r.stamp))
        }) {
            tracing::debug!(peer = %vpn, from = %v.as_via(), "dropping handshake message 2: the relay names another peer");
            return;
        }
        if self.sync_holds(ctl, vpn_addrs[0]) {
            ctl.stats.handshakes_held += 1;
            return;
        }
        // Checked against the book before the session is installed; a
        // superseded or revoked answer is ignored so a newer certificate's
        // message 2 can still complete the round. Older sessions this
        // certificate supersedes are evicted here.
        if !self.admit_handshake_cert(ctl, now, &book, out) {
            ctl.stats.handshakes_msg2_rejected += 1;
            return;
        }
        let Some(st) = ctl.tunnels.get(vpn) else {
            return;
        };
        let Some((tries, started, rekey)) = st.peer.tunnel().attempt_progress() else {
            return;
        };
        let queued = st.payload().map_or(0, |p| p.packet_store.len());
        tracing::debug!(
            peer = %peer_label(peer), from = %via,
            fingerprint = %peer.fingerprint,
            psk = %crate::logging::Opt(&completed.cs.psk_id),
            common_networks = any_common,
            after = %crate::logging::Dur(now.mono.duration_since(started)),
            tries,
            rekey,
            queued,
            "handshake completed"
        );
        let key = vpn_addrs[0];
        let remote = self.via_remote(via);
        let init = completed.into_init(&vpn_addrs, level, remote, None, now.mono, out.epoch());
        let hid = self.new_session(ctl, init);
        ctl.stats.handshakes_completed += 1;
        // Install the session, send confirmation to the responder, and flush queued packets.
        #[cfg(test)]
        {
            let obs = crate::wiretap::PathObs::Handshake { from: remote };
            crate::wiretap::path(key, obs);
        }
        if key == vpn {
            let answer = Answer::Peer(hid);
            let ev = Event::Completed {
                round: index,
                answer,
            };
            self.tunnel_event_on(ctl, now, vpn, ev, hid, out);
        } else {
            let answer = Answer::Elsewhere;
            let p = self.tunnel_event(
                ctl,
                now,
                vpn,
                Event::Completed {
                    round: index,
                    answer,
                },
                out,
            );
            let ev = Event::Install(hid);
            self.tunnel_event_on(ctl, now, key, ev, hid, out);
            if let Some(p) = p
                && !p.packet_store.is_empty()
                && let Some(snap) = ctl.snap_of(hid)
            {
                self.flush_cached_packets(ctl, now, hid, &snap, p.packet_store, out);
            }
        }
        ctl.lighthouse.refresh_remote(&vpn_addrs);
        if ctl.lighthouse.is_any_lighthouse_addr(&vpn_addrs) {
            self.with_lighthouse(ctl, now, out, |lh, io| lh.keepalive(now, io));
        }
    }

    /// Sends packets queued during a handshake attempt over `hid` using `snap`.
    pub(crate) fn flush_cached_packets(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        snap: &crate::node::path::Snapshot,
        store: Vec<CachedPacket>,
        out: &mut dyn Transmit,
    ) {
        let mut buf = vec![0u8; crate::node::MTU + crate::node::HEADROOM + crate::node::TAILROOM];
        for cp in store {
            if cp.firewall {
                let fp = match ParsedPacket::parse(&cp.packet, false) {
                    Ok(fp) => fp,
                    Err(e) => {
                        tracing::warn!(error = %e, "error while parsing outgoing packet for firewall check");
                        continue;
                    }
                };
                let Some(hi) = ctl.hostmap.get(hid) else {
                    return;
                };
                let peer = hi.cs.peer_info(&hi.vpn_addrs);
                if let Err(reason) = self.firewall.check(now.mono, &fp, false, &peer, None) {
                    tracing::debug!(fw_packet = %fp, %reason, "dropping cached packet");
                    continue;
                }
            }
            let msg = Msg::new(cp.kind, &cp.packet);
            if self.send_to(ctl, now, hid, snap, None, msg, &mut buf, out) {
                ctl.stats.cached_packets_sent += 1;
            }
        }
    }
}
