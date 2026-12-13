//! Outbound packet handling from the TUN device.

use std::net::IpAddr;

use clawbula_machines::node::App;

use super::handshake_mgr::CachedPacket;
use super::path::Snapshot;
use super::routes::balance_packet;
use super::send::Clear;
use super::send::TunJob;
use super::session::Session;
use super::WorkerState;
use super::{Control, Env, Transmit};
use crate::firewall::{ConntrackCache, DropReason};
use crate::packet::ParsedPacket;
use crate::packet::gso::Segmenter;
use crate::time::Now;
use crate::wire::Inner;

enum Route {
    /// Active tunnel snapshot with a sending session ([`Snapshot::sending`]),
    /// its send's wants run ([`Env::on_tunnel_send`]).
    Ready(Snapshot, u32, Clear),
    /// Handshake in progress; packet cached if requested.
    Pending,
    /// Destination is outside our VPN networks and matches no unsafe route.
    Unroutable,
}

/// The peer an outbound packet goes to ([`Env::target`]).
pub(crate) enum Target<'a> {
    Peer(IpAddr),
    Unroutable,
    Gateways(&'a [super::Gateway]),
}

/// Where an outbound packet goes.
#[derive(Clone, Copy)]
pub(crate) struct Dest {
    /// The destination with a derived IPv6 alias mapped to its IPv4 host,
    /// which is how the hostmap knows it.
    pub addr: IpAddr,
    /// In our vpn networks.
    pub in_vpn: bool,
}

/// Output of a TUN read: either a single packet or a GSO superpacket to segment.
pub(super) enum Payload<'a> {
    Packet(&'a mut [u8], std::ops::Range<usize>),
    Segments(Segmenter<'a>),
}

impl Payload<'_> {
    pub(super) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Packet(buf, range) => buf.get(range.clone()),
            Self::Segments(s) => Some(s.packet()),
        }
    }

    /// Materialize only when a handshake must queue this input.
    fn to_cached(&self) -> Vec<CachedPacket> {
        let cached = |packet: Vec<u8>| CachedPacket {
            kind: Inner::Ip,
            packet,
            firewall: true,
        };
        match self {
            Self::Packet(buf, range) => vec![cached(buf[range.clone()].to_vec())],
            Payload::Segments(s) => (0..s.count())
                .filter_map(|i| {
                    let mut v = vec![0u8; s.segment_len(i)];
                    s.write(i, &mut v).map(|_| cached(v))
                })
                .collect(),
        }
    }
}

impl Env {
    /// Parses an outbound TUN packet and drops local broadcast, self-addressed,
    /// and multicast traffic. Returns the parsed headers and the destination.
    #[inline]
    pub(crate) fn inside_prelude(
        &self,
        stats: &mut super::Stats,
        packet: &[u8],
    ) -> Option<(ParsedPacket, Dest)> {
        let settings = &self.settings;
        let fw = match ParsedPacket::parse(packet, false) {
            Ok(p) => p,
            Err(e) => {
                tracing::trace!(error = %e, "dropping an invalid outbound packet");
                stats.tun_drops += 1;
                return None;
            }
        };
        let pki = &self.pki;
        // Canonical first, so the alias of our broadcast address counts too.
        let addr = pki.state.canonical(fw.remote_addr);
        if settings.drop_local_broadcast && pki.state.is_vpn_broadcast_addr(addr) {
            return None;
        }
        if pki.state.is_vpn_addr(addr) {
            // Self-addressed traffic is expected to go over loopback; drop if seen here.
            return None;
        }
        if settings.drop_multicast && fw.remote_addr.is_multicast() {
            return None;
        }
        let in_vpn = pki.state.in_vpn_networks(addr);
        Some((fw, Dest { addr, in_vpn }))
    }

    /// The control path for either TUN input, including ECMP and pending handshakes.
    pub(super) fn handle_tun<'a>(
        &self,
        ctl: &mut Control,
        ws: &mut WorkerState,
        now: Now,
        payload: Payload<'a>,
        out: &mut dyn Transmit,
    ) -> Option<TunJob<'a>> {
        let Some(packet) = payload.bytes() else {
            ctl.stats.tun_drops += 1;
            return None;
        };
        let (fw, dest) = self.inside_prelude(&mut ctl.stats, packet)?;
        let bufs = &mut ws.bufs;
        let reject = &mut bufs.reject;
        let (snap, hid, clear) = match self.route_inside(ctl, now, dest, &fw, &payload, out) {
            Route::Ready(snap, hid, clear) => (snap, hid, clear),
            Route::Pending => return None,
            Route::Unroutable => {
                self.reject_inside(packet, reject, out);
                crate::rate_limited!(DEBUG, now.mono, fw.remote_addr, "dropping outbound packets: destination not in our vpn networks or unsafe routes", packet = %fw);
                return None;
            }
        };
        let Control { hostmap, stats, .. } = &mut *ctl;
        let hi = hostmap.get(hid)?;
        if !self.filter_out(
            hi,
            bufs.conntrack.as_mut(),
            stats,
            now,
            &fw,
            dest,
            packet,
            reject,
            out,
        ) {
            return None;
        }
        let padded = self.pad_inside(payload, now, stats)?;
        let Control { hostmap, stats, .. } = ctl;
        let (hi, sh) = hostmap.sp(hid)?;
        let rekey = self.rekey_on_send(hi, sh, now);
        if let Some(dst) = snap.direct() {
            let job = self.send_direct(clear, hi, sh, &snap, dst, padded, now, stats, out);
            if rekey {
                self.push_rekey(ctl, hid, super::tunnel::Why::Age);
            }
            return job;
        }
        sh.timers.on_send(now.mono, true);
        if rekey {
            self.push_rekey(ctl, hid, super::tunnel::Why::Age);
        }
        self.send_relayed(ctl, now, &snap, hid, padded, &mut bufs.scratch, out);
        None
    }

    /// The outbound firewall for a packet to session `hi`'s peer, shared by
    /// both sides of the locks: true if it may go;
    /// else counted, and rejected back to the TUN as configured.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn filter_out(
        &self,
        hi: &Session,
        cache: Option<&mut ConntrackCache>,
        stats: &mut super::Stats,
        now: Now,
        fw: &ParsedPacket,
        dest: Dest,
        bytes: &[u8],
        reject: &mut [u8],
        out: &mut dyn Transmit,
    ) -> bool {
        let peer = hi.cs.peer_info(&hi.vpn_addrs);
        let Err(reason) = self.firewall.check(now.mono, fw, false, &peer, cache) else {
            return true;
        };
        stats.fw_drops_out += 1;
        crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "firewall dropped outbound packets", peer = %hi.peer(), packet = %fw, %reason);
        if !dest.in_vpn && reason == DropReason::InvalidRemoteIp {
            // Reject immediately when an unsafe-route gateway's cert does not
            // cover the destination, so applications fail fast instead of timing out.
            self.reject_unroutable(bytes, reject, out);
        } else {
            self.reject_inside(bytes, reject, out);
        }
        false
    }

    /// The peer an outbound packet to `dest` goes to: the destination in
    /// our VPN networks, its unsafe route's one gateway, or several
    /// gateways (ECMP) or none.
    pub(crate) fn target(&self, dest: Dest) -> Target<'_> {
        if dest.in_vpn {
            return Target::Peer(dest.addr);
        }
        match self.routes.routes_for(dest.addr) {
            [] => Target::Unroutable,
            [g] => Target::Peer(g.addr()),
            gateways => Target::Gateways(gateways),
        }
    }

    /// Resolves the tunnel for `dest`, routing through an unsafe-route
    /// gateway (with ECMP when multiple gateways exist) if outside the VPN networks.
    #[inline]
    fn route_inside(
        &self,
        ctl: &mut Control,
        now: Now,
        dest: Dest,
        fw: &ParsedPacket,
        packet: &Payload<'_>,
        out: &mut dyn Transmit,
    ) -> Route {
        let gateways = match self.target(dest) {
            Target::Peer(vpn) => return self.get_or_handshake(ctl, now, vpn, Some(packet), out),
            Target::Unroutable => return Route::Unroutable,
            Target::Gateways(g) => g,
        };
        let dest = dest.addr;
        let (chosen, ok) = balance_packet(fw, gateways);
        if !ok {
            crate::rate_limited!(
                ERROR,
                now.mono,
                "",
                "gateway buckets not calculated, falling back from ECMP to random routing; please report this bug"
            );
        }
        // Trigger a handshake with the chosen gateway, but only cache the
        // packet there if no fallback ECMP gateway has a live tunnel.
        let ready = self.get_or_handshake(ctl, now, chosen, None, out);
        if matches!(ready, Route::Ready(..)) {
            return ready;
        }
        crate::rate_limited!(DEBUG, now.mono, chosen, "ECMP gateway not available, trying the others", destination = %dest, gateway = %chosen);
        for g in gateways {
            if g.addr() == chosen {
                continue;
            }
            let ready = self.get_or_handshake(ctl, now, g.addr(), None, out);
            if matches!(ready, Route::Ready(..)) {
                return ready;
            }
        }
        self.cache_for_handshake(ctl, now, chosen, packet, out);
        Route::Pending
    }

    /// Returns a ready snapshot for `vpn`, or starts/joins a handshake (caching
    /// `packet` when provided).
    #[inline]
    fn get_or_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        packet: Option<&Payload<'_>>,
        out: &mut dyn Transmit,
    ) -> Route {
        if let Some(found) = ctl.hostmap.by_vpn_addr(vpn)
            && let Some(snap) = ctl.snap_of(found)
            && let Some(hid) = snap.sending(now.mono)
        {
            let clear = self.on_tunnel_send(ctl, now, hid, &snap, out);
            return Route::Ready(snap, hid, clear);
        }
        match packet {
            Some(p) => self.cache_for_handshake(ctl, now, vpn, p, out),
            None => {
                if self.join_attempt(ctl, now, vpn, Vec::new()).is_err() {
                    self.start_handshake(ctl, now, vpn, out, |_, _| {});
                }
            }
        }
        Route::Pending
    }

    /// Appends `cps` to an in-progress handshake attempt for `vpn` while it has
    /// no sending session ([`clawbula_machines::node::app`]). Returns
    /// `Err(cps)` if a new attempt must be started.
    pub(crate) fn join_attempt(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        cps: Vec<CachedPacket>,
    ) -> Result<(), Vec<CachedPacket>> {
        let Some(st) = ctl.tunnels.get_mut(vpn) else {
            return Err(cps);
        };
        let sending = st
            .peer
            .tunnel()
            .published()
            .and_then(|id| ctl.hostmap.get(id))
            .filter(|s| !s.expired(now.mono))
            .map(|_| ());
        match clawbula_machines::node::app(sending, st.pending()) {
            App::Wait(p) => {
                for cp in cps {
                    p.cache_packet(cp, &mut ctl.stats);
                }
                Ok(())
            }
            App::Send(()) | App::Want => Err(cps),
        }
    }

    /// Joins or starts a handshake to `vpn` and queues `packet`. If another
    /// live session is still available, flushes the packets over it immediately.
    fn cache_for_handshake(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        packet: &Payload<'_>,
        out: &mut dyn Transmit,
    ) {
        let Err(cps) = self.join_attempt(ctl, now, vpn, packet.to_cached()) else {
            return;
        };
        self.note_now(ctl, now);
        let mut cps = Some(cps);
        let live = self.start_handshake(ctl, now, vpn, out, |p, stats| {
            for cp in cps.take().into_iter().flatten() {
                p.cache_packet(cp, stats);
            }
        });
        if let (Some(hid), Some(cps)) = (live, cps)
            && let Some(snap) = ctl.snap_of(hid)
        {
            self.flush_cached_packets(ctl, now, hid, &snap, cps, out);
        }
    }
}
