//! Outbound packet handling from the TUN device.

use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::Guard;
use clawbula_machines::node::App;

use super::handshake_mgr::CachedPacket;
use super::path::Snapshot;
use super::routes::balance_packet;
use super::settings::RuntimeSettings;
use super::worker::{HostCache, WorkerState};
use super::{Node, Transmit, inc};
use crate::firewall::{ConntrackCache, DropReason};
use crate::packet::ParsedPacket;
use crate::packet::gso::Segmenter;
use crate::time::Now;
use crate::wire::Inner;

enum Route {
    /// Active tunnel snapshot with a sending session ([`Snapshot::sending`]).
    Ready(Guard<Arc<Snapshot>>),
    /// Handshake in progress; packet cached if requested.
    Pending,
    /// Destination is outside our VPN networks and matches no unsafe route.
    Unroutable,
}

struct Cx<'a> {
    now: Now,
    settings: &'a RuntimeSettings,
}

/// Where an outbound packet goes.
#[derive(Clone, Copy)]
struct Dest {
    /// The destination with a derived IPv6 alias mapped to its IPv4 host,
    /// which is how the hostmap knows it.
    addr: IpAddr,
    /// In our vpn networks.
    in_vpn: bool,
}

/// Output of a TUN read: either a single packet or a GSO superpacket to segment.
#[derive(Clone, Copy)]
pub(crate) enum Payload<'a> {
    Packet(&'a [u8]),
    Segments(&'a Segmenter<'a>),
}

impl Payload<'_> {
    /// Header bytes inspected by routing, the firewall, and reject generation
    /// (a superpacket's headers apply to every segment).
    fn bytes(&self) -> &[u8] {
        match self {
            Payload::Packet(p) => p,
            Payload::Segments(s) => s.packet(),
        }
    }

    /// Materializes packets to queue behind an in-progress handshake.
    fn to_cached(self) -> Vec<CachedPacket> {
        let cached = |packet: Vec<u8>| CachedPacket {
            kind: Inner::Ip,
            packet,
            firewall: true,
        };
        match self {
            Payload::Packet(p) => vec![cached(p.to_vec())],
            Payload::Segments(s) => (0..s.count())
                .filter_map(|i| {
                    let mut v = vec![0u8; s.segment_len(i)];
                    s.write(i, &mut v).map(|_| cached(v))
                })
                .collect(),
        }
    }
}

impl Node {
    /// Parses an outbound TUN packet and drops local broadcast, self-addressed,
    /// and multicast traffic. Returns the parsed headers and the destination.
    #[inline]
    fn inside_prelude(
        &self,
        settings: &RuntimeSettings,
        packet: &[u8],
    ) -> Option<(ParsedPacket, Dest)> {
        let fw = match ParsedPacket::parse(packet, false) {
            Ok(p) => p,
            Err(e) => {
                tracing::trace!(error = %e, "dropping an invalid outbound packet");
                inc(&self.stats.tun_drops);
                return None;
            }
        };
        let pki = self.pki.load();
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

    /// Routes, filters, encrypts, and sends one TUN packet located at `buf[off..off + len]`.
    #[inline]
    pub(crate) fn handle_tun(
        &self,
        st: &mut WorkerState,
        now: Now,
        buf: &mut [u8],
        off: usize,
        len: usize,
        out: &mut impl Transmit,
    ) {
        let out: &mut dyn Transmit = out;
        let Some(packet) = buf.get(off..off + len) else {
            inc(&self.stats.tun_drops);
            return;
        };
        let settings = self.settings.load();
        let Some((fw, dest)) = self.inside_prelude(&settings, packet) else {
            return;
        };
        let cx = Cx {
            now,
            settings: &settings,
        };
        let WorkerState {
            cache,
            relays,
            bufs,
        } = st;
        let ct = bufs.conntrack.as_mut();
        let payload = Payload::Packet(packet);
        let Some(snap) =
            self.route_and_filter(cache, &mut bufs.reject, ct, &cx, dest, &fw, payload, out)
        else {
            return;
        };
        let Some(hi) = snap.sending(now.mono) else {
            return;
        };
        self.send_inside(now, &snap, hi, relays, buf, off..off + len, out);
    }

    /// [`Self::handle_tun`] for a TSO/USO superpacket. Routing and firewall
    /// checks run once on the superpacket header before segmenting and encrypting.
    pub(crate) fn handle_tun_segments(
        &self,
        st: &mut WorkerState,
        now: Now,
        segs: &Segmenter<'_>,
        out: &mut impl Transmit,
    ) {
        let out: &mut dyn Transmit = out;
        let settings = self.settings.load();
        let Some((fw, dest)) = self.inside_prelude(&settings, segs.packet()) else {
            return;
        };
        let cx = Cx {
            now,
            settings: &settings,
        };
        let WorkerState {
            cache,
            relays,
            bufs,
        } = st;
        let ct = bufs.conntrack.as_mut();
        let payload = Payload::Segments(segs);
        let Some(snap) =
            self.route_and_filter(cache, &mut bufs.reject, ct, &cx, dest, &fw, payload, out)
        else {
            return;
        };
        let Some(hi) = snap.sending(now.mono) else {
            return;
        };
        self.send_inside_segments(now, &snap, hi, relays, &mut bufs.scratch, segs, out);
    }

    /// Resolves the target tunnel (initiating a handshake if needed), checks the
    /// outbound firewall, and emits reject packets on refusal.
    #[allow(clippy::too_many_arguments)] // split borrows of worker state
    #[inline]
    fn route_and_filter(
        &self,
        cache: &mut HostCache,
        reject: &mut [u8],
        conntrack: Option<&mut ConntrackCache>,
        cx: &Cx<'_>,
        dest: Dest,
        fw: &ParsedPacket,
        payload: Payload<'_>,
        out: &mut dyn Transmit,
    ) -> Option<Guard<Arc<Snapshot>>> {
        let snap = match self.route_inside(cache, cx, dest, fw, payload, out) {
            Route::Ready(snap) => snap,
            Route::Pending => return None,
            Route::Unroutable => {
                self.reject_inside(payload.bytes(), reject, out);
                crate::rate_limited!(DEBUG, cx.now.mono, fw.remote_addr, "dropping outbound packets: destination not in our vpn networks or unsafe routes", packet = %fw);
                return None;
            }
        };
        let hi = snap.sending(cx.now.mono)?;
        let firewall = self.firewall.load();
        match firewall.check(
            cx.now.mono,
            fw,
            false,
            &hi.cs.peer_info(&hi.vpn_addrs),
            conntrack,
        ) {
            Ok(()) => Some(snap),
            Err(reason) => {
                inc(&self.stats.fw_drops_out);
                if !dest.in_vpn && reason == DropReason::InvalidRemoteIp {
                    // Reject immediately when an unsafe-route gateway's cert does not
                    // cover the destination, so applications fail fast instead of timing out.
                    self.reject_unroutable(payload.bytes(), reject, out);
                } else {
                    self.reject_inside(payload.bytes(), reject, out);
                }
                crate::rate_limited!(DEBUG, cx.now.mono, hi.vpn_addr(), "firewall dropped outbound packets", peer = %hi.peer(), packet = %fw, %reason);
                None
            }
        }
    }

    /// Resolves the tunnel for `dest`, routing through an unsafe-route
    /// gateway (with ECMP when multiple gateways exist) if outside the VPN networks.
    #[inline]
    fn route_inside(
        &self,
        cache: &mut HostCache,
        cx: &Cx<'_>,
        dest: Dest,
        fw: &ParsedPacket,
        packet: Payload<'_>,
        out: &mut dyn Transmit,
    ) -> Route {
        let Dest { addr: dest, in_vpn } = dest;
        if in_vpn {
            return self.get_or_handshake(cache, cx, dest, Some(packet), out);
        }
        let routes = self.routes.load();
        let gateways = routes.routes_for(dest);
        match gateways.len() {
            0 => Route::Unroutable,
            1 => self.get_or_handshake(cache, cx, gateways[0].addr(), Some(packet), out),
            _ => {
                let (chosen, ok) = balance_packet(fw, gateways);
                if !ok {
                    crate::rate_limited!(
                        ERROR,
                        cx.now.mono,
                        "",
                        "gateway buckets not calculated, falling back from ECMP to random routing; please report this bug"
                    );
                }
                // Trigger a handshake with the chosen gateway, but only cache the
                // packet there if no fallback ECMP gateway has a live tunnel.
                let ready = self.get_or_handshake(cache, cx, chosen, None, out);
                if matches!(ready, Route::Ready(_)) {
                    return ready;
                }
                crate::rate_limited!(DEBUG, cx.now.mono, chosen, "ECMP gateway not available, trying the others", destination = %dest, gateway = %chosen);
                for g in gateways {
                    if g.addr() == chosen {
                        continue;
                    }
                    let ready = self.get_or_handshake(cache, cx, g.addr(), None, out);
                    if matches!(ready, Route::Ready(_)) {
                        return ready;
                    }
                }
                self.cache_for_handshake(cx.now, chosen, packet, out);
                Route::Pending
            }
        }
    }

    /// Returns a ready snapshot for `vpn`, or starts/joins a handshake (caching
    /// `packet` when provided).
    #[inline]
    fn get_or_handshake(
        &self,
        cache: &mut HostCache,
        cx: &Cx<'_>,
        vpn: IpAddr,
        packet: Option<Payload<'_>>,
        out: &mut dyn Transmit,
    ) -> Route {
        if let Some(found) = cache.by_vpn(&self.hostmap, vpn) {
            let snap = found.path.load();
            if let Some(hi) = snap.sending(cx.now.mono) {
                self.on_tunnel_send(cx.now, cx.settings, hi, &snap);
                return Route::Ready(snap);
            }
        }
        match packet {
            Some(p) => self.cache_for_handshake(cx.now, vpn, p, out),
            None => {
                if self.join_attempt(cx.now, vpn, Vec::new()).is_err() {
                    let mut ctl = self.control.lock();
                    self.start_handshake(&mut ctl, cx.now, vpn, out, |_| {});
                }
            }
        }
        Route::Pending
    }

    /// Appends `cps` to an in-progress handshake attempt for `vpn` while it has
    /// no sending session ([`clawbula_machines::node::app`]). Runs under only the
    /// peer lock (the same lock under which attempts finish) so packets are never
    /// queued into a completed attempt. Returns `Err(cps)` if a new attempt must
    /// be started under the control mutex.
    pub(crate) fn join_attempt(
        &self,
        now: Now,
        vpn: IpAddr,
        cps: Vec<CachedPacket>,
    ) -> Result<(), Vec<CachedPacket>> {
        let Some(entry) = self.peers.read().get(&vpn).cloned() else {
            return Err(cps);
        };
        entry.with(|st| {
            let sending = st.sends(now.mono).then_some(());
            match clawbula_machines::node::app(sending, st.pending()) {
                App::Wait(p) => {
                    for cp in cps {
                        p.cache_packet(cp, &self.stats);
                    }
                    Ok(())
                }
                App::Send(()) | App::Want => Err(cps),
            }
        })
    }

    /// Joins or starts a handshake to `vpn` and queues `packet`. If another
    /// live session is still available after acquiring the control lock, flushes
    /// the packets over it immediately.
    fn cache_for_handshake(
        &self,
        now: Now,
        vpn: IpAddr,
        packet: Payload<'_>,
        out: &mut dyn Transmit,
    ) {
        let stats = &self.stats;
        let Err(cps) = self.join_attempt(now, vpn, packet.to_cached()) else {
            return;
        };
        self.note_now(now);
        let mut ctl = self.control.lock();
        let mut cps = Some(cps);
        let live = self.start_handshake(&mut ctl, now, vpn, out, |p| {
            for cp in cps.take().into_iter().flatten() {
                p.cache_packet(cp, stats);
            }
        });
        drop(ctl);
        if let (Some(hi), Some(cps)) = (live, cps) {
            self.flush_cached_packets(now, &hi, &hi.path.load(), cps, out);
        }
    }
}
