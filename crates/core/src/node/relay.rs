//! Stateless lighthouse relay forwarding. Every lighthouse forwards, and each
//! node's configured lighthouses act as its relays.
//!
//! A relay hop is a normal tunnel session carrying an end-to-end session packet
//! prefixed with the peer's 16-byte overlay address (IPv4-mapped for IPv4):
//!
//! ```text
//! A -> R: | hop idx | hop ctr | enc(0x04 | B (16) | inner session packet) | hop tag |
//! R -> B: | hop idx | hop ctr | enc(0x04 | A (16) | inner session packet) | hop tag |
//! ```
//!
//! On ingress the address names the destination; the relay overwrites it with
//! the authenticated sender address from the incoming session and re-encrypts
//! in place for the destination hop, keeping no per-pair state. A relay
//! forwards or drops; it sends nothing back and makes no tunnels of its own.
//! Which relay carries a tunnel is the path machine's choice: every relay is
//! a path ([`Remote::Relay`](super::path::Remote::Relay)), probed and failed
//! over to like a direct one.
//!
//! Forwarding rules ([`forward`], [`accept`]) are pure functions verified in
//! [`clawbula_machines::relay`]; this module supplies the node's view
//! (settings, PKI, sessions) as their arguments.
//! [`super::HEADROOM`] and [`super::TAILROOM`]
//! reserve space for the fixed-size hop header, prefix, and tag so every hop
//! operates in place.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::path::{Remote, Snapshot};
use super::send::Counted;
use super::session::{PeerShared, Session};
use super::{Control, Env, Transmit};
use crate::crypto::TAG_LEN;
use crate::obfs::FRESH_FLOW_AFTER;
use crate::time::{Instant, Now};
use crate::wire::{self, HEADER_LEN};

/// Handshakes to our own relays started per second at most.
pub const CONNECTS_PER_SEC: usize = 4;
pub const MAX_CONNECT_QUEUE: usize = 64;

pub use clawbula_machines::relay::{Reach, Why, accept, forward};

pub type Forward = clawbula_machines::relay::Forward<IpAddr>;

/// Packet origin: underlay source address plus optional relay hop metadata.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Via {
    /// Sender address for direct packets, or relay underlay address for relayed packets.
    pub addr: SocketAddr,
    pub relay: Option<Relayed>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Relayed {
    /// The hop session's local index.
    pub hop: u32,
    /// The hop session's first VPN address (for logs).
    pub hop_vpn: IpAddr,
    /// The relay's canonical id ([`Env::relay_id`]).
    pub relay_id: IpAddr,
    /// Sender VPN address stamped by the relay.
    pub stamp: IpAddr,
    /// True if the relay is one of our configured lighthouses.
    pub own: bool,
}

impl Via {
    #[inline]
    pub fn direct(addr: SocketAddr) -> Via {
        Via { addr, relay: None }
    }

    #[inline]
    pub fn is_relayed(&self) -> bool {
        self.relay.is_some()
    }

    #[inline]
    pub fn direct_addr(&self) -> Option<SocketAddr> {
        if self.is_relayed() {
            None
        } else {
            Some(self.addr)
        }
    }

    /// Returns true if a direct packet, or a relayed packet whose stamp
    /// matches `peer_addrs` from a trusted relay: one of ours (`own`), or
    /// the peer's path (`path`: the relay is its remote or the last source
    /// acted on).
    #[inline]
    pub fn accepts(&self, peer_addrs: &[IpAddr], path: impl FnOnce(&Relayed) -> bool) -> bool {
        match self.relay {
            None => true,
            Some(r) => accept(r.own, !r.own && path(&r), r.stamp, peer_addrs),
        }
    }

    /// An owned copy, for keeping past the packet.
    pub fn to_owned(self) -> OwnedVia {
        self
    }

    pub fn as_via(&self) -> Via {
        *self
    }

    /// The same path: the same address, through the same hop if relayed.
    pub fn same(&self, via: Via) -> bool {
        self.addr == via.addr
            && match (&self.relay, via.relay) {
                (None, None) => true,
                (Some(a), Some(b)) => a.hop == b.hop && a.stamp == b.stamp,
                _ => false,
            }
    }
}

/// A [`Via`] kept past its packet (message 1 heads waiting for their tail,
/// half of a message 2): the hop is named by its local index, so a gone
/// hop session simply no longer resolves.
pub(crate) type OwnedVia = Via;

impl std::fmt::Display for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.relay {
            None => write!(f, "{}", self.addr),
            Some(r) => write!(f, "{} (relayed by {})", self.addr, r.hop_vpn),
        }
    }
}

impl std::fmt::Debug for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// A relay hop: the relay peer's snapshot and its sending session.
#[derive(Clone, Copy)]
pub(crate) struct Hop {
    pub snap: Snapshot,
    pub id: u32,
}

#[inline]
fn reach(dest: Option<&Snapshot>, now: Instant) -> Reach {
    match dest {
        Some(d) if d.hop(now).is_some() => Reach::Direct,
        _ => Reach::Missing,
    }
}

impl Env {
    /// A relay hop's frame on session `hi` (of the peer with shared state
    /// `sh`, sending by `snap`), for both sides of the locks: the relay
    /// prefix naming `other` written before the inner packet at
    /// `buf[RELAY_HEAD..]` (`inner_len` bytes), the hop's counter, timers
    /// and accounting (`epoch`: the flow epoch when it goes to a direct
    /// remote). Returns the counter to seal with, whether the flow is fresh
    /// (junk first), and whether the hop session wants a rekey.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn hop_frame(
        &self,
        hi: &mut Session,
        sh: &mut PeerShared,
        snap: &Snapshot,
        other: IpAddr,
        buf: &mut [u8],
        inner_len: usize,
        epoch: Option<u64>,
        now: Now,
        stats: &mut super::Stats,
    ) -> Option<(Counted, bool, bool)> {
        if hi.expired(now.mono) {
            tracing::trace!(relay = %hi.peer(), "relay session expired, dropping a relayed packet");
            return None;
        }
        let head = RELAY_HEAD;
        if buf.len() < head + inner_len + TAG_LEN {
            tracing::error!(
                cap = buf.len(),
                payload_len = inner_len,
                "send buffer not large enough for a relay hop"
            );
            return None;
        }
        if !wire::put_relay_prefix(&mut buf[HEADER_LEN..], other) {
            return None;
        }
        let fresh = match epoch {
            Some(epoch) => sh
                .timers
                .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, epoch),
            None => {
                sh.timers.on_send(now.mono, true);
                false
            }
        };
        let rekey = self.rekey_on_send(hi, sh, now);
        let counted = super::send::count(
            hi,
            sh,
            snap,
            now,
            wire::RELAY_PREFIX + inner_len,
            stats,
        )?;
        Some((counted, fresh, rekey))
    }

    /// [`Env::hop_frame`] on hop session `via_id`, sealed in place.
    /// Returns `(wire_len, is_fresh_flow)`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn prepare_send_via(
        &self,
        ctl: &mut Control,
        now: Now,
        via: &Snapshot,
        via_id: u32,
        other: IpAddr,
        buf: &mut [u8],
        inner_len: usize,
        to_remote: Option<u64>,
    ) -> Option<(usize, bool)> {
        let Control { hostmap, stats, .. } = &mut *ctl;
        let (hi, sh) = hostmap.sp(via_id)?;
        let (c, fresh, rekey) =
            self.hop_frame(hi, sh, via, other, buf, inner_len, to_remote, now, stats)?;
        let r = match c.seal(buf, wire::RELAY_PREFIX + inner_len) {
            Ok(n) => Some((n, fresh)),
            Err(e) => {
                tracing::error!(relay = %hi.peer(), error = %e, "failed to encrypt a relay hop");
                None
            }
        };
        if rekey {
            self.push_rekey(ctl, via_id, super::tunnel::Why::Age);
        }
        r
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_via_in_place(
        &self,
        ctl: &mut Control,
        now: Now,
        via: &Hop,
        other: IpAddr,
        buf: &mut [u8],
        inner_len: usize,
        out: &mut dyn Transmit,
    ) -> bool {
        let dst = via.snap.direct();
        let epoch = dst.map(|_| out.epoch());
        let Some((n, fresh)) =
            self.prepare_send_via(ctl, now, &via.snap, via.id, other, buf, inner_len, epoch)
        else {
            return false;
        };
        match dst {
            Some(dst) => {
                if fresh && let Some(sh) = ctl.shared_of_mut(via.id) {
                    self.fresh_flow_junk(sh, dst, out);
                }
                out.send_udp(dst, &buf[..n]);
                true
            }
            None => {
                tracing::trace!(relay = ?ctl.hostmap.get(via.id).map(|h| h.vpn_addrs[0]), "relay tunnel has no remote, dropping a relayed packet");
                false
            }
        }
    }

    /// Control-plane helper that copies `inner` into a relay buffer and sends it
    /// to `other` through `via`.
    pub(crate) fn send_via(
        &self,
        ctl: &mut Control,
        now: Now,
        via: &Hop,
        other: IpAddr,
        inner: &[u8],
        out: &mut dyn Transmit,
    ) {
        let head = RELAY_HEAD;
        let mut buf = vec![0u8; head + inner.len() + TAG_LEN];
        buf[head..head + inner.len()].copy_from_slice(inner);
        self.send_via_in_place(ctl, now, via, other, &mut buf, inner.len(), out);
    }

    /// The hop of hop session `id` (a relayed packet's), if it still sends.
    pub(crate) fn hop_of(&self, ctl: &Control, id: u32, now: Instant) -> Option<Hop> {
        let snap = ctl.snap_of(id)?;
        let id = snap.hop(now)?;
        Some(Hop { snap, id })
    }

    /// The hop to `relay` if we hold a direct session with it at `now`.
    pub(crate) fn relay_hop(&self, ctl: &Control, relay: IpAddr, now: Instant) -> Option<Hop> {
        let s = ctl.hostmap.by_vpn_addr(relay)?;
        self.hop_of(ctl, s, now)
    }

    /// A relay with a usable hop for `hi`'s peer: the remote if it is one,
    /// else the first of [`Env::relays_for`].
    pub(crate) fn some_relay(
        &self,
        ctl: &Control,
        vpn_addrs: &[IpAddr],
        snap: &Snapshot,
        now: Instant,
    ) -> Option<IpAddr> {
        snap.remote()
            .relay()
            .into_iter()
            .chain(self.relays_for(vpn_addrs))
            .find(|&r| self.relay_hop(ctl, r, now).is_some())
    }

    /// The verified forward decision ([`forward`]) for a packet session
    /// `hi` (its sender's) asks us to relay to `dest`, `reach` being how we
    /// reach it: charges the sender's relay budget if it would go. For both
    /// sides of the locks.
    pub(crate) fn relay_decision(
        &self,
        hi: &mut Session,
        dest: IpAddr,
        reach: Reach,
        now: Now,
    ) -> Forward {
        let limit = self.relay_pps();
        let pki = &self.pki;
        let Session {
            relay, vpn_addrs, ..
        } = hi;
        let mut budget = Some(|| relay.take(now.mono, limit));
        forward(
            self.settings.am_lighthouse,
            pki.state.in_vpn_networks(dest),
            pki.state.is_vpn_addr(dest),
            reach,
            vpn_addrs,
            dest,
            &mut budget,
        )
    }

    /// Handles a decrypted `RelayForward` on session `hid`: returns
    /// `Some((sender, start, len))` to unwrap locally if we are the
    /// destination, or forwards it in place if we are a lighthouse relay.
    pub(crate) fn relay_forward(
        &self,
        ctl: &mut Control,
        now: Now,
        hid: u32,
        buf: &mut [u8],
        plain_len: usize,
        out: &mut dyn Transmit,
    ) -> Option<(IpAddr, usize, usize)> {
        let plain = &buf[HEADER_LEN..HEADER_LEN + plain_len];
        let prefix = wire::RELAY_PREFIX;
        let Some(addr) = wire::get_relay_prefix(plain) else {
            ctl.stats.rx_invalid += 1;
            return None;
        };
        if plain_len < prefix + wire::INDEX_LEN {
            ctl.stats.rx_invalid += 1;
            return None;
        }
        let inner_len = plain_len - prefix;
        let am_relay = self.settings.am_lighthouse;
        if !am_relay {
            return Some((addr, HEADER_LEN + prefix, inner_len));
        }
        let dest = ctl.hostmap.path_to(addr);
        let hi = ctl.hostmap.get_mut(hid)?;
        let decision = self.relay_decision(hi, addr, reach(dest.as_ref(), now.mono), now);
        #[cfg(test)]
        let sender = hi.vpn_addrs[0];
        #[cfg(test)]
        if let Forward::Send { stamp } = decision {
            crate::wiretap::relay(crate::wiretap::RelayObs::Forwarded {
                sender,
                stamp,
                dest: addr,
                direct: dest.as_ref().is_some_and(|d| d.direct().is_some()),
            });
        }
        match decision {
            Forward::Send { stamp } => {
                let snap = dest.expect("reached");
                let id = snap.hop(now.mono).expect("reached");
                let to = Hop { snap, id };
                if self.send_via_in_place(ctl, now, &to, stamp, buf, inner_len, out) {
                    ctl.stats.relay_forwarded += 1;
                    if let Some(hi) = ctl.hostmap.get_mut(hid) {
                        hi.relay.saw(now.mono, addr);
                    }
                }
            }
            Forward::Drop(why) => {
                ctl.stats.relay_drops += 1;
                #[cfg(test)]
                if why == Why::Unreachable {
                    crate::wiretap::relay(crate::wiretap::RelayObs::Unforwardable { sender });
                }
                if let Some(hi) = ctl.hostmap.get(hid) {
                    crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay packets", peer = %hi.peer(), to = %addr, why = why.as_str());
                }
            }
        }
        None
    }

    /// The path a packet arriving along `via` took: its direct source, or
    /// the relay that carried it.
    pub(crate) fn via_remote(&self, via: Via) -> Remote {
        match via.relay {
            None => Remote::Direct(via.addr),
            Some(r) => Remote::Relay(r.relay_id),
        }
    }

    /// Canonical relay identifier for `hop`: the configured lighthouse address
    /// in `hop.vpn_addrs` if any, else `hop.vpn_addrs[0]`. Names a relay path
    /// ([`Remote::Relay`]) the same whichever of a dual-stack lighthouse's
    /// addresses carried a packet.
    pub(crate) fn relay_id(&self, hop: &Session) -> IpAddr {
        let relays = &self.settings.relays;
        hop.vpn_addrs
            .iter()
            .copied()
            .find(|a| relays.contains(a))
            .unwrap_or(hop.vpn_addrs[0])
    }

    /// Queues a rate-limited handshake to our relay `host` for the next
    /// timeout (a relay path without a hop).
    pub(crate) fn queue_relay_connect(&self, ctl: &mut Control, now: Now, host: IpAddr) {
        let q = &mut ctl.relay_connect_queue;
        if q.len() >= MAX_CONNECT_QUEUE || q.contains(&host) {
            return;
        }
        q.push(host);
        ctl.deadline_moved();
        let _ = now;
    }

    /// Starts queued relay handshakes at up to [`CONNECTS_PER_SEC`] per second.
    pub(crate) fn relay_connect_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let queued = std::mem::take(&mut ctl.relay_connect_queue);
        let mut later = Vec::new();
        for host in queued {
            ctl.relay_connects
                .retain(|t| now.mono < *t + Duration::from_secs(1));
            if ctl.relay_connects.len() >= CONNECTS_PER_SEC {
                later.push(host);
                continue;
            }
            if ctl
                .hostmap
                .session_by_vpn(host)
                .is_some_and(|h| !h.expired(now.mono))
                || ctl.tunnels.attempting(host)
            {
                continue;
            }
            ctl.relay_connects.push(now.mono);
            tracing::debug!(%host, "relay: making a tunnel");
            #[cfg(test)]
            crate::wiretap::relay(crate::wiretap::RelayObs::Connect { host });
            self.start_handshake(ctl, now, host, out, |_, _| {});
        }
        if !later.is_empty() {
            let q = &mut ctl.relay_connect_queue;
            for h in later {
                if !q.contains(&h) {
                    q.push(h);
                }
            }
        }
    }

    /// Configured lighthouses usable as relays for `vpn_addrs` (excluding the peer itself).
    pub(crate) fn relays_for(&self, vpn_addrs: &[IpAddr]) -> Vec<IpAddr> {
        let mut v = self.settings.relays.clone();
        v.retain(|r| !vpn_addrs.contains(r));
        v
    }

    /// Queues handshakes to every relay of the peer at `vpn_addrs` without
    /// an active session, so each relay path has a hop.
    pub(crate) fn relay_refresh(&self, ctl: &mut Control, now: Now, vpn_addrs: &[IpAddr]) {
        for r in self.relays_for(vpn_addrs) {
            if ctl
                .hostmap
                .session_by_vpn(r)
                .is_none_or(|h| h.expired(now.mono))
            {
                self.queue_relay_connect(ctl, now, r);
            }
        }
    }
}

/// Byte offset of the inner session packet inside a relayed datagram.
pub(crate) const RELAY_HEAD: usize = HEADER_LEN + wire::RELAY_PREFIX;

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Our networks are 10/8 and we are 10.0.0.50.
    fn fwd(relay: bool, reach: Reach, budget: bool, sender: &[IpAddr], dest: IpAddr) -> Forward {
        let in_networks = matches!(dest, IpAddr::V4(v) if v.octets()[0] == 10);
        let mut b = Some(|| budget);
        forward(
            relay,
            in_networks,
            dest == ip("10.0.0.50"),
            reach,
            sender,
            dest,
            &mut b,
        )
    }

    #[test]
    fn the_relays_rules() {
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        let direct = Reach::Direct;
        assert_eq!(fwd(true, direct, true, &[a], b), Forward::Send { stamp: a });
        assert_eq!(
            fwd(false, direct, true, &[a], b),
            Forward::Drop(Why::NotRelay)
        );
        for d in [ip("192.168.1.1"), ip("10.0.0.50"), a] {
            assert_eq!(
                fwd(true, direct, true, &[a], d),
                Forward::Drop(Why::NotDestination),
                "{d}"
            );
        }
        assert_eq!(
            fwd(true, Reach::Missing, true, &[a], b),
            Forward::Drop(Why::Unreachable)
        );
        assert_eq!(
            fwd(true, direct, false, &[a], b),
            Forward::Drop(Why::OverBudget)
        );
    }

    #[test]
    fn the_ends_rules() {
        let (a, x) = (ip("10.0.0.1"), ip("10.0.0.66"));
        assert!(accept(true, false, a, &[a]));
        assert!(accept(false, true, a, &[a]));
        assert!(!accept(false, false, a, &[a]), "not our relay");
        assert!(!accept(true, false, x, &[a]), "stamped as someone else");
    }
}
