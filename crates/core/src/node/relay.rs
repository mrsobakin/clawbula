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
use std::sync::Arc;
use std::time::Duration;

use arc_swap::Guard;

use super::hostmap::HostMap;
use super::path::{Remote, Snapshot};
use super::session::Session;
use super::worker::{GenCache, HostCache};
use super::{Control, Node, Transmit, inc};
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
#[derive(Clone, Copy)]
pub(crate) struct Via<'a> {
    /// Sender address for direct packets, or relay underlay address for relayed packets.
    pub addr: SocketAddr,
    pub relay: Option<Relayed<'a>>,
}

#[derive(Clone, Copy)]
pub(crate) struct Relayed<'a> {
    pub hop: &'a Arc<Session>,
    /// Sender VPN address stamped by the relay.
    pub stamp: IpAddr,
    /// True if the relay is one of our configured lighthouses.
    pub own: bool,
}

impl<'a> Via<'a> {
    #[inline]
    pub fn direct(addr: SocketAddr) -> Via<'a> {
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
    pub fn accepts(&self, peer_addrs: &[IpAddr], path: impl FnOnce(&Relayed<'_>) -> bool) -> bool {
        match self.relay {
            None => true,
            Some(r) => accept(r.own, !r.own && path(&r), r.stamp, peer_addrs),
        }
    }
}

impl Via<'_> {
    /// An owned copy, for keeping past the packet.
    pub fn to_owned(self) -> OwnedVia {
        OwnedVia {
            addr: self.addr,
            relay: self.relay.map(|r| (r.hop.clone(), r.stamp, r.own)),
        }
    }
}

/// A [`Via`] kept past its packet (message 1 heads waiting for their tail,
/// half of a message 2).
#[derive(Clone)]
pub(crate) struct OwnedVia {
    pub addr: SocketAddr,
    /// The relay hop, its stamp, and whether it is one of our lighthouses.
    pub relay: Option<(Arc<Session>, IpAddr, bool)>,
}

impl OwnedVia {
    pub fn as_via(&self) -> Via<'_> {
        Via {
            addr: self.addr,
            relay: self.relay.as_ref().map(|(hop, stamp, own)| Relayed {
                hop,
                stamp: *stamp,
                own: *own,
            }),
        }
    }

    /// The same path: the same address, through the same hop if relayed.
    pub fn same(&self, via: Via<'_>) -> bool {
        self.addr == via.addr
            && match (&self.relay, via.relay) {
                (None, None) => true,
                (Some((h, s, _)), Some(r)) => Arc::ptr_eq(h, r.hop) && *s == r.stamp,
                _ => false,
            }
    }
}

impl std::fmt::Display for Via<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.relay {
            None => write!(f, "{}", self.addr),
            Some(r) => write!(f, "{} (relayed by {})", self.addr, r.hop.vpn_addrs[0]),
        }
    }
}

impl std::fmt::Debug for Via<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Generation-cached relay hop lookups for the data path.
#[derive(Default)]
pub(crate) struct RelayCache {
    pub via: GenCache<IpAddr>,
}

impl RelayCache {
    #[inline]
    pub fn hop(&mut self, hm: &HostMap, relay: IpAddr, now: Instant) -> Option<Hop> {
        let s = self
            .via
            .get_or(hm, relay, |_| true, || hm.by_vpn_addr(relay))?;
        hop(s, now)
    }
}

pub(crate) type Hop = Guard<Arc<Snapshot>>;

#[inline]
fn hop(s: &Session, now: Instant) -> Option<Hop> {
    let snap = s.path.load();
    snap.hop(now).is_some().then_some(snap)
}

#[inline]
fn reach(dest: Option<&Snapshot>, now: Instant) -> Reach {
    match dest {
        Some(d) if d.hop(now).is_some() => Reach::Direct,
        _ => Reach::Missing,
    }
}

impl Node {
    /// Writes the relay prefix before the inner packet at `buf[RELAY_HEAD..]`
    /// and seals it on `via_hi`. Returns `(wire_len, is_fresh_flow)`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn prepare_send_via(
        &self,
        now: Now,
        via: &Snapshot,
        via_hi: &Session,
        other: IpAddr,
        buf: &mut [u8],
        inner_len: usize,
        to_remote: Option<u64>,
    ) -> Option<(usize, bool)> {
        if via_hi.expired(now.mono) {
            tracing::trace!(relay = %via_hi.peer(), "relay session expired, dropping a relayed packet");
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
        let c = match via_hi.next_counter(via.generation()) {
            Ok(c) => c,
            Err(c) => {
                self.drop_exhausted(
                    via_hi,
                    c,
                    "Dropping outbound relay packets, tunnel message counter is exhausted",
                );
                return None;
            }
        };
        if !wire::put_relay_prefix(&mut buf[HEADER_LEN..], other) {
            return None;
        }
        let fresh = match to_remote {
            Some(epoch) => via_hi
                .timers
                .on_send_flow(now.mono, true, FRESH_FLOW_AFTER, epoch),
            None => {
                via_hi.timers.on_send(now.mono, true);
                false
            }
        };
        if via_hi.rekey_due(now.mono) {
            self.request_rekey(now, via_hi);
        }
        via_hi.tx_mark(c);
        match via_hi.cs.seal(
            via_hi.remote_index,
            c,
            via_hi.ack(),
            via.tag(),
            buf,
            head - HEADER_LEN + inner_len,
        ) {
            Ok(n) => {
                via_hi.traffic.on_tx(n);
                via_hi.timers.on_tx_size(now.mono, n);
                Some((n, fresh))
            }
            Err(e) => {
                tracing::error!(relay = %via_hi.peer(), error = %e, "failed to encrypt a relay hop");
                None
            }
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_via_in_place(
        &self,
        now: Now,
        via: &Snapshot,
        via_hi: &Session,
        other: IpAddr,
        buf: &mut [u8],
        inner_len: usize,
        out: &mut dyn Transmit,
    ) -> bool {
        let dst = via.direct();
        let epoch = dst.map(|_| out.epoch());
        let Some((n, fresh)) =
            self.prepare_send_via(now, via, via_hi, other, buf, inner_len, epoch)
        else {
            return false;
        };
        match dst {
            Some(dst) => {
                if fresh {
                    self.fresh_flow_junk(&via_hi.timers, dst, out);
                }
                out.send_udp(dst, &buf[..n]);
                true
            }
            None => {
                tracing::trace!(relay = %via_hi.peer(), "relay tunnel has no remote, dropping a relayed packet");
                false
            }
        }
    }

    /// Control-plane helper that copies `inner` into a relay buffer and sends it
    /// to `other` through `via_hi`.
    pub(crate) fn send_via(
        &self,
        now: Now,
        via: &Snapshot,
        via_hi: &Session,
        other: IpAddr,
        inner: &[u8],
        out: &mut dyn Transmit,
    ) {
        let head = RELAY_HEAD;
        let mut buf = vec![0u8; head + inner.len() + TAG_LEN];
        buf[head..head + inner.len()].copy_from_slice(inner);
        self.send_via_in_place(now, via, via_hi, other, &mut buf, inner.len(), out);
    }

    /// The hop to `relay` if we hold a direct session with it at `now`.
    pub(crate) fn relay_hop(&self, relay: IpAddr, now: Instant) -> Option<Hop> {
        let s = self.hostmap.by_vpn_addr(relay)?;
        hop(&s, now)
    }

    /// A relay with a usable hop for `hi`'s peer: the remote if it is one,
    /// else the first of [`Node::relays_for`].
    pub(crate) fn some_relay(&self, hi: &Session, snap: &Snapshot, now: Instant) -> Option<IpAddr> {
        snap.remote()
            .relay()
            .into_iter()
            .chain(self.relays_for(&hi.vpn_addrs))
            .find(|&r| self.relay_hop(r, now).is_some())
    }

    /// Handles a decrypted `RelayForward` on `hi`: returns `Some((sender, start, len))`
    /// to unwrap locally if we are the destination, or forwards it in place if we
    /// are a lighthouse relay.
    pub(crate) fn relay_forward(
        &self,
        cache: &mut HostCache,
        now: Now,
        hi: &Arc<Session>,
        buf: &mut [u8],
        plain_len: usize,
        out: &mut dyn Transmit,
    ) -> Option<(IpAddr, usize, usize)> {
        let plain = &buf[HEADER_LEN..HEADER_LEN + plain_len];
        let prefix = wire::RELAY_PREFIX;
        let Some(addr) = wire::get_relay_prefix(plain) else {
            inc(&self.stats.rx_invalid);
            return None;
        };
        if plain_len < prefix + wire::INDEX_LEN {
            inc(&self.stats.rx_invalid);
            return None;
        }
        let inner_len = plain_len - prefix;
        let am_relay = self.settings.am_lighthouse;
        if !am_relay {
            return Some((addr, HEADER_LEN + prefix, inner_len));
        }
        let dest = cache.by_vpn(&self.hostmap, addr).map(|d| d.path.load());
        let pki = &self.pki;
        let mut budget = Some(|| {
            let limit = self.relay_pps();
            hi.relay.take(now.mono, limit)
        });
        let decision = forward(
            am_relay,
            pki.state.in_vpn_networks(addr),
            pki.state.is_vpn_addr(addr),
            reach(dest.as_deref().map(|d| &**d), now.mono),
            &hi.vpn_addrs,
            addr,
            &mut budget,
        );
        #[cfg(test)]
        if let Forward::Send { stamp } = decision {
            crate::wiretap::relay(crate::wiretap::RelayObs::Forwarded {
                sender: hi.vpn_addrs[0],
                stamp,
                dest: addr,
                direct: dest.as_ref().is_some_and(|d| d.direct().is_some()),
            });
        }
        match decision {
            Forward::Send { stamp } => {
                let dest = dest.expect("reached");
                let to = dest.hop(now.mono).expect("reached");
                if self.send_via_in_place(now, &dest, to, stamp, buf, inner_len, out) {
                    inc(&self.stats.relay_forwarded);
                    hi.relay.saw(now.mono, addr);
                }
            }
            Forward::Drop(why) => {
                inc(&self.stats.relay_drops);
                #[cfg(test)]
                if why == Why::Unreachable {
                    crate::wiretap::relay(crate::wiretap::RelayObs::Unforwardable {
                        sender: hi.vpn_addrs[0],
                    });
                }
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay packets", peer = %hi.peer(), to = %addr, why = why.as_str());
            }
        }
        None
    }

    /// The path a packet arriving along `via` took: its direct source, or
    /// the relay that carried it.
    pub(crate) fn via_remote(&self, via: Via<'_>) -> Remote {
        match via.relay {
            None => Remote::Direct(via.addr),
            Some(r) => Remote::Relay(self.relay_id(r.hop)),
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

    /// Queues a rate-limited handshake to our relay `host` on the timer
    /// thread (a relay path without a hop).
    pub(crate) fn queue_relay_connect(&self, now: Now, host: IpAddr) {
        let mut q = self.relay_connect_queue.lock();
        if q.len() >= MAX_CONNECT_QUEUE || q.contains(&host) {
            return;
        }
        q.push(host);
        drop(q);
        self.wake_at(now.mono);
    }

    /// Starts queued relay handshakes at up to [`CONNECTS_PER_SEC`] per second.
    pub(crate) fn relay_connect_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let queued = std::mem::take(&mut *self.relay_connect_queue.lock());
        let mut later = Vec::new();
        for host in queued {
            ctl.relay_connects
                .retain(|t| now.mono < *t + Duration::from_secs(1));
            if ctl.relay_connects.len() >= CONNECTS_PER_SEC {
                later.push(host);
                continue;
            }
            if self
                .hostmap
                .by_vpn_addr(host)
                .is_some_and(|h| !h.expired(now.mono))
                || ctl.tunnels.attempting(host)
            {
                continue;
            }
            ctl.relay_connects.push(now.mono);
            tracing::debug!(%host, "relay: making a tunnel");
            #[cfg(test)]
            crate::wiretap::relay(crate::wiretap::RelayObs::Connect { host });
            self.start_handshake(ctl, now, host, out, |_| {});
        }
        if !later.is_empty() {
            let mut q = self.relay_connect_queue.lock();
            for h in later {
                if !q.contains(&h) {
                    q.push(h);
                }
            }
            drop(q);
            if let Some(t) = ctl.relay_connects.first() {
                self.wake_at(*t + Duration::from_secs(1));
            }
        }
    }

    /// Configured lighthouses usable as relays for `vpn_addrs` (excluding the peer itself).
    pub(crate) fn relays_for(&self, vpn_addrs: &[IpAddr]) -> Vec<IpAddr> {
        let mut v = self.settings.relays.clone();
        v.retain(|r| !vpn_addrs.contains(r));
        v
    }

    /// Queues handshakes to every relay of `hi`'s peer without an active
    /// session, so each relay path has a hop.
    pub(crate) fn relay_refresh(&self, now: Now, hi: &Session) {
        for r in self.relays_for(&hi.vpn_addrs) {
            if self
                .hostmap
                .by_vpn_addr(r)
                .is_none_or(|h| h.expired(now.mono))
            {
                self.queue_relay_connect(now, r);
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
