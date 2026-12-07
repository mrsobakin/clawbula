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
//! in place for the destination hop, keeping no per-pair state.
//!
//! Forwarding rules ([`forward`], [`accept`], [`notice`], [`pick`]) are pure
//! functions verified in [`clawbula_machines::relay`]; this module supplies
//! the node's view (settings, PKI, sessions) as their arguments.
//! [`super::HEADROOM`] and [`super::TAILROOM`]
//! reserve space for the fixed-size hop header, prefix, and tag so every hop
//! operates in place.

use std::cell::RefCell;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::Guard;

use super::hostmap::HostMap;
use super::path::Snapshot;
use super::send::Msg;
use super::session::{RelaySnapshot, Session};
use super::worker::{GenCache, HostCache};
use super::{Control, Node, Transmit, inc};
use crate::codec::{decode_relay_control, encode_relay_control};
use crate::crypto::TAG_LEN;
use crate::obfs::FRESH_FLOW_AFTER;
use crate::time::{Instant, Now};
use crate::wire::{self, HEADER_LEN, Inner};

/// Backoff duration after a relay reports a destination unreachable.
pub const HOLD: Duration = Duration::from_secs(5);
pub const NOTICE_GAP: Duration = Duration::from_millis(250);
pub const CONNECTS_PER_SEC: usize = 4;
pub const MAX_CONNECT_QUEUE: usize = 64;

pub use clawbula_machines::relay::{Reach, Why, accept, forward, notice, pick};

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

    /// Returns true if a direct packet, or a relayed packet from an accepted
    /// relay whose stamp matches `peer_addrs`.
    #[inline]
    pub fn accepts(&self, peer_addrs: &[IpAddr], peer_relays: &[IpAddr]) -> bool {
        match self.relay {
            None => true,
            Some(r) => accept(
                r.own,
                r.hop.vpn_addrs.iter().any(|a| peer_relays.contains(a)),
                r.stamp,
                peer_addrs,
            ),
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

/// Returns the hop for the first relay in `ours` not held back at `now` for
/// which `hop` returns `Some`. Because [`pick`] stops on the first `usable`
/// relay, `found` holds the picked relay's hop without a second lookup.
#[inline]
pub(crate) fn pick_hop(
    ours: &RelaySnapshot,
    now: Instant,
    hop: impl FnMut(IpAddr) -> Option<Hop>,
) -> Option<Hop> {
    // `pick` requires `Fn`, while `hop` may update a worker cache.
    let hop = RefCell::new(hop);
    let found = RefCell::new(None);
    pick(
        ours.relays(),
        |r| ours.held_until(r).map(Instant::as_nanos),
        now.as_nanos(),
        |r| {
            let h = (hop.borrow_mut())(r);
            let usable = h.is_some();
            *found.borrow_mut() = h;
            usable
        },
    )
    .and_then(|_| found.into_inner())
}

#[inline]
fn reach(dest: Option<&Snapshot>, now: Instant) -> Reach {
    match dest {
        Some(d) if d.hop(now).is_some() => Reach::Direct,
        Some(d) if d.sending(now).is_some() => Reach::NoPath,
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
        let c = match via_hi.cs.next_message_counter() {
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
            via.clock(),
            buf,
            head - HEADER_LEN + inner_len,
        ) {
            Ok(n) => {
                via_hi.traffic.on_tx(n);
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
        let dst = via.remote();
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

    pub(crate) fn relay_hop(&self, relay: IpAddr, now: Instant) -> Option<Hop> {
        let s = self.hostmap.by_vpn_addr(relay)?;
        hop(&s, now)
    }

    /// Returns the first non-held relay hop currently usable for `hi`'s peer.
    pub(crate) fn find_relay(&self, hi: &Session, now: Instant) -> Option<Hop> {
        pick_hop(&hi.relay_state.load(), now, |r| self.relay_hop(r, now))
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
        let am_relay = self.settings.load().am_lighthouse;
        if !am_relay {
            return Some((addr, HEADER_LEN + prefix, inner_len));
        }
        let dest = cache.by_vpn(&self.hostmap, addr).map(|d| d.path.load());
        let pki = self.pki.load();
        let mut budget = Some(|| {
            let limit = self.settings.load().relay_pps;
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
        drop(pki);
        #[cfg(test)]
        if let Forward::Send { stamp } = decision {
            crate::wiretap::relay(crate::wiretap::RelayObs::Forwarded {
                sender: hi.vpn_addrs[0],
                stamp,
                dest: addr,
                direct: dest.as_ref().is_some_and(|d| d.remote().is_some()),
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
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay packets", peer = %hi.peer(), to = %addr, why = why.as_str());
            }
            Forward::Unreachable { connect } => {
                inc(&self.stats.relay_drops);
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay packets: no direct session with the destination", peer = %hi.peer(), to = %addr);
                if connect {
                    self.queue_relay_connect(now, addr);
                }
                let noticed = hi.relay.notice_due(now.mono, NOTICE_GAP);
                #[cfg(test)]
                crate::wiretap::relay(crate::wiretap::RelayObs::Unforwardable {
                    sender: hi.vpn_addrs[0],
                    noticed,
                });
                if notice(&decision, noticed) {
                    self.send_unreachable(now, hi, addr, out);
                }
            }
        }
        None
    }

    #[cold]
    fn send_unreachable(&self, now: Now, hi: &Session, dest: IpAddr, out: &mut dyn Transmit) {
        let payload = encode_relay_control(dest);
        let msg = Msg::new(Inner::RelayControl, &payload);
        let mut buf = vec![0u8; msg.buf_len()];
        self.send_to(now, hi, &hi.path.load(), None, msg, &mut buf, out);
        inc(&self.stats.relay_notices);
    }

    /// Canonical relay identifier for `hop`: the configured lighthouse address
    /// in `hop.vpn_addrs` if any, else `hop.vpn_addrs[0]`. Prevents dual-stack
    /// lighthouses from appearing under two addresses in `RelayState`.
    pub(crate) fn relay_id(&self, hop: &Session) -> IpAddr {
        let relays = &self.settings.load().relays;
        hop.vpn_addrs
            .iter()
            .copied()
            .find(|a| relays.contains(a))
            .unwrap_or(hop.vpn_addrs[0])
    }

    /// Handles a relay unreachable notice from `hi`: if `hi` is one of the
    /// relays used for the destination peer, holds it back for [`HOLD`] and
    /// notifies that peer's path machine.
    pub(crate) fn handle_control_msg(
        &self,
        ctl: &mut Control,
        now: Now,
        hi: &Arc<Session>,
        payload: &[u8],
        out: &mut dyn Transmit,
    ) {
        let Some(dest) = decode_relay_control(payload) else {
            tracing::debug!(peer = %hi.peer(), len = payload.len(), "dropping a relay control message that names no address");
            return;
        };
        let relay = self.relay_id(hi);
        #[cfg(test)]
        crate::wiretap::relay(crate::wiretap::RelayObs::NoticeHeard { relay, dest });
        let Some(peer) = self.hostmap.by_vpn_addr(dest) else {
            return;
        };
        if !peer.relay_state.hold(relay, now.mono + HOLD) {
            return;
        }
        tracing::debug!(%relay, peer = %peer.peer(), "the relay cannot reach the peer now; holding it back");
        self.path_event(
            Some(&mut *ctl),
            now,
            &peer,
            out,
            super::path::Event::RelayDown,
        );
    }

    /// Queues a rate-limited handshake to `host` on the timer thread (either a
    /// missing relay destination or a missing relay hop).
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
        let mut v = self.settings.load().relays.clone();
        v.retain(|r| !vpn_addrs.contains(r));
        v
    }

    /// Refreshes `hi`'s advertised relays; if `connect` is true, queues
    /// handshakes to any relay without an active session.
    pub(crate) fn relay_refresh(&self, now: Now, hi: &Session, connect: bool) {
        hi.relay_state
            .set_advertised(&self.relays_for(&hi.vpn_addrs));
        if !connect {
            return;
        }
        for r in hi.relay_state.relay_addrs() {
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
            Forward::Unreachable { connect: true }
        );
        assert_eq!(
            fwd(true, Reach::NoPath, true, &[a], b),
            Forward::Unreachable { connect: false }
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
        let (r1, r2) = (ip("10.0.0.50"), ip("10.0.0.51"));
        let t = Instant::now();
        let held = |r: IpAddr| (r == r1).then_some((t + HOLD).as_nanos());
        assert_eq!(pick(&[r1, r2], held, t.as_nanos(), |_| true), Some(1));
        assert_eq!(
            pick(&[r1, r2], held, (t + HOLD).as_nanos(), |_| true),
            Some(0)
        );
        assert_eq!(pick(&[r1, r2], held, t.as_nanos(), |r| r == r1), None);
    }
}
