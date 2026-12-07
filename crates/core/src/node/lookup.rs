//! Peer name resolution for the DNS server (`crate::dns`) backed by locally
//! verified certificates so a lighthouse can withhold a name but cannot forge
//! a name-to-address mapping.
//!
//! Unknown names trigger an [`Inner::CertLookup`] to each lighthouse while DNS
//! queries wait (`crate::dns::HOLD`). For [`NEGATIVE`] afterwards, the index
//! answers directly (hit or miss). Lighthouses respond with [`Inner::CertFound`]
//! containing the certificate of their tunnel whose name covers the query
//! ([`covers`]); we cache it under its own name until expiry only if it covers
//! a requested name and verifies against our CA pool. Active tunnel certificates
//! are cached the same way so names survive tunnel teardown.
//!
//! Cached names remain fresh while a tunnel is active and for [`FRESH`] after
//! the tunnel ends or a lighthouse last supplied the certificate. Queries
//! matching only a stale entry trigger a fresh lookup to pick up name
//! takeovers, falling back to the stale entry until certificate expiry if no
//! answer arrives (revocation is handled by the blocklist).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use super::send::Msg;
use super::session::Session;
use super::{Control, Node, Transmit, inc};
use crate::cert::Certificate;
use crate::dns::{HostEntry, covers, host_name};
use crate::time::{Instant, Now};
use crate::wire::Inner;

/// Minimum interval before re-querying lighthouses for the same name.
pub const NEGATIVE: Duration = Duration::from_secs(10);
/// Maximum cached names; evicts the oldest entry when full.
pub const MAX_NAMES: usize = 4096;
/// Duration a cached name stays fresh after the last contact (tunnel end or
/// lighthouse answer) before queries trigger a refresh lookup.
pub const FRESH: Duration = Duration::from_secs(600);

#[derive(Debug)]
struct Found {
    addrs: Vec<IpAddr>,
    /// Certificate expiry in Unix seconds.
    expires: u64,
    /// Insertion sequence number for oldest-first eviction.
    seq: u64,
    /// True if a tunnel with this host existed at the last DNS index rebuild.
    tunnel: bool,
    /// Last contact time with this host (updated by [`Node::keep_tunnels`]).
    contact: Instant,
    /// True if past [`FRESH`] as of the last [`Node::found_generation`] call.
    stale: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Lookups {
    /// Names recently queried from lighthouses and their request timestamps.
    asked: HashMap<String, Instant>,
    /// Names queued to send on the next timer tick.
    queue: Vec<String>,
    found: HashMap<String, Found>,
    seq: u64,
    /// Bumped whenever `found` changes, for DNS index invalidation.
    generation: u64,
}

impl Lookups {
    pub(crate) fn queued(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Inserts or refreshes `c` under `name`, updating `contact` to `now`.
    fn keep(&mut self, now: Instant, name: &str, c: &Certificate) -> &mut Found {
        let addrs: Vec<IpAddr> = c.networks().iter().map(|n| n.addr()).collect();
        let expires = c.not_after();
        if !self
            .found
            .get(name)
            .is_some_and(|f| f.addrs == addrs && f.expires == expires)
        {
            if self.found.len() >= MAX_NAMES
                && !self.found.contains_key(name)
                && let Some(oldest) = self
                    .found
                    .iter()
                    .min_by_key(|(_, f)| f.seq)
                    .map(|(n, _)| n.clone())
            {
                self.found.remove(&oldest);
            }
            self.seq += 1;
            let seq = self.seq;
            self.found.insert(
                name.to_string(),
                Found {
                    addrs,
                    expires,
                    seq,
                    tunnel: false,
                    contact: now,
                    stale: false,
                },
            );
            self.generation += 1;
        }
        let f = self.found.get_mut(name).expect("just kept");
        f.contact = now;
        f
    }
}

impl Node {
    /// Queues a lighthouse certificate lookup for `name` (rate-limited by
    /// [`NEGATIVE`]) and returns the request timestamp, or `None` if there are
    /// no lighthouses or the pending table is full.
    pub fn look_up(&self, now: Now, name: &str) -> Option<Instant> {
        if self.settings.load().relays.is_empty() {
            return None;
        }
        let mut l = self.lookups.lock();
        l.asked.retain(|_, t| now.mono < *t + NEGATIVE);
        if let Some(t) = l.asked.get(name) {
            return Some(*t);
        }
        if l.asked.len() >= MAX_NAMES {
            return None;
        }
        l.asked.insert(name.to_string(), now.mono);
        l.queue.push(name.to_string());
        drop(l);
        self.wake_at(now.mono);
        Some(now.mono)
    }

    /// Purges expired entries, updates staleness flags, and returns the current
    /// cache generation.
    pub fn found_generation(&self, now: Now) -> u64 {
        let mut l = self.lookups.lock();
        let before = l.found.len();
        l.found.retain(|_, f| f.expires > now.unix_secs());
        let mut changed = l.found.len() != before;
        for f in l.found.values_mut() {
            let stale = !f.tunnel && now.mono >= f.contact + FRESH;
            changed |= stale != f.stale;
            f.stale = stale;
        }
        if changed {
            l.generation += 1;
        }
        l.generation
    }

    /// Returns the cache generation and all cached entries, newest first.
    pub fn found_names(&self, now: Now) -> (u64, Vec<HostEntry>) {
        let generation = self.found_generation(now);
        let l = self.lookups.lock();
        let mut v: Vec<(&String, &Found)> = l.found.iter().collect();
        v.sort_by_key(|(_, f)| std::cmp::Reverse(f.seq));
        let names = v
            .into_iter()
            .map(|(name, f)| HostEntry {
                name: name.clone(),
                addrs: f.addrs.clone(),
                stale: f.stale,
            })
            .collect();
        (generation, names)
    }

    /// Refreshes cached entries from active tunnel certificates on each DNS
    /// index rebuild. Entries whose tunnels have since closed have `contact`
    /// stamped to `now` so their [`FRESH`] window starts at teardown.
    pub(crate) fn keep_tunnels<'a>(
        &self,
        now: Now,
        certs: impl IntoIterator<Item = &'a Certificate>,
    ) {
        let mut l = self.lookups.lock();
        for f in l.found.values_mut().filter(|f| f.tunnel) {
            f.tunnel = false;
            f.contact = now.mono;
        }
        for c in certs {
            if let Some(name) = host_name(c.name()) {
                l.keep(now.mono, &name, c).tunnel = true;
            }
        }
    }

    /// Sends queued certificate lookups to every connected lighthouse.
    pub(crate) fn send_lookups(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        let names = std::mem::take(&mut self.lookups.lock().queue);
        if names.is_empty() {
            return;
        }
        let mut buf = Vec::new();
        for lh in ctl.lighthouse.lighthouses().to_vec() {
            let Some(hi) = self.hostmap.by_vpn_addr(lh) else {
                continue;
            };
            let snap = hi.path.load();
            for name in &names {
                let msg = Msg::new(Inner::CertLookup, name.as_bytes());
                self.send_to(now, &hi, &snap, None, msg, &mut buf, out);
            }
        }
    }

    /// Lighthouse handler for [`Inner::CertLookup`]: replies with the
    /// certificate of the newest session whose name covers `body`.
    pub(crate) fn answer_lookup(
        &self,
        now: Now,
        hi: &Session,
        body: &[u8],
        buf: &mut [u8],
        out: &mut dyn Transmit,
    ) {
        if !self.settings.load().am_lighthouse {
            return;
        }
        let Some(name) = std::str::from_utf8(body).ok().and_then(host_name) else {
            inc(&self.stats.rx_invalid);
            return;
        };
        let der = {
            let t = self.hostmap.read();
            t.indexes
                .values()
                .filter(|h| {
                    host_name(h.cs.peer_cert.certificate.name()).is_some_and(|n| covers(&n, &name))
                })
                .max_by_key(|h| h.seq)
                .map(|h| h.cs.peer_cert.certificate.marshal())
        };
        if let Some(der) = der {
            let msg = Msg::new(Inner::CertFound, &der);
            self.send_to(now, hi, &hi.path.load(), None, msg, buf, out);
        }
    }

    /// Handles [`Inner::CertFound`] from a lighthouse: caches the certificate
    /// if its name covers an active query and passes CA pool verification, and
    /// feeds the verified certificate into [`super::keys::KeyCache`] (excluding
    /// our own and configured lighthouse addresses) so cold connections to the
    /// resolved host avoid a separate certificate request.
    pub(crate) fn lookup_found(&self, now: Now, hi: &Session, body: &[u8]) {
        let relays = &self.settings.load().relays;
        if !hi.vpn_addrs.iter().any(|a| relays.contains(a)) {
            inc(&self.stats.rx_invalid);
            return;
        }
        let Ok(c) = Certificate::unmarshal(body) else {
            inc(&self.stats.rx_invalid);
            return;
        };
        let Some(name) = host_name(c.name()) else {
            return;
        };
        {
            let l = self.lookups.lock();
            if !l.asked.keys().any(|a| covers(&name, a)) {
                return;
            }
        }
        let pki = self.pki();
        let cc = match pki.ca_pool().verify_certificate(now.unix_secs(), c) {
            Ok(cc) => cc,
            Err(e) => {
                tracing::debug!(lighthouse = %hi.peer(), %name, error = %e, "certificate lookup answered with a certificate we do not accept");
                return;
            }
        };
        self.lookups.lock().keep(now.mono, &name, &cc.certificate);
        let addrs: Vec<IpAddr> = cc.certificate.networks().iter().map(|n| n.addr()).collect();
        if !addrs.iter().any(|a| pki.is_vpn_addr(*a)) {
            let mut ctl = self.control.lock();
            // Never let a DNS lookup answer plant a key for a configured lighthouse.
            if !ctl.lighthouse.is_any_lighthouse_addr(&addrs) {
                let peer = std::sync::Arc::new(cc);
                ctl.hs.keys.offered(&peer, now, None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::sim::{Ca, Sim, node_cfg};

    #[test]
    fn only_verified_answers_are_kept() {
        let mut sim = Sim::new();
        let ca = Ca::new(sim.now);
        let (ml, _) = ca.host("lighthouse", &["10.0.0.100/24"], &[], &[]);
        let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
        let (_, laptop) = ca.host("laptop", &["10.0.0.1/24"], &[], &[]);
        let (_, forged) = Ca::new(sim.now).host("laptop", &["10.0.0.66/24"], &[], &[]);
        let addr_l = sim.alloc_addr();
        let lh: IpAddr = "10.0.0.100".parse().unwrap();
        let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
        let l = sim.add_node_at("lh", &yl, ml, addr_l);
        let b = sim.add_node("b", &node_cfg(&[(lh, addr_l)], &[lh], ""), mb);
        sim.tick();
        assert!(sim.tunnel(b, l));
        let (node, now) = (sim.node(b), sim.now);
        let hi = node
            .hostmap
            .by_vpn_addr(lh)
            .expect("the lighthouse's session");
        let names = || -> Vec<String> {
            node.found_names(now)
                .1
                .into_iter()
                .map(|h| h.name)
                .collect()
        };
        node.lookup_found(now, &hi, &laptop.marshal());
        assert!(names().is_empty(), "not asked for");
        assert!(node.look_up(now, "laptop").is_some());
        node.lookup_found(now, &hi, &forged.marshal());
        assert!(names().is_empty(), "another CA's");
        node.lookup_found(now, &hi, &laptop.marshal());
        assert_eq!(names(), ["laptop"]);
    }

    #[test]
    fn lookups_find_the_covering_host() {
        let mut sim = Sim::new();
        let ca = Ca::new(sim.now);
        let (ml, _) = ca.host("lighthouse", &["10.0.0.100/24"], &[], &[]);
        let (ma, _) = ca.host("VM1", &["10.0.0.1/24"], &[], &[]);
        let (mb, _) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
        let (mc, _) = ca.host("docker.vm1", &["10.0.0.3/24"], &[], &[]);
        let (_, docker) = ca.host("docker", &["10.0.0.4/24"], &[], &[]);
        let (_, web) = ca.host("web.vm1", &["10.0.0.5/24"], &[], &[]);
        let addr_l = sim.alloc_addr();
        let lh: IpAddr = "10.0.0.100".parse().unwrap();
        let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
        let yn = node_cfg(&[(lh, addr_l)], &[lh], "");
        let l = sim.add_node_at("lh", &yl, ml, addr_l);
        let a = sim.add_node("a", &yn, ma);
        let b = sim.add_node("b", &yn, mb);
        sim.tick();
        assert!(sim.tunnel(a, l) && sim.tunnel(b, l));
        let names = |sim: &Sim| -> Vec<String> {
            let mut v: Vec<String> = sim
                .node(b)
                .found_names(sim.now)
                .1
                .into_iter()
                .map(|h| h.name)
                .collect();
            v.sort();
            v
        };
        let (node, now) = (sim.node(b), sim.now);
        assert!(node.look_up(now, "a.docker.vm1").is_some());
        let hi = node
            .hostmap
            .by_vpn_addr(lh)
            .expect("the lighthouse's session");
        node.lookup_found(now, &hi, &docker.marshal());
        node.lookup_found(now, &hi, &web.marshal());
        assert!(names(&sim).is_empty());
        sim.tick();
        assert_eq!(names(&sim), ["vm1"]);

        let c = sim.add_node("c", &yn, mc);
        sim.tick();
        assert!(sim.tunnel(c, l));
        assert!(sim.node(b).look_up(sim.now, "x.docker.vm1").is_some());
        sim.tick();
        assert_eq!(names(&sim), ["docker.vm1", "vm1"]);
    }

    #[test]
    fn cert_found_caches_key_for_cold_handshake() {
        let mut sim = Sim::new();
        let ca = Ca::new(sim.now);
        let (ml, _) = ca.host("lh", &["10.0.0.100/24"], &[], &[]);
        let (ma, _) = ca.host("a", &["10.0.0.1/24"], &[], &[]);
        let (mb, cert_b) = ca.host("b", &["10.0.0.2/24"], &[], &[]);
        let addr_l = sim.alloc_addr();
        let lh_vpn: IpAddr = "10.0.0.100".parse().unwrap();
        let yl = node_cfg(&[], &[], "[lighthouse]\nam_lighthouse = true\n");
        let yn = node_cfg(&[(lh_vpn, addr_l)], &[lh_vpn], "");
        let l = sim.add_node_at("lh", &yl, ml, addr_l);
        let a = sim.add_node("a", &yn, ma);
        let b = sim.add_node("b", &yn, mb);
        sim.tick();
        assert!(sim.tunnel(a, l) && sim.tunnel(b, l));

        let vb: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(
            sim.node(a)
                .with_control(|c| c.hs.keys.get(vb, sim.now.unix_secs()))
                .is_none()
        );
        assert!(sim.node(a).look_up(sim.now, "b").is_some());
        sim.tick();

        let key_b: [u8; 32] = cert_b.public_key().try_into().unwrap();
        assert_eq!(
            sim.node(a)
                .with_control(|c| c.hs.keys.get(vb, sim.now.unix_secs())),
            Some(key_b),
            "CertFound fed KeyCache"
        );

        let cert_reqs = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let cr = cert_reqs.clone();
        sim.drop_fn = Some(Box::new(move |d| {
            if crate::wiretap::kind(&d.data) == Some(crate::wiretap::Sent::CertRequest) {
                cr.set(cr.get() + 1);
            }
            false
        }));
        assert!(sim.ping_pong(a, b, 1, 2));
        assert_eq!(cert_reqs.get(), 0, "skipped cert_request RTT");

        // A CertFound claiming a configured lighthouse address must not enter KeyCache.
        let (_, imp) = ca.host("impostor", &["10.0.0.100/24"], &[], &[]);
        let lh_key_before = sim
            .node(a)
            .with_control(|c| c.hs.keys.get(lh_vpn, sim.now.unix_secs()));
        sim.node(a)
            .with_control(|c| c.hs.keys.doubt(lh_vpn, sim.now.mono));
        let hi_l = sim.node(a).hostmap.by_vpn_addr(lh_vpn).unwrap();
        assert!(sim.node(a).look_up(sim.now, "impostor").is_some());
        sim.node(a).lookup_found(sim.now, &hi_l, &imp.marshal());
        assert_eq!(
            sim.node(a)
                .with_control(|c| c.hs.keys.get(lh_vpn, sim.now.unix_secs())),
            lh_key_before,
            "CertFound must not overwrite lighthouse key"
        );
    }
}
