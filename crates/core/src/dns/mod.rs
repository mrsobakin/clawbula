//! Sans-io authoritative overlay DNS server mapping certificate names to
//! overlay addresses and reverse PTR records. Never recurses. An IPv4 host
//! whose CA sets `derivedV6` also gets an `AAAA` record for its alias, as
//! long as our own alias is on the TUN (see [`Node::local_alias`]).
//!
//! The index is built strictly from certificates verified by this node:
//! active tunnels (from the hostmap) and cached lookup certificates
//! (`node::lookup`), so lighthouses cannot spoof name mappings. Queries for
//! missing or stale names trigger a certificate lookup and wait up to
//! [`HOLD`] ([`Handled::Held`]). When multiple hosts claim a name (directly
//! or via label coverage, see [`Index::lookup`]), precedence is: local host
//! first, then active tunnels ordered by most recently seen certificate
//! fingerprint (so rekeys do not shift ownership), then cached lookup
//! certificates.
//!
//! [`answer`] implements stateless query handling; [`NodeDns`] keeps the
//! index synchronized with [`Node`] off the data path.

mod name;
mod resolver;
pub mod wire;

#[cfg(test)]
mod tests;

pub use name::{covers, host_name, parse_zone};
pub use resolver::{
    HostEntry, Index, MAX_TTL, MAX_UDP_PAYLOAD, Transport, Zone, answer, unknown_host,
};

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use parking_lot::Mutex;

use crate::config::DnsConfig;
use crate::node::Node;
use crate::pki::PkiState;
use crate::ratelimit::{Full, Keyed, Rate};
use crate::time::{Instant, Now};

/// Per-client query rate limit; excess queries are dropped.
pub const QUERY_RATE: Rate = Rate::new(20, 50);
/// Maximum per-client buckets tracked before clearing the table.
pub const MAX_CLIENTS: usize = 1024;
/// Maximum time a query waits for an in-flight certificate lookup before
/// answering from the current index. Lighthouses answer in ~1 RTT while stub
/// resolvers typically wait seconds (5s in glibc) before retrying.
pub const HOLD: Duration = Duration::from_millis(500);
/// Caps on concurrently held queries (global and per-client); queries beyond
/// these limits are answered immediately from the current index.
pub const MAX_HELD: usize = 64;
pub const MAX_HELD_PER_CLIENT: usize = 8;

/// Outcome of handling a single DNS query.
pub enum Handled {
    /// Response written to `out`.
    Answered,
    /// Waiting on a certificate lookup; complete later via [`NodeDns::settle`].
    Held(Held),
    /// Drop without replying.
    Ignore,
}

/// A query waiting on a certificate lookup; releases its slot on drop.
pub struct Held {
    client: IpAddr,
    msg: Vec<u8>,
    transport: Transport,
    deadline: Instant,
    table: Arc<Mutex<HeldTable>>,
}

#[derive(Default)]
struct HeldTable {
    total: usize,
    clients: HashMap<IpAddr, usize>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut t = self.table.lock();
        t.total -= 1;
        if let Some(n) = t.clients.get_mut(&self.client) {
            *n -= 1;
            if *n == 0 {
                t.clients.remove(&self.client);
            }
        }
    }
}

/// What the current index was built from.
struct Built {
    generation: u64,
    /// The generation of the node's kept certificates.
    found: u64,
    pki: Option<Arc<PkiState>>,
    /// Peer certificate fingerprint -> when a tunnel with it was first seen.
    seen: HashMap<String, u64>,
    clock: u64,
    serial: u32,
}

/// The resolver for a running [`Node`]; safe to call from any thread.
pub struct NodeDns {
    node: Arc<Node>,
    zone: Arc<Zone>,
    index: ArcSwap<Index>,
    built: Mutex<Built>,
    clients: Mutex<Keyed<IpAddr>>,
    held: Arc<Mutex<HeldTable>>,
}

impl NodeDns {
    pub fn new(node: Arc<Node>, cfg: &DnsConfig) -> NodeDns {
        let d = NodeDns {
            node,
            zone: Arc::new(Zone::from_config(cfg)),
            index: ArcSwap::from_pointee(Index::default()),
            built: Mutex::new(Built {
                generation: 0,
                found: 0,
                pki: None,
                seen: HashMap::new(),
                clock: 0,
                serial: 0,
            }),
            clients: Mutex::new(Keyed::new(QUERY_RATE, MAX_CLIENTS, Full::Clear)),
            held: Arc::default(),
        };
        d.refresh(Now::system());
        d
    }

    pub fn zone(&self) -> Arc<Zone> {
        self.zone.clone()
    }

    pub fn index(&self, now: Now) -> Arc<Index> {
        self.refresh(now);
        self.index.load_full()
    }

    /// Rebuilds the DNS index if the hostmap, cached lookup certificates, or
    /// PKI state changed. Called periodically (~1s) so recency ordering tracks
    /// active tunnels.
    pub fn refresh(&self, now: Now) {
        let mut b = self.built.lock();
        let generation = self.node.hostmap.generation();
        let pki = self.node.pki();
        if generation == b.generation
            && self.node.found_generation(now) == b.found
            && b.pki.as_ref().is_some_and(|p| Arc::ptr_eq(p, &pki))
        {
            return;
        }
        let mut peers: Vec<(u64, u32, String, HostEntry)> = {
            let t = self.node.hostmap.read();
            let certs = t.indexes.values().map(|h| &*h.cs.peer_cert.certificate);
            self.node.keep_tunnels(now, certs);
            t.indexes
                .values()
                .map(|h| {
                    let c = &h.cs.peer_cert.certificate;
                    let entry = HostEntry {
                        name: c.name().to_string(),
                        addrs: c.networks().iter().map(|n| n.addr()).collect(),
                        stale: false,
                    };
                    (0, h.local_index, h.cs.peer_cert.fingerprint.clone(), entry)
                })
                .collect()
        };
        b.clock += 1;
        let clock = b.clock;
        b.seen.retain(|fp, _| peers.iter().any(|p| p.2 == *fp));
        for p in &mut peers {
            p.0 = *b.seen.entry(p.2.clone()).or_insert(clock);
        }
        // Newest first; the local index only makes ties deterministic.
        peers.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)));
        // Without our own alias on the TUN, alias AAAA answers (ours or a
        // peer's) would send IPv6 out the underlay instead of the tunnel.
        let local_alias = self.node.local_alias();
        let aliases = pki.overlay().aliases();
        let with_aliases = |mut h: HostEntry| {
            if local_alias.is_some() {
                let extra: Vec<IpAddr> = aliases.aliases_of(&h.addrs).collect();
                h.addrs.extend(extra);
            }
            h
        };
        let me = with_aliases(HostEntry {
            name: pki.certificate().name().to_string(),
            addrs: pki.vpn_addrs().to_vec(),
            stale: false,
        });
        let mut networks = pki.vpn_networks().to_vec();
        networks.extend(local_alias.map(ipnet::IpNet::V6));
        b.serial = b.serial.wrapping_add(1).max(1);
        // Tunnels before kept certificates.
        let (found, kept) = self.node.found_names(now);
        let ix = Index::build(
            Some(me),
            &networks,
            peers.into_iter().map(|p| p.3).chain(kept).map(with_aliases),
            b.serial,
        );
        tracing::debug!(names = ix.len(), serial = b.serial, "DNS index rebuilt");
        self.index.store(Arc::new(ix));
        b.generation = generation;
        b.found = found;
        b.pki = Some(pki);
    }

    /// Handles one DNS query from `client`, writing the reply into `out` or
    /// holding it up to [`HOLD`] while an asynchronous certificate lookup is
    /// in flight. Drops queries exceeding [`QUERY_RATE`].
    pub fn handle_query(
        &self,
        now: Now,
        client: IpAddr,
        msg: &[u8],
        transport: Transport,
        out: &mut Vec<u8>,
    ) -> Handled {
        if !self.clients.lock().check(now.mono, client) {
            let c = &self.node.stats.dns_queries_limited;
            c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Handled::Ignore;
        }
        self.refresh(now);
        let ix = self.index.load();
        if let Some(host) = unknown_host(&self.zone, &ix, msg)
            && let Some(asked) = self.node.look_up(now, &host)
            && now.mono < asked + HOLD
        {
            let mut t = self.held.lock();
            let n = t.clients.get(&client).copied().unwrap_or(0);
            if t.total < MAX_HELD && n < MAX_HELD_PER_CLIENT {
                t.total += 1;
                t.clients.insert(client, n + 1);
                return Handled::Held(Held {
                    client,
                    msg: msg.to_vec(),
                    transport,
                    deadline: asked + HOLD,
                    table: self.held.clone(),
                });
            }
        }
        if answer(&self.zone, &ix, msg, transport, out) {
            Handled::Answered
        } else {
            Handled::Ignore
        }
    }

    /// Resolves `held` into `out` once a fresh entry appears or its deadline
    /// expires; returns false if still waiting. Safe to call after a reload.
    pub fn settle(&self, now: Now, held: &Held, out: &mut Vec<u8>) -> bool {
        self.refresh(now);
        let ix = self.index.load();
        if now.mono < held.deadline && unknown_host(&self.zone, &ix, &held.msg).is_some() {
            return false;
        }
        // It parsed as a query when it was held, so it gets an answer.
        let answered = answer(&self.zone, &ix, &held.msg, held.transport, out);
        debug_assert!(answered);
        true
    }
}
