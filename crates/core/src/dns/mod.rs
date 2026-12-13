//! Sans-io authoritative overlay DNS server mapping certificate names to
//! overlay addresses and reverse PTR records. Never recurses. An IPv4 host
//! whose CA sets `derivedV6` also gets an `AAAA` record for its alias, as
//! long as our own alias is on the TUN (see [`Node::local_alias`]).
//!
//! The index is built from the address book ([`Node::book_snapshot`]):
//! the usable winner of each address (a certificate this node admitted
//! itself, not revoked, superseded, expired, or blocklisted, so under a CA
//! active now), so lighthouses cannot spoof name mappings, and a
//! revocation, a blocklist change or a reload takes effect at once. When
//! several hosts claim a name (directly or via label coverage, see
//! [`Index::lookup`]), the local host wins, then the latest `(notBefore,
//! fingerprint)`.
//!
//! While the book is not synced yet (`book.sync_timeout` at most), names
//! and addresses the index does not know get `SERVFAIL` rather than a
//! cacheable `NXDOMAIN`. Once synced, a miss is answered at once from the
//! index: `NXDOMAIN` or `NODATA` with a negative-caching TTL of at most
//! [`MAX_NEGATIVE_TTL`] seconds, so a name the book learns a moment later
//! (sync runs on every session's keepalives) resolves on the client's next
//! try. No query is ever held.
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
    HostEntry, Index, MAX_NEGATIVE_TTL, MAX_TTL, MAX_UDP_PAYLOAD, Transport, Zone, answer,
};

use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use parking_lot::Mutex;

use crate::book::{BookEntry, BookSnapshot};
use crate::config::DnsConfig;
use crate::node::Node;
use crate::pki::PkiState;
use crate::ratelimit::{Full, Keyed, Rate};
use crate::time::Now;

/// Per-client query rate limit; excess queries are dropped.
pub const QUERY_RATE: Rate = Rate::new(20, 50);
/// Maximum per-client buckets tracked before clearing the table.
pub const MAX_CLIENTS: usize = 1024;
/// Outcome of handling a single DNS query.
pub enum Handled {
    /// Response written to `out`.
    Answered,
    /// Drop without replying.
    Ignore,
}

/// What the current index was built from.
struct Built {
    book: Option<Arc<BookSnapshot>>,
    pki: Option<Arc<PkiState>>,
    synced: bool,
    /// The Unix second the index was built at (a clock stepped back
    /// rebuilds it too).
    at: u64,
    /// The first Unix second at which an entry's validity may change, so
    /// the index is rebuilt then (a CA's validity needs no rebuild: a usable
    /// entry's window lies inside its CA's).
    next_change: u64,
    serial: u32,
}

/// A resolver follows reloads through the same read-only directory as
/// packet workers. One load supplies the book, PKI and alias together.
#[derive(Clone)]
pub struct DnsSource(Arc<ArcSwap<crate::node::KeyTable>>);

impl DnsSource {
    pub fn of(node: &mut Node) -> Self {
        Self(node.key_table())
    }

    pub fn running(node: &crate::node::ControlLock) -> Self {
        Self(node.table.clone())
    }
}

/// The resolver for a running [`Node`]; safe to call from any thread.
pub struct NodeDns {
    node: DnsSource,
    /// Queries dropped by [`QUERY_RATE`].
    limited: std::sync::atomic::AtomicU64,
    zone: Arc<Zone>,
    index: ArcSwap<Index>,
    built: Mutex<Built>,
    clients: Mutex<Keyed<IpAddr>>,
}

impl NodeDns {
    pub fn new(node: DnsSource, cfg: &DnsConfig) -> NodeDns {
        let d = NodeDns {
            node,
            limited: Default::default(),
            zone: Arc::new(Zone::from_config(cfg)),
            index: ArcSwap::from_pointee(Index::default()),
            built: Mutex::new(Built {
                book: None,
                pki: None,
                synced: false,
                at: 0,
                next_change: 0,
                serial: 0,
            }),
            clients: Mutex::new(Keyed::new(QUERY_RATE, MAX_CLIENTS, Full::Clear)),
        };
        d.refresh(Now::system());
        d
    }

    /// Queries dropped by [`QUERY_RATE`] so far.
    pub fn limited(&self) -> u64 {
        self.limited.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn zone(&self) -> Arc<Zone> {
        self.zone.clone()
    }

    pub fn index(&self, now: Now) -> Arc<Index> {
        self.refresh(now);
        self.index.load_full()
    }

    /// Rebuilds the DNS index if the address book, the PKI (a reload: CA
    /// pool, blocklist), or the sync state changed, or an entry's validity
    /// may have changed since the last build. Called on every query and
    /// periodically (~1s).
    pub fn refresh(&self, now: Now) {
        let mut b = self.built.lock();
        let table = self.node.0.load();
        let book = table.book.clone();
        let pki = table.env.pki.state.clone();
        let synced = table.synced;
        let unix = now.unix_secs();
        if b.book.as_ref().is_some_and(|x| Arc::ptr_eq(x, &book))
            && b.pki.as_ref().is_some_and(|p| Arc::ptr_eq(p, &pki))
            && b.synced == synced
            && (b.at..b.next_change).contains(&unix)
        {
            return;
        }
        let pool = pki.ca_pool();
        let own = pki.vpn_addrs();
        // The usable winners, each under its own name, the latest
        // `(nb, fp32)` first: it takes a name several claim.
        let mut winners: Vec<&BookEntry> = book
            .entries()
            .filter(|e| e.host_name().is_some() && !own.contains(&e.addr()))
            .filter(|e| {
                book.resolve_usable(pool, e.addr(), unix)
                    .is_some_and(|w| w.meta() == e.meta())
            })
            .collect();
        winners.sort_by(|x, y| {
            let (x, y) = (x.meta(), y.meta());
            (y.nb, y.fp32).cmp(&(x.nb, x.fp32))
        });
        let unix_i = i64::try_from(unix).unwrap_or(i64::MAX);
        let next_change = book
            .entries()
            .flat_map(|e| [e.meta().nb, e.meta().na])
            .filter(|&t| t > unix_i)
            .min()
            .map_or(u64::MAX, |t| u64::try_from(t).unwrap_or(u64::MAX));
        // Without our own alias on the TUN, alias AAAA answers (ours or a
        // peer's) would send IPv6 out the underlay instead of the tunnel.
        let local_alias = table.env.tun_settings.alias;
        let peers = winners.into_iter().map(|e| {
            let mut addrs = vec![e.addr()];
            if local_alias.is_some() {
                addrs.extend(e.alias().map(IpAddr::V6));
            }
            HostEntry {
                name: e.cert().name().to_string(),
                addrs,
            }
        });
        let mut me_addrs = pki.vpn_addrs().to_vec();
        if local_alias.is_some() {
            let extra: Vec<IpAddr> = pki.overlay().aliases().aliases_of(&me_addrs).collect();
            me_addrs.extend(extra);
        }
        let me = HostEntry {
            name: pki.certificate().name().to_string(),
            addrs: me_addrs,
        };
        let mut networks = pki.vpn_networks().to_vec();
        networks.extend(local_alias.map(ipnet::IpNet::V6));
        b.serial = b.serial.wrapping_add(1).max(1);
        let mut ix = Index::build(Some(me), &networks, peers, b.serial);
        ix.set_unsynced(!synced);
        tracing::debug!(
            names = ix.len(),
            serial = b.serial,
            synced,
            "DNS index rebuilt"
        );
        self.index.store(Arc::new(ix));
        b.book = Some(book);
        b.pki = Some(pki);
        b.synced = synced;
        b.at = unix;
        b.next_change = next_change;
    }

    /// Handles one DNS query from `client`, writing the reply into `out` at
    /// once. Drops queries exceeding [`QUERY_RATE`].
    pub fn handle_query(
        &self,
        now: Now,
        client: IpAddr,
        msg: &[u8],
        transport: Transport,
        out: &mut Vec<u8>,
    ) -> Handled {
        if !self.clients.lock().check(now.mono, client) {
            self.limited
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Handled::Ignore;
        }
        self.refresh(now);
        let ix = self.index.load();
        if answer(&self.zone, &ix, msg, transport, out) {
            Handled::Answered
        } else {
            Handled::Ignore
        }
    }
}
