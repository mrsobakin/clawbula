//! Core node instance: hostmap, handshake manager, connection manager,
//! lighthouse state, and control API.
//!
//! # Threading model
//!
//! `Node` is `Send + Sync` and every method takes `&self`. The driver shares
//! an `Arc<Node>` across N worker threads (each with its own TUN queue, UDP
//! socket, and [`Worker`]) plus one timer thread. Configuration reloads build
//! a new `Node` and retire the old one. State is organized in four layers:
//!
//! 1. **Fixed and published state**: PKI, firewall, routes, runtime
//!    settings and the remote allow list are fixed for the node's life (a
//!    reload builds a new node); local networks and the address book
//!    ([`book_io`]) are published as `ArcSwap` snapshots, loaded lock-free
//!    on the data path.
//! 2. **Data-plane tables ([`hostmap::HostMap`])**: read-mostly `RwLock` whose
//!    generation counter bumps on every mutation so each [`Worker`] lookup
//!    cache avoids locking in steady state.
//! 3. **Per-peer state ([`peer::PeerEntry`])**: one mutex per peer serializing
//!    state-machine steps. Each lock acquisition publishes one immutable
//!    [`path::Snapshot`] that data-path packets load once; actions run after
//!    unlock using the step's [`peer_io::Decided`] snapshot. Per-packet worker
//!    atomics are either single-writer or order-independent (`fetch_max`,
//!    `fetch_add`, one-shot swap flags, or monotonic CAS tied to the snapshot;
//!    see [`timers`], [`path::SharedPath`], [`session`]).
//! 4. **Control state (`Mutex<Control>`)**: pending handshakes, timer wheels,
//!    lighthouse state, the address book, and session-machine transitions. The data path only
//!    acquires it on rare events; packets waiting on a running handshake join
//!    the attempt under the peer lock alone (`inside.rs`).
//!
//! Lock order: `control` -> per-peer lock -> `hostmap` -> per-session locks
//! -> `RemoteList`. Leaves (nothing is acquired while one is held, and none
//! is held across AEAD or ML-KEM work): `pending_indexes` (written only
//! under `control`), `orphan_tails`, `msg1_limit`, `last_now`, the
//! timer, and the book store's `writes` ([`book_io::BookStore`]; its
//! `writing` lock is held across disk writes and never under `control`). Never acquire `control` while holding a hostmap or peer lock, and
//! never hold a lock across AEAD encryption/decryption for another tunnel.
//!
//! # Buffers
//!
//! `Worker::handle_tun` expects plaintext at `buf[off..off + len]` with at
//! least [`HEADROOM`] bytes before and [`TAILROOM`] bytes after so headers,
//! relay prefixes, and AEAD tags are written in place without allocating.
//! `Worker::handle_udp_batch` decrypts in place.
//!
//! # Datagram classification
//!
//! Inbound UDP datagrams are classified by their first four bytes
//! ([`crate::wire`]): active session index (AEAD failure drops), then a
//! pending index ([`halves::PendingKind`]: a part of message 2 or a cert reply
//! for our round, or a tail for a waiting head or answered message 1), then
//! a message 1 head by length
//! (allow-listed, rate-limited, then MAC- and PSK-checked). A datagram that
//! fails its index's checks falls through to the head check. Everything else
//! is silently dropped.

mod book_io;
mod conn_mgr;
pub(crate) mod conn_state;
mod events;
mod halves;
mod handshake_mgr;
pub(crate) mod hostmap;
mod inside;
pub(crate) mod isolation;
mod lh_io;
mod outside;
pub mod path;
mod path_io;
pub(crate) mod peer;
mod peer_io;
pub mod punch;
mod ratelimit;
pub mod relay;
pub(crate) mod replay;
pub(crate) mod routes;
mod send;
pub(crate) mod session;
pub(crate) mod settings;
mod status;
pub(crate) mod sync;
pub(crate) mod timer_wheel;
pub mod timers;
pub use clawbula_machines::tunnel;
mod tunnel_io;
pub(crate) mod window;
mod worker;

#[cfg(test)]
mod book_tests;
#[cfg(test)]
mod explore_tests;
#[cfg(test)]
mod isolation_tests;
#[cfg(test)]
mod moved_tests;
#[cfg(test)]
mod obfs_tests;
#[cfg(test)]
mod offload_tests;
#[cfg(test)]
mod path_tests;
#[cfg(test)]
mod psk_tests;
#[cfg(test)]
mod punch_tests;
#[cfg(test)]
mod rekey_tests;
#[cfg(test)]
mod relay_tests;
#[cfg(test)]
pub mod sim;
#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use ipnet::{IpNet, Ipv6Net};
use parking_lot::Mutex;

use crate::book::{Book, BookSnapshot};
use crate::cert::Certificate;
use crate::config::Config;
#[cfg(test)]
use crate::crypto::PskId;
use crate::crypto::PskSet;
use crate::firewall::{Firewall, FirewallError, conntrack_cache_timeout};
use crate::handshake::{Credential, StaticKeys};
#[cfg(test)]
use crate::lighthouse::RemoteList;
use crate::lighthouse::{Lighthouse, LighthouseError, RemoteAllowList, ResolveNetwork};
use crate::pki::{PkiError, PkiMaterial, PkiState, load_psks};
use crate::time::{Instant, Now};
use punch::PunchReason;

pub(crate) use conn_mgr::ConnManager;
pub(crate) use conn_state::MAX_CLOCK_SKEW;
pub(crate) use handshake_mgr::Handshakes;
pub(crate) use hostmap::HostMap;
pub(crate) use routes::RouteTable;
pub use routes::{Gateway, Route, RouteError};
pub(crate) use settings::{HandshakeConfig, RuntimeSettings};
pub use settings::{ListenSettings, TunSettings};
pub use status::{HandshakeStatus, NodeStatus, PeerStatus};
pub use sync::{
    BookCaStatus, BookEntryStatus, BookStatus, BookWalkStatus, ImportReport, ImportedEntry,
};
pub use worker::Worker;
#[cfg(test)]
pub(crate) use {
    conn_mgr::CHECK_INTERVAL,
    conn_state::{
        ConnectionState, REJECT_AFTER, REJECT_AFTER_TIME, REKEY_AFTER_TIME, RX_REKEY_AFTER_TIME,
    },
    handshake_mgr::CachedPacket,
    session::Session,
    settings::{HANDSHAKE_RETRIES, HANDSHAKE_TRY_INTERVAL},
    tunnel::UNCONFIRMED_TIMEOUT,
};

/// Required free bytes before a TUN packet handed to [`Worker::handle_tun`]:
/// session header + relay hop header + type byte + 16-byte overlay address
/// (16 + 16 + 1 + 16 = 49), rounded up to 8-byte alignment.
pub const HEADROOM: usize = 56;
/// Required free bytes after a TUN packet: inner AEAD tag + relay hop AEAD tag.
pub const TAILROOM: usize = 32;
const _: () = assert!(HEADROOM >= crate::wire::HEADER_LEN + crate::wire::RELAY_OVERHEAD - 16);
const _: () = assert!(TAILROOM >= 2 * crate::crypto::TAG_LEN);
/// Maximum packet payload built internally (scratch buffer size).
pub const MTU: usize = 9001;

/// Ordering key for decrypted packets: `(receiving session epoch, message counter)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SortKey {
    pub epoch: u64,
    pub counter: u64,
}

/// Per-worker packet output sink (owned by one worker thread, so no locking needed).
pub trait Transmit {
    fn send_udp(&mut self, dst: SocketAddr, data: &[u8]);
    fn write_tun(&mut self, packet: &[u8]);

    /// Writes a decrypted packet to TUN with its sender-order [`SortKey`] so
    /// batching sinks can reorder out-of-order arrivals.
    fn write_tun_ordered(&mut self, packet: &[u8], key: SortKey) {
        let _ = key;
        self.write_tun(packet)
    }

    /// Optional zero-copy send buffer for the next outgoing UDP datagram.
    /// If `Some`, the core fills a slice and calls [`Transmit::commit_udp_buffer`]
    /// before any other method, or leaves it unused.
    fn udp_buffer(&mut self) -> Option<&mut [u8]> {
        None
    }

    fn commit_udp_buffer(&mut self, dst: SocketAddr, start: usize, len: usize) {
        let _ = (dst, start, len);
        unreachable!("commit_udp_buffer without udp_buffer");
    }

    /// Monotonic flow epoch incremented when sockets rebind or the network
    /// changes, triggering fresh-flow obfuscation junk ([`obfs::Junk`](crate::obfs::Junk)).
    /// Returns 0 for sinks whose flows never change.
    fn epoch(&self) -> u64 {
        0
    }

    /// Flushes any buffered packets before subsequent sends.
    fn flush(&mut self) {}
}

impl<T: Transmit + ?Sized> Transmit for &mut T {
    fn send_udp(&mut self, dst: SocketAddr, data: &[u8]) {
        (**self).send_udp(dst, data)
    }
    fn write_tun(&mut self, packet: &[u8]) {
        (**self).write_tun(packet)
    }
    fn write_tun_ordered(&mut self, packet: &[u8], key: SortKey) {
        (**self).write_tun_ordered(packet, key)
    }
    fn udp_buffer(&mut self) -> Option<&mut [u8]> {
        (**self).udp_buffer()
    }
    fn commit_udp_buffer(&mut self, dst: SocketAddr, start: usize, len: usize) {
        (**self).commit_udp_buffer(dst, start, len)
    }
    fn epoch(&self) -> u64 {
        (**self).epoch()
    }
    fn flush(&mut self) {
        (**self).flush()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("Failed to load PKI from config: {0}")]
    Pki(#[from] PkiError),
    #[error("Error while loading firewall rules: {0}")]
    Firewall(#[from] FirewallError),
    #[error("Could not parse tun routes: {0}")]
    Route(#[from] RouteError),
    #[error("Failed to initialize lighthouse handler: {0}")]
    Lighthouse(#[from] LighthouseError),
    #[error(
        "The certificate is too large for a handshake message ({0} bytes, at most {max}); use fewer or shorter names, groups or networks",
        max = crate::wire::MAX_HANDSHAKE_CERT
    )]
    CertTooLarge(usize),
}

macro_rules! stats {
    ($($(#[$doc:meta])* $field:ident,)*) => {
        /// Node diagnostic counters (incremented with `Ordering::Relaxed`).
        #[derive(Debug, Default)]
        pub struct Stats {
            $($(#[$doc])* pub $field: AtomicU64,)*
        }

        impl Stats {
            pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($field), self.$field.load(Ordering::Relaxed)),)*]
            }
        }
    };
}

stats! {
    handshakes_completed,
    handshakes_timed_out,
    cached_packets_sent,
    cached_packets_dropped,
    /// Unclassified datagrams (unknown index and not message 1 length).
    rx_junk,
    /// Authenticated packets with reserved inner types or malformed payloads.
    rx_invalid,
    /// Session packets for a known index that failed AEAD or replay checks.
    rx_auth_failed,
    tx_exhausted,
    path_probe_rounds,
    /// Direct remotes that fell back to a relay.
    relay_fallbacks,
    /// Path switches excluding deaths and handshakes.
    path_switches,
    tunnels_closed,
    tun_drops,
    fw_drops_in,
    fw_drops_out,
    relay_forwarded,
    relay_drops,
    punch_requests,
    /// Handshake message 1 packets that matched no accepted PSK.
    handshakes_psk_rejected,
    /// Message 1 tails that opened but carried an invalid ML-KEM key.
    handshakes_bad_kem_key,
    handshakes_rate_limited,
    /// Message 2 packets for a pending handshake that failed authentication.
    handshakes_msg2_rejected,
    /// Message 1 packets outside [`MAX_CLOCK_SKEW`].
    handshakes_stale,
    /// Message 1 packets rejected as replays (not newer and not a pending copy).
    handshakes_replayed,
    /// Duplicate message 1 packets answered with a cached message 2.
    handshakes_resent,
    /// Message 1 packets dropped because our concurrent handshake won tie-breaking.
    handshakes_crossed,
    cert_requests_answered,
    rekeys_started,
    sessions_expired,
    /// Handshakes refused because the address book holds a newer certificate
    /// or a revocation for the peer's address.
    handshakes_superseded,
    /// Handshakes held back until the initial book sync (`book.require_sync`).
    handshakes_held,
    /// Peers whose sessions were evicted by the address book (a new key, a
    /// revocation, a blocklisted certificate, or an untrusted issuer).
    book_evictions,
    /// Peer test requests or path probes dropped by [`session::REPLY_RATE`].
    replies_limited,
    /// DNS queries dropped by [`crate::dns::QUERY_RATE`].
    dns_queries_limited,
}

impl Stats {
    #[cfg(test)]
    pub fn get(&self, c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }
}

#[inline]
fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

pub(crate) struct PkiSnapshot {
    pub state: Arc<PkiState>,
    pub credential: Arc<Credential>,
    pub cert: Arc<Certificate>,
}

impl PkiSnapshot {
    fn new(state: Arc<PkiState>, psks: PskSet) -> PkiSnapshot {
        let cert = state.certificate().clone();
        let credential = Arc::new(Credential {
            cert: state.cert_der().to_vec(),
            keys: StaticKeys::new(zeroize::Zeroizing::new(
                state
                    .private_key()
                    .try_into()
                    .expect("PkiState checked the X25519 key"),
            )),
            psks,
        });
        PkiSnapshot {
            state,
            credential,
            cert,
        }
    }
}

/// Control-plane state guarded by `Node::control`.
pub(crate) struct Control {
    pub lighthouse: Lighthouse,
    pub hs: Handshakes,
    pub tunnels: tunnel_io::Tunnels,
    pub cm: ConnManager,
    /// The address book; published to `Node::book` after every change
    /// ([`Node::publish_book`]).
    pub book: Book,
    pub book_sync: book_io::BookSync,
    /// The book sync requester ([`sync`]).
    pub sync: sync::SyncState,
    next_fw_purge: Option<Instant>,
    unreachable: events::Unreachable,
    /// Last logged list of excluded local interfaces.
    excluded_ifs: Vec<String>,
    /// Timestamps of relay handshakes started in the last second (rate limit).
    pub relay_connects: Vec<Instant>,
    /// Peers inherited from a previous node on reload, reconnected on the next timeout.
    reconnect: Vec<(Vec<IpAddr>, Option<SocketAddr>)>,
}

struct TimerCtl {
    waker: Option<Box<dyn Fn() + Send + Sync>>,
    /// Deadline the driver was last told to wake at.
    armed: Option<Instant>,
}

#[derive(Debug, Clone)]
#[cfg(test)]
pub struct HostSummary {
    pub vpn_addrs: Vec<IpAddr>,
    pub local_index: u32,
    pub remote_index: u32,
    pub remote_addrs: Vec<SocketAddr>,
    pub cert: Option<Arc<Certificate>>,
    pub message_counter: u64,
    /// The direct remote, if the path is direct.
    pub current_remote: Option<SocketAddr>,
    /// The relay carrying the tunnel, if the path is relayed.
    pub current_relay: Option<IpAddr>,
    pub current_relays_through_me: Vec<IpAddr>,
    pub psk_id: Option<PskId>,
}

/// Local network interface descriptor for [`Node::set_local_interfaces`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterface {
    pub name: String,
    pub nets: Vec<IpNet>,
    /// Reason the driver excludes this interface by default (e.g. virtual or down),
    /// unless overridden by `lighthouse.local_allow_list.interfaces`.
    pub default_exclude: Option<String>,
}

impl LocalInterface {
    pub fn new(name: impl Into<String>, nets: Vec<IpNet>) -> LocalInterface {
        LocalInterface {
            name: name.into(),
            nets,
            default_exclude: None,
        }
    }
}

pub struct Node {
    pki: Arc<PkiSnapshot>,
    /// The ids of the trusted CAs (`pki`'s pool, fixed for the node's life),
    /// computed once: each is a SHA-256 of its certificate.
    ca_ids: Box<[crate::book::CaId]>,
    /// The latest published `Control::book` (written only under `control`).
    book: ArcSwap<BookSnapshot>,
    /// The trusted CAs and our digests of them, refreshed with every
    /// publish of `book` (under `control`) and read lock-free by the sync
    /// responder and advertisers ([`sync::Advert`]).
    advert: ArcSwap<sync::Advert>,
    /// Every trusted CA counts as synced (mirrors `Control::book_sync`,
    /// written under `control`; read lock-free by DNS and the sync trigger).
    synced_all: AtomicBool,
    /// Where and when the book is written; shared with the node that
    /// replaces this one on reload.
    book_store: ArcSwap<book_io::BookStore>,
    /// Key for unmasking inbound packet indexes (`wire::index_key`); fixed per node.
    index_key: crate::crypto::HpKey,
    data_pad: crate::obfs::DataPad,
    firewall: Firewall,
    settings: Arc<RuntimeSettings>,
    /// Test-only overrides of `settings`.
    #[cfg(test)]
    pub(crate) tweaks: settings::Tweaks,
    routes: RouteTable,
    /// The lighthouse remote allow list, for lock-free roaming checks.
    remote_allow: Arc<RemoteAllowList>,
    pub(crate) isolation: isolation::Isolation,
    /// Local interface subnets for on-link LAN path classification.
    local_nets: ArcSwap<Vec<IpNet>>,
    pub(crate) hostmap: HostMap,
    control: Mutex<Control>,
    /// Pending indexes (our rounds, waiting heads, answered message 1s,
    /// refused heads) mirrored for lock-free classification; see [`halves`].
    pub(crate) pending_indexes: halves::Registry,
    /// Peer entries mirrored so outbound packets can join running attempts without `control`.
    pub(crate) peers: Arc<parking_lot::RwLock<HashMap<IpAddr, Arc<peer::PeerEntry>>>>,
    /// Message 1 rate limiter, kept outside `control` so junk traffic never contends on it.
    pub(crate) msg1_limit: Mutex<ratelimit::RateLimiter>,
    /// Tails that overtook their head (leaf lock; see [`halves::OrphanTails`]).
    pub(crate) orphan_tails: Mutex<halves::OrphanTails>,
    punch_queue: Mutex<Vec<(IpAddr, PunchReason)>>,
    rekeys: Mutex<Vec<(u32, tunnel::Why)>>,
    promotes: Mutex<Vec<IpAddr>>,
    relay_connect_queue: Mutex<Vec<IpAddr>>,
    hs_time: AtomicU64,
    timer: Mutex<TimerCtl>,
    /// Latest `now.mono` observed, used by `poll_timeout` to signal immediate work.
    last_now: Mutex<Option<Instant>>,
    tun_settings: TunSettings,
    listen_settings: ListenSettings,
    conntrack_cache_timeout: Duration,
    /// Set by [`Node::shutdown`]; once true, the node drops all packets and timers.
    retired: AtomicBool,
    deaf: AtomicBool,
    pub stats: Stats,
}

impl Node {
    /// Constructs a node from config and PKI material. The driver opens the TUN
    /// device and UDP sockets using [`Node::tun_settings`] and [`Node::listen_settings`].
    pub fn new(cfg: &Config, material: &PkiMaterial, now: Now) -> Result<Node, NodeError> {
        let load = PkiState::load(&cfg.pki, material, now.unix_secs())?;
        for w in &load.warnings {
            tracing::warn!("{w}");
        }
        let cfg = &*settings::canonical_config(cfg, load.state.overlay().aliases());
        let psks = load_psks(&cfg.psk, material)?;
        tracing::debug!(network_id = %psks.network_id(), keys = %crate::logging::List(&psks.accepted_ids()), "pre-shared keys loaded");
        let settings = RuntimeSettings::from_config(cfg);
        let pki = PkiSnapshot::new(load.state, psks);
        let cert_len = pki.credential.cert.len();
        if cert_len > crate::wire::MAX_HANDSHAKE_CERT {
            return Err(NodeError::CertTooLarge(cert_len));
        }
        let overlay = pki.state.overlay();
        let tun = TunSettings::from_config(
            cfg,
            pki.state.vpn_networks(),
            pki.state.vpn_alias(),
            overlay,
        )?;
        // The alias the TUN actually carries: firewall and DNS treat it as
        // ours only then.
        let firewall = Firewall::from_config(
            &cfg.firewall,
            pki.state.vpn_networks(),
            tun.alias,
            pki.cert.unsafe_networks(),
            overlay,
        )?;
        tracing::debug!(rules = %firewall.rule_hashes(), "firewall loaded");
        let listen = ListenSettings::from_config(cfg);
        let routes = RouteTable::new(&tun.all_routes(), overlay);
        let lighthouse = Lighthouse::from_config(cfg, &pki.state, now)?;
        let remote_allow = lighthouse.remote_allow_list();
        let hs_cfg = HandshakeConfig::default();
        let hs = Handshakes::new();
        let tunnels = tunnel_io::Tunnels::new(hs_cfg);
        let pending_indexes = hs.by_index.shared();
        let peers = tunnels.shared();
        let cm = ConnManager::new();
        let routines = tun.routines;
        let book_sync = book_io::BookSync::new(
            &cfg.book,
            pki.state.ca_pool(),
            !settings.relays.is_empty(),
            now.mono,
        );
        let node = Node {
            ca_ids: book_io::ca_ids(pki.state.ca_pool()).collect(),
            index_key: crate::wire::index_key(pki.credential.keys.public()),
            data_pad: crate::obfs::DataPad {
                range: (
                    cfg.obfuscation.pad_data[0] as usize,
                    cfg.obfuscation.pad_data[1] as usize,
                ),
                limit: tun
                    .routes
                    .iter()
                    .chain(&tun.unsafe_routes)
                    .map(|r| r.mtu)
                    .filter(|m| *m != 0)
                    .fold(tun.mtu, u32::min) as usize,
            },
            pki: Arc::new(pki),
            book: ArcSwap::from_pointee(BookSnapshot::default()),
            advert: ArcSwap::from_pointee(sync::Advert::default()),
            synced_all: AtomicBool::new(false),
            book_store: ArcSwap::from_pointee(book_io::BookStore::default()),
            firewall,
            settings: Arc::new(settings),
            #[cfg(test)]
            tweaks: Default::default(),
            routes,
            remote_allow,
            isolation: isolation::Isolation::new(&cfg.isolation),
            local_nets: ArcSwap::from_pointee(Vec::new()),
            hostmap: HostMap::new(),
            control: Mutex::new(Control {
                lighthouse,
                hs,
                tunnels,
                cm,
                book: Book::new(),
                book_sync,
                sync: sync::SyncState::default(),
                next_fw_purge: None,
                unreachable: Default::default(),
                excluded_ifs: Vec::new(),
                relay_connects: Vec::new(),
                reconnect: Vec::new(),
            }),
            pending_indexes,
            peers,
            msg1_limit: Mutex::new(ratelimit::RateLimiter::new(now.mono)),
            orphan_tails: Mutex::new(Default::default()),
            punch_queue: Mutex::new(Vec::new()),
            rekeys: Mutex::new(Vec::new()),
            promotes: Mutex::new(Vec::new()),
            relay_connect_queue: Mutex::new(Vec::new()),
            hs_time: AtomicU64::new(0),
            timer: Mutex::new(TimerCtl {
                waker: None,
                armed: None,
            }),
            last_now: Mutex::new(Some(now.mono)),
            tun_settings: tun,
            listen_settings: listen,
            conntrack_cache_timeout: conntrack_cache_timeout(&cfg.firewall, routines),
            retired: AtomicBool::new(false),
            deaf: AtomicBool::new(false),
            stats: Stats::default(),
        };
        {
            let mut ctl = node.control.lock();
            node.init_book(&mut ctl, now);
        }
        Ok(node)
    }

    /// Per-peer relay packet rate limit ([`settings::RELAY_MAX_PPS`],
    /// lowered in tests).
    pub(crate) fn relay_pps(&self) -> u64 {
        #[cfg(test)]
        return self.tweaks.relay_pps.load(Ordering::Relaxed);
        #[cfg(not(test))]
        settings::RELAY_MAX_PPS
    }

    pub fn tun_settings(&self) -> TunSettings {
        self.tun_settings.clone()
    }

    /// Our derived IPv6 alias as the TUN carries it: `None` without one, with
    /// `tun.ipv6 = false`, or with a `tun.mtu` too small for IPv6.
    pub fn local_alias(&self) -> Option<Ipv6Net> {
        self.tun_settings.alias
    }

    pub fn listen_settings(&self) -> ListenSettings {
        self.listen_settings.clone()
    }

    /// Per-thread conntrack cache timeout (zero disables per-thread caching).
    pub fn conntrack_cache_timeout(&self) -> Duration {
        self.conntrack_cache_timeout
    }

    /// Short public fingerprint of the primary PSK ([`crate::crypto::PskSet::network_id`]).
    pub fn network_id(&self) -> String {
        self.pki.credential.psks.network_id()
    }

    pub fn pki(&self) -> Arc<PkiState> {
        self.pki.state.clone()
    }

    pub fn vpn_addrs(&self) -> Vec<IpAddr> {
        self.pki.state.vpn_addrs().to_vec()
    }

    pub fn vpn_networks(&self) -> Vec<IpNet> {
        self.pki.state.vpn_networks().to_vec()
    }

    pub fn new_worker(self: &Arc<Self>) -> Worker {
        Worker::new(self.clone())
    }

    /// Notifies lighthouses and all peer path machines of a network change.
    /// The caller should advance [`Transmit::epoch`] on `out` beforehand so
    /// flows are treated as new.
    pub fn rebind(&self, now: Now, out: &mut impl Transmit) {
        if self.is_retired() {
            return;
        }
        self.note_now(now);
        let mut ctl = self.control.lock();
        self.with_lighthouse(&mut ctl, now, out, |lh, io| lh.network_change(now, io));
        self.path_event_all(&mut ctl, now, out, path::Event::NetworkChange);
    }

    /// Returns true if no primary tunnel received a packet at or after `t`.
    pub(crate) fn heard_nothing_since(&self, t: Instant) -> bool {
        self.hostmap
            .primaries()
            .iter()
            .all(|hi| hi.last_rx().is_none_or(|rx| rx < t))
    }

    /// Returns and clears the deaf-socket flag, set when a lighthouse handshake
    /// times out while no peer was heard at all (indicating stuck NAT/socket
    /// flows). Drivers with ephemeral ports rebind sockets and call [`Node::rebind`].
    pub fn take_deaf(&self) -> bool {
        self.deaf.swap(false, Ordering::Relaxed)
    }

    /// Installs a callback invoked when data-path activity schedules work
    /// earlier than the deadline last returned by [`Node::poll_timeout`].
    pub fn set_timer_waker(&self, waker: Box<dyn Fn() + Send + Sync>) {
        self.timer.lock().waker = Some(waker);
    }

    /// Returns the next deadline for [`Node::handle_timeout`], or `None` if idle.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.is_retired() {
            return None;
        }
        let ctl = self.control.lock();
        let asap = || *self.last_now.lock();
        let mut deadlines: Vec<Option<Instant>> = vec![
            ctl.tunnels.timer.next_tick(),
            ctl.cm.probe_timer.next_tick(),
            ctl.lighthouse.poll_timeout(),
            ctl.next_fw_purge,
            ctl.hs.by_index.next_expiry(),
            self.orphan_tails.lock().next_expiry(),
            self.book_deadline(&ctl),
            self.sync_deadline(&ctl),
        ];
        if let Some(now) = asap() {
            deadlines.push(self.book_write_deadline(now));
        }
        if !ctl.reconnect.is_empty() {
            deadlines.push(asap());
        }
        if !self.punch_queue.lock().is_empty()
            || !self.rekeys.lock().is_empty()
            || !self.promotes.lock().is_empty()
            || !self.relay_connect_queue.lock().is_empty()
        {
            deadlines.push(asap());
        }
        let t = deadlines.into_iter().flatten().min();
        self.timer.lock().armed = t;
        t
    }

    /// Runs due timer work: handshake retries, session checks, path probes,
    /// lighthouse updates, and conntrack expiry.
    pub fn handle_timeout(&self, now: Now, out: &mut impl Transmit) {
        if self.is_retired() {
            return;
        }
        self.note_now(now);
        self.timeout_under_control(now, out);
        // The book is written from its published snapshot, without `control`.
        self.save_book(now.mono, false);
    }

    fn timeout_under_control(&self, now: Now, out: &mut impl Transmit) {
        let mut ctl = self.control.lock();
        let mut out: &mut dyn Transmit = out;
        ctl.hs.by_index.expire(now.mono);
        self.orphan_tails.lock().purge(now.mono);

        for (vpn_addrs, remote) in std::mem::take(&mut ctl.reconnect) {
            let key = self.tunnel_key(vpn_addrs[0]);
            if let Some(r) = remote {
                ctl.lighthouse.inherit_remote(&vpn_addrs, r);
            }
            self.tunnel_event(&mut ctl, now, key, tunnel::Event::Want, &mut out);
        }

        let queued = std::mem::take(&mut *self.punch_queue.lock());
        for (vpn, reason) in queued {
            self.request_punch(&mut ctl, now, vpn, reason, &mut out);
        }

        self.book_tick(&mut ctl, now, &mut out);
        self.sync_tick(&mut ctl, now, &mut out);
        self.run_rekey_requests(&mut ctl, now, &mut out);
        self.tunnels_tick(&mut ctl, now, &mut out);
        self.promote_tick(&mut ctl, now, &mut out);
        self.relay_connect_tick(&mut ctl, now, &mut out);
        self.with_lighthouse(&mut ctl, now, &mut out, |lh, io| lh.handle_timeout(now, io));
        crate::logging::flush(now.mono);

        match ctl.next_fw_purge {
            Some(t) if t > now.mono => {}
            _ => {
                self.firewall.purge_expired(now.mono);
                ctl.next_fw_purge = if self.hostmap.is_empty() {
                    None
                } else {
                    Some(now.mono + Duration::from_secs(1))
                };
            }
        }
        if ctl.next_fw_purge.is_none() && !self.hostmap.is_empty() {
            ctl.next_fw_purge = Some(now.mono + Duration::from_secs(1));
        }
    }

    pub(crate) fn note_now(&self, now: Now) {
        *self.last_now.lock() = Some(now.mono);
    }

    /// Wakes the timer thread if `deadline` precedes its currently armed wakeup.
    pub(crate) fn wake_at(&self, deadline: Instant) {
        let mut t = self.timer.lock();
        if t.armed.is_none_or(|a| deadline < a) {
            t.armed = Some(deadline);
            if let Some(w) = &t.waker {
                w();
            }
        }
    }

    #[cfg(test)]
    pub fn set_local_addrs(&self, addrs: Vec<IpAddr>) {
        self.set_local_nets(addrs.iter().map(|a| IpNet::from(*a)).collect());
        self.control.lock().lighthouse.set_local_addrs(addrs);
    }

    /// Updates local interfaces for lighthouse advertisement and on-link LAN
    /// classification ([`path`]). Interface inclusion follows
    /// `lighthouse.local_allow_list.interfaces` if matched, else
    /// [`LocalInterface::default_exclude`]; CIDR rules filter only advertised addresses.
    pub fn set_local_interfaces(&self, interfaces: Vec<LocalInterface>) {
        let used: Vec<LocalInterface> = {
            let mut ctl = self.control.lock();
            let al = ctl.lighthouse.local_allow_list();
            let mut excluded = Vec::new();
            let used = interfaces
                .into_iter()
                .filter(|i| {
                    let reason = match al.interface_rule(&i.name) {
                        Some(true) => None,
                        Some(false) => Some("lighthouse.local_allow_list.interfaces"),
                        None => i.default_exclude.as_deref(),
                    };
                    if let Some(reason) = reason {
                        tracing::debug!(interface = %i.name, reason, "local interface not used");
                        excluded.push(format!("{}: {reason}", i.name));
                    }
                    reason.is_none()
                })
                .collect();
            excluded.sort();
            if excluded != ctl.excluded_ifs {
                if !excluded.is_empty() {
                    tracing::info!(interfaces = %crate::logging::List(&excluded), "local interfaces not used for tunnels");
                }
                ctl.excluded_ifs = excluded;
            }
            used
        };
        self.set_local_nets(used.iter().flat_map(|i| i.nets.iter().copied()).collect());
        let addrs = used
            .into_iter()
            .map(|i| (i.name, i.nets.iter().map(IpNet::addr).collect()))
            .collect();
        self.control.lock().lighthouse.set_local_interfaces(addrs);
    }

    fn set_local_nets(&self, nets: Vec<IpNet>) {
        let vpn = self.vpn_networks();
        let mut nets: Vec<IpNet> = nets
            .into_iter()
            .map(|n| n.trunc())
            .filter(|n| {
                path::usable_candidate(n.addr()) && !vpn.iter().any(|v| v.contains(&n.addr()))
            })
            .collect();
        nets.sort();
        nets.dedup();
        if **self.local_nets.load() != nets {
            self.local_nets.store(Arc::new(nets));
        }
    }

    /// Reports the actual bound UDP port; call before the first [`Node::handle_timeout`].
    pub fn set_listen_port(&self, port: u16) {
        self.control.lock().lighthouse.set_listen_port(port);
    }

    /// Hostnames the driver must resolve along with their refresh intervals.
    pub fn hostnames_to_resolve(&self) -> Vec<(String, Duration)> {
        self.control.lock().lighthouse.hostnames_to_resolve()
    }

    pub fn static_map_lookup_timeout(&self) -> Duration {
        self.control.lock().lighthouse.static_map_lookup_timeout()
    }

    pub fn static_map_network(&self) -> ResolveNetwork {
        self.control.lock().lighthouse.static_map_network()
    }

    /// Reports resolved addresses for a hostname from [`Node::hostnames_to_resolve`].
    pub fn set_resolved(&self, name: &str, addrs: Vec<IpAddr>) {
        if self.is_retired() {
            return;
        }
        self.control.lock().lighthouse.set_resolved(name, addrs);
    }

    #[cfg(test)]
    pub fn query_lighthouse(&self, vpn: IpAddr) -> Option<Arc<RemoteList>> {
        self.control.lock().lighthouse.query(vpn)
    }

    #[cfg(test)]
    pub fn create_tunnel(&self, now: Now, vpn: IpAddr, out: &mut impl Transmit) {
        if self.is_retired() {
            return;
        }
        self.note_now(now);
        let mut ctl = self.control.lock();
        self.start_handshake(&mut ctl, now, vpn, out, |_| {});
    }

    #[cfg(test)]
    pub fn tunnels(&self) -> Vec<HostSummary> {
        self.hostmap
            .primaries()
            .iter()
            .map(|h| self.summary(h))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn unmask_index(&self, pkt: &mut [u8]) -> u32 {
        assert!(
            crate::wire::mask_index(&self.index_key, pkt),
            "a masked index"
        );
        crate::wire::index(pkt).expect("an index")
    }

    #[cfg(test)]
    pub fn tunnels_by_index(&self) -> Vec<HostSummary> {
        self.hostmap.all().iter().map(|h| self.summary(h)).collect()
    }

    #[cfg(test)]
    pub fn pending_handshakes(&self) -> Vec<HostSummary> {
        let ctl = self.control.lock();
        self.pending_summaries(&ctl, None)
    }

    #[cfg(test)]
    pub fn tunnel(&self, vpn: IpAddr) -> Option<HostSummary> {
        self.hostmap.by_vpn_addr(vpn).map(|h| self.summary(&h))
    }

    #[cfg(test)]
    pub fn pending_handshake(&self, vpn: IpAddr) -> Option<HostSummary> {
        let ctl = self.control.lock();
        self.pending_summaries(&ctl, Some(vpn)).pop()
    }

    #[cfg(test)]
    pub fn cert_by_vpn_addr(&self, vpn: IpAddr) -> Option<Arc<Certificate>> {
        let pki = &self.pki;
        if pki.state.is_vpn_addr(vpn) {
            return Some(pki.cert.clone());
        }
        self.hostmap
            .by_vpn_addr(vpn)
            .map(|h| h.cs.peer_cert.certificate.clone())
    }

    #[cfg(test)]
    pub fn close_tunnel(&self, now: Now, vpn: IpAddr, out: &mut impl Transmit) -> bool {
        self.note_now(now);
        let Some(h) = self.hostmap.by_vpn_addr(vpn) else {
            return false;
        };
        let mut ctl = self.control.lock();
        self.tunnel_event(
            &mut ctl,
            now,
            h.vpn_addrs[0],
            tunnel::Event::Close {
                why: tunnel::Why::Closed,
            },
            out,
        );
        true
    }

    /// Retires this node so it drops all subsequent packets and schedules no timers.
    /// Returns the number of active tunnels.
    pub fn shutdown(&self) -> usize {
        self.retired.store(true, Ordering::Release);
        self.hostmap.primaries().len()
    }

    /// Takes over from `old` prior to a reload swap: its address book
    /// (reconciled with our CA pool, see [`Node::inherit_book`]) and book
    /// file, the replay table, the monotonic handshake timestamp, and its
    /// active peers whose certificates still stand under our CA pool,
    /// blocklist and book. Inherited peers are re-handshaked on the first
    /// timeout so tunnels migrate immediately; the rest are dropped with the
    /// old node (and its connection tracking).
    pub fn inherit(&self, old: &Node, now: Now) {
        let old_time = old.hs_time.load(Ordering::Relaxed);
        if old_time.saturating_sub(now.unix_nanos) <= MAX_CLOCK_SKEW.as_nanos() as u64 {
            self.hs_time.fetch_max(old_time, Ordering::Relaxed);
        }
        let replay = old.control.lock().hs.replay.clone();
        let book = book_io::InheritedBook::of(old);
        let mut c = self.control.lock();
        self.inherit_book(&mut c, book, now);
        c.hs.replay = replay;
        c.reconnect = old
            .hostmap
            .primaries()
            .iter()
            .filter(|h| self.carries_over(&c, &h.cs.peer_cert, now))
            .map(|h| (h.vpn_addrs.clone(), h.remote().addr()))
            .collect();
    }

    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn summary(&self, h: &Session) -> HostSummary {
        HostSummary {
            vpn_addrs: h.vpn_addrs.clone(),
            local_index: h.local_index,
            remote_index: h.remote_index,
            remote_addrs: h.remotes.copy_addrs(),
            cert: Some(h.cs.peer_cert.certificate.clone()),
            message_counter: h.cs.message_counter(),
            current_remote: h.remote().addr(),
            current_relay: h.remote().relay(),
            current_relays_through_me: h.relay.seen(crate::time::Instant::now()),
            psk_id: h.cs.psk_id,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_control<R>(&self, f: impl FnOnce(&mut Control) -> R) -> R {
        f(&mut self.control.lock())
    }
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("vpn_addrs", &self.pki.state.vpn_addrs())
            .field("tunnels", &self.hostmap.len())
            .finish_non_exhaustive()
    }
}
