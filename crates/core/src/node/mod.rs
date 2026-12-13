//! Core node instance: hostmap, handshake manager, connection manager,
//! lighthouse state, and control API.
//!
//! # Ownership model
//!
//! State is split by who may touch it, under two lock levels (both in
//! [`cells`], whose types carry the contract):
//!
//! 1. **[`Env`]** (`&self` in internal methods, shared read-only as an
//!    `Arc`): what is fixed for the node's life: PKI, settings, routes, the
//!    firewall's rules, the remote allow list, the data padding and the
//!    index key. A reload builds a new node.
//! 2. **[`Control`]** (`ctl: &mut Control`, behind the control lock,
//!    [`ControlLock`]): table membership and everything node-wide: the
//!    session index ([`hostmap::HostMap`], sessions named by their
//!    `local_index`), the peer machines ([`peer::PeerState`] by VPN address), pending handshakes, timer wheels, lighthouse state,
//!    the address book, and the counters.
//! 3. **[`cells::PeerCell`]** (one lock per peer): the peer's data-path state, its
//!    sessions (keys, replay windows, send counters, marks), its shared
//!    timers, traffic and path snapshot. Control
//!    code reaches a cell through the session index, which locks it on
//!    first touch for the rest of the control step (control, then peer); the
//!    data path ([`datapath`]) reaches it through the published table and
//!    takes only one cell at a time. Firewall flow lookups may take a
//!    conntrack shard lock last. No shard holder waits for a peer or control.
//!
//! A session's first VPN address names its peer within control. Workers
//! use cell identity and session ordinal across removals and address reuse.
//! A step borrows one peer's machines mutably while reading
//! the index, and its actions run afterwards with the whole of `ctl`.
//!
//! What is shared outward is the read-only [`keys::KeyTable`], published
//! through an `ArcSwap` at the end of any control step that changed what it
//! mirrors (sessions, pending indexes, primaries, the book). The driver
//! entry points ([`ControlLock::udp`], [`ControlLock::tun`],
//! [`ControlLock::timer`], and [`ControlLock::lock`] for commands) sequence
//! everything else ([`datapath`]): session packets are opened against the
//! table without a lock, committed and planned on their peer's cell by the
//! same code the node runs, and what a peer cannot take alone goes to the
//! node under the control lock. Sealing happens after every lock, through
//! consuming jobs ([`send::TunJob`], [`send::SealJob`]); the caller's sink buffers
//! every output and does the I/O.
//!
//! # Buffers
//!
//! `Node::handle_tun` expects plaintext at `buf[off..off + len]` with at
//! least [`HEADROOM`] bytes before and [`TAILROOM`] bytes after so headers,
//! relay prefixes, and AEAD tags are written in place without allocating.
//! Inbound datagrams are decrypted in place.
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

mod book;
pub(crate) mod cells;
pub(crate) mod conn_state;
mod datapath;
mod events;
mod handshake;
pub(crate) mod hostmap;
mod inside;
pub(crate) mod isolation;
pub(crate) mod keys;
mod lh_io;
mod outside;
pub(crate) mod peer;
pub mod punch;
mod ratelimit;
pub mod relay;
pub(crate) mod replay;
pub(crate) mod routes;
mod send;
pub(crate) mod session;
pub(crate) mod settings;
pub(crate) mod shards;
#[cfg(test)]
mod shards_tests;
mod status;
pub(crate) mod timer_wheel;
pub mod timers;
pub use clawbula_machines::tunnel;
pub(crate) mod window;

pub(crate) use book::io as book_io;
pub(crate) use book::sync;
pub(crate) use handshake::{halves, released};
#[cfg(test)]
use handshake as handshake_mgr;
pub use peer::path;
use peer::{io as peer_io, path_io, tunnel_io};

#[cfg(test)]
mod book_tests;
#[cfg(test)]
mod explore_tests;
#[cfg(test)]
mod isolation_tests;
#[cfg(test)]
mod many_tests;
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
mod released_tests;
#[cfg(test)]
pub mod sim;
#[cfg(test)]
mod split_tests;
#[cfg(test)]
mod stress_tests;
#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod tests;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use ipnet::{IpNet, Ipv6Net};

use crate::cert::Certificate;
use crate::config::Config;
#[cfg(test)]
use crate::crypto::PskId;
use crate::crypto::PskSet;
use crate::firewall::{Firewall, FirewallError, conntrack_cache_timeout};
use crate::handshake::{Credential, StaticKeys};
use crate::lighthouse::{Lighthouse, LighthouseError, RemoteAllowList, ResolveNetwork};
use crate::pki::{PkiError, PkiMaterial, PkiState, load_psks};
use crate::time::{Instant, Now};
use punch::PunchReason;

pub use cells::{ControlGuard, ControlLock};
pub(crate) use conn_state::MAX_CLOCK_SKEW;
pub use conn_state::{OpenedHeader, SessionKeys};
pub(crate) use datapath::Hint;
pub use datapath::{Lane, Timer, TunIn};
pub(crate) use handshake::Handshakes;
pub(crate) use hostmap::HostMap;
pub(crate) use keys::KeyTable;
pub(crate) use keys::{Opened, Raw};
pub(crate) use routes::RouteTable;
pub use routes::{Gateway, Route, RouteError};
pub(crate) use settings::{HandshakeConfig, RuntimeSettings};
pub use settings::{ListenSettings, TunSettings};
pub use status::{HandshakeStatus, NodeStatus, PeerStatus};
pub use book::{
    BookCaStatus, BookEntryStatus, BookStatus, BookWalkStatus, ImportReport, ImportedEntry,
};
#[cfg(test)]
pub(crate) use {
    conn_state::{
        ConnectionState, REJECT_AFTER, REJECT_AFTER_TIME, REKEY_AFTER_TIME, RX_REKEY_AFTER_TIME,
    },
    handshake::CachedPacket,
    session::Session,
    settings::{HANDSHAKE_RETRIES, HANDSHAKE_TRY_INTERVAL},
    tunnel::{CHECK_INTERVAL, UNCONFIRMED_TIMEOUT},
};

/// Required free bytes before a TUN packet handed to [`Node::handle_tun`]:
/// session header + relay hop header + type byte + 16-byte overlay address
/// (16 + 16 + 1 + 16 = 49), rounded up to 8-byte alignment.
pub const HEADROOM: usize = 56;
/// Required free bytes after a TUN packet: inner AEAD tag + relay hop AEAD tag.
pub const TAILROOM: usize = 32;
const _: () = assert!(HEADROOM >= crate::wire::HEADER_LEN + crate::wire::RELAY_OVERHEAD - 16);
const _: () = assert!(TAILROOM >= 2 * crate::crypto::TAG_LEN);

/// Due timer items (peers whose tunnel or path machines are due) one hold
/// of the timer step takes ([`Node::timer_step`]): the rest wait for the
/// next, other steps between.
pub(crate) const TIMER_CHUNK: usize = 32;

/// Maximum packet payload built internally (scratch buffer size).
pub const MTU: usize = 9001;

/// Ordering key for decrypted packets: `(receiving session epoch, message counter)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SortKey {
    pub epoch: u64,
    pub counter: u64,
}

/// Packet output sink (owned by the caller of one node entry point).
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

    /// The core holds no lock now and is about to fill up to `room` UDP
    /// buffers ([`Transmit::udp_buffer`]) back to back (the segments of a
    /// superpacket; 0 for none): a buffering sink may write out what it
    /// holds. Until the caller's next entry point, every send happens
    /// outside the locks.
    fn unlocked(&mut self, room: usize) {
        let _ = room;
    }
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
    fn unlocked(&mut self, room: usize) {
        (**self).unlocked(room)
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
        /// Node diagnostic counters.
        #[derive(Debug, Default, Clone)]
        pub struct Stats {
            $($(#[$doc])* pub $field: u64,)*
        }

        impl Stats {
            pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($field), self.$field),)*]
            }

            /// Adds `o`'s counts (a data lane's, see [`datapath::Lane`]).
            pub fn add(&mut self, o: &Stats) {
                $(self.$field += o.$field;)*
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
    /// Data-path hints beyond a peer's budget ([`datapath::HINT_RATE`]).
    hints_dropped,
}

impl Stats {
    #[cfg(test)]
    pub fn get(&self, c: &u64) -> u64 {
        *c
    }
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

/// What is fixed for the node's life (borrowed as `&self` by internal
/// methods, alongside a disjoint `&mut Control`).
#[cfg_attr(test, derive(Clone))]
pub struct Env {
    pub(crate) pki: Arc<PkiSnapshot>,
    /// Key for unmasking inbound packet indexes (`wire::index_key`).
    pub(crate) index_key: crate::crypto::HpKey,
    pub(crate) data_pad: crate::obfs::DataPad,
    pub(crate) settings: Arc<RuntimeSettings>,
    /// Test-only overrides of `settings`.
    #[cfg(test)]
    pub(crate) tweaks: settings::Tweaks,
    pub(crate) routes: RouteTable,
    /// The lighthouse remote allow list, for roaming checks.
    pub(crate) remote_allow: Arc<RemoteAllowList>,
    pub(crate) isolation: isolation::Isolation,
    pub(crate) tun_settings: TunSettings,
    pub(crate) listen_settings: ListenSettings,
    pub(crate) conntrack_cache_timeout: Duration,
    /// The message 1 rate limiter, under its own leaf lock (workers check
    /// direct heads before the control lock, see [`KeyTable::admit`]).
    pub(crate) msg1_gate: Arc<cells::Msg1Gate>,
    /// The firewall's rules (each peer's cell tracks its flows).
    pub(crate) firewall: Arc<Firewall>,
    /// Hints data steps posted for the control side (a leaf lock).
    pub(crate) hints: Arc<cells::HintQueue>,
    /// The data path's counters (a leaf lock).
    pub(crate) data_stats: Arc<cells::DataStats>,
    /// The ids of our trusted CAs (`pki`'s pool), computed once.
    pub(crate) ca_ids: Box<[crate::book::CaId]>,
}

/// Every piece of mutable node state, owned (see the module docs).
pub(crate) struct Control {
    pub lighthouse: Lighthouse,
    pub hs: Handshakes,
    pub tunnels: tunnel_io::Tunnels,
    /// Peer VPN addresses with pending path-machine timers.
    pub probe_timer: timer_wheel::TimerWheel<IpAddr>,
    /// Address book, published snapshot, persistence, initial-sync gate, and sync requester.
    pub book: book::BookState,
    /// Local interface subnets for on-link LAN path classification.
    pub local_nets: Vec<IpNet>,
    /// Peer cells and their data-path indexes.
    pub hostmap: HostMap,
    /// Deferred control work drained by [`Env::timeout`].
    pub work: PendingWork,
    /// Latest `now.mono` observed, used by `poll_timeout` to signal immediate work.
    pub last_now: Option<Instant>,
    /// Set by [`Node::shutdown`]; once true, the node drops all packets and timers.
    pub retired: bool,
    pub deaf: bool,
    pub next_fw_purge: Option<Instant>,
    /// Due timer items the timer step may still take in this hold
    /// ([`TIMER_CHUNK`]; unbounded for a node driven bare).
    pub(crate) timer_left: usize,
    /// The last timer step stopped at its bound with due items left.
    pub(crate) timer_more: bool,
    unreachable: events::Unreachable,
    /// Last logged list of excluded local interfaces.
    excluded_ifs: Vec<String>,
    /// Timestamps of relay handshakes started in the last second (rate limit).
    pub relay_connects: Vec<Instant>,
    /// Creation sequence numbers of sessions.
    pub next_seq: u64,
    /// The published key table, once a driver asked for one.
    pub keys: Option<keys::Publisher>,
    /// The driver's armed timer deadline ([`Node::arm_timeout`]).
    pub timer: TimerArm,
    pub stats: Stats,
    /// Public-key work planned by control steps, to run with the control
    /// lock released ([`released`]).
    pub released: Vec<released::Job>,
}

/// Deferred control work drained by [`Env::timeout`].
/// Every enqueue goes through [`Control`] so `deadline_moved()` is never missed.
#[derive(Default)]
pub(crate) struct PendingWork {
    punches: Vec<(IpAddr, PunchReason)>,
    rekeys: Vec<(u32, tunnel::Why)>,
    promotes: Vec<IpAddr>,
    relay_connects: Vec<IpAddr>,
    /// Peers inherited from a previous node on reload, reconnected on the next timeout.
    reconnect: Vec<(Vec<IpAddr>, Option<SocketAddr>)>,
}

impl PendingWork {
    pub(crate) fn any(&self) -> bool {
        !self.reconnect.is_empty()
            || !self.punches.is_empty()
            || !self.rekeys.is_empty()
            || !self.promotes.is_empty()
            || !self.relay_connects.is_empty()
    }

    pub(crate) fn has_promotes(&self) -> bool {
        !self.promotes.is_empty()
    }

    pub(crate) fn take_punches(&mut self) -> Vec<(IpAddr, PunchReason)> {
        std::mem::take(&mut self.punches)
    }

    pub(crate) fn take_rekeys(&mut self) -> Vec<(u32, tunnel::Why)> {
        std::mem::take(&mut self.rekeys)
    }

    pub(crate) fn drain_promotes(&mut self, max: usize) -> Vec<IpAddr> {
        let n = self.promotes.len().min(max);
        self.promotes.drain(..n).collect()
    }

    pub(crate) fn take_relay_connects(&mut self) -> Vec<IpAddr> {
        std::mem::take(&mut self.relay_connects)
    }

    pub(crate) fn take_reconnect(&mut self) -> Vec<(Vec<IpAddr>, Option<SocketAddr>)> {
        std::mem::take(&mut self.reconnect)
    }

    #[cfg(test)]
    pub(crate) fn promotes(&self) -> &[IpAddr] {
        &self.promotes
    }

    #[cfg(test)]
    pub(crate) fn rekeys(&self) -> &[(u32, tunnel::Why)] {
        &self.rekeys
    }
}

/// What a driver's timer was last armed at ([`Node::arm_timeout`]), and
/// whether a step since brought the node's next deadline before it
/// ([`Node::take_timer_wake`]).
///
/// Every site that can bring [`Node::poll_timeout`] earlier during a packet
/// step sets `moved` ([`Control::deadline_moved`]); a packet step re-reads
/// the deadline only then, every other entry point always. Under test, every
/// packet step checks that no earlier deadline went unreported.
#[derive(Debug, Default)]
pub(crate) struct TimerArm {
    /// What the driver armed.
    armed: Option<Instant>,
    /// The earliest deadline reported since (`wake`).
    reported: Option<Instant>,
    /// A driver arms the timer (else nothing is tracked).
    driven: bool,
    moved: bool,
    wake: bool,
}

impl TimerArm {
    /// The deadline the driver's timer now sleeps toward, or will once
    /// woken.
    fn target(&self) -> Option<Instant> {
        match (self.armed, self.reported) {
            (Some(a), Some(r)) => Some(a.min(r)),
            (a, r) => a.or(r),
        }
    }
}

impl Control {
    /// Something [`Node::poll_timeout`] reads changed and may now be due
    /// earlier.
    #[inline]
    pub(crate) fn deadline_moved(&mut self) {
        self.timer.moved = true;
    }

    /// Queues a punch request to `vpn` (deduplicated) and marks the deadline moved.
    pub(crate) fn queue_punch(&mut self, vpn: IpAddr, reason: PunchReason) {
        if !self.work.punches.iter().any(|(v, _)| *v == vpn) {
            self.work.punches.push((vpn, reason));
            self.deadline_moved();
        }
    }

    /// Queues a rekey of `hid` (deduplicated) and marks the deadline moved.
    pub(crate) fn queue_rekey(&mut self, hid: u32, why: tunnel::Why) {
        if !self.work.rekeys.iter().any(|r| r.0 == hid) {
            self.work.rekeys.push((hid, why));
            self.deadline_moved();
        }
    }

    /// Queues a path tick/promotion check for `vpn` (deduplicated) and marks the deadline moved.
    pub(crate) fn queue_promote(&mut self, vpn: IpAddr) {
        if !self.work.promotes.contains(&vpn) {
            self.work.promotes.push(vpn);
            self.deadline_moved();
        }
    }

    /// Queues a rate-limited handshake to relay `host` (capped, deduplicated)
    /// and marks the deadline moved.
    pub(crate) fn queue_relay_connect(&mut self, host: IpAddr, max: usize) {
        if self.work.relay_connects.len() < max && !self.work.relay_connects.contains(&host) {
            self.work.relay_connects.push(host);
            self.deadline_moved();
        }
    }

    /// Re-queues relay connects deferred by the per-second rate limit.
    pub(crate) fn requeue_relay_connects(&mut self, hosts: Vec<IpAddr>) {
        let mut added = false;
        for h in hosts {
            if !self.work.relay_connects.contains(&h) {
                self.work.relay_connects.push(h);
                added = true;
            }
        }
        if added {
            self.deadline_moved();
        }
    }

    /// Schedules inherited peers to reconnect on the next timeout.
    pub(crate) fn set_reconnect(&mut self, peers: Vec<(Vec<IpAddr>, Option<SocketAddr>)>) {
        if !peers.is_empty() {
            self.work.reconnect = peers;
            self.deadline_moved();
        }
    }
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

/// The node's data-plane scratch state: buffers and the conntrack cache.
pub(crate) struct Bufs {
    /// Room for any packet the core builds itself, with room for a relay hop.
    pub scratch: Vec<u8>,
    pub reject: Vec<u8>,
    pub conntrack: Option<crate::firewall::ConntrackCache>,
}

pub(crate) struct WorkerState {
    pub bufs: Bufs,
    /// The datagram being handled was admitted by a worker's message 1
    /// gate ([`KeyTable::admit`]): its rate limit is spent.
    pub admitted: bool,
    /// The datagram's arrival was observed already (by its classification).
    #[cfg(test)]
    pub observed: bool,
}

impl WorkerState {
    pub(crate) fn new(conntrack_timeout: Duration) -> WorkerState {
        WorkerState {
            bufs: Bufs {
                scratch: vec![0u8; MTU + HEADROOM + TAILROOM],
                reject: vec![0u8; crate::packet::MAX_REJECT_PACKET_SIZE],
                conntrack: (!conntrack_timeout.is_zero())
                    .then(|| crate::firewall::ConntrackCache::new(conntrack_timeout)),
            },
            admitted: false,
            #[cfg(test)]
            observed: false,
        }
    }
}

/// A node: fixed environment, mutable state and scratch buffers, all
/// owned. Single-threaded drivers call it inline; multi-threaded drivers
/// keep it behind one lock and do the crypto outside it ([`KeyTable`],
/// [`Node::handle_opened`], [`Node::plan_input`]).
pub struct Node {
    /// Shared read-only with the data path (through the key table).
    pub(crate) env: Arc<Env>,
    pub(crate) ctl: Control,
    pub(crate) ws: WorkerState,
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
        let probe_timer = path_io::probe_timer();
        let routines = tun.routines;
        let book = book::BookState::new(
            &cfg.book,
            pki.state.ca_pool(),
            !settings.relays.is_empty(),
            now.mono,
        );
        let conntrack_cache_timeout = conntrack_cache_timeout(&cfg.firewall, routines);
        let ca_ids = book_io::ca_ids(pki.state.ca_pool()).collect();
        let env = Env {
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
            settings: Arc::new(settings),
            #[cfg(test)]
            tweaks: Default::default(),
            routes,
            remote_allow,
            isolation: isolation::Isolation::new(&cfg.isolation),
            tun_settings: tun,
            listen_settings: listen,
            conntrack_cache_timeout,
            firewall: Arc::new(firewall),
            msg1_gate: Arc::new(cells::Msg1Gate::new(now.mono)),
            hints: Arc::default(),
            data_stats: Arc::default(),
            ca_ids,
        };
        let ctl = Control {
            lighthouse,
            hs,
            tunnels,
            probe_timer,
            book,
            local_nets: Vec::new(),
            hostmap: HostMap::new(),
            work: PendingWork::default(),
            last_now: Some(now.mono),
            retired: false,
            deaf: false,
            next_fw_purge: None,
            timer_left: usize::MAX,
            timer_more: false,
            unreachable: Default::default(),
            excluded_ifs: Vec::new(),
            relay_connects: Vec::new(),
            next_seq: 0,
            keys: None,
            timer: TimerArm::default(),
            stats: Stats::default(),
            released: Vec::new(),
        };
        let ws = WorkerState::new(conntrack_cache_timeout);
        let mut node = Node {
            env: Arc::new(env),
            ctl,
            ws,
        };
        node.env.init_book(&mut node.ctl, now);
        Ok(node)
    }

    /// The node's counters.
    pub fn stats(&self) -> &Stats {
        &self.ctl.stats
    }

    pub fn tun_settings(&self) -> TunSettings {
        self.env.tun_settings.clone()
    }

    /// Our derived IPv6 alias as the TUN carries it: `None` without one, with
    /// `tun.ipv6 = false`, or with a `tun.mtu` too small for IPv6.
    pub fn local_alias(&self) -> Option<Ipv6Net> {
        self.env.tun_settings.alias
    }

    pub fn listen_settings(&self) -> ListenSettings {
        self.env.listen_settings.clone()
    }

    /// Per-thread conntrack cache timeout (zero disables per-thread caching).
    pub fn conntrack_cache_timeout(&self) -> Duration {
        self.env.conntrack_cache_timeout
    }

    /// Short public fingerprint of the primary PSK ([`crate::crypto::PskSet::network_id`]).
    pub fn network_id(&self) -> String {
        self.env.pki.credential.psks.network_id()
    }

    pub fn pki(&self) -> Arc<PkiState> {
        self.env.pki.state.clone()
    }

    pub fn vpn_addrs(&self) -> Vec<IpAddr> {
        self.env.pki.state.vpn_addrs().to_vec()
    }

    pub fn vpn_networks(&self) -> Vec<IpNet> {
        self.env.pki.state.vpn_networks().to_vec()
    }

    /// The published key table for stateless crypto workers, created (and
    /// kept up to date from then on) by the first call.
    pub(crate) fn key_table(&mut self) -> Arc<ArcSwap<KeyTable>> {
        let Node { env, ctl, .. } = self;
        if ctl.keys.is_none() {
            ctl.keys = Some(keys::Publisher::new(env, ctl));
        }
        let p = ctl.keys.as_ref().expect("just created");
        p.table()
    }

    /// Republishes the key table if sessions, pending indexes or the book
    /// changed. Every entry point calls it before returning.
    fn publish(&mut self) {
        keys::Publisher::refresh(&self.env, &self.ctl);
        self.timer_check(false);
    }

    /// Ends a control step: releases every peer cell it locked
    /// ([`cells`]). Drivers call it (through [`cells::ControlGuard`]) when
    /// they let go of the node.
    pub fn release_cells(&mut self) {
        self.ctl.hostmap.release();
    }

    /// [`Node::publish`] at the end of a packet step: the next deadline is
    /// re-read only if a site marked it moved.
    #[inline]
    fn publish_packet(&mut self) {
        keys::Publisher::refresh(&self.env, &self.ctl);
        self.timer_check(true);
    }

    #[inline]
    fn timer_check(&mut self, packet: bool) {
        let t = &self.ctl.timer;
        if t.driven && (t.moved || !packet) {
            self.ctl.timer.moved = false;
            if let Some(d) = self.poll_timeout() {
                let t = &mut self.ctl.timer;
                if t.target().is_none_or(|a| d < a) {
                    t.reported = Some(d);
                    t.wake = true;
                }
            }
        }
        #[cfg(test)]
        {
            let t = &self.ctl.timer;
            if t.driven
                && !t.wake
                && let Some(d) = self.poll_timeout()
            {
                assert!(
                    t.target().is_some_and(|a| a <= d),
                    "a step brought the next deadline before the armed {:?}, unreported: {:?}",
                    t.armed,
                    self.deadlines()
                        .into_iter()
                        .filter(|(_, x)| x.is_some_and(|x| t.armed.is_none_or(|a| x < a)))
                        .map(|(n, _)| n)
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    /// [`Node::poll_timeout`], remembered as the deadline the driver's
    /// timer now sleeps toward: from then on [`Node::take_timer_wake`]
    /// reports any step that brings the deadline before it.
    pub fn arm_timeout(&mut self) -> Option<Instant> {
        let d = self.poll_timeout();
        self.ctl.timer = TimerArm {
            armed: d,
            reported: None,
            driven: true,
            moved: false,
            wake: false,
        };
        d
    }

    /// Runs the path checks steps queued for the next timer pass (the
    /// promotion queue), as the timer would on waking for them: a driver
    /// holding the node may finish them at the end of its steps instead of
    /// waking its timer. Drops a pending timer wake that nothing else needs.
    pub fn handle_queued(&mut self, now: Now, out: &mut impl Transmit) {
        if self.ctl.retired || !self.ctl.work.has_promotes() {
            return;
        }
        let Node { env, ctl, .. } = self;
        let mut out: &mut dyn Transmit = out;
        env.promote_tick(ctl, now, &mut out);
        self.publish_packet();
        let t = &self.ctl.timer;
        if t.wake
            && self
                .poll_timeout()
                .is_none_or(|d| t.armed.is_some_and(|a| a <= d))
        {
            let t = &mut self.ctl.timer;
            t.wake = false;
            t.reported = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn timer_wake_pending(&self) -> bool {
        self.ctl.timer.wake
    }

    /// Whether a step since [`Node::arm_timeout`] brought the next deadline
    /// before the armed one (cleared by the call): the driver's timer must
    /// wake and re-arm.
    #[inline]
    pub fn take_timer_wake(&mut self) -> bool {
        std::mem::take(&mut self.ctl.timer.wake)
    }

    /// Routes a TUN buffer with [`HEADROOM`] before the packet and
    /// [`TAILROOM`] after it, then seals it in place.
    pub fn handle_tun(
        &mut self,
        now: Now,
        buf: &mut [u8],
        off: usize,
        len: usize,
        out: &mut impl Transmit,
    ) {
        if let Some(job) = self.plan_input(now, inside::Payload::Packet(buf, off..off + len), out) {
            job.send(&mut self.ws.bufs.scratch, out);
        }
    }

    /// Routes and filters once, then seals each segment into the sink's
    /// buffers for UDP GSO, falling back to scratch when necessary.
    pub fn handle_tun_segments(
        &mut self,
        now: Now,
        segs: &crate::packet::gso::Segmenter<'_>,
        out: &mut impl Transmit,
    ) {
        if let Some(job) = self.plan_input(now, inside::Payload::Segments(segs.clone()), out) {
            job.send(&mut self.ws.bufs.scratch, out);
        }
    }

    /// Direct sends leave the lock as jobs. Relays, rejects, junk and
    /// handshakes go to the sink during planning.
    fn plan_input<'a>(
        &mut self,
        now: Now,
        input: inside::Payload<'a>,
        out: &mut impl Transmit,
    ) -> Option<send::TunJob<'a>> {
        if self.ctl.retired {
            return None;
        }
        let job = self
            .env
            .handle_tun(&mut self.ctl, &mut self.ws, now, input, out);
        self.publish_packet();
        job
    }

    #[cfg(test)]
    fn plan_tun<'a>(
        &mut self,
        now: Now,
        buf: &'a mut [u8],
        off: usize,
        len: usize,
        out: &mut impl Transmit,
    ) -> Option<send::SealJob<'a>> {
        match self.plan_input(now, inside::Payload::Packet(buf, off..off + len), out)? {
            send::TunJob::One(job) => Some(job),
            send::TunJob::Segments { .. } => unreachable!("ordinary packet"),
        }
    }

    /// One raw UDP datagram (public-key work it plans is left queued: see
    /// [`Node::finish_released`]).
    #[inline]
    pub fn handle_udp(
        &mut self,
        now: Now,
        from: SocketAddr,
        buf: &mut [u8],
        out: &mut impl Transmit,
    ) {
        if self.ctl.retired {
            return;
        }
        self.env
            .handle_udp(&mut self.ctl, &mut self.ws, now, from, None, buf, out);
        self.publish_packet();
    }

    /// A session packet opened with the [`KeyTable`] that its peer could
    /// not take alone ([`datapath`]): dropped unless the session that
    /// opened it still holds its index in this node; the replay window and
    /// everything after it run here.
    #[inline]
    pub(crate) fn handle_opened(&mut self, now: Now, opened: Opened<'_>, out: &mut impl Transmit) {
        if self.ctl.retired {
            return;
        }
        self.env
            .handle_opened(&mut self.ctl, &mut self.ws, now, opened, out);
        self.publish_packet();
    }

    /// The public-key work this node's control steps planned, to run with
    /// the control lock released ([`released`]).
    pub(crate) fn take_released(&mut self) -> Vec<released::Job> {
        std::mem::take(&mut self.ctl.released)
    }

    /// Finishes the public-key work steps left queued ([`released`]), for a
    /// node driven bare, without a [`ControlLock`]: a lock's holds leave it
    /// to the driver, which runs it with the lock released.
    pub fn finish_released(&mut self, now: Now, out: &mut impl Transmit) {
        loop {
            let jobs = self.take_released();
            if jobs.is_empty() {
                return;
            }
            for job in jobs {
                self.commit_released(now, job.run(), out);
            }
            self.handle_queued(now, out);
        }
    }

    /// Commits a released job's result under the control lock (re-checking
    /// what it read, see [`released`]).
    pub(crate) fn commit_released(
        &mut self,
        now: Now,
        done: released::Done,
        out: &mut impl Transmit,
    ) {
        if self.ctl.retired {
            return;
        }
        let Node { env, ctl, .. } = self;
        env.commit(ctl, now, done, out);
        self.publish_packet();
    }

    /// Adds data-path counters to the node's (tests driving a lane by hand).
    #[cfg(test)]
    pub(crate) fn add_stats(&mut self, s: &Stats) {
        self.ctl.stats.add(s);
    }

    /// Applies what data steps left for the control side ([`datapath`]):
    /// each hint counts only if its session still holds its index with the
    /// same ordinal; stale ones are ignored. Drains `hints`.
    pub(crate) fn apply_hints(&mut self, now: Now, hints: &mut Vec<Hint>) {
        if self.ctl.retired {
            hints.clear();
            return;
        }
        let Node { env, ctl, .. } = self;
        for h in hints.drain(..) {
            let (Hint::Rekey { hid, session } | Hint::Path { hid, session }) = h;
            let live = ctl
                .hostmap
                .entry(hid)
                .is_some_and(|e| e.installed && e.keys.epoch() == session);
            if !live {
                continue;
            }
            match h {
                Hint::Rekey { .. } => env.push_rekey(ctl, hid, tunnel::Why::Age),
                Hint::Path { .. } => env.queue_path(ctl, now, hid),
            }
        }
        self.publish_packet();
    }

    /// Drains the hints data steps posted ([`cells::HintQueue`]) and
    /// applies them ([`Node::apply_hints`]), then finishes the path work
    /// they queued ([`Node::handle_queued`]). Returns how many it took.
    pub(crate) fn apply_posted_hints(&mut self, now: Now, out: &mut impl Transmit) -> usize {
        let mut hints = Vec::new();
        self.env.hints.take(&mut hints);
        let n = hints.len();
        if n > 0 {
            self.apply_hints(now, &mut hints);
            self.handle_queued(now, out);
        }
        n
    }

    /// The timer's step ([`ControlLock::timer`]): posted hints, then the
    /// due timers; the next deadline armed.
    ///
    /// One hold takes at most [`TIMER_CHUNK`] due timer items; with more
    /// left (`more`), the driver lets waiters in and steps again.
    pub(crate) fn timer_step(&mut self, now: Now, out: &mut impl Transmit) -> datapath::Timer {
        let drained = self.apply_posted_hints(now, out) > 0;
        let mut deaf = false;
        if self.ctl.timer_more || self.poll_timeout().is_some_and(|t| t <= now.mono) {
            self.ctl.timer_left = TIMER_CHUNK;
            self.timeout_chunk(now, out);
            deaf = self.take_deaf();
        }
        datapath::Timer {
            next: self.arm_timeout(),
            deaf,
            drained,
            more: self.ctl.timer_more,
        }
    }

    /// A datagram the [`KeyTable`] could not classify ([`keys::Classified::Raw`]).
    #[inline]
    pub(crate) fn handle_raw(&mut self, now: Now, raw: Raw<'_>, out: &mut impl Transmit) {
        // A head the worker admitted already passed the rate limit.
        self.ws.admitted = raw.admitted;
        #[cfg(test)]
        {
            self.ws.observed = true;
        }
        self.handle_udp(now, raw.from, raw.buf, out);
        self.ws.admitted = false;
        #[cfg(test)]
        {
            self.ws.observed = false;
        }
    }

    /// Notifies lighthouses and all peer path machines of a network change.
    /// The caller should advance [`Transmit::epoch`] on `out` beforehand so
    /// flows are treated as new.
    pub fn rebind(&mut self, now: Now, out: &mut impl Transmit) {
        if self.ctl.retired {
            return;
        }
        let Node { env, ctl, .. } = self;
        let out: &mut dyn Transmit = out;
        env.note_now(ctl, now);
        env.with_lighthouse(ctl, now, out, |lh, io| lh.network_change(now, io));
        env.path_event_all(ctl, now, out, path::Event::NetworkChange);
        self.publish();
    }

    /// Returns and clears the deaf-socket flag, set when a lighthouse handshake
    /// times out while no peer was heard at all (indicating stuck NAT/socket
    /// flows). Drivers with ephemeral ports rebind sockets and call [`Node::rebind`].
    pub fn take_deaf(&mut self) -> bool {
        std::mem::take(&mut self.ctl.deaf)
    }

    /// Everything [`Node::poll_timeout`] takes the earliest of, by name.
    fn deadlines(&self) -> [(&'static str, Option<Instant>); 10] {
        let (env, ctl) = (&self.env, &self.ctl);
        let asap = ctl.last_now;
        [
            ("tunnels", ctl.tunnels.timer.next_tick()),
            ("probes", ctl.probe_timer.next_tick()),
            ("lighthouse", ctl.lighthouse.poll_timeout()),
            ("fw_purge", ctl.next_fw_purge),
            ("pending", ctl.hs.by_index.next_expiry()),
            ("orphans", ctl.hs.orphan_tails.next_expiry()),
            ("book", env.book_deadline(ctl)),
            ("sync", env.sync_deadline(ctl)),
            (
                "book_write",
                asap.and_then(|now| ctl.book.store.next_write(now)),
            ),
            ("queued", asap.filter(|_| ctl.work.any())),
        ]
    }

    /// Returns the next deadline for [`Node::handle_timeout`], or `None` if idle.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.ctl.retired {
            return None;
        }
        // No allocation: drivers call this after steps that moved it.
        self.deadlines().into_iter().filter_map(|(_, d)| d).min()
    }

    /// Runs due timer work: handshake retries, session checks, path probes,
    /// lighthouse updates, and conntrack expiry (public-key work it plans is
    /// left queued: see [`Node::finish_released`]).
    pub fn handle_timeout(&mut self, now: Now, out: &mut impl Transmit) {
        // Bare: no lock to let waiters in, so every due item at once.
        self.ctl.timer_left = usize::MAX;
        self.timeout_chunk(now, out);
    }

    /// Due timer work, as much as `ctl.timer_left` allows.
    fn timeout_chunk(&mut self, now: Now, out: &mut impl Transmit) {
        if self.ctl.retired {
            self.ctl.timer_more = false;
            return;
        }
        let Node { env, ctl, .. } = self;
        env.note_now(ctl, now);
        env.timeout(ctl, now, out);
        env.save_book(ctl, now.mono, false);
        self.publish();
    }

    #[cfg(test)]
    pub fn set_local_addrs(&mut self, addrs: Vec<IpAddr>) {
        let Node { env, ctl, .. } = self;
        env.set_local_nets(ctl, addrs.iter().map(|a| IpNet::from(*a)).collect());
        ctl.lighthouse.set_local_addrs(addrs);
    }

    /// Updates local interfaces for lighthouse advertisement and on-link LAN
    /// classification ([`path`]). Interface inclusion follows
    /// `lighthouse.local_allow_list.interfaces` if matched, else
    /// [`LocalInterface::default_exclude`]; CIDR rules filter only advertised addresses.
    pub fn set_local_interfaces(&mut self, interfaces: Vec<LocalInterface>) {
        let Node { env, ctl, .. } = self;
        let al = ctl.lighthouse.local_allow_list();
        let mut excluded = Vec::new();
        let used: Vec<LocalInterface> = interfaces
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
        env.set_local_nets(
            ctl,
            used.iter().flat_map(|i| i.nets.iter().copied()).collect(),
        );
        let addrs = used
            .into_iter()
            .map(|i| (i.name, i.nets.iter().map(IpNet::addr).collect()))
            .collect();
        ctl.lighthouse.set_local_interfaces(addrs);
    }

    /// Reports the actual bound UDP port; call before the first [`Node::handle_timeout`].
    pub fn set_listen_port(&mut self, port: u16) {
        self.ctl.lighthouse.set_listen_port(port);
    }

    /// Hostnames the driver must resolve along with their refresh intervals.
    pub fn hostnames_to_resolve(&self) -> Vec<(String, Duration)> {
        self.ctl.lighthouse.hostnames_to_resolve()
    }

    pub fn static_map_lookup_timeout(&self) -> Duration {
        self.ctl.lighthouse.static_map_lookup_timeout()
    }

    pub fn static_map_network(&self) -> ResolveNetwork {
        self.ctl.lighthouse.static_map_network()
    }

    /// Reports resolved addresses for a hostname from [`Node::hostnames_to_resolve`].
    pub fn set_resolved(&mut self, name: &str, addrs: Vec<IpAddr>) {
        if self.ctl.retired {
            return;
        }
        self.ctl.lighthouse.set_resolved(name, addrs);
    }

    /// Retires this node so it drops all subsequent packets and schedules no timers.
    /// Returns the number of active tunnels.
    pub fn shutdown(&mut self) -> usize {
        self.ctl.retired = true;
        self.ctl.hostmap.retire();
        self.ctl.hostmap.primaries().len()
    }

    /// Takes over from `old` prior to a reload swap: its address book
    /// (reconciled with our CA pool, see [`Env::inherit_book`]) and book
    /// file, the replay table, the monotonic handshake timestamp, and its
    /// active peers whose certificates still stand under our CA pool,
    /// blocklist and book. Inherited peers are re-handshaked on the first
    /// timeout so tunnels migrate immediately; the rest are dropped with the
    /// old node (and its connection tracking). `old` gives up its book file.
    pub fn inherit(&mut self, old: &mut Node, now: Now) {
        let old_time = old.ctl.hs.time;
        let Node { env, ctl, .. } = self;
        if old_time.saturating_sub(now.unix_nanos) <= MAX_CLOCK_SKEW.as_nanos() as u64 {
            ctl.hs.time = ctl.hs.time.max(old_time);
        }
        let book = book_io::InheritedBook::of(old);
        env.inherit_book(ctl, book, now);
        ctl.hs.replay = old.ctl.hs.replay.clone();
        let reconnect: Vec<_> = old
            .ctl
            .hostmap
            .primaries()
            .into_iter()
            .filter_map(|id| old.ctl.hostmap.get(id))
            .filter(|h| env.carries_over(ctl, &h.cs.peer_cert, now))
            .map(|h| (h.vpn_addrs.clone(), old.ctl.hostmap.remote_of(h).addr()))
            .collect();
        ctl.set_reconnect(reconnect);
        if let Some(k) = old.ctl.keys.take() {
            ctl.keys = Some(k.handover(env, ctl));
        }
        self.publish();
    }

    pub fn is_retired(&self) -> bool {
        self.ctl.retired
    }
}

impl Env {
    /// Whether an underlay datagram came from an address in our VPN
    /// networks (never a peer's underlay address: dropped).
    #[inline]
    pub(crate) fn is_overlay_source(&self, from: SocketAddr) -> bool {
        self.pki.state.in_vpn_networks_canonical(from.ip())
    }

    /// Per-peer relay packet rate limit ([`settings::RELAY_MAX_PPS`],
    /// lowered in tests).
    pub(crate) fn relay_pps(&self) -> u64 {
        #[cfg(test)]
        return self.tweaks.relay_pps;
        #[cfg(not(test))]
        settings::RELAY_MAX_PPS
    }

    pub(crate) fn vpn_networks(&self) -> &[IpNet] {
        self.pki.state.vpn_networks()
    }

    /// Returns true if no primary tunnel received a packet at or after `t`.
    pub(crate) fn heard_nothing_since(&self, ctl: &Control, t: Instant) -> bool {
        ctl.hostmap
            .primaries()
            .into_iter()
            .filter_map(|id| ctl.hostmap.get(id))
            .all(|hi| hi.last_rx().is_none_or(|rx| rx < t))
    }

    fn timeout(&self, ctl: &mut Control, now: Now, out: &mut impl Transmit) {
        let mut out: &mut dyn Transmit = out;
        ctl.hs.by_index.expire(now.mono);
        ctl.hs.orphan_tails.purge(now.mono);

        // The timer visits many peers: each peer's cell is released as soon
        // as its part is done (`release`; the borrow checker sees that
        // nothing it holds is still borrowed), so no data step on a peer
        // waits for the whole pass.
        for (vpn_addrs, remote) in ctl.work.take_reconnect() {
            let key = self.tunnel_key(ctl, vpn_addrs[0]);
            if let Some(r) = remote {
                ctl.lighthouse.inherit_remote(&vpn_addrs, r);
            }
            self.tunnel_event(ctl, now, key, tunnel::Event::Want, &mut out);
            ctl.hostmap.release();
        }

        for (vpn, reason) in ctl.work.take_punches() {
            self.request_punch(ctl, now, vpn, reason, &mut out);
            ctl.hostmap.release();
        }

        self.book_tick(ctl, now, &mut out);
        ctl.hostmap.release();
        self.sync_tick(ctl, now, &mut out);
        ctl.hostmap.release();
        self.run_rekey_requests(ctl, now, &mut out);
        ctl.hostmap.release();
        // The passes over due peers take at most `timer_left` of them; the
        // rest wait in their wheels for the next hold (each step before is
        // a no-op until its next deadline).
        self.tunnels_tick(ctl, now, &mut out);
        self.promote_tick(ctl, now, &mut out);
        if ctl.timer_left == 0 {
            ctl.timer_more = true;
            return;
        }
        self.relay_connect_tick(ctl, now, &mut out);
        ctl.hostmap.release();
        self.with_lighthouse(ctl, now, &mut out, |lh, io| lh.handle_timeout(now, io));
        ctl.hostmap.release();
        crate::logging::flush(now.mono);

        if ctl.next_fw_purge.is_none_or(|t| t <= now.mono) {
            self.firewall.purge_expired(now.mono);
            ctl.next_fw_purge =
                (!ctl.hostmap.is_empty()).then(|| now.mono + Duration::from_secs(1));
        }
        ctl.timer_more = false;
    }

    pub(crate) fn note_now(&self, ctl: &mut Control, now: Now) {
        ctl.last_now = Some(now.mono);
    }

    fn set_local_nets(&self, ctl: &mut Control, nets: Vec<IpNet>) {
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
        ctl.local_nets = nets;
    }
}

/// Tests read the environment (`settings`, `tweaks`, `index_key`...)
/// straight through the node.
#[cfg(test)]
impl std::ops::Deref for Node {
    type Target = Env;
    fn deref(&self) -> &Env {
        &self.env
    }
}

#[cfg(test)]
impl std::ops::DerefMut for Node {
    fn deref_mut(&mut self) -> &mut Env {
        // Copy on write, and republish so the data path sees the tweak.
        Arc::make_mut(&mut self.env)
    }
}

#[cfg(test)]
impl Node {
    /// The primary session of `vpn`, mutably.
    pub(crate) fn session_mut(&mut self, vpn: IpAddr) -> Option<&mut session::Session> {
        let id = self.ctl.hostmap.by_vpn_addr(vpn)?;
        self.ctl.hostmap.get_mut(id)
    }

    /// The data-path snapshot of `vpn`'s peer.
    pub(crate) fn snap(&self, vpn: IpAddr) -> Option<path::Snapshot> {
        self.ctl.snap_of(self.ctl.hostmap.by_vpn_addr(vpn)?)
    }

    /// The data-path snapshot of session `id`'s peer.
    pub(crate) fn snap_of(&self, id: u32) -> Option<path::Snapshot> {
        self.ctl.snap_of(id)
    }

    /// The current remote of session `id`'s peer.
    pub(crate) fn remote_of(&self, id: u32) -> path::Remote {
        self.ctl
            .hostmap
            .get(id)
            .map_or(path::Remote::None, |h| self.ctl.hostmap.remote_of(h))
    }

    /// The timers of `vpn`'s peer.
    pub(crate) fn timers(&self, vpn: IpAddr) -> Option<&session::PeerTimers> {
        let id = self.ctl.hostmap.by_vpn_addr(vpn)?;
        Some(&self.ctl.shared_of(id)?.timers)
    }

    /// The timers of `vpn`'s peer, mutably.
    pub(crate) fn timers_mut(&mut self, vpn: IpAddr) -> Option<&mut session::PeerTimers> {
        let id = self.ctl.hostmap.by_vpn_addr(vpn)?;
        Some(&mut self.ctl.shared_of_mut(id)?.timers)
    }

    /// The path machine of session `id`'s peer.
    pub(crate) fn path_of<R>(&self, id: u32, f: impl FnOnce(&path::PeerPath) -> R) -> Option<R> {
        self.env.with_path(&self.ctl, id, f)
    }

    /// Tails held in case their head comes next.
    pub(crate) fn orphan_tails(&self) -> &halves::OrphanTails {
        &self.ctl.hs.orphan_tails
    }

    pub(crate) fn on_book_block(
        &mut self,
        now: Now,
        hid: u32,
        block: &[(crate::book::CaId, crate::codec::book::Digest)],
        out: &mut dyn Transmit,
    ) {
        self.env.on_book_block(&mut self.ctl, now, hid, block, out)
    }

    pub(crate) fn on_book_summary(
        &mut self,
        now: Now,
        hid: u32,
        body: &[u8],
        out: &mut dyn Transmit,
    ) {
        self.env.on_book_summary(&mut self.ctl, now, hid, body, out)
    }

    pub(crate) fn on_book_certs(
        &mut self,
        now: Now,
        hid: u32,
        body: &[u8],
        out: &mut dyn Transmit,
    ) {
        self.env.on_book_certs(&mut self.ctl, now, hid, body, out)
    }

    pub(crate) fn answer_book_list(
        &mut self,
        now: Now,
        hid: u32,
        body: &[u8],
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        self.env.answer_book(
            &mut self.ctl,
            now,
            hid,
            crate::wire::Inner::BookList,
            body,
            buf,
            out,
        )
    }

    pub(crate) fn send_test_request(
        &mut self,
        now: Now,
        hid: u32,
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        let snap = self.ctl.snap_of(hid).expect("a snapshot");
        self.env
            .send_test_request(&mut self.ctl, now, hid, &snap, buf, out)
    }

    pub(crate) fn send_keepalive(
        &mut self,
        now: Now,
        hid: u32,
        buf: &mut Vec<u8>,
        out: &mut dyn Transmit,
    ) {
        let snap = self.ctl.snap_of(hid).expect("a snapshot");
        self.env
            .send_keepalive(&mut self.ctl, now, hid, &snap, buf, out)
    }

    /// The node's environment and state, borrowed disjointly.
    pub(crate) fn parts(&mut self) -> (&Env, &mut Control) {
        (&self.env, &mut self.ctl)
    }

    /// Runs `f` on the node's state as an entry point would, republishing
    /// the key table afterwards.
    /// How the published key table differs from one built whole now.
    #[cfg(test)]
    pub(crate) fn table_differs(&self) -> Option<String> {
        let table = self.ctl.keys.as_ref()?.table().load_full();
        keys::differs_from_full(&self.env, &self.ctl, &table)
    }

    pub(crate) fn with_control<R>(&mut self, f: impl FnOnce(&Env, &mut Control) -> R) -> R {
        let r = f(&self.env, &mut self.ctl);
        self.publish();
        r
    }

    /// Reads the node's state.
    pub(crate) fn read<R>(&self, f: impl FnOnce(&Control) -> R) -> R {
        f(&self.ctl)
    }

    pub(crate) fn hostmap(&self) -> &HostMap {
        &self.ctl.hostmap
    }

    pub(crate) fn hostmap_mut(&mut self) -> &mut HostMap {
        &mut self.ctl.hostmap
    }

    pub fn query_lighthouse(&self, vpn: IpAddr) -> Option<Vec<SocketAddr>> {
        self.ctl.lighthouse.query(vpn)
    }

    pub fn create_tunnel(&mut self, now: Now, vpn: IpAddr, out: &mut impl Transmit) {
        if self.ctl.retired {
            return;
        }
        let Node { env, ctl, .. } = self;
        env.note_now(ctl, now);
        env.start_handshake(ctl, now, vpn, out, |_, _| {});
        self.publish();
    }

    pub fn tunnels(&self) -> Vec<HostSummary> {
        self.ctl
            .hostmap
            .primaries()
            .into_iter()
            .map(|h| self.summary(h))
            .collect()
    }

    pub(crate) fn unmask_index(&self, pkt: &mut [u8]) -> u32 {
        assert!(
            crate::wire::mask_index(&self.env.index_key, pkt),
            "a masked index"
        );
        crate::wire::index(pkt).expect("an index")
    }

    pub fn tunnels_by_index(&self) -> Vec<HostSummary> {
        self.ctl
            .hostmap
            .all()
            .into_iter()
            .map(|h| self.summary(h))
            .collect()
    }

    pub fn pending_handshakes(&self) -> Vec<HostSummary> {
        self.env.pending_summaries(&self.ctl, None)
    }

    pub fn tunnel(&self, vpn: IpAddr) -> Option<HostSummary> {
        self.ctl.hostmap.by_vpn_addr(vpn).map(|h| self.summary(h))
    }

    pub fn pending_handshake(&self, vpn: IpAddr) -> Option<HostSummary> {
        self.env.pending_summaries(&self.ctl, Some(vpn)).pop()
    }

    pub fn cert_by_vpn_addr(&self, vpn: IpAddr) -> Option<Arc<Certificate>> {
        let pki = &self.env.pki;
        if pki.state.is_vpn_addr(vpn) {
            return Some(pki.cert.clone());
        }
        self.ctl
            .hostmap
            .session_by_vpn(vpn)
            .map(|h| h.cs.peer_cert.certificate.clone())
    }

    pub fn close_tunnel(&mut self, now: Now, vpn: IpAddr, out: &mut impl Transmit) -> bool {
        let Node { env, ctl, .. } = self;
        env.note_now(ctl, now);
        let Some(h) = ctl.hostmap.session_by_vpn(vpn) else {
            return false;
        };
        let key = h.vpn_addrs[0];
        let mut out: &mut dyn Transmit = out;
        env.tunnel_event(
            ctl,
            now,
            key,
            tunnel::Event::Close {
                why: tunnel::Why::Closed,
            },
            &mut out,
        );
        self.publish();
        true
    }

    fn summary(&self, id: u32) -> HostSummary {
        let h = self.ctl.hostmap.get(id).expect("a live session");
        let remote = self.ctl.hostmap.remote_of(h);
        HostSummary {
            vpn_addrs: h.vpn_addrs.clone(),
            local_index: h.local_index,
            remote_index: h.remote_index,
            remote_addrs: self.ctl.lighthouse.remote_addrs(&h.vpn_addrs),
            cert: Some(h.cs.peer_cert.certificate.clone()),
            message_counter: h.cs.message_counter(),
            current_remote: remote.addr(),
            current_relay: remote.relay(),
            current_relays_through_me: h.relay.seen(crate::time::Instant::now()),
            psk_id: h.cs.psk_id,
        }
    }
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("vpn_addrs", &self.env.pki.state.vpn_addrs())
            .field("tunnels", &self.ctl.hostmap.len())
            .finish_non_exhaustive()
    }
}
