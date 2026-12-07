//! Per-session state ([`Session`]), per-peer state shared across rekeys
//! ([`PeerShared`]), and relay tracking ([`RelayState`], [`RelayCounters`]).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use parking_lot::Mutex;

use super::conn_state::ConnectionState;
use super::path::{Candidates, PeerPath, SharedPath};
use super::peer::PeerEntry;
use super::timers::{self, Slot, Stamps};
use crate::lighthouse::RemoteList;
use crate::node::path::RolePreference;
use crate::ratelimit::{Bucket, Rate};
use crate::time::Instant;

/// Per-peer WireGuard timers (passive keepalive and dead peer detection) stored
/// as millisecond offsets from `base` so the data path performs relaxed loads
/// and at most one atomic update per millisecond (see [`super::timers`]).
///
/// `armed` is a one-shot mailbox flag: writers only set `true` and readers
/// atomically swap to `false`, so a concurrent set/take at worst delays a wake
/// by one send or causes an extra wake, never drops one.
#[derive(Debug)]
pub struct PeerTimers {
    base: Instant,
    stamps: Stamps<AtomicU64>,
    /// `last_rx` stamp of the idle period for which a punch was last requested
    /// (updated via CAS so only one punch fires per idle period).
    idle_punch: AtomicU64,
    /// Highest [`Transmit::epoch`](super::Transmit::epoch) whose flow has already
    /// sent initial junk (or completed a handshake).
    flows: AtomicU64,
    /// Set when an outbound packet arms the dead-peer timer; consumed to wake the path machine.
    armed: AtomicBool,
}

impl PeerTimers {
    pub fn new(base: Instant, epoch: u64) -> PeerTimers {
        PeerTimers {
            base,
            stamps: Stamps::default(),
            idle_punch: AtomicU64::new(0),
            flows: AtomicU64::new(epoch),
            armed: AtomicBool::new(false),
        }
    }

    /// Returns true once after a send arms the dead-peer timer. Uses a single
    /// relaxed load on the common false path.
    #[inline]
    pub fn take_armed(&self) -> bool {
        self.armed.load(Ordering::Relaxed) && self.armed.swap(false, Ordering::Relaxed)
    }

    #[inline]
    fn stamp(&self, now: Instant) -> u64 {
        timers::stamp(now.saturating_duration_since(self.base))
    }

    fn at(&self, stamp: Option<u64>) -> Option<Instant> {
        stamp.and_then(timers::elapsed).map(|d| self.base + d)
    }

    /// Monotonically advances `slot` to `t` with `fetch_max` (at most once per ms).
    #[inline]
    fn stamp_slot(slot: &AtomicU64, t: u64) {
        if slot.load(Ordering::Relaxed) < t {
            slot.fetch_max(t, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn armed_at(&self) -> u64 {
        self.stamps.armed_at()
    }

    #[inline]
    pub fn on_send(&self, now: Instant, data: bool) {
        if self.stamps.sent(self.stamp(now), data) {
            self.armed.store(true, Ordering::Relaxed);
        }
    }

    /// Records a send to the active remote at `epoch` and returns whether the
    /// flow is fresh ([`PeerTimers::fresh_flow`]).
    #[inline]
    pub fn on_send_flow(&self, now: Instant, data: bool, silence: Duration, epoch: u64) -> bool {
        let fresh = self.fresh_flow(now, silence, epoch);
        self.on_send(now, data);
        fresh
    }

    /// Returns true if a send at `epoch` likely opens a new middlebox flow:
    /// either `epoch` has not been marked open yet ([`PeerTimers::opened`]), or
    /// both TX and RX have been silent for at least `silence`.
    #[inline]
    pub fn fresh_flow(&self, now: Instant, silence: Duration, epoch: u64) -> bool {
        let t = self.stamp(now);
        let new_sockets = self.flows.load(Ordering::Relaxed) < epoch;
        let last = self
            .stamps
            .last_tx
            .get()
            .max(self.stamps.last_rx.get())
            .max(1);
        new_sockets || t >= last + silence.as_millis() as u64
    }

    /// Marks `epoch` open after junk has been flushed
    /// ([`Transmit::flush`](super::Transmit::flush)) so concurrent senders either
    /// emit their own junk or follow after the flushed junk.
    #[cold]
    pub fn opened(&self, epoch: u64) {
        self.flows.fetch_max(epoch, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_receive(&self, now: Instant, data: bool, answer: bool) {
        self.stamps.received(self.stamp(now), data, answer);
    }

    /// Timestamp of the first unanswered inbound data packet; keepalive is due
    /// [`KEEPALIVE_TIMEOUT`](super::tunnel::KEEPALIVE_TIMEOUT) later.
    pub fn keepalive_since(&self) -> Option<Instant> {
        self.at(self.stamps.keepalive_since())
    }

    /// Timestamp of the first unanswered outbound data packet; peer is dead
    /// [`DEAD_PEER_TIMEOUT`](super::tunnel::DEAD_PEER_TIMEOUT) later.
    pub fn dead_since(&self) -> Option<Instant> {
        self.at(self.stamps.dead_since())
    }

    pub fn reset_dead(&self) {
        self.stamps.reset_dead();
    }

    /// Disarms the dead-peer timer only if it is still armed at `armed` ([`Stamps::disarm`]).
    pub fn disarm(&self, armed: Instant) {
        self.stamps.disarm(self.stamp(armed));
    }

    /// Marks the peer dead at `now`; remains true until an answering packet arrives.
    pub fn mark_dead(&self, now: Instant) {
        self.stamps.mark_dead(self.stamp(now));
    }

    pub fn declared_dead(&self) -> bool {
        self.stamps.declared_dead()
    }

    /// Returns true if the peer was declared dead or its dead-peer deadline has
    /// passed at `now`. Control plane only.
    pub fn is_dead(&self, now: Instant) -> bool {
        self.declared_dead()
            || self
                .dead_since()
                .is_some_and(|t| now >= t + super::tunnel::DEAD_PEER_TIMEOUT)
    }

    pub fn last_rx(&self) -> Option<Instant> {
        self.at(self.stamps.last_rx())
    }

    #[inline]
    pub fn on_peer_data(&self, now: Instant) {
        self.stamps.peer_data(self.stamp(now));
    }

    pub fn last_peer_data(&self) -> Option<Instant> {
        self.at(self.stamps.last_peer_data())
    }

    pub fn last_tx(&self) -> Option<Instant> {
        self.at(self.stamps.last_tx())
    }

    /// Returns true once per idle period when nothing has arrived for `idle`,
    /// signaling a hole-punch request. Single relaxed load when active.
    #[inline]
    pub fn take_idle_resume(&self, now: Instant, idle: Duration) -> bool {
        let rx = self.stamps.last_rx.get();
        if rx == 0 || self.stamp(now) < rx + idle.as_millis() as u64 {
            return false;
        }
        let asked = self.idle_punch.load(Ordering::Relaxed);
        asked != rx
            && self
                .idle_punch
                .compare_exchange(asked, rx, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelaySnapshot {
    advertised: Vec<IpAddr>,
    /// Relays learned from inbound handshakes.
    learned: Vec<IpAddr>,
    /// Deduplicated union (advertised first, capped at [`MAX_RELAYS_PER_PEER`](super::MAX_RELAYS_PER_PEER)).
    relays: Vec<IpAddr>,
    /// Backoff deadlines for relays that reported this peer unreachable.
    held: Vec<(IpAddr, Instant)>,
}

impl RelaySnapshot {
    #[inline]
    pub fn relays(&self) -> &[IpAddr] {
        &self.relays
    }

    #[inline]
    pub fn held_until(&self, relay: IpAddr) -> Option<Instant> {
        self.held.iter().find(|h| h.0 == relay).map(|h| h.1)
    }

    fn rebuild(&mut self) {
        let mut all: Vec<IpAddr> = Vec::new();
        for &r in self.advertised.iter().chain(&self.learned) {
            if !all.contains(&r) && all.len() < super::MAX_RELAYS_PER_PEER {
                all.push(r);
            }
        }
        self.held.retain(|h| all.contains(&h.0));
        self.relays = all;
    }
}

/// Copy-on-write per-peer relay list: lock-free reads on the data path,
/// serialized control-plane updates.
#[derive(Debug, Default)]
pub struct RelayState {
    cur: ArcSwap<RelaySnapshot>,
    write: Mutex<()>,
}

impl RelayState {
    #[inline]
    pub fn load(&self) -> arc_swap::Guard<Arc<RelaySnapshot>> {
        self.cur.load()
    }

    fn modify(&self, f: impl FnOnce(&mut RelaySnapshot)) {
        let _w = self.write.lock();
        let mut n = RelaySnapshot::clone(&self.cur.load());
        f(&mut n);
        n.rebuild();
        if n != **self.cur.load() {
            self.cur.store(Arc::new(n));
        }
    }

    pub fn set_advertised(&self, relays: &[IpAddr]) {
        if self.load().advertised == relays {
            return;
        }
        self.modify(|s| s.advertised = relays.to_vec());
    }

    /// Records a relay observed on an inbound handshake and clears any hold on it.
    pub fn learn(&self, relay: IpAddr) {
        let snap = self.load();
        if snap.learned.contains(&relay) && snap.held_until(relay).is_none() {
            return;
        }
        self.modify(|s| {
            s.held.retain(|h| h.0 != relay);
            s.learned.retain(|r| *r != relay);
            s.learned.insert(0, relay);
            s.learned.truncate(super::MAX_RELAYS_PER_PEER);
        });
    }

    /// Holds `relay` back until `until`. Returns false if `relay` is not in the peer's list.
    pub fn hold(&self, relay: IpAddr, until: Instant) -> bool {
        if !self.load().relays.contains(&relay) {
            return false;
        }
        self.modify(|s| {
            s.held.retain(|h| h.0 != relay);
            s.held.push((relay, until));
        });
        true
    }

    pub fn relay_addrs(&self) -> Vec<IpAddr> {
        self.load().relays.clone()
    }
}

/// Per-session relay rate-limiting and status counters on a lighthouse.
/// Updated lock-free via CAS across worker threads.
#[derive(Debug)]
pub struct RelayCounters {
    base: Instant,
    /// Packed 1-second budget window: high 32 bits = window start (ms since `base`),
    /// low 32 bits = packet count in window.
    budget: AtomicU64,
    /// Last unreachable notice timestamp (ms + 1).
    noticed: AtomicU64,
    /// Last `seen` update timestamp (ms + 1).
    seen_at: AtomicU64,
    /// Recently relayed destinations (for status display).
    seen: Mutex<Vec<(IpAddr, Instant)>>,
}

const SEEN: usize = 8;
pub const SEEN_FOR: Duration = Duration::from_secs(60);

impl RelayCounters {
    pub fn new(now: Instant) -> RelayCounters {
        RelayCounters {
            base: now,
            budget: AtomicU64::new(0),
            noticed: AtomicU64::new(0),
            seen_at: AtomicU64::new(0),
            seen: Mutex::new(Vec::new()),
        }
    }

    #[inline]
    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.base).as_millis() as u64
    }

    /// Consumes one packet from the 1-second relay budget (`limit` pps).
    #[inline]
    pub fn take(&self, now: Instant, limit: u64) -> bool {
        let now_ms = self.ms(now) as u32;
        let mut w = self.budget.load(Ordering::Relaxed);
        loop {
            let (start, n) = ((w >> 32) as u32, w as u32);
            let next = if (0..1000).contains(&now_ms.wrapping_sub(start)) {
                if u64::from(n) >= limit {
                    return false;
                }
                w + 1
            } else {
                u64::from(now_ms) << 32 | 1
            };
            match self
                .budget
                .compare_exchange_weak(w, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(now) => w = now,
            }
        }
    }

    /// Returns true and records the timestamp if at least `gap` has elapsed
    /// since the last unreachable notice.
    pub fn notice_due(&self, now: Instant, gap: Duration) -> bool {
        let (now_ms, gap_ms) = (self.ms(now), gap.as_millis() as u64);
        let last = self.noticed.load(Ordering::Relaxed);
        if last != 0 && now_ms + 1 < last + gap_ms {
            return false;
        }
        self.noticed
            .compare_exchange(last, now_ms + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    #[inline]
    pub fn saw(&self, now: Instant, dest: IpAddr) {
        let now_ms = self.ms(now);
        let at = self.seen_at.load(Ordering::Relaxed);
        if at != 0 && now_ms + 1 < at + 1000
            || self
                .seen_at
                .compare_exchange(at, now_ms + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let mut s = self.seen.lock();
        s.retain(|e| e.0 != dest);
        s.insert(0, (dest, now));
        s.truncate(SEEN);
    }

    pub fn seen(&self, now: Instant) -> Vec<IpAddr> {
        self.seen
            .lock()
            .iter()
            .filter(|e| now.saturating_duration_since(e.1) < SEEN_FOR)
            .map(|e| e.0)
            .collect()
    }
}

/// Per-peer wire-level traffic counters shared across rekeys. Relayed packets
/// count on both the end-to-end tunnel and the relay hop tunnel.
#[derive(Debug, Default)]
pub struct Traffic {
    rx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    tx_packets: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficCounts {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

impl Traffic {
    #[inline]
    pub fn on_rx(&self, len: usize) {
        self.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn on_tx(&self, len: usize) {
        self.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self) -> TrafficCounts {
        TrafficCounts {
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
        }
    }
}

/// Control-plane-only per-peer fields guarded by a short mutex.
#[derive(Debug)]
struct HostCtl {
    /// Timestamp when the tunnel was first logged as up (first authenticated packet).
    up_since: Option<Instant>,
    relay_control: Option<Bucket>,
    replies: Option<Bucket>,
    /// `BookList` and `BookGet` requests answered ([`super::sync::BOOK_RATE`]).
    book: Option<Bucket>,
    /// Certificates verified in `BookCerts` ([`super::sync::VERIFY_RATE`]).
    verify: Option<Bucket>,
}

/// Per-peer rate limit for inbound `RelayControl` messages.
pub const RELAY_CONTROL_RATE: Rate = Rate::new(20, 100);

/// Per-peer rate limit for answering test requests and path probes.
pub const REPLY_RATE: Rate = Rate::new(16, 32);

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Cached responder message 2, re-sent part by part while the session waits
/// for the initiator's first packet: `p1` to a byte-identical copy of the
/// head, `p2` to one of the tail (same length and SHA-256 for both, so a
/// truncated or altered copy never amplifies), at most
/// [`Reply::MAX_RESENDS`] times in all. Registered in
/// `pending_indexes` under `tail_id` until the session is confirmed or gone.
/// Immutable once the session is built except `resends`, so workers read it
/// without `control` (through the hostmap's index).
pub struct Reply {
    pub ephemeral: crate::crypto::dh::PublicKey,
    pub tail_id: u32,
    /// The head's and tail's length and SHA-256.
    pub head_fp: super::halves::Fingerprint,
    pub tail_fp: super::halves::Fingerprint,
    pub p1: Box<[u8]>,
    pub p2: Box<[u8]>,
    /// Resends so far; grows by compare-and-swap up to the cap, so racing
    /// workers never exceed it.
    pub resends: std::sync::atomic::AtomicU8,
}

impl Reply {
    pub const MAX_RESENDS: u8 = 12;

    /// Takes one resend from the budget; false once it is spent.
    pub fn take_resend(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.resends
            .try_update(Relaxed, Relaxed, |n| {
                (n < Self::MAX_RESENDS).then_some(n + 1)
            })
            .is_ok()
    }
}

/// Per-peer state shared across successive sessions (rekeys and re-handshakes).
#[derive(Clone)]
pub struct PeerShared {
    ctl: Arc<Mutex<HostCtl>>,
    relay_state: Arc<RelayState>,
    pub(crate) timers: Arc<PeerTimers>,
    pub(crate) path: Arc<SharedPath>,
    traffic: Arc<Traffic>,
    rekey_gate: Arc<RekeyGate>,
}

impl PeerShared {
    pub(crate) fn new(now: Instant, epoch: u64) -> PeerShared {
        PeerShared {
            ctl: Arc::new(Mutex::new(HostCtl {
                up_since: None,
                relay_control: None,
                replies: None,
                book: None,
                verify: None,
            })),
            relay_state: Arc::new(RelayState::default()),
            timers: Arc::new(PeerTimers::new(now, epoch)),
            path: Arc::new(SharedPath::new(now)),
            traffic: Arc::default(),
            rekey_gate: Arc::new(RekeyGate::new(now)),
        }
    }
}

/// Per-peer rate limit on data-path rekey requests (shared across sessions so
/// a freshly installed unsendable session cannot trigger a rekey storm).
#[derive(Debug)]
pub(crate) struct RekeyGate {
    base: Instant,
    /// Earliest timestamp (ns since `base`) when the next rekey request is allowed.
    next: AtomicU64,
}

impl RekeyGate {
    fn new(base: Instant) -> RekeyGate {
        RekeyGate {
            base,
            next: AtomicU64::new(0),
        }
    }
}

pub struct SessionInit {
    pub vpn_addrs: Vec<IpAddr>,
    pub local_index: u32,
    pub remote_index: u32,
    pub cs: ConnectionState,
    pub remotes: Arc<RemoteList>,
    pub reply: Option<Reply>,
    /// Enables time-based rekey and expiry (`false` in unit tests).
    pub expires: bool,
    pub peer: Arc<PeerEntry>,
    /// Direct source address of the handshake (`None` if relayed).
    pub remote: Option<SocketAddr>,
    /// Peer candidates from the handshake (empty below `Direct` isolation).
    pub cands: Candidates,
    pub roles: (RolePreference, RolePreference),
    pub level: crate::config::Level,
    /// Sink epoch at handshake completion (flow is already open at this epoch).
    pub epoch: u64,
    pub now: Instant,
}

/// First outbound packet counter sent after each dead-peer timer arming
/// ([`PeerTimers::armed_at`]), packed as `armed << MARK_BITS | mark` to avoid
/// torn reads:
/// - `armed` (high 40 bits): exact arming stamp in ms (up to
///   [`TxMark::ARMED_MAX`], ~34.8 yr); larger stamps are ignored so the tag
///   never wraps.
/// - `mark` (low 24 bits): counter mod 2^24, matching [`crate::wire::acks`].
///
/// Ownership / Lipton contract: lock-free across data-path workers. `record`
/// commits via a single CAS (the only non-mover) that only advances `armed`,
/// so stale workers cannot regress the tag or overwrite a newer mark, and each
/// tag is written at most once. `acked` is a single `Relaxed` load; `Relaxed`
/// suffices because no other state is published through this word.
struct TxMark(AtomicU64);

impl TxMark {
    const MARK_BITS: u32 = 8 * crate::wire::ACK_LEN as u32;
    const MARK_MASK: u64 = crate::wire::ACK_MASK as u64;
    const ARMED_MAX: u64 = u64::MAX >> Self::MARK_BITS;

    fn new() -> TxMark {
        TxMark(AtomicU64::new(0))
    }

    #[inline]
    fn record(&self, armed: u64, counter: u64) {
        if armed > Self::ARMED_MAX {
            return;
        }
        let next = armed << Self::MARK_BITS | counter & Self::MARK_MASK;
        let mut cur = self.0.load(Ordering::Relaxed);
        while cur >> Self::MARK_BITS < armed {
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(now) => cur = now,
            }
        }
    }

    #[inline]
    fn acked(&self, armed: u64, ack: u32) -> bool {
        let cur = self.0.load(Ordering::Relaxed);
        cur >> Self::MARK_BITS == armed && crate::wire::acks(ack, cur & Self::MARK_MASK)
    }
}

/// Active tunnel session. Hot fields use atomics or `ArcSwap`; remaining fields
/// are immutable or behind a cold mutex.
pub struct Session {
    /// Peer VPN addresses, primary first.
    pub vpn_addrs: Vec<IpAddr>,
    pub peer: Weak<PeerEntry>,
    pub local_index: u32,
    pub remote_index: u32,
    pub cs: ConnectionState,
    /// Last authenticated RX timestamp in `PeerTimers` clock units (data path only).
    rx_at: AtomicU64,
    /// One past the highest roaming packet counter received on this session
    /// (path probes/replies do not advance it). Echoed in outbound `ack`.
    roam_ctr: AtomicU64,
    /// Counter of the first outbound packet after `armed_at` (see [`Session::tx_mark`]).
    tx_mark: TxMark,
    pub remotes: Arc<RemoteList>,
    pub reply: Option<Reply>,
    /// Direct address the handshake arrived on (`None` if relayed).
    pub from: Option<SocketAddr>,
    pub cands: Candidates,
    pub roles: (RolePreference, RolePreference),
    pub level: crate::config::Level,
    /// Monotonic local creation sequence number.
    pub seq: u64,
    pub created: Instant,
    rekey_at: Option<Instant>,
    rx_rekey_at: Option<Instant>,
    reject_at: Option<Instant>,
    rekey_gate: Arc<RekeyGate>,
    rx_seen: AtomicBool,
    /// The book advert ([`super::sync::Advert`]) this session last sent,
    /// packed into one word as `generation << 2 | sends`: its generation
    /// and how many packets carrying it went out (`1..=`
    /// [`super::sync::ADVERT_SENDS`]; the full count also once the peer
    /// advertised digests matching ours). Updated only by CAS to a larger
    /// word, so a stale sender never regresses it and concurrent senders
    /// never send an older advert as new.
    book_adv: AtomicU64,
    ctl: Arc<Mutex<HostCtl>>,
    pub relay_state: Arc<RelayState>,
    pub relay: RelayCounters,
    pub timers: Arc<PeerTimers>,
    pub path: Arc<SharedPath>,
    pub traffic: Arc<Traffic>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("vpn_addrs", &self.vpn_addrs)
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .field("remote", &self.remote())
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn new(init: SessionInit) -> Session {
        let now = init.now;
        let shared = init.peer.with(|st| match &st.shared {
            Some(s) => s.clone(),
            None => {
                let s = PeerShared::new(now, init.epoch);
                st.shared = Some(s.clone());
                s
            }
        });
        let PeerShared {
            ctl,
            relay_state,
            timers,
            path,
            traffic,
            rekey_gate,
        } = shared;
        let initiator = init.cs.initiator;
        let at = |d: Duration| now.checked_add(d);
        let (rekey_at, rx_rekey_at, reject_at) = match (init.expires, initiator) {
            (false, _) => (None, None, None),
            (true, true) => (
                at(super::conn_state::jittered_rekey_after()),
                at(super::conn_state::RX_REKEY_AFTER_TIME),
                at(super::conn_state::REJECT_AFTER_TIME),
            ),
            (true, false) => (None, None, at(super::conn_state::REJECT_AFTER_TIME)),
        };
        Session {
            vpn_addrs: init.vpn_addrs,
            peer: Arc::downgrade(&init.peer),
            local_index: init.local_index,
            remote_index: init.remote_index,
            cs: init.cs,
            rx_at: AtomicU64::new(0),
            roam_ctr: AtomicU64::new(0),
            tx_mark: TxMark::new(),
            remotes: init.remotes,
            reply: init.reply,
            from: init.remote,
            cands: init.cands,
            roles: init.roles,
            level: init.level,
            seq: SEQ.fetch_add(1, Ordering::Relaxed),
            created: now,
            rekey_at,
            rx_rekey_at,
            reject_at,
            rekey_gate,
            rx_seen: AtomicBool::new(false),
            book_adv: AtomicU64::new(super::sync::ADVERT_SENDS),
            ctl,
            relay_state,
            relay: RelayCounters::new(now),
            timers,
            path,
            traffic,
        }
    }

    pub(crate) fn with_path<R>(&self, f: impl FnOnce(&PeerPath) -> R) -> Option<R> {
        self.peer.upgrade()?.with_path(f)
    }

    #[inline]
    pub fn expired(&self, now: Instant) -> bool {
        self.reject_at.is_some_and(|t| now >= t)
    }

    pub fn reject_at(&self) -> Option<Instant> {
        self.reject_at
    }

    #[inline]
    pub fn rekey_due(&self, now: Instant) -> bool {
        self.rekey_at.is_some_and(|t| now >= t)
    }

    #[inline]
    pub fn rx_rekey_due(&self, now: Instant) -> bool {
        self.rx_rekey_at.is_some_and(|t| now >= t)
    }

    /// Rate-limits rekey requests across all sessions of this peer to at most
    /// one per `gap`.
    pub(crate) fn take_rekey_try(&self, now: Instant, gap: Duration) -> bool {
        let g = &self.rekey_gate;
        let at = now.saturating_duration_since(g.base).as_nanos() as u64;
        let next = g.next.load(Ordering::Relaxed);
        if at < next {
            return false;
        }
        g.next
            .compare_exchange(
                next,
                at + gap.as_nanos() as u64,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    #[inline]
    pub fn rx_seen(&self) -> bool {
        self.rx_seen.load(Ordering::Relaxed)
    }

    /// Marks the first authenticated packet received; returns true to exactly one caller.
    pub(crate) fn take_first_rx(&self) -> bool {
        !self.rx_seen.swap(true, Ordering::Relaxed)
    }

    /// Returns true if we may send on this session (we initiated it, or have
    /// received an authenticated packet on it).
    #[inline]
    pub fn usable(&self) -> bool {
        self.cs.initiator || self.rx_seen()
    }

    #[inline]
    pub fn vpn_addr(&self) -> IpAddr {
        self.vpn_addrs[0]
    }

    pub fn peer(&self) -> crate::logging::Peer<'_> {
        crate::logging::Peer {
            name: self.cs.peer_cert.certificate.name(),
            addr: self.vpn_addrs[0],
        }
    }

    /// Records the tunnel-up timestamp if not already set; returns true on first call.
    pub(crate) fn mark_up(&self, now: Instant) -> bool {
        let mut c = self.ctl.lock();
        if c.up_since.is_some() {
            return false;
        }
        c.up_since = Some(now);
        true
    }

    pub(crate) fn up_since(&self) -> Option<Instant> {
        self.ctl.lock().up_since
    }

    /// Control-plane helper returning the current direct remote (`None` when relayed).
    /// Data-path code should read from its loaded [`Snapshot`](super::path::Snapshot).
    pub fn remote(&self) -> Option<SocketAddr> {
        self.path.load().remote()
    }

    pub(crate) fn relay_control_allowed(&self, now: Instant) -> bool {
        let r = RELAY_CONTROL_RATE;
        let mut c = self.ctl.lock();
        c.relay_control
            .get_or_insert_with(|| Bucket::full(r, now))
            .check(now, r)
    }

    /// Whether a passive keepalive on this session should carry advert
    /// `generation`: it was sent fewer than [`super::sync::ADVERT_SENDS`]
    /// times (and the peer has not advertised matching digests since).
    pub(crate) fn advert_due(&self, generation: u64) -> bool {
        let v = self.book_adv.load(Ordering::Relaxed);
        let packed = advert_word(generation, 0);
        v < packed || (v >> 2 == generation && v & 3 < super::sync::ADVERT_SENDS)
    }

    /// Records that a packet carrying advert `generation` went out on this
    /// session (a later generation already sent is kept).
    pub(crate) fn advert_sent(&self, generation: u64) {
        let _ = self
            .book_adv
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                if v >> 2 < generation {
                    Some(advert_word(generation, 1))
                } else if v >> 2 == generation && v & 3 < super::sync::ADVERT_SENDS {
                    Some(v + 1)
                } else {
                    None
                }
            });
    }

    /// The peer advertised digests matching advert `generation`: no
    /// keepalive needs to carry it again.
    pub(crate) fn advert_heard(&self, generation: u64) {
        self.book_adv.fetch_max(
            advert_word(generation, super::sync::ADVERT_SENDS),
            Ordering::Relaxed,
        );
    }

    pub(crate) fn book_allowed(&self, now: Instant) -> bool {
        let r = super::sync::BOOK_RATE;
        let mut c = self.ctl.lock();
        c.book
            .get_or_insert_with(|| Bucket::full(r, now))
            .check(now, r)
    }

    /// Takes `n` tokens of the [`super::sync::VERIFY_RATE`] bucket (all or
    /// none; one for an `n` of zero, so even an empty message costs).
    pub(crate) fn verify_allowed(&self, now: Instant, n: usize) -> bool {
        let r = super::sync::VERIFY_RATE;
        let mut c = self.ctl.lock();
        let b = c.verify.get_or_insert_with(|| Bucket::full(r, now));
        let n = n.max(1) as u64;
        b.refill(now, r);
        if b.credit < n.saturating_mul(crate::ratelimit::TOKEN) {
            return false;
        }
        (0..n).all(|_| b.take())
    }

    pub(crate) fn reply_allowed(&self, now: Instant) -> bool {
        let r = REPLY_RATE;
        let mut c = self.ctl.lock();
        c.replies
            .get_or_insert_with(|| Bucket::full(r, now))
            .check(now, r)
    }

    /// Updates both the session's `rx_at` stamp and the shared peer timers.
    #[inline]
    pub fn on_receive(&self, now: Instant, data: bool, answer: bool) {
        let t = self.timers.stamp(now);
        PeerTimers::stamp_slot(&self.rx_at, t);
        self.timers.stamps.received(t, data, answer);
    }

    /// Atomically advances `roam_ctr` to `counter + 1`; returns true if `counter`
    /// is strictly higher than all prior roaming packets on this session.
    #[inline]
    pub fn roam_newest(&self, counter: u64) -> bool {
        self.roam_ctr.fetch_max(counter + 1, Ordering::Relaxed) <= counter
    }

    /// Non-mutating check corresponding to [`Session::roam_newest`].
    #[inline]
    pub fn roam_newer(&self, counter: u64) -> bool {
        self.roam_ctr.load(Ordering::Relaxed) <= counter
    }

    /// Acknowledgement value written into outbound packet headers.
    #[inline]
    pub fn ack(&self) -> u64 {
        self.roam_ctr.load(Ordering::Relaxed)
    }

    /// Marks `counter` as the first outbound packet for the current dead-peer
    /// timer arming.
    #[inline]
    pub fn tx_mark(&self, counter: u64) {
        self.tx_mark.record(self.timers.armed_at(), counter);
    }

    /// Returns true if wire `ack` covers a packet sent on this session since the
    /// dead-peer timer's latest arming.
    #[inline]
    pub fn acked(&self, ack: u32) -> bool {
        self.tx_mark.acked(self.timers.armed_at(), ack)
    }

    #[cfg(test)]
    pub fn note_rx(&self, now: Instant) {
        PeerTimers::stamp_slot(&self.rx_at, self.timers.stamp(now));
    }

    pub fn last_rx(&self) -> Option<Instant> {
        self.timers.at(Some(self.rx_at.load(Ordering::Relaxed)))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::cert::CachedCertificate;
    use crate::cert::test_helpers::{new_test_ca, new_test_cert};
    use crate::firewall::PeerNetworks;
    use std::sync::OnceLock;

    fn test_cert() -> Arc<crate::cert::Certificate> {
        static CERT: OnceLock<Arc<crate::cert::Certificate>> = OnceLock::new();
        CERT.get_or_init(|| {
            let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
            Arc::new(new_test_cert(&ca, "test", 0, u64::MAX / 2, &[], &[], &[]).cert)
        })
        .clone()
    }

    pub fn session(vpn_addrs: &[IpAddr], local_index: u32) -> Arc<Session> {
        session_with_remote_index(vpn_addrs, local_index, 0)
    }

    pub fn session_with_remote_index(
        vpn_addrs: &[IpAddr],
        local_index: u32,
        remote_index: u32,
    ) -> Arc<Session> {
        let mut init = init(vpn_addrs, local_index);
        init.remote_index = remote_index;
        Arc::new(Session::new(init))
    }

    pub fn init(vpn_addrs: &[IpAddr], local_index: u32) -> SessionInit {
        let remote_index = local_index + 1000;
        let cert = test_cert();
        let cached = Arc::new(CachedCertificate {
            certificate: cert.clone(),
            inverted_groups: Default::default(),
            fingerprint: String::new(),
            signer_fingerprint: String::new(),
        });
        let cs = ConnectionState::with_keys(
            &[1; 32],
            &[2; 32],
            cert,
            cached,
            PeerNetworks::new(&[], &crate::overlay::Overlay::EMPTY, &[], &[]),
            true,
        );
        SessionInit {
            vpn_addrs: vpn_addrs.to_vec(),
            local_index,
            remote_index,
            cs,
            remotes: Arc::new(RemoteList::new(vpn_addrs)),
            reply: None,
            expires: false,
            peer: PeerEntry::new(crate::node::tunnel::Timing::new(Duration::from_secs(1), 10)),
            remote: None,
            cands: Candidates::default(),
            roles: (RolePreference::Either, RolePreference::Either),
            level: crate::config::Level::Direct,
            epoch: 0,
            now: Instant::now(),
        }
    }
}

const _: () = assert!(super::sync::ADVERT_SENDS <= 3);

/// `generation << 2 | sends` ([`Session`]'s `book_adv`); generations stay
/// below `2^62` (one per book publish).
fn advert_word(generation: u64, sends: u64) -> u64 {
    (generation << 2) | (sends & 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_support::session;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn replies_are_rate_limited() {
        let h = session(&[ip("10.0.0.2")], 1);
        let t = crate::time::Instant::now();
        let answered = (0..100).filter(|_| h.reply_allowed(t)).count();
        assert_eq!(answered, REPLY_RATE.burst as usize);
        let later = t + Duration::from_secs(1);
        let answered = (0..100).filter(|_| h.reply_allowed(later)).count();
        assert_eq!(answered, REPLY_RATE.per_sec as usize);
    }

    #[test]
    fn relay_state() {
        let h1 = session(&[ip("0.0.0.1")], 1);
        let (a1, a2, a3) = (ip("10.0.0.1"), ip("10.0.0.2"), ip("10.0.0.3"));
        h1.relay_state.set_advertised(&[a1, a2]);
        h1.relay_state.learn(a3);
        h1.relay_state.learn(a1);
        assert_eq!(h1.relay_state.relay_addrs(), vec![a1, a2, a3]);
        let t = crate::time::Instant::now();
        assert!(h1.relay_state.hold(a2, t));
        assert!(!h1.relay_state.hold(ip("10.9.9.9"), t));
        assert_eq!(h1.relay_state.load().held_until(a2), Some(t));
        h1.relay_state.set_advertised(&[a1]);
        assert_eq!(h1.relay_state.relay_addrs(), vec![a1, a3]);
        assert_eq!(h1.relay_state.load().held_until(a2), None);
        assert!(h1.relay_state.hold(a3, t));
        h1.relay_state.learn(a3);
        assert_eq!(h1.relay_state.load().held_until(a3), None);
    }

    #[test]
    fn relay_budget_and_gates() {
        let t = crate::time::Instant::now();
        let ms = |n: u64| t + Duration::from_millis(n);
        let c = RelayCounters::new(t);
        assert!((0..3).all(|_| c.take(ms(5000), 3)));
        assert!(!c.take(ms(5100), 3));
        assert!(c.take(ms(6000), 3), "a new window");
        let gap = Duration::from_millis(250);
        assert!(c.notice_due(ms(0), gap));
        assert!(!c.notice_due(ms(249), gap));
        assert!(c.notice_due(ms(250), gap));
        c.saw(ms(1), ip("10.0.0.7"));
        c.saw(ms(2), ip("10.0.0.8"));
        assert_eq!(c.seen(ms(2)), vec![ip("10.0.0.7")], "at most once a second");
    }

    #[test]
    fn session_rx_stamp() {
        let h = session(&[ip("0.0.0.1")], 1);
        assert!(h.last_rx().is_none());
        let t = Instant::now() + Duration::from_secs(3);
        h.note_rx(t);
        let at = h.last_rx().unwrap();
        assert!(at <= t && t - at < Duration::from_millis(1));
    }

    #[test]
    fn idle_resume_once_per_idle_period() {
        let t0 = Instant::now();
        let t = PeerTimers::new(t0, 0);
        let idle = Duration::from_secs(25);
        assert!(
            !t.take_idle_resume(t0 + idle * 2, idle),
            "nothing received yet"
        );
        t.on_receive(t0, true, true);
        assert!(!t.take_idle_resume(t0 + Duration::from_secs(24), idle));
        assert!(t.take_idle_resume(t0 + idle, idle));
        assert!(
            !t.take_idle_resume(t0 + idle * 2, idle),
            "once per idle period"
        );
        t.on_receive(t0 + idle * 2, true, true);
        assert!(!t.take_idle_resume(t0 + idle * 2, idle));
        assert!(t.take_idle_resume(t0 + idle * 3, idle), "a new idle period");
    }

    #[test]
    fn fresh_flow_after_silence_or_on_new_sockets() {
        let t0 = Instant::now();
        let t = PeerTimers::new(t0, 1);
        let s = Duration::from_secs(25);
        let at = |n: u64| t0 + Duration::from_secs(n);
        assert!(
            !t.on_send_flow(at(1), true, s, 1),
            "the tunnel just came up"
        );
        assert!(!t.on_send_flow(at(20), true, s, 1));
        t.on_receive(at(40), true, true);
        assert!(!t.on_send_flow(at(60), true, s, 1));
        assert!(
            t.on_send_flow(at(85), true, s, 1),
            "silent both ways for 25 s"
        );
        assert!(!t.on_send_flow(at(85), true, s, 1), "once");
        assert!(t.on_send_flow(at(86), false, s, 2));
        assert!(t.on_send_flow(at(86), false, s, 2), "no junk yet");
        t.opened(2);
        assert!(!t.on_send_flow(at(86), false, s, 2));
        assert!(!t.on_send_flow(at(86), false, s, 1));
        t.opened(1);
        assert!(t.on_send_flow(at(86), false, s, 3));
        let t = PeerTimers::new(t0, 0);
        assert!(t.on_send_flow(at(30), true, s, 0));
    }

    #[test]
    fn dead_until_something_arrives() {
        use crate::node::tunnel::DEAD_PEER_TIMEOUT;
        let t0 = Instant::now();
        let t = PeerTimers::new(t0, 0);
        let s = Duration::from_secs(1);
        t.on_receive(t0, true, true);
        assert!(!t.is_dead(t0 + s));
        t.on_send(t0 + s, true);
        assert!(!t.is_dead(t0 + s + DEAD_PEER_TIMEOUT - s));
        assert!(t.is_dead(t0 + s + DEAD_PEER_TIMEOUT));
        let fired = t0 + s + DEAD_PEER_TIMEOUT;
        t.reset_dead();
        t.mark_dead(fired);
        assert!(t.dead_since().is_none());
        assert!(t.is_dead(fired + s));
        t.on_receive(fired + s, true, true);
        assert!(!t.is_dead(fired + s * 2));
    }

    #[test]
    fn first_remote_is_the_machines() {
        let h = session(&[ip("10.0.0.2")], 1);
        let a: SocketAddr = "1.2.3.4:4242".parse().unwrap();
        let mut init = test_support::init(&[ip("10.0.0.2")], 2);
        init.remote = Some(a);
        init.remotes = h.remotes.clone();
        let peer = init.peer.clone();
        let h = Arc::new(Session::new(init));
        assert_eq!(h.from, Some(a));
        peer.with(|st| {
            // Answering the session's handshake starts the path on its source.
            use crate::node::tunnel;
            use clawbula_machines::peer::{Action, Event, Snapshot};
            let v = Snapshot {
                tunnel: tunnel::Snapshot {
                    sessions: vec![tunnel::Facts {
                        id: h.local_index,
                        initiator: false,
                        created: h.created,
                        from: h.from,
                        cands: Candidates::default(),
                        last_rx: None,
                        expires: None,
                        spent: false,
                        invalid: None,
                        counter_rekey: false,
                    }],
                    dead_since: None,
                    keepalive_since: None,
                    last_tx: None,
                    last_peer_rx: None,
                },
                path: Some(clawbula_machines::path::Snapshot {
                    allow: clawbula_machines::path::Allow::Any,
                    ..clawbula_machines::path::Snapshot::blank()
                }),
                declared_dead: false,
            };
            let ev = Event::Tunnel(tunnel::Event::Answered(h.local_index));
            let mut out = Vec::new();
            let rng = &mut crate::node::path_io::NodeRandom;
            st.peer.handle(h.created, ev, &v, rng, &mut out);
            for a in &out {
                if let Action::Tunnel(a) = a {
                    st.track(a, Some(&h));
                }
            }
        });
        assert_eq!(h.remote(), Some(a));
        assert_eq!(h.with_path(|m| m.remembered()), Some([Some(a), None]));
        assert!(!h.remotes.copy_addrs().contains(&a));
    }

    fn ack(newest: u64) -> u32 {
        (newest + 1) as u32 & crate::wire::ACK_MASK
    }

    #[test]
    fn tx_mark_monotonic_and_non_regressing() {
        let m = TxMark::new();
        // Before any arming (`armed == 0`), mark 0 accepts ack >= 1.
        assert!(m.acked(0, 1));
        assert!(!m.acked(0, 0));
        m.record(0, 7);
        assert!(m.acked(0, 1), "arming 0 is already marked");

        // First packet after arming 10 marks counter 100.
        m.record(10, 100);
        assert!(!m.acked(10, ack(99)));
        assert!(m.acked(10, ack(100)));
        assert!(!m.acked(0, ack(100)), "arming 0 is no longer matched");

        // Duplicate record for the same arming keeps the first counter.
        m.record(10, 105);
        assert!(m.acked(10, ack(100)));

        // Newer arming advances the tag and the mark.
        m.record(20, 200);
        assert!(!m.acked(10, ack(200)), "old arming is no longer matched");
        assert!(!m.acked(20, ack(199)));
        assert!(m.acked(20, ack(200)));

        // Stale worker from an older arming cannot regress the tag or clobber the mark.
        m.record(10, 50);
        assert!(!m.acked(10, ack(50)));
        assert!(!m.acked(20, ack(50)));
        assert!(m.acked(20, ack(200)));
    }

    #[test]
    fn tx_mark_keeps_the_wire_ack_bits() {
        let m = TxMark::new();
        for (armed, c) in [
            (1, (1 << 24) - 1),
            (2, 1 << 24),
            (3, (1 << 32) - 1),
            (4, (5 << 32) + 12_345),
            (5, crate::node::conn_state::REJECT_AFTER - 1),
        ] {
            m.record(armed, c);
            assert!(m.acked(armed, ack(c)), "{c:#x}");
            assert!(m.acked(armed, ack(c + (1 << 22))), "{c:#x}");
            assert!(!m.acked(armed, ack(c - 1)), "{c:#x}");
            assert!(!m.acked(armed, ack(c - (1 << 22))), "{c:#x}");
            assert_eq!(m.acked(armed, ack(c)), crate::wire::acks(ack(c), c));
        }
    }

    #[test]
    fn tx_mark_armed_range_does_not_wrap() {
        let max = TxMark::ARMED_MAX;
        assert_eq!(max, (1 << 40) - 1);
        let m = TxMark::new();
        assert!(!m.acked(max + 1, ack(0)));
        m.record(max + 1, 9);
        assert!(
            m.acked(0, ack(0)),
            "an unrepresentable arming stores nothing"
        );

        m.record(max, 3);
        assert!(m.acked(max, ack(3)));
        m.record(max + 1, 9);
        m.record(u64::MAX, 9);
        assert!(m.acked(max, ack(3)), "and never overwrites the last one");
        assert!(!m.acked(max + 1, ack(9)));
        assert!(!m.acked(u64::MAX, ack(9)));
    }

    #[test]
    fn tx_mark_racing_recorders_keep_one_newest_mark() {
        const THREADS: u64 = 4;
        const ARMINGS: u64 = 2_000;
        let m = TxMark::new();
        std::thread::scope(|s| {
            for t in 0..THREADS {
                let m = &m;
                s.spawn(move || {
                    for i in 1..=ARMINGS {
                        let armed = if t % 2 == 0 { i } else { ARMINGS + 1 - i };
                        m.record(armed, armed * THREADS + t);
                    }
                });
            }
        });
        let w = m.0.load(Ordering::Relaxed);
        assert_eq!(w >> TxMark::MARK_BITS, ARMINGS, "the newest arming wins");
        let c = w & TxMark::MARK_MASK;
        assert!(
            (ARMINGS * THREADS..(ARMINGS + 1) * THREADS).contains(&c),
            "{c}"
        );
        assert!(m.acked(ARMINGS, ack(c)) && !m.acked(ARMINGS, ack(c - 1)));
    }

    #[test]
    fn session_acks_follow_the_latest_arming() {
        let h = session(&[ip("10.0.0.2")], 1);
        let t0 = h.created;
        let ms = |n| t0 + Duration::from_millis(n);
        assert!(h.acked(ack(0)), "never armed: any ack of the first packet");

        h.timers.on_send(ms(10), true);
        h.tx_mark(5);
        h.tx_mark(6);
        assert!(!h.acked(ack(4)), "acks only predate the arming");
        assert!(h.acked(ack(5)));

        h.timers.on_receive(ms(11), false, true);
        h.timers.disarm(ms(10));
        assert!(h.timers.dead_since().is_none());
        h.timers.on_send(ms(20), true);
        assert!(h.timers.dead_since().is_some());
        assert!(!h.acked(ack(6)), "not marked for the new arming yet");
        h.tx_mark(7);
        assert!(!h.acked(ack(6)));
        assert!(h.acked(ack(7)));

        // Disarming keeps `armed_at`, so the mark stays valid.
        h.timers.disarm(ms(20));
        assert!(h.acked(ack(7)));
    }
}
