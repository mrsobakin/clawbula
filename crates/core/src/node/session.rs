//! Per-session state ([`Session`]), per-peer state shared across rekeys
//! ([`PeerShared`]), and a relay's per-sender counters ([`RelayCounters`]).

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use parking_lot::Mutex;

use super::conn_state::{Alloc, ConnectionState};
use super::path::{Candidates, PeerPath, Remote, SharedPath};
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
    /// Stamp (ms since `base`, plus one) of our last answer to a `P` bit;
    /// raised by compare-and-swap only, so racing workers answer at most
    /// once per [`POLL_GAP`].
    polled: AtomicU64,
    /// The largest packet sent recently ([`TxSize`]).
    sizes: TxSize,
}

/// The gap between answers to the peer's `P` bit (the receiver's rate limit).
pub const POLL_GAP: Duration = Duration::from_millis(150);

impl PeerTimers {
    pub fn new(base: Instant, epoch: u64) -> PeerTimers {
        PeerTimers {
            base,
            stamps: Stamps::default(),
            idle_punch: AtomicU64::new(0),
            flows: AtomicU64::new(epoch),
            armed: AtomicBool::new(false),
            polled: AtomicU64::new(0),
            sizes: TxSize::default(),
        }
    }

    /// Returns true if a `P` bit received at `now` is to be answered: at most
    /// once per [`POLL_GAP`] across all sessions and workers.
    #[inline]
    pub fn take_poll(&self, now: Instant) -> bool {
        let t = self.stamp(now) + 1;
        let last = self.polled.load(Ordering::Relaxed);
        (last == 0 || t >= last + POLL_GAP.as_millis() as u64)
            && self
                .polled
                .compare_exchange(last, t, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    /// Records a session packet of `len` bytes sent at `now` ([`TxSize`]).
    #[inline]
    pub fn on_tx_size(&self, now: Instant, len: usize) {
        self.sizes.sent(self.stamp(now), len);
    }

    /// The largest session packet sent in the last 15 to 30 s (0: none), the
    /// size a path must carry (`path::Snapshot::big`).
    pub fn big(&self, now: Instant) -> u16 {
        self.sizes.big(self.stamp(now))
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

/// The largest session packet a peer was sent recently, in 15 s windows:
/// one word packs the window number (high 32 bits), the previous window's
/// largest size (bits 16..32) and the current window's (low 16 bits).
///
/// Ownership: written lock-free by every data-path worker. Updates are
/// compare-and-swap only and monotonic (the window never moves back, and a
/// window's size only grows), so a stale worker can neither regress the
/// window nor lower a size; [`TxSize::big`] reads one word, never a torn pair.
#[derive(Debug, Default)]
struct TxSize(AtomicU64);

impl TxSize {
    const WINDOW_MS: u64 = 15_000;

    #[inline]
    fn sent(&self, stamp: u64, len: usize) {
        let w = stamp / Self::WINDOW_MS;
        let len = u64::try_from(len)
            .unwrap_or(u64::MAX)
            .min(u64::from(u16::MAX));
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let (cw, prev, last) = (cur >> 32, cur >> 16 & 0xffff, cur & 0xffff);
            let next = match w.cmp(&cw) {
                std::cmp::Ordering::Less => return,
                std::cmp::Ordering::Equal if len <= last => return,
                std::cmp::Ordering::Equal => cw << 32 | prev << 16 | len,
                std::cmp::Ordering::Greater if w == cw + 1 => w << 32 | last << 16 | len,
                std::cmp::Ordering::Greater => w << 32 | len,
            };
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(now) => cur = now,
            }
        }
    }

    fn big(&self, stamp: u64) -> u16 {
        let w = stamp / Self::WINDOW_MS;
        let cur = self.0.load(Ordering::Relaxed);
        let (cw, prev, last) = (
            cur >> 32,
            (cur >> 16 & 0xffff) as u16,
            (cur & 0xffff) as u16,
        );
        if w == cw {
            prev.max(last)
        } else if w == cw + 1 {
            last
        } else {
            0
        }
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
    replies: Option<Bucket>,
    /// `BookList` and `BookGet` requests answered ([`super::sync::BOOK_RATE`]).
    book: Option<Bucket>,
}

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
                replies: None,
                book: None,
            })),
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
    /// The path the handshake arrived on (a relay's, if relayed).
    pub remote: Remote,
    /// Peer candidates from the handshake (empty below `Direct` isolation).
    pub cands: Candidates,
    /// The peer's path decision epoch from its handshake payload, so a new
    /// session starts from the peer's latest decision.
    pub peer_epoch: u16,
    pub roles: (RolePreference, RolePreference),
    pub level: crate::config::Level,
    /// Sink epoch at handshake completion (flow is already open at this epoch).
    pub epoch: u64,
    pub now: Instant,
}

/// First outbound packet counter sent after each dead-peer timer arming
/// ([`PeerTimers::armed_at`]), packed into one word to avoid torn reads:
/// bit 63 set once a counter is recorded (clear: unset), bits 40..63 the
/// arming relative to the session ([`TxMark::rel`]), bits 0..40 the counter
/// (exact: an ack covers it iff `ack > counter`).
///
/// Relative armings are exact and ordered as the raw stamps are: every
/// arming before the session's creation (`armed_at` is per peer, so it may
/// predate the session by hours) shares one value, later ones count
/// milliseconds since creation, saturating only after about 2.3 h, far past
/// a session's [`REJECT_AFTER_TIME`](super::conn_state::REJECT_AFTER_TIME)
/// life. So they compare as plain integers, with no aliasing.
///
/// Ownership / Lipton contract: lock-free across data-path workers. `base`
/// is immutable. `record` commits via a single CAS (the only non-mover) that
/// only advances the relative arming (any arming while unset), so stale
/// workers cannot regress the tag or overwrite a newer mark, and each tag is
/// written at most once. `acked` is a single `Relaxed` load of the word and
/// of `armed_at` (both monotonic, so a stale pair only misses an ack a later
/// call sees); `Relaxed` suffices because no other state is published
/// through this word.
struct TxMark {
    word: AtomicU64,
    /// The session's creation stamp ([`timers::stamp`], at least 1).
    base: u64,
}

impl TxMark {
    const SET: u64 = 1 << 63;
    const ARMED_BITS: u32 = 23;
    const ARMED_MASK: u64 = (1 << Self::ARMED_BITS) - 1;
    const COUNTER_BITS: u32 = 40;
    const COUNTER_MASK: u64 = (1 << Self::COUNTER_BITS) - 1;

    /// Unset, for a session created at stamp `base`: before any arming, an
    /// ack of the first packet counts.
    fn new(base: u64) -> TxMark {
        TxMark {
            word: AtomicU64::new(0),
            base: base.max(1),
        }
    }

    #[inline]
    fn armed_of(w: u64) -> u64 {
        w >> Self::COUNTER_BITS & Self::ARMED_MASK
    }

    /// Arming stamp `armed` (0: never armed) relative to the session: 0
    /// stays 0, an arming before the session's creation is 1, a later one
    /// 2 plus its milliseconds since creation (saturating at `ARMED_MASK`).
    #[inline]
    fn rel(&self, armed: u64) -> u64 {
        match armed {
            0 => 0,
            a if a < self.base => 1,
            a => (a - self.base + 2).min(Self::ARMED_MASK),
        }
    }

    /// Marks `counter` as the first packet sent under arming `armed`. Never
    /// armed (`armed == 0`) is never recorded: an unset mark already
    /// accepts any ack of the first packet.
    #[inline]
    fn record(&self, armed: u64, counter: u64) {
        let armed = self.rel(armed);
        if armed == 0 {
            return;
        }
        let next = Self::SET | armed << Self::COUNTER_BITS | counter & Self::COUNTER_MASK;
        let mut cur = self.word.load(Ordering::Relaxed);
        while cur & Self::SET == 0 || armed > Self::armed_of(cur) {
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(now) => cur = now,
            }
        }
    }

    #[inline]
    fn acked(&self, armed: u64, ack: u64) -> bool {
        let armed = self.rel(armed);
        let cur = self.word.load(Ordering::Relaxed);
        if cur & Self::SET == 0 {
            return armed == 0 && ack > 0;
        }
        Self::armed_of(cur) == armed && ack > cur & Self::COUNTER_MASK
    }
}

/// The session's move mark (`first_ack`): the first counter allocated under
/// the path's current retarget generation (`Gates::moves`), raised past
/// every counter a worker allocated under that generation while routing by
/// an older snapshot. Packed into one word: the generation (20 bits, see
/// [`ConnectionState::next_counter`]) above the counter (44 bits;
/// [`MoveMark::NONE`] until a counter is recorded).
///
/// Invariant (with [`ConnectionState::next_counter`], the commit point): at
/// any moment every packet of this session already sent by a snapshot older
/// than the mark's generation has a counter below the mark. So an ack past
/// the mark (`ack > mark`) proves the peer received a packet routed by the
/// current generation's snapshot.
///
/// Ownership / Lipton contract: lock-free across data-path workers. Every
/// update is a compare-and-swap raising the (generation, counter) pair
/// lexicographically (generations by serial arithmetic), so the result is
/// the maximum of all contributions in any order and no stale worker
/// regresses it; readers make one `Relaxed` load. A raise always precedes
/// the send of the packet it covers.
struct MoveMark(AtomicU64);

impl MoveMark {
    const NONE: u64 = super::conn_state::COUNTER_MASK;

    fn new(generation: u32) -> MoveMark {
        MoveMark(AtomicU64::new(super::conn_state::pack(
            generation,
            Self::NONE,
        )))
    }

    /// Raises the mark of generation `generation` to at least `counter`.
    #[inline]
    fn raise(&self, generation: u32, counter: u64) {
        use super::conn_state::{GEN_MASK, gen_after, gen_of, pack};
        let generation = generation & GEN_MASK;
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let (g, c) = (gen_of(cur), cur & super::conn_state::COUNTER_MASK);
            let next = if gen_after(generation, g)
                || (g == generation && (c == Self::NONE || counter > c))
            {
                pack(generation, counter)
            } else {
                return;
            };
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(now) => cur = now,
            }
        }
    }

    /// Whether `ack` is past the mark of generation `generation`.
    #[inline]
    fn acked(&self, generation: u32, ack: u64) -> bool {
        use super::conn_state::{GEN_MASK, gen_of};
        let cur = self.0.load(Ordering::Relaxed);
        let c = cur & super::conn_state::COUNTER_MASK;
        gen_of(cur) == generation & GEN_MASK && c != Self::NONE && ack > c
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
    /// The move mark ([`MoveMark`], see [`Session::next_counter`]).
    move_mark: MoveMark,
    pub remotes: Arc<RemoteList>,
    pub reply: Option<Reply>,
    /// The path the handshake arrived on (a relay's, if relayed).
    pub from: Remote,
    pub cands: Candidates,
    /// The peer's path decision epoch from its handshake payload.
    pub peer_epoch: u16,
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
    ctl: Arc<Mutex<HostCtl>>,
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
            timers,
            path,
            traffic,
            rekey_gate,
        } = shared;
        // One generation behind the path's: the first send on this session
        // under the current generation lifts its counter word and arms the
        // move mark, so a move still awaiting its first acknowledgement can
        // be confirmed through a session created since (a rekey mid-move).
        let generation = path.load().generation().wrapping_sub(1);
        init.cs.start_generation(generation);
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
            tx_mark: TxMark::new(timers.stamp(now)),
            move_mark: MoveMark::new(generation),
            remotes: init.remotes,
            reply: init.reply,
            from: init.remote,
            cands: init.cands,
            peer_epoch: init.peer_epoch,
            roles: init.roles,
            level: init.level,
            seq: SEQ.fetch_add(1, Ordering::Relaxed),
            created: now,
            rekey_at,
            rx_rekey_at,
            reject_at,
            rekey_gate,
            rx_seen: AtomicBool::new(false),
            ctl,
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

    /// Control-plane helper returning the current remote. Data-path code
    /// should read from its loaded [`Snapshot`](super::path::Snapshot).
    pub fn remote(&self) -> Remote {
        self.path.load().remote()
    }

    pub(crate) fn book_allowed(&self, now: Instant) -> bool {
        let r = super::sync::BOOK_RATE;
        let mut c = self.ctl.lock();
        c.book
            .get_or_insert_with(|| Bucket::full(r, now))
            .check(now, r)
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
    pub fn acked(&self, ack: u64) -> bool {
        self.tx_mark.acked(self.timers.armed_at(), ack)
    }

    /// Reserves the next send counter for a packet routed by a snapshot of
    /// retarget generation `generation` ([`ConnectionState::next_counter`]), keeping
    /// the move mark's invariant ([`MoveMark`]) before the packet can leave:
    /// the first counter under a newer generation arms the mark, and a
    /// counter allocated under a newer generation than `generation` (a stale
    /// snapshot) raises it past itself.
    #[inline]
    pub fn next_counter(&self, generation: u32) -> Result<u64, u64> {
        let a: Alloc = self.cs.next_counter(generation)?;
        if let Some((g, mark)) = a.lifted {
            self.move_mark.raise(g, mark);
        }
        if let Some(g) = a.stale {
            self.move_mark.raise(g, a.counter + 1);
        }
        Ok(a.counter)
    }

    /// Returns true if wire `ack` is past the move mark of generation `generation`:
    /// the peer received a packet of this session routed by that
    /// generation's snapshot.
    #[inline]
    pub fn first_ack(&self, generation: u32, ack: u64) -> bool {
        self.move_mark.acked(generation, ack)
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
            remote: Remote::None,
            cands: Candidates::default(),
            peer_epoch: 0,
            roles: (RolePreference::Either, RolePreference::Either),
            level: crate::config::Level::Direct,
            epoch: 0,
            now: Instant::now(),
        }
    }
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
    fn relay_budget_and_gates() {
        let t = crate::time::Instant::now();
        let ms = |n: u64| t + Duration::from_millis(n);
        let c = RelayCounters::new(t);
        assert!((0..3).all(|_| c.take(ms(5000), 3)));
        assert!(!c.take(ms(5100), 3));
        assert!(c.take(ms(6000), 3), "a new window");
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
        let a: std::net::SocketAddr = "1.2.3.4:4242".parse().unwrap();
        let mut init = test_support::init(&[ip("10.0.0.2")], 2);
        init.remote = Remote::Direct(a);
        init.remotes = h.remotes.clone();
        let peer = init.peer.clone();
        let h = Arc::new(Session::new(init));
        assert_eq!(h.from, Remote::Direct(a));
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
                        epoch: 0,
                        last_rx: None,
                        expires: None,
                        spent: false,
                        invalid: None,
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
        assert_eq!(h.remote(), Remote::Direct(a));
        assert_eq!(h.with_path(|m| m.remembered()), Some([Some(a), None]));
        assert!(!h.remotes.copy_addrs().contains(&a));
    }

    fn ack(newest: u64) -> u64 {
        newest + 1
    }

    #[test]
    fn tx_mark_monotonic_and_non_regressing() {
        let m = TxMark::new(1);
        // Before any arming (`armed == 0`), an unset mark accepts ack >= 1.
        assert!(m.acked(0, 1));
        assert!(!m.acked(0, 0));
        m.record(0, 7);
        assert!(m.acked(0, 1), "never armed is never recorded");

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

    /// An unset mark records any first arming, even one past half the
    /// stamp field's range (which a serial compare against arming 0 would
    /// refuse, leaving the session's acks unmatched).
    #[test]
    fn tx_mark_records_any_first_arming() {
        let m = TxMark::new(1);
        assert!(!m.acked(1 << 22, ack(3)), "unset: nothing armed is acked");
        m.record(1 << 22, 3);
        assert!(m.acked(1 << 22, ack(3)));
        assert!(!m.acked(1 << 22, ack(2)));
        assert!(!m.acked(0, ack(3)), "never armed no longer matches");
    }

    /// Acks compare exactly across the whole 40-bit counter range.
    #[test]
    fn tx_mark_compares_exactly() {
        let m = TxMark::new(1);
        for (armed, c) in [
            (1, (1 << 24) - 1),
            (2, 1 << 24),
            (3, (1 << 32) - 1),
            (4, (5 << 32) + 12_345),
            (5, crate::node::conn_state::REJECT_AFTER - 1),
        ] {
            m.record(armed, c);
            assert!(m.acked(armed, ack(c)), "{c:#x}");
            assert!(m.acked(armed, ack(c) + (1 << 30)), "{c:#x}");
            assert!(!m.acked(armed, ack(c - 1)), "{c:#x}");
            assert!(!m.acked(armed, 0), "{c:#x}");
        }
    }

    /// Armings are relative to the session: one before its creation (hours
    /// back, past the field's range) is older than every later one, and
    /// raw stamps beyond the field's range never alias.
    #[test]
    fn tx_mark_armings_are_relative_to_the_session() {
        let base = 10 * TxMark::ARMED_MASK;
        let m = TxMark::new(base);
        let hours_ago = base - 3 * 3_600_000;
        m.record(hours_ago, 1);
        assert!(m.acked(hours_ago, ack(1)));
        assert!(
            m.acked(base - 1, ack(1)),
            "every arming before creation is one"
        );
        m.record(base, 2);
        assert!(
            m.acked(base, ack(2)),
            "the first arming since creation is newer"
        );
        let half = base + (1 << (TxMark::ARMED_BITS - 1));
        m.record(half, 3);
        assert!(
            m.acked(half, ack(3)),
            "half the field's range later is newer"
        );
        m.record(base + 5, 4);
        assert!(m.acked(half, ack(3)), "an older arming never regresses it");
        assert!(!m.acked(half + TxMark::ARMED_MASK + 1, ack(3)), "no alias");
        let top = base + TxMark::ARMED_MASK;
        m.record(top, 5);
        assert!(m.acked(top, ack(5)));
        assert!(m.acked(top + 1, ack(5)), "saturated past about 2.3 h");
    }

    #[test]
    fn tx_mark_racing_recorders_keep_one_newest_mark() {
        const THREADS: u64 = 4;
        const ARMINGS: u64 = 2_000;
        let m = TxMark::new(1);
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
        let w = m.word.load(Ordering::Relaxed);
        assert_eq!(
            TxMark::armed_of(w),
            m.rel(ARMINGS),
            "the newest arming wins"
        );
        let c = w & TxMark::COUNTER_MASK;
        assert!(
            (ARMINGS * THREADS..(ARMINGS + 1) * THREADS).contains(&c),
            "{c}"
        );
        assert!(m.acked(ARMINGS, ack(c)) && !m.acked(ARMINGS, ack(c - 1)));
    }

    /// The move mark is the lexicographic maximum of its raises, in any
    /// order: a newer generation replaces it, the same one only grows.
    #[test]
    fn move_marks_only_rise() {
        let m = MoveMark::new(7);
        assert!(!m.acked(7, 1 << 40), "none yet");
        m.raise(8, 100);
        assert!(m.acked(8, 101) && !m.acked(8, 100) && !m.acked(7, 101));
        m.raise(8, 90);
        assert!(m.acked(8, 101), "a lower counter keeps the mark");
        m.raise(8, 120);
        assert!(
            !m.acked(8, 101) && m.acked(8, 121),
            "a stale send raises it"
        );
        m.raise(7, 500);
        assert!(m.acked(8, 121), "an older generation changes nothing");
        let top = crate::node::conn_state::GEN_MASK;
        let m = MoveMark::new(top);
        m.raise(top + 1, 5);
        assert!(m.acked(0, 6), "across the generation wrap");
    }

    /// A worker that routes by an older snapshot than its counter's
    /// generation raises the mark past its packet, and the first counter
    /// under a newer generation arms it, whatever the interleaving.
    #[test]
    fn stale_senders_cannot_confirm_a_move() {
        let h = session(&[ip("10.0.0.2")], 1);
        let g = h.path.load().generation();
        let c0 = h.next_counter(g).unwrap();
        assert!(h.first_ack(g, c0 + 1), "the first send lifts and arms");
        let g1 = g.wrapping_add(1);
        let c1 = h.next_counter(g1).unwrap();
        assert!(!h.first_ack(g1, c1), "armed at the lift");
        assert!(h.first_ack(g1, c1 + 1));
        // An old snapshot's worker allocates under the new generation.
        let stale = h.next_counter(g).unwrap();
        assert!(stale > c1);
        assert!(!h.first_ack(g1, stale + 1), "its ack proves nothing");
        let fresh = h.next_counter(g1).unwrap();
        assert!(h.first_ack(g1, fresh + 1));
        // Racing workers on both generations: every stale counter ends below
        // the mark.
        let g2 = g1.wrapping_add(1);
        let stale: Vec<u64> = std::thread::scope(|s| {
            let a = s.spawn(|| {
                (0..500)
                    .map(|_| h.next_counter(g1).unwrap())
                    .collect::<Vec<_>>()
            });
            let b = s.spawn(|| {
                for _ in 0..500 {
                    h.next_counter(g2).unwrap();
                }
            });
            b.join().unwrap();
            a.join().unwrap()
        });
        let top = stale.iter().max().copied().unwrap();
        let w = h.move_mark.0.load(Ordering::Relaxed);
        assert_eq!(
            crate::node::conn_state::gen_of(w),
            g2 & crate::node::conn_state::GEN_MASK
        );
        let mark = w & crate::node::conn_state::COUNTER_MASK;
        let lifted_after = stale.iter().filter(|&&c| c >= mark).count();
        assert_eq!(lifted_after, 0, "mark {mark}, stale up to {top}");
    }

    #[test]
    fn sizes_cover_one_to_two_windows() {
        let s = TxSize::default();
        assert_eq!(s.big(0), 0);
        s.sent(1_000, 1400);
        s.sent(2_000, 600);
        assert_eq!(s.big(14_999), 1400);
        s.sent(15_000, 500);
        assert_eq!(s.big(29_999), 1400, "the previous window too");
        assert_eq!(s.big(30_000), 500);
        assert_eq!(s.big(45_000), 0);
        s.sent(14_000, 9000);
        assert_eq!(s.big(29_999), 1400, "a stale window changes nothing");
    }

    #[test]
    fn polls_are_answered_once_per_gap() {
        let h = session(&[ip("10.0.0.2")], 1);
        let t = h.created;
        assert!(h.timers.take_poll(t));
        assert!(!h.timers.take_poll(t + Duration::from_millis(149)));
        assert!(h.timers.take_poll(t + POLL_GAP));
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
