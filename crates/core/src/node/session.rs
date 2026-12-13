//! Per-session state ([`Session`]), per-peer state shared across rekeys
//! ([`PeerShared`]), and a relay's per-sender counters ([`RelayCounters`]).
//!
//! Ownership: every [`Session`] lives in the node's session table and every
//! [`PeerShared`] in its peer's state; both are mutated through `&mut` only,
//! so no field here needs an atomic or a lock.

use std::net::IpAddr;
use std::time::Duration;

use super::conn_state::ConnectionState;
use super::path::{Candidates, Remote, SharedPath};
use super::timers::{self, Stamps};
use crate::node::path::RolePreference;
use crate::ratelimit::{Bucket, Rate};
use crate::time::Instant;

/// Per-peer WireGuard timers (passive keepalive and dead peer detection)
/// stored as millisecond offsets from `base` (see [`super::timers`]).
#[derive(Debug, Clone)]
pub struct PeerTimers {
    base: Instant,
    stamps: Stamps,
    /// `last_rx` stamp of the idle period for which a punch was last requested.
    idle_punch: u64,
    /// Highest [`Transmit::epoch`](super::Transmit::epoch) whose flow has already
    /// sent initial junk (or completed a handshake).
    flows: u64,
    /// Set when an outbound packet arms the dead-peer timer; consumed to wake the path machine.
    armed: bool,
    /// Stamp (ms since `base`, plus one) of our last answer to a `P` bit.
    polled: u64,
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
            idle_punch: 0,
            flows: epoch,
            armed: false,
            polled: 0,
            sizes: TxSize::default(),
        }
    }

    /// Returns true if a `P` bit received at `now` is to be answered: at most
    /// once per [`POLL_GAP`] across all sessions.
    #[inline]
    pub fn take_poll(&mut self, now: Instant) -> bool {
        let due = self.poll_due(now);
        if due {
            self.polled = self.stamp(now) + 1;
        }
        due
    }

    /// [`PeerTimers::take_poll`]'s predicate, without taking it.
    #[inline]
    pub fn poll_due(&self, now: Instant) -> bool {
        let t = self.stamp(now) + 1;
        self.polled == 0 || t >= self.polled + POLL_GAP.as_millis() as u64
    }

    /// Records a session packet of `len` bytes sent at `now` ([`TxSize`]).
    #[inline]
    pub fn on_tx_size(&mut self, now: Instant, len: usize) {
        let t = self.stamp(now);
        self.sizes.sent(t, len);
    }

    /// The largest session packet sent in the last 15 to 30 s (0: none), the
    /// size a path must carry (`path::Snapshot::big`).
    pub fn big(&self, now: Instant) -> u16 {
        self.sizes.big(self.stamp(now))
    }

    /// Returns true once after a send arms the dead-peer timer.
    #[inline]
    pub fn take_armed(&mut self) -> bool {
        std::mem::take(&mut self.armed)
    }

    #[inline]
    pub(crate) fn stamp(&self, now: Instant) -> u64 {
        timers::stamp(now.saturating_duration_since(self.base))
    }

    fn at(&self, stamp: Option<u64>) -> Option<Instant> {
        stamp.and_then(timers::elapsed).map(|d| self.base + d)
    }

    #[inline]
    pub fn armed_at(&self) -> u64 {
        self.stamps.armed_at()
    }

    #[inline]
    pub fn on_send(&mut self, now: Instant, data: bool) {
        let t = self.stamp(now);
        if self.stamps.sent(t, data) {
            self.armed = true;
        }
    }

    /// Records a send to the active remote at `epoch` and returns whether the
    /// flow is fresh ([`PeerTimers::fresh_flow`]).
    #[inline]
    pub fn on_send_flow(
        &mut self,
        now: Instant,
        data: bool,
        silence: Duration,
        epoch: u64,
    ) -> bool {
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
        let new_sockets = self.flows < epoch;
        let last = self.stamps.last_tx.max(self.stamps.last_rx).max(1);
        new_sockets || t >= last + silence.as_millis() as u64
    }

    /// Marks `epoch` open after junk has been flushed
    /// ([`Transmit::flush`](super::Transmit::flush)).
    #[cold]
    pub fn opened(&mut self, epoch: u64) {
        self.flows = self.flows.max(epoch);
    }

    #[inline]
    pub fn on_receive(&mut self, now: Instant, data: bool, answer: bool) {
        let t = self.stamp(now);
        self.stamps.received(t, data, answer);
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

    #[cfg(test)]
    pub fn reset_dead(&mut self) {
        self.stamps.reset_dead();
    }

    /// Disarms the dead-peer timer only if it is still armed at `armed` ([`Stamps::disarm`]).
    pub fn disarm(&mut self, armed: Instant) {
        let t = self.stamp(armed);
        self.stamps.disarm(t);
    }

    /// Marks the peer dead at `now`; remains true until an answering packet arrives.
    pub fn mark_dead(&mut self, now: Instant) {
        let t = self.stamp(now);
        self.stamps.mark_dead(t);
    }

    pub fn declared_dead(&self) -> bool {
        self.stamps.declared_dead()
    }

    /// Returns true if the peer was declared dead or its dead-peer deadline has
    /// passed at `now`.
    #[cfg(test)]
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
    pub fn on_peer_data(&mut self, now: Instant) {
        let t = self.stamp(now);
        self.stamps.peer_data(t);
    }

    pub fn last_peer_data(&self) -> Option<Instant> {
        self.at(self.stamps.last_peer_data())
    }

    pub fn last_tx(&self) -> Option<Instant> {
        self.at(self.stamps.last_tx())
    }

    /// Returns true once per idle period when nothing has arrived for `idle`,
    /// signaling a hole-punch request.
    /// [`PeerTimers::take_idle_resume`]'s predicate, without taking it.
    #[inline]
    pub fn idle_resume_due(&self, now: Instant, idle: Duration) -> bool {
        let rx = self.stamps.last_rx;
        !(rx == 0 || self.stamp(now) < rx + idle.as_millis() as u64 || self.idle_punch == rx)
    }

    #[inline]
    pub fn take_idle_resume(&mut self, now: Instant, idle: Duration) -> bool {
        let due = self.idle_resume_due(now, idle);
        if due {
            self.idle_punch = self.stamps.last_rx;
        }
        due
    }
}

/// The largest session packet a peer was sent recently, in 15 s windows:
/// the window number, the previous window's largest size and the current
/// window's. The window never moves back, and a window's size only grows.
#[derive(Debug, Default, Clone, Copy)]
struct TxSize {
    window: u64,
    prev: u16,
    last: u16,
}

impl TxSize {
    const WINDOW_MS: u64 = 15_000;

    #[inline]
    fn sent(&mut self, stamp: u64, len: usize) {
        let w = stamp / Self::WINDOW_MS;
        let len = u16::try_from(len).unwrap_or(u16::MAX);
        match w.cmp(&self.window) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => self.last = self.last.max(len),
            std::cmp::Ordering::Greater => {
                self.prev = if w == self.window + 1 { self.last } else { 0 };
                self.last = len;
                self.window = w;
            }
        }
    }

    fn big(&self, stamp: u64) -> u16 {
        let w = stamp / Self::WINDOW_MS;
        if w == self.window {
            self.prev.max(self.last)
        } else if w == self.window + 1 {
            self.last
        } else {
            0
        }
    }
}

/// Per-session relay rate-limiting and status counters on a lighthouse.
#[derive(Debug)]
pub struct RelayCounters {
    base: Instant,
    /// 1-second budget window: start (ms since `base`) and packets in it.
    window: (u32, u32),
    /// Last `seen` update timestamp (ms + 1).
    seen_at: u64,
    /// Recently relayed destinations (for status display).
    seen: Vec<(IpAddr, Instant)>,
}

const SEEN: usize = 8;
pub const SEEN_FOR: Duration = Duration::from_secs(60);

impl RelayCounters {
    pub fn new(now: Instant) -> RelayCounters {
        RelayCounters {
            base: now,
            window: (0, 0),
            seen_at: 0,
            seen: Vec::new(),
        }
    }

    #[inline]
    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.base).as_millis() as u64
    }

    /// Whether the current 1-second window holds a packet started at `now`.
    #[inline]
    fn in_window(&self, now: Instant) -> bool {
        let (start, n) = self.window;
        n != 0 && (0..1000).contains(&(self.ms(now) as u32).wrapping_sub(start))
    }

    /// Whether the 1-second relay budget (`limit` pps) is spent at `now`:
    /// [`RelayCounters::take`]'s refusal, without taking.
    #[inline]
    pub fn exhausted(&self, now: Instant, limit: u64) -> bool {
        self.in_window(now) && u64::from(self.window.1) >= limit
    }

    /// Consumes one packet from the 1-second relay budget (`limit` pps).
    #[inline]
    pub fn take(&mut self, now: Instant, limit: u64) -> bool {
        if self.exhausted(now, limit) {
            return false;
        }
        if self.in_window(now) {
            self.window.1 += 1;
        } else {
            self.window = (self.ms(now) as u32, 1);
        }
        true
    }

    #[inline]
    pub fn saw(&mut self, now: Instant, dest: IpAddr) {
        let now_ms = self.ms(now);
        let at = self.seen_at;
        if at != 0 && now_ms + 1 < at + 1000 {
            return;
        }
        self.seen_at = now_ms + 1;
        self.seen.retain(|e| e.0 != dest);
        self.seen.insert(0, (dest, now));
        self.seen.truncate(SEEN);
    }

    pub fn seen(&self, now: Instant) -> Vec<IpAddr> {
        self.seen
            .iter()
            .filter(|e| now.saturating_duration_since(e.1) < SEEN_FOR)
            .map(|e| e.0)
            .collect()
    }
}

/// Per-peer wire-level traffic counters shared across rekeys. Relayed packets
/// count on both the end-to-end tunnel and the relay hop tunnel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficCounts {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

pub type Traffic = TrafficCounts;

impl TrafficCounts {
    #[inline]
    pub fn on_rx(&mut self, len: usize) {
        self.rx_bytes += len as u64;
        self.rx_packets += 1;
    }

    #[inline]
    pub fn on_tx(&mut self, len: usize) {
        self.tx_bytes += len as u64;
        self.tx_packets += 1;
    }

    pub fn get(&self) -> TrafficCounts {
        *self
    }
}

/// Per-peer rate limit for answering test requests and path probes.
pub const REPLY_RATE: Rate = Rate::new(16, 32);

/// Cached responder message 2, re-sent part by part while the session waits
/// for the initiator's first packet: `p1` to a byte-identical copy of the
/// head, `p2` to one of the tail (same length and SHA-256 for both, so a
/// truncated or altered copy never amplifies), at most
/// [`Reply::MAX_RESENDS`] times in all. Registered in
/// `pending_indexes` under `tail_id` until the session is confirmed or gone.
pub struct Reply {
    pub ephemeral: crate::crypto::dh::PublicKey,
    pub tail_id: u32,
    /// The head's and tail's length and SHA-256.
    pub head_fp: super::halves::Fingerprint,
    pub tail_fp: super::halves::Fingerprint,
    pub p1: Box<[u8]>,
    pub p2: Box<[u8]>,
    /// Resends so far, up to the cap.
    pub resends: u8,
}

impl Reply {
    pub const MAX_RESENDS: u8 = 12;

    /// Takes one resend from the budget; false once it is spent.
    pub fn take_resend(&mut self) -> bool {
        if self.resends < Self::MAX_RESENDS {
            self.resends += 1;
            return true;
        }
        false
    }
}

/// Per-peer state shared across successive sessions (rekeys and
/// re-handshakes), owned by the peer's state.
#[derive(Debug)]
pub struct PeerShared {
    /// Timestamp when the tunnel was first logged as up (first authenticated packet).
    up_since: Option<Instant>,
    replies: Option<Bucket>,
    /// `BookList` and `BookGet` requests answered ([`super::sync::BOOK_RATE`]).
    book: Option<Bucket>,
    pub(crate) timers: PeerTimers,
    pub(crate) path: SharedPath,
    pub(crate) traffic: Traffic,
    /// Earliest instant the next data-path rekey request is allowed, so a
    /// freshly installed unsendable session cannot trigger a rekey storm.
    rekey_next: Option<Instant>,
}

impl PeerShared {
    pub(crate) fn new(now: Instant, epoch: u64) -> PeerShared {
        PeerShared {
            up_since: None,
            replies: None,
            book: None,
            timers: PeerTimers::new(now, epoch),
            path: SharedPath::new(now),
            traffic: Traffic::default(),
            rekey_next: None,
        }
    }

    /// Records the tunnel-up timestamp if not already set; returns true on first call.
    pub(crate) fn mark_up(&mut self, now: Instant) -> bool {
        if self.up_since.is_some() {
            return false;
        }
        self.up_since = Some(now);
        true
    }

    pub(crate) fn up_since(&self) -> Option<Instant> {
        self.up_since
    }

    pub(crate) fn book_allowed(&mut self, now: Instant) -> bool {
        let r = super::sync::BOOK_RATE;
        self.book
            .get_or_insert_with(|| Bucket::full(r, now))
            .check(now, r)
    }

    pub(crate) fn reply_allowed(&mut self, now: Instant) -> bool {
        let r = REPLY_RATE;
        self.replies
            .get_or_insert_with(|| Bucket::full(r, now))
            .check(now, r)
    }

    /// Rate-limits rekey requests across all sessions of this peer to at most
    /// one per `gap`.
    pub(crate) fn take_rekey_try(&mut self, now: Instant, gap: Duration) -> bool {
        if self.rekey_next.is_some_and(|t| now < t) {
            return false;
        }
        self.rekey_next = Some(now + gap);
        true
    }
}

pub struct SessionInit {
    pub vpn_addrs: Vec<IpAddr>,
    pub local_index: u32,
    pub remote_index: u32,
    pub cs: ConnectionState,
    pub reply: Option<Reply>,
    /// Enables time-based rekey and expiry (`false` in unit tests).
    pub expires: bool,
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
/// ([`PeerTimers::armed_at`]): the arming relative to the session
/// ([`TxMark::rel`]) and the counter (exact: an ack covers it iff
/// `ack > counter`).
///
/// Relative armings are exact and ordered as the raw stamps are: every
/// arming before the session's creation (`armed_at` is per peer, so it may
/// predate the session by hours) shares one value, later ones count
/// milliseconds since creation, saturating only after about 2.3 h, far past
/// a session's [`REJECT_AFTER_TIME`](super::conn_state::REJECT_AFTER_TIME)
/// life. Only a newer arming replaces the mark, so each arming is recorded
/// once, by its first packet.
#[derive(Debug, Clone, Copy)]
struct TxMark {
    /// `(relative arming, counter)` once a counter is recorded.
    mark: Option<(u64, u64)>,
    /// The session's creation stamp ([`timers::stamp`], at least 1).
    base: u64,
}

impl TxMark {
    #[cfg(test)]
    const ARMED_BITS: u32 = 23;
    const ARMED_MASK: u64 = (1 << 23) - 1;

    /// Unset, for a session created at stamp `base`: before any arming, an
    /// ack of the first packet counts.
    fn new(base: u64) -> TxMark {
        TxMark {
            mark: None,
            base: base.max(1),
        }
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
    fn record(&mut self, armed: u64, counter: u64) {
        let armed = self.rel(armed);
        if armed == 0 {
            return;
        }
        if self.mark.is_none_or(|(a, _)| armed > a) {
            self.mark = Some((armed, counter));
        }
    }

    #[inline]
    fn acked(&self, armed: u64, ack: u64) -> bool {
        let armed = self.rel(armed);
        match self.mark {
            None => armed == 0 && ack > 0,
            Some((a, c)) => a == armed && ack > c,
        }
    }
}

/// The session's move mark (`first_ack`): the first counter allocated under
/// the path's current retarget generation (`Gates::moves`), raised past
/// every counter allocated under that generation while routing by an older
/// snapshot (a step's earlier [`Decided`](super::peer_io::Decided) one).
///
/// Invariant (with [`Session::next_counter`]): every packet of this
/// session already sent by a snapshot older than the mark's generation has a
/// counter below the mark. So an ack past the mark (`ack > mark`) proves the
/// peer received a packet routed by the current generation's snapshot.
#[derive(Debug, Clone, Copy)]
struct MoveMark {
    generation: u32,
    /// `None` until a counter is recorded.
    counter: Option<u64>,
}

impl MoveMark {
    // Keep the existing 20-bit serial ordering, including wraparound.
    const MASK: u32 = (1 << 20) - 1;

    fn new(generation: u32) -> MoveMark {
        MoveMark {
            generation: generation & Self::MASK,
            counter: None,
        }
    }

    /// The peer lock serializes counter reservations. A newer route arms
    /// the mark at its first counter. A queued send on an older route
    /// must push it past that send, even if a newer route already sent.
    #[inline]
    fn sent(&mut self, generation: u32, counter: u64) {
        let delta = generation.wrapping_sub(self.generation) & Self::MASK;
        if delta == 0 {
            return;
        }
        if delta <= Self::MASK / 2 {
            self.generation = generation & Self::MASK;
            self.counter = Some(counter);
        } else if delta > Self::MASK / 2 + 1 {
            self.counter = Some(counter + 1);
        }
        // Exactly half the serial space is unordered in both directions.
    }

    /// Whether `ack` is past the mark of generation `generation`.
    #[inline]
    fn acked(&self, generation: u32, ack: u64) -> bool {
        self.generation == generation & Self::MASK && self.counter.is_some_and(|c| ack > c)
    }
}

/// Active tunnel session, owned by the node's session table and named
/// everywhere else by its `local_index`.
pub struct Session {
    /// Peer VPN addresses, primary first.
    pub vpn_addrs: Vec<IpAddr>,
    pub local_index: u32,
    pub remote_index: u32,
    pub cs: ConnectionState,
    /// What receiving changes on the session ([`RxMarks`]).
    pub(crate) rx: RxMarks,
    /// Counter of the first outbound packet after `armed_at` (see [`Session::tx_mark`]).
    tx_mark: TxMark,
    /// The move mark ([`MoveMark`], see [`Session::next_counter`]).
    move_mark: MoveMark,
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
    /// Installed in the index tables: the data path takes only live
    /// sessions. Mirrors the control side's record, written together with
    /// it (under the control lock and the cell's).
    pub(crate) live: bool,
    pub relay: RelayCounters,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("vpn_addrs", &self.vpn_addrs)
            .field("local_index", &self.local_index)
            .field("remote_index", &self.remote_index)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Builds a session of the peer whose shared state is `shared`, with
    /// creation sequence number `seq`.
    pub fn new(init: SessionInit, shared: &PeerShared, seq: u64) -> Session {
        let now = init.now;
        // One generation behind the path's: the first send on this session
        // under the current generation arms the
        // move mark, so a move still awaiting its first acknowledgement can
        // be confirmed through a session created since (a rekey mid-move).
        let generation = shared.path.load().generation().wrapping_sub(1);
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
            local_index: init.local_index,
            remote_index: init.remote_index,
            cs: init.cs,
            rx: RxMarks::default(),
            tx_mark: TxMark::new(shared.timers.stamp(now)),
            move_mark: MoveMark::new(generation),
            reply: init.reply,
            from: init.remote,
            cands: init.cands,
            peer_epoch: init.peer_epoch,
            roles: init.roles,
            level: init.level,
            seq,
            created: now,
            rekey_at,
            rx_rekey_at,
            reject_at,
            live: false,
            relay: RelayCounters::new(now),
        }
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

    #[cfg(test)]
    pub fn rx_seen(&self) -> bool {
        self.rx.rx_seen
    }

    /// Returns true if we may send on this session (we initiated it, or have
    /// received an authenticated packet on it).
    #[inline]
    pub fn usable(&self) -> bool {
        self.cs.initiator || self.rx.rx_seen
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

    /// Acknowledgement value written into outbound packet headers.
    #[inline]
    pub fn ack(&self) -> u64 {
        self.rx.roam_ctr
    }

    /// Marks `counter` as the first outbound packet for the dead-peer timer
    /// arming `armed_at` ([`PeerTimers::armed_at`]).
    #[inline]
    pub fn tx_mark(&mut self, armed_at: u64, counter: u64) {
        self.tx_mark.record(armed_at, counter);
    }

    /// Returns true if wire `ack` covers a packet sent on this session since the
    /// dead-peer timer's latest arming `armed_at`.
    #[inline]
    pub fn acked(&self, armed_at: u64, ack: u64) -> bool {
        self.tx_mark.acked(armed_at, ack)
    }

    /// Reserve and mark a counter under the same peer lock.
    #[inline]
    pub fn next_counter(&mut self, generation: u32) -> Result<u64, u64> {
        let counter = self.cs.next_message_counter()?;
        self.move_mark.sent(generation, counter);
        Ok(counter)
    }

    /// Returns true if wire `ack` is past the move mark of generation `generation`:
    /// the peer received a packet of this session routed by that
    /// generation's snapshot.
    #[inline]
    pub fn first_ack(&self, generation: u32, ack: u64) -> bool {
        self.move_mark.acked(generation, ack)
    }

    pub fn last_rx(&self) -> Option<Instant> {
        self.rx.rx_at
    }
}

/// What receiving changes on a session: small and `Copy`, so the receive
/// rules can run on a copy that is kept only if the step stays local
/// ([`super::outside`]).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RxMarks {
    /// Last authenticated RX instant on this session.
    rx_at: Option<Instant>,
    /// One past the highest roaming packet counter received on this session
    /// (path probes/replies do not advance it). Echoed in outbound `ack`.
    roam_ctr: u64,
    rx_seen: bool,
}

impl RxMarks {
    /// Advances `roam_ctr` to `counter + 1`; returns true if `counter`
    /// is strictly higher than all prior roaming packets on this session.
    #[inline]
    pub fn roam_newest(&mut self, counter: u64) -> bool {
        let newest = self.roam_ctr <= counter;
        self.roam_ctr = self.roam_ctr.max(counter + 1);
        newest
    }

    /// Marks the first authenticated packet received; returns true once.
    #[inline]
    pub fn take_first_rx(&mut self) -> bool {
        !std::mem::replace(&mut self.rx_seen, true)
    }

    #[inline]
    pub fn note_rx(&mut self, now: Instant) {
        if self.rx_at.is_none_or(|t| t < now) {
            self.rx_at = Some(now);
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::cert::CachedCertificate;
    use crate::cert::test_helpers::{new_test_ca, new_test_cert};
    use crate::firewall::PeerNetworks;
    use std::sync::{Arc, OnceLock};

    fn test_cert() -> Arc<crate::cert::Certificate> {
        static CERT: OnceLock<Arc<crate::cert::Certificate>> = OnceLock::new();
        CERT.get_or_init(|| {
            let ca = new_test_ca(0, u64::MAX / 2, &[], &[], &[]);
            Arc::new(new_test_cert(&ca, "test", 0, u64::MAX / 2, &[], &[], &[]).cert)
        })
        .clone()
    }

    pub fn session(vpn_addrs: &[IpAddr], local_index: u32) -> Session {
        session_with_remote_index(vpn_addrs, local_index, 0)
    }

    pub fn session_with_remote_index(
        vpn_addrs: &[IpAddr],
        local_index: u32,
        remote_index: u32,
    ) -> Session {
        let mut init = init(vpn_addrs, local_index);
        init.remote_index = remote_index;
        let sh = PeerShared::new(init.now, init.epoch);
        Session::new(init, &sh, u64::from(local_index))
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
            reply: None,
            expires: false,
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
    use super::super::path::Snapshot;
    use super::*;
    use test_support::session;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn replies_are_rate_limited() {
        let t = crate::time::Instant::now();
        let mut h = PeerShared::new(t, 0);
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
        let mut c = RelayCounters::new(t);
        assert!((0..3).all(|_| c.take(ms(5000), 3)));
        assert!(!c.take(ms(5100), 3));
        assert!(c.take(ms(6000), 3), "a new window");
        c.saw(ms(1), ip("10.0.0.7"));
        c.saw(ms(2), ip("10.0.0.8"));
        assert_eq!(c.seen(ms(2)), vec![ip("10.0.0.7")], "at most once a second");
    }

    #[test]
    fn session_rx_stamp() {
        let mut h = session(&[ip("0.0.0.1")], 1);
        assert!(h.last_rx().is_none());
        let t = Instant::now() + Duration::from_secs(3);
        h.rx.note_rx(t);
        let at = h.last_rx().unwrap();
        assert!(at <= t && t.saturating_duration_since(at) < Duration::from_millis(1));
        h.rx.note_rx(t - Duration::from_secs(1));
        assert_eq!(h.last_rx(), Some(t), "never moves back");
    }

    #[test]
    fn idle_resume_once_per_idle_period() {
        let t0 = Instant::now();
        let mut t = PeerTimers::new(t0, 0);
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
        let mut t = PeerTimers::new(t0, 1);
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
        let mut t = PeerTimers::new(t0, 0);
        assert!(t.on_send_flow(at(30), true, s, 0));
    }

    #[test]
    fn dead_until_something_arrives() {
        use crate::node::tunnel::DEAD_PEER_TIMEOUT;
        let t0 = Instant::now();
        let mut t = PeerTimers::new(t0, 0);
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
        use crate::node::hostmap::HostMap;
        use crate::node::peer::PeerState;
        let a: std::net::SocketAddr = "1.2.3.4:4242".parse().unwrap();
        let mut init = test_support::init(&[ip("10.0.0.2")], 2);
        init.remote = Remote::Direct(a);
        let mut st = PeerState::new(crate::node::tunnel::Timing::new(Duration::from_secs(1), 10));
        let vpn = init.vpn_addrs[0];
        let shared = PeerShared::new(init.now, 0);
        let h = Session::new(init, &shared, 0);
        assert_eq!(h.from, Remote::Direct(a));
        let (id, created, from) = (h.local_index, h.created, h.from);
        let mut hm = HostMap::new();
        hm.insert(h);
        // Answering the session's handshake starts the path on its source.
        use crate::node::tunnel;
        use clawbula_machines::peer::{Event, Snapshot};
        let v = Snapshot {
            tunnel: tunnel::Snapshot {
                sessions: vec![tunnel::Facts {
                    id,
                    initiator: false,
                    created,
                    from,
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
        let ev = Event::Tunnel(tunnel::Event::Answered(id));
        let mut out = Vec::new();
        let rng = &mut crate::node::path_io::NodeRandom;
        st.peer.handle(created, ev, &v, rng, &mut out);
        assert!(st.track(&out, None).is_none());
        let data = hm.peer_data_mut(vpn);
        data.shared = Some(shared);
        st.publish(Some(data));
        let snap = data.shared.as_ref().unwrap().path.load();
        assert_eq!(snap.remote(), Remote::Direct(a));
        assert_eq!(
            st.peer.path().map(|m| m.remembered()),
            Some([Some(a), None])
        );
    }

    fn ack(newest: u64) -> u64 {
        newest + 1
    }

    #[test]
    fn tx_mark_monotonic_and_non_regressing() {
        let mut m = TxMark::new(1);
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
        let mut m = TxMark::new(1);
        assert!(!m.acked(1 << 22, ack(3)), "unset: nothing armed is acked");
        m.record(1 << 22, 3);
        assert!(m.acked(1 << 22, ack(3)));
        assert!(!m.acked(1 << 22, ack(2)));
        assert!(!m.acked(0, ack(3)), "never armed no longer matches");
    }

    /// Acks compare exactly across the whole 40-bit counter range.
    #[test]
    fn tx_mark_compares_exactly() {
        let mut m = TxMark::new(1);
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
        let mut m = TxMark::new(base);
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
    fn move_marks_follow_serial_order_and_pin_on_stale_sends() {
        let mut m = MoveMark::new(MoveMark::MASK);
        assert!(!m.acked(MoveMark::MASK, 3));
        m.sent(MoveMark::MASK, 3);
        assert!(!m.acked(MoveMark::MASK, 4));
        m.sent(0, 4);
        assert!(m.acked(0, 5) && !m.acked(0, 4), "across the wrap");
        m.sent(MoveMark::MASK, 5);
        assert!(!m.acked(0, 6), "old route cannot confirm the move");
        m.sent(0, 6);
        assert!(m.acked(0, 7));
        m.sent(0, 7);
        assert!(m.acked(0, 7), "keep the first qualifying counter");
        m.sent(1 << 19, 8);
        assert!(m.acked(0, 7), "half a range is unordered");
        m.sent(MoveMark::MASK / 2, 9);
        assert!(m.acked(MoveMark::MASK / 2, 10));
    }

    /// A send that routes by an older snapshot than its counter's
    /// generation raises the mark past its packet, and the first counter
    /// under a newer generation arms it.
    #[test]
    fn stale_senders_cannot_confirm_a_move() {
        let mut h = session(&[ip("10.0.0.2")], 1);
        let g = Snapshot::blank(h.created).generation();
        let c0 = h.next_counter(g).unwrap();
        assert!(h.first_ack(g, c0 + 1), "the first send lifts and arms");
        let g1 = g.wrapping_add(1);
        let c1 = h.next_counter(g1).unwrap();
        assert!(!h.first_ack(g1, c1), "armed at the lift");
        assert!(h.first_ack(g1, c1 + 1));
        // An old snapshot's send allocates under the new generation.
        let stale = h.next_counter(g).unwrap();
        assert!(stale > c1);
        assert!(!h.first_ack(g1, stale + 1), "its ack proves nothing");
        let fresh = h.next_counter(g1).unwrap();
        assert!(h.first_ack(g1, fresh + 1));
        // Interleaved sends on both generations: every stale counter ends
        // below the mark of the newest generation.
        let g2 = g1.wrapping_add(1);
        let mut stale = Vec::new();
        let mut lift = None;
        for i in 0..1000 {
            if i % 3 == 0 {
                let c = h.next_counter(g2).unwrap();
                lift.get_or_insert(c);
            } else {
                stale.push(h.next_counter(g1).unwrap());
            }
        }
        let lift = lift.unwrap();
        let mark = h.move_mark;
        assert_eq!(mark.generation, g2 & MoveMark::MASK);
        let first = mark.counter.expect("armed");
        assert!(
            stale.iter().any(|&c| c > lift),
            "witness: stale sends after the lift"
        );
        assert!(
            stale.iter().all(|&c| c < first),
            "every stale send is below the mark"
        );
        assert!(!h.first_ack(g2, stale.iter().max().copied().unwrap() + 1));
    }

    #[test]
    fn sizes_cover_one_to_two_windows() {
        let mut s = TxSize::default();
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
        let t = Instant::now();
        let mut timers = PeerTimers::new(t, 0);
        assert!(timers.take_poll(t));
        assert!(!timers.take_poll(t + Duration::from_millis(149)));
        assert!(timers.take_poll(t + POLL_GAP));
    }

    #[test]
    fn session_acks_follow_the_latest_arming() {
        let mut h = session(&[ip("10.0.0.2")], 1);
        let t0 = h.created;
        let mut timers = PeerTimers::new(t0, 0);
        let ms = |n| t0 + Duration::from_millis(n);
        assert!(
            h.acked(timers.armed_at(), ack(0)),
            "never armed: any ack of the first packet"
        );

        timers.on_send(ms(10), true);
        h.tx_mark(timers.armed_at(), 5);
        h.tx_mark(timers.armed_at(), 6);
        assert!(
            !h.acked(timers.armed_at(), ack(4)),
            "acks only predate the arming"
        );
        assert!(h.acked(timers.armed_at(), ack(5)));

        timers.on_receive(ms(11), false, true);
        timers.disarm(ms(10));
        assert!(timers.dead_since().is_none());
        timers.on_send(ms(20), true);
        assert!(timers.dead_since().is_some());
        assert!(
            !h.acked(timers.armed_at(), ack(6)),
            "not marked for the new arming yet"
        );
        h.tx_mark(timers.armed_at(), 7);
        assert!(!h.acked(timers.armed_at(), ack(6)));
        assert!(h.acked(timers.armed_at(), ack(7)));

        // Disarming keeps `armed_at`, so the mark stays valid.
        timers.disarm(ms(20));
        assert!(h.acked(timers.armed_at(), ack(7)));
    }
}
