//! The node's locks: one per peer ([`PeerCell`]) for its data-path state,
//! below the node-wide control lock that drivers hold to run control steps.
//!
//! # Contract
//!
//! - **Two levels.** The control lock (the driver's lock on the [`Node`])
//!   covers table membership, handshakes, the lighthouse, the book, relays
//!   and the timer wheels. A [`PeerCell`] covers one peer's data-path state
//!   ([`PeerData`]): its sessions (keys, replay windows, send counters,
//!   marks), its shared timers, traffic and path snapshot.
//! - **Order.** Control, then peer: a control step locks the cells it
//!   touches (on first touch, through [`PeerAccess`]) and releases them all
//!   at its end ([`HostMap::release`](super::hostmap::HostMap::release)).
//!   The data path locks one cell at a time, never while holding another,
//!   and never takes the control lock while holding a cell; it reaches a
//!   cell through the published table ([`super::keys::KeyTable`]), never
//!   through the node. Only a control step may hold several cells, and only
//!   one control step runs at a time, so no wait cycle can form.
//! - **Firewall:** a flow lookup may take one conntrack shard under a
//!   peer lock. No shard can call back into the node or take another lock.
//!   Expiry visits shards one at a time without acquiring any peer.
//! - **Leaf locks** below both, each taken alone or under the control
//!   lock and never while holding anything else: the message 1 rate
//!   limiter ([`Msg1Gate`]), the hint queue ([`HintQueue`]), the timer waker
//!   ([`ControlLock::set_timer_waker`], called under the control lock: it
//!   must not block) and the process-wide session ordinals
//!   ([`next_ordinal`]).
//! - Status reads take the [`DataStats`] registry then one lane slot. A lane
//!   updates only its own slot after releasing its other locks.
//! - Relay accounting ([`super::session::RelaySender`]) is a leaf lock
//!   taken under either cell. The two cells are never held together by
//!   a data worker. Other peer-local state is plain data under its cell.
//!
//! [`Node`]: super::Node

use std::cell::OnceCell;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;

use clawbula_machines::ordinal::Ordinals;
use parking_lot::Mutex;

use super::Stats;
use super::datapath::Hint;
use super::keys::KeyTable;
use super::session::{PeerShared, Session};

type Held = parking_lot::ArcMutexGuard<parking_lot::RawMutex, PeerData>;

/// One peer's data-path state behind its own lock (see the module docs): a
/// shared handle (cloning shares the cell).
#[derive(Clone)]
pub(crate) struct PeerCell {
    data: Arc<Mutex<PeerData>>,
}

impl PeerCell {
    pub(crate) fn new() -> PeerCell {
        PeerCell {
            data: Arc::new(Mutex::new(PeerData::new())),
        }
    }

    /// Whether `a` and `b` are the same cell.
    #[inline]
    pub(crate) fn same(a: &PeerCell, b: &PeerCell) -> bool {
        Arc::ptr_eq(&a.data, &b.data)
    }

    /// Locks the cell for a data-path step.
    #[inline]
    pub(crate) fn lock(&self) -> parking_lot::MutexGuard<'_, PeerData> {
        self.data.lock()
    }
}

impl std::fmt::Debug for PeerCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerCell").finish_non_exhaustive()
    }
}

/// What a peer's lock covers.
pub(crate) struct PeerData {
    /// State shared across the peer's successive sessions (created with the
    /// first session, cleared with the last).
    pub shared: Option<PeerShared>,
    /// The peer's live sessions (installed or not), by local index: one, or
    /// two during a rekey.
    pub sessions: Vec<Session>,
    /// The data path's hint budget ([`super::datapath::HINT_RATE`]).
    pub hints: super::datapath::HintBudget,
    /// The node owning the cell was retired (shut down or replaced on
    /// reload): the data path drops everything.
    retired: bool,
}

/// Why a cell rejected a packet opened against a [`super::keys::KeyTable`]
/// snapshot.
pub(crate) enum StaleCell {
    Retired,
    IndexReused,
    SessionGone,
}

/// A live, unexpired direct hop validated under its destination [`PeerCell`].
pub(crate) struct LiveHop<'a> {
    pub session: &'a mut Session,
    pub shared: &'a mut PeerShared,
    pub snap: super::path::Snapshot,
    pub dst: std::net::SocketAddr,
    pub hints: &'a mut super::datapath::HintBudget,
}

/// A live sending session validated under its [`PeerCell`].
pub(crate) struct LiveSending<'a> {
    pub session: &'a mut Session,
    pub shared: &'a mut PeerShared,
    pub snap: super::path::Snapshot,
    pub dst: std::net::SocketAddr,
    pub hints: &'a mut super::datapath::HintBudget,
}

impl PeerData {
    fn new() -> PeerData {
        PeerData {
            shared: None,
            sessions: Vec::new(),
            hints: Default::default(),
            retired: false,
        }
    }

    #[inline]
    pub(crate) fn retire(&mut self) {
        self.retired = true;
    }

    /// Validates cell retirement, liveness, and session ordinal for an opened
    /// packet before the data path may touch any session or shared state.
    #[inline]
    pub(crate) fn for_opened(
        &mut self,
        local_index: u32,
        ordinal: u64,
    ) -> Result<
        (
            &mut Session,
            &mut PeerShared,
            &mut super::datapath::HintBudget,
        ),
        StaleCell,
    > {
        if self.retired {
            return Err(StaleCell::Retired);
        }
        let PeerData {
            shared,
            sessions,
            hints,
            ..
        } = self;
        let Some(sh) = shared.as_mut() else {
            return Err(StaleCell::SessionGone);
        };
        match sessions.iter_mut().find(|s| s.local_index == local_index) {
            Some(hi) if hi.live && hi.cs.keys().epoch() == ordinal => Ok((hi, sh, hints)),
            Some(hi) if hi.live => Err(StaleCell::IndexReused),
            _ => Err(StaleCell::SessionGone),
        }
    }

    /// Validates an unretired destination cell with a live, unexpired direct
    /// hop before relay allowance is charged.
    #[inline]
    pub(crate) fn live_hop(
        &mut self,
        now: crate::time::Instant,
    ) -> Result<LiveHop<'_>, &'static str> {
        if self.retired {
            return Err("relay destination retired");
        }
        let PeerData {
            shared,
            sessions,
            hints,
            ..
        } = self;
        #[cfg(test)]
        if let Some(id) = shared.as_ref().and_then(|sh| sh.path.load().hop(now)) {
            let live = sessions
                .iter()
                .find(|s| s.local_index == id)
                .is_none_or(|s| s.live);
            crate::wiretap::seam_commit(live, "a destination's hop names a session not live");
        }
        let Some(sh) = shared.as_mut() else {
            return Err("relay destination gone");
        };
        let snap = sh.path.load();
        let (Some(id), Some(dst)) = (snap.hop(now), snap.direct()) else {
            return Err("relay destination does not hop");
        };
        let Some(hi) = sessions
            .iter_mut()
            .find(|s| s.local_index == id && s.live && !s.expired(now))
        else {
            return Err("relay destination session gone");
        };
        Ok(LiveHop {
            session: hi,
            shared: sh,
            snap,
            dst,
            hints,
        })
    }

    /// Validates an unretired cell with a live direct sending session for
    /// local TUN planning. Returns `Err(true)` if retired, `Err(false)` if
    /// control must handle the packet.
    #[inline]
    pub(crate) fn live_sending(
        &mut self,
        now: crate::time::Instant,
    ) -> Result<LiveSending<'_>, bool> {
        if self.retired {
            return Err(true);
        }
        let PeerData {
            shared,
            sessions,
            hints,
            ..
        } = self;
        let Some(sh) = shared.as_mut() else {
            return Err(false);
        };
        let snap = sh.path.load();
        let (Some(hid), Some(dst)) = (snap.sending(now), snap.direct()) else {
            return Err(false);
        };
        let Some(hi) = sessions.iter_mut().find(|s| s.local_index == hid && s.live) else {
            return Err(false);
        };
        Ok(LiveSending {
            session: hi,
            shared: sh,
            snap,
            dst,
            hints,
        })
    }

    #[inline]
    pub fn session(&self, id: u32) -> Option<&Session> {
        self.sessions.iter().find(|s| s.local_index == id)
    }

    #[inline]
    pub fn session_mut(&mut self, id: u32) -> Option<&mut Session> {
        self.sessions.iter_mut().find(|s| s.local_index == id)
    }

    /// Session `id` and the peer's shared state, both mutably.
    #[inline]
    pub fn sp(&mut self, id: u32) -> Option<(&mut Session, &mut PeerShared)> {
        let PeerData {
            shared, sessions, ..
        } = self;
        let s = sessions.iter_mut().find(|s| s.local_index == id)?;
        Some((s, shared.as_mut()?))
    }
}

/// The control side's handle on a peer's cell: locks it on first touch in
/// a control step (through `&self`, so control code keeps plain `&` and
/// `&mut` borrows) and holds it until [`PeerAccess::release`].
pub(crate) struct PeerAccess {
    cell: PeerCell,
    held: OnceCell<Held>,
    /// When the control step locked the cell (measured in tests).
    #[cfg(test)]
    since: std::cell::Cell<Option<std::time::Instant>>,
}

#[cfg(test)]
thread_local! {
    static LONGEST: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

/// The longest a control step held one cell on this thread since the last
/// call.
#[cfg(test)]
pub(crate) fn take_longest_hold() -> std::time::Duration {
    LONGEST.with(|l| l.replace(std::time::Duration::ZERO))
}

impl PeerAccess {
    pub fn new() -> PeerAccess {
        PeerAccess {
            cell: PeerCell::new(),
            held: OnceCell::new(),
            #[cfg(test)]
            since: std::cell::Cell::new(None),
        }
    }

    /// The cell, for the published table.
    pub fn cell(&self) -> &PeerCell {
        &self.cell
    }

    #[inline]
    pub fn data(&self) -> &PeerData {
        self.held.get_or_init(|| {
            #[cfg(test)]
            self.since.set(Some(std::time::Instant::now()));
            self.cell.data.lock_arc()
        })
    }

    #[inline]
    pub fn data_mut(&mut self) -> &mut PeerData {
        self.data();
        self.held.get_mut().expect("just locked")
    }

    /// Whether the control step holds the cell.
    #[inline]
    pub fn is_held(&self) -> bool {
        self.held.get().is_some()
    }

    /// Ends the control step's hold on the cell.
    #[inline]
    pub fn release(&mut self) {
        #[cfg(test)]
        if let Some(t) = self.since.take() {
            LONGEST.with(|l| l.set(l.get().max(t.elapsed())));
        }
        self.held.take();
    }
}

/// The message 1 rate limiter ([`super::ratelimit::RateLimiter`]) behind
/// its own leaf lock, so a worker can refuse handshake-sized junk without
/// the control lock. A leaf: nothing is locked while it is held (it may be
/// taken under the control lock, or alone).
pub(crate) struct Msg1Gate {
    limiter: Mutex<super::ratelimit::RateLimiter>,
}

impl Msg1Gate {
    pub fn new(now: crate::time::Instant) -> Msg1Gate {
        Msg1Gate {
            limiter: Mutex::new(super::ratelimit::RateLimiter::new(now)),
        }
    }

    #[inline]
    pub fn check(
        &self,
        now: crate::time::Instant,
        source: std::net::IpAddr,
    ) -> Result<(), super::ratelimit::Limited> {
        self.limiter.lock().check(now, source)
    }
}

/// Hints data steps posted for the control side ([`super::datapath`]),
/// behind a leaf lock: the data path never takes the control lock for them;
/// the timer step drains them ([`super::Node::apply_posted_hints`]).
#[derive(Default)]
pub(crate) struct HintQueue {
    q: Mutex<Vec<Hint>>,
}

impl HintQueue {
    /// Appends `hints` (draining it); true if the queue was empty (the
    /// driver should wake whoever drains it).
    pub fn post(&self, hints: &mut Vec<Hint>) -> bool {
        if hints.is_empty() {
            return false;
        }
        let mut q = self.q.lock();
        let was = q.is_empty();
        q.append(hints);
        was
    }

    /// Takes every posted hint.
    pub fn take(&self, into: &mut Vec<Hint>) {
        into.append(&mut self.q.lock());
    }
}

/// Each driver lane adds its counters at the end of every batch to its
/// own slot. A status read takes one slot at a time under the registry
/// lock. Writers only take their slot, never the registry while holding it.
/// Slots retain their totals when a lane exits and can then be reused.
#[derive(Default)]
pub(crate) struct DataStats(Mutex<Vec<Arc<Mutex<Stats>>>>);

impl DataStats {
    pub fn register(&self) -> Arc<Mutex<Stats>> {
        let mut slots = self.0.lock();
        // Registration is the only way to acquire a slot. The registry
        // being the sole owner means the previous writer has left.
        if let Some(slot) = slots.iter().find(|s| Arc::strong_count(s) == 1) {
            return slot.clone();
        }
        let slot = Arc::new(Mutex::new(Stats::default()));
        slots.push(slot.clone());
        slot
    }

    pub fn get(&self) -> Stats {
        let mut total = Stats::default();
        for slot in self.0.lock().iter() {
            total.add(&slot.lock());
        }
        total
    }
}

/// The process-wide session ordinals ([`Ordinals`], verified never to
/// repeat), behind a leaf lock: sessions of a reloaded node keep sorting
/// after the old node's, and a data-path verdict names its session by one.
static ORDINALS: Mutex<Ordinals> = Mutex::new(Ordinals::new());

/// A new session's ordinal: greater than every one handed out before in this
/// process. A leaf lock (taken alone or under the control lock).
pub(crate) fn next_ordinal() -> u64 {
    ORDINALS
        .lock()
        .take()
        .expect("fewer than 2^64 sessions in one process")
}

/// The node behind its control lock: the top of the two levels (see the
/// module docs). Every control step runs while a [`ControlGuard`] is held;
/// dropping it (or [`ControlGuard::bump`]) first releases every peer cell
/// the step locked, so a cell is never held past its control step, and
/// calls the timer waker if a step brought the node's next deadline before
/// the one its timer sleeps toward ([`super::Node::take_timer_wake`]).
pub struct ControlLock {
    node: Mutex<super::Node>,
    /// The node's published key table (kept across reloads).
    pub(crate) table: Arc<ArcSwap<KeyTable>>,
    waker: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl ControlLock {
    pub fn new(mut node: super::Node) -> ControlLock {
        ControlLock {
            table: node.key_table(),
            node: Mutex::new(node),
            waker: OnceLock::new(),
        }
    }

    /// Sets what wakes the driver's timer ([`ControlLock::timer`]) when its
    /// deadline moved earlier or hints were posted. A leaf: called under
    /// the control lock or a cell, it must not block. Set once.
    ///
    /// [`ControlLock::timer`]: super::ControlLock::timer
    pub fn set_timer_waker(&self, wake: impl Fn() + Send + Sync + 'static) {
        let _ = self.waker.set(Box::new(wake));
    }

    pub(crate) fn wake_timer(&self) {
        if let Some(w) = self.waker.get() {
            w();
        }
    }

    /// Takes the lock for a control step (a command: status, reload,
    /// rebind, ...).
    #[inline]
    pub fn lock(&self) -> ControlGuard<'_> {
        let g = self.node.lock();
        #[cfg(test)]
        super::released::witness::enter();
        ControlGuard { g, lock: self }
    }

    pub fn into_inner(self) -> super::Node {
        self.node.into_inner()
    }
}

/// A held control lock ([`ControlLock`]).
pub struct ControlGuard<'a> {
    g: parking_lot::MutexGuard<'a, super::Node>,
    lock: &'a ControlLock,
}

impl ControlGuard<'_> {
    /// Ends the step: refreshes the published key table, releases its cells,
    /// and wakes the timer if needed.
    #[inline]
    fn end(&mut self) {
        self.g.publish();
        self.g.release_cells();
        // Released work left queued (a command's) is finished by the timer.
        if self.g.take_timer_wake() || !self.g.ctl.released.is_empty() {
            self.lock.wake_timer();
        }
    }

    /// Ends this control step and starts another, handing the lock to a
    /// waiting thread first if there is one.
    #[inline]
    pub fn bump(&mut self) {
        self.end();
        parking_lot::MutexGuard::bump(&mut self.g);
    }
}

impl std::ops::Deref for ControlGuard<'_> {
    type Target = super::Node;
    #[inline]
    fn deref(&self) -> &super::Node {
        &self.g
    }
}

impl std::ops::DerefMut for ControlGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut super::Node {
        &mut self.g
    }
}

impl Drop for ControlGuard<'_> {
    fn drop(&mut self) {
        self.end();
        #[cfg(test)]
        super::released::witness::exit();
    }
}
