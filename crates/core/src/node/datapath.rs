//! The data path and its driver: what a data thread runs per receive batch
//! ([`ControlLock::udp`]) and per burst of TUN reads ([`ControlLock::tun`]),
//! and the timer's step ([`ControlLock::timer`]).
//!
//! A batch is classified without any lock ([`KeyTable::classify_batch`]); each
//! run of one peer's packets is then taken under that peer's cell alone,
//! what the cells cannot take goes to the node under the control lock once
//! per batch, and outbound data is sealed after every lock. Outputs go to
//! the caller's sink ([`Transmit`]), which buffers them: the driver does no
//! I/O, and calls [`Transmit::unlocked`] when it holds no lock.
//!
//! A step on a peer's cell runs the very code the node's step runs
//! ([`receive`] inbound; [`Env::send_direct`]
//! outbound) and stops before changing anything when the plan it computed
//! needs the node: inbound, a plan with steps ([`Plan::Control`], from the
//! verified receive rules run on copies; only a [`Plan::Local`] can be
//! committed on a cell), and outbound a sending session with a direct
//! path and no peer step wanted ([`Env::send_wants`]). The untouched packet then goes
//! to the node, which runs the same plan and the control work it names.
//!
//! What a cell step leaves for the control side without needing it now (a
//! rekey wanted, path work queued by an arming) becomes a [`Hint`] naming
//! the session and its ordinal; the timer applies them
//! ([`Node::apply_posted_hints`]), ignoring stale ones. Each peer may emit
//! at most [`HINT_RATE`] hints.
//!
//! [`Node::apply_posted_hints`]: super::Node::apply_posted_hints

use std::net::{IpAddr, SocketAddr};
use std::ops::DerefMut;
use std::sync::Arc;

use super::cells::{ControlGuard, ControlLock, PeerCell, PeerData};
use super::inside::Payload;
use super::keys::{Classified, KeyTable, Opened};
use super::outside::receive::{self, Plan};
use super::relay::{self, Forward, Via};
use super::released::{Done as ReleasedDone, Job as Released};
use super::send::{Reply, Wants};
use super::send::{SealJob, TunJob};
use super::{Env, Node, Stats, Transmit};
use crate::crypto::TAG_LEN;
use crate::firewall::ConntrackCache;
use crate::packet::MAX_REJECT_PACKET_SIZE;
use crate::packet::gso::{Segmenter, Superpacket};
use crate::ratelimit::{Bucket, Rate};
use crate::time::{Instant, Now};
use crate::wire::{self, HEADER_LEN, IndexBatch, Inner};

/// How many hints one peer may emit: about a thousand a second, in bursts
/// of a hundred. Hints beyond it are dropped (counted in
/// [`Stats::hints_dropped`]); each is a request the peer's state repeats.
pub(crate) const HINT_RATE: Rate = Rate::new(1000, 100);

/// The most steps (packets) one hold of a lock runs before it yields to
/// waiters: some 25 µs of inbound work.
const MAX_HOLD: usize = 64;

/// How often a lane adds its counters to the node's.
const STATS_EVERY: std::time::Duration = std::time::Duration::from_millis(100);

/// Something a cell step leaves for the control side, naming the session
/// it concerns by its local index and ordinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hint {
    /// The session's peer wants a rekey ([`super::tunnel::Why::Age`]).
    Rekey { hid: u32, session: u64 },
    /// A send armed the dead-peer timer: run the peer's path machine on the
    /// next timer pass.
    Path { hid: u32, session: u64 },
}

/// One data thread's state: scratch, its conntrack cache, the counters its
/// steps add to, and hints to hand on.
pub struct Lane {
    pub(crate) stats: Stats,
    pub(crate) hints: Vec<Hint>,
    reject: Vec<u8>,
    /// Cached decisions belong to exactly one firewall. A weak handle
    /// prevents address reuse without retaining a retired flow table.
    firewall: std::sync::Weak<crate::firewall::Firewall>,
    conntrack: Option<ConntrackCache>,
    indexes: IndexBatch,
    scratch: Vec<u8>,
    /// Replies (rejects) planned on cells, to seal after every lock.
    replies: Vec<Reply>,
    /// Empty between TUN bursts ([`recycle`]).
    jobs: Vec<Job<'static>>,
    /// When the counters were last added to the node's (`None`: never by
    /// time; the owner takes them).
    flushed: Option<std::time::Instant>,
    #[cfg(test)]
    pub(crate) seen: Seen,
}

/// What a test lane's steps saw: witnesses that a split run exercised the
/// data path.
#[cfg(test)]
#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct Seen {
    /// Datagrams classified as junk.
    pub junked: usize,
    /// Session packets opened before the node saw them.
    pub opened: usize,
    /// Opened packets handed to the node (not local to their peer).
    pub handed: usize,
    /// TUN packets handed to the node.
    pub tun_handed: usize,
}

impl Lane {
    pub fn new(lock: &ControlLock) -> Lane {
        let mut l = Lane::detached(&lock.table.load());
        l.flushed = Some(std::time::Instant::now());
        l
    }

    /// A lane whose counters stay in [`Lane::stats`] for its owner.
    pub(crate) fn detached(table: &KeyTable) -> Lane {
        let timeout = table.env.conntrack_cache_timeout;
        Lane {
            stats: Stats::default(),
            hints: Vec::new(),
            reject: vec![0u8; MAX_REJECT_PACKET_SIZE],
            firewall: Arc::downgrade(&table.env.firewall),
            conntrack: (!timeout.is_zero()).then(|| ConntrackCache::new(timeout)),
            indexes: IndexBatch::default(),
            scratch: vec![0u8; super::HEADROOM + super::MTU + super::TAILROOM],
            replies: Vec::new(),
            jobs: Vec::new(),
            flushed: None,
            #[cfg(test)]
            seen: Seen::default(),
        }
    }

    fn begin_batch(&mut self, r: &impl Reach) -> Arc<KeyTable> {
        let table = r.table();
        if self.firewall.as_ptr() != Arc::as_ptr(&table.env.firewall) {
            self.firewall = Arc::downgrade(&table.env.firewall);
            let timeout = table.env.conntrack_cache_timeout;
            self.conntrack = (!timeout.is_zero()).then(|| ConntrackCache::new(timeout));
        }
        table
    }

    /// Adds the lane's counters to the node's now and then.
    fn flush_stats(&mut self, env: &Env) {
        if let Some(t) = &mut self.flushed
            && t.elapsed() >= STATS_EVERY
        {
            *t = std::time::Instant::now();
            env.data_stats.add(&std::mem::take(&mut self.stats));
        }
    }
}

/// A peer's hint budget ([`HINT_RATE`]), kept in its cell.
#[derive(Default)]
pub(crate) struct HintBudget(Option<Bucket>);

impl HintBudget {
    fn emit(&mut self, lane: &mut Lane, now: Now, h: Hint) {
        let b = self
            .0
            .get_or_insert_with(|| Bucket::full(HINT_RATE, now.mono));
        if b.check(now.mono, HINT_RATE) {
            lane.hints.push(h);
        } else {
            lane.stats.hints_dropped += 1;
        }
    }
}

/// One TUN read of a burst.
pub enum TunIn<'b> {
    /// A packet at `buf[HEADROOM..HEADROOM + len]`, with [`TAILROOM`]
    /// after it.
    ///
    /// [`TAILROOM`]: super::TAILROOM
    Packet { buf: &'b mut [u8], len: usize },
    /// A TSO/USO superpacket.
    Super { packet: &'b [u8], sp: Superpacket },
}

/// What the timer step did ([`ControlLock::timer`]).
pub struct Timer {
    /// The node's next deadline, armed: a step that brings it earlier
    /// calls the timer waker ([`ControlLock::set_timer_waker`]).
    pub next: Option<Instant>,
    /// Nothing is heard on the sockets: the driver may rebind them.
    pub deaf: bool,
    /// It applied hints the data path posted (their next ones may gather).
    pub drained: bool,
    /// Due work is left for another hold ([`super::TIMER_CHUNK`]).
    pub more: bool,
}

impl ControlLock {
    /// One receive batch: every datagram classified (and session packets
    /// opened) without a lock, each run of one peer's packets taken under
    /// that peer's cell (yielding every [`MAX_HOLD`]), and what the cells
    /// cannot take (raw datagrams, packets that need the node) under the
    /// control lock once. Plaintext for the TUN is written to `out` as
    /// slices of the datagrams' buffers.
    pub fn udp(
        &self,
        lane: &mut Lane,
        now: Now,
        datagrams: Vec<(SocketAddr, &mut [u8])>,
        out: &mut impl Transmit,
    ) {
        udp(self, lane, now, datagrams, out);
    }

    /// One burst of TUN reads: each planned on its peer's cell, those the
    /// cells cannot plan by the node under the control lock once, then all
    /// sealed (after every lock, [`Transmit::unlocked`]) and sent through
    /// `out` in read order.
    pub fn tun<'b>(
        &self,
        lane: &mut Lane,
        now: Now,
        reads: impl IntoIterator<Item = TunIn<'b>>,
        out: &mut impl Transmit,
    ) {
        tun(self, lane, now, reads, out);
    }

    /// The timer's step: hints the data path posted, then the node's due
    /// timers, [`super::TIMER_CHUNK`] due peers per hold of the lock
    /// (waiters let in between).
    pub fn timer(&self, now: Now, out: &mut impl Transmit) -> Timer {
        let (mut t, jobs, write) = {
            let mut g = self.lock();
            let mut t = g.timer_step(now, out);
            while t.more {
                // Waiters in, then the rest of the due work.
                g.bump();
                let n = g.timer_step(now, out);
                t = Timer {
                    deaf: t.deaf || n.deaf,
                    drained: t.drained || n.drained,
                    ..n
                };
            }
            (t, g.take_released(), g.take_book_write(now.mono, false))
        };
        if let Some(write) = write {
            t.next = write.run(self, now.mono);
        }
        run_released(&mut &*self, now, jobs, out);
        t
    }
}

/// How a driver step reaches the node: through the [`ControlLock`], or a
/// test's own node.
pub(crate) trait Reach {
    type Held<'a>: DerefMut<Target = Node>
    where
        Self: 'a;
    /// The key table to classify and plan against.
    fn table(&self) -> Arc<KeyTable>;
    /// Starts a control step (its cells are released when it ends).
    fn hold(&mut self) -> Self::Held<'_>;
    /// Ends a control step and starts another, letting waiters in.
    fn bump(held: &mut Self::Held<'_>);
    /// Wakes the timer (hints were posted).
    fn wake(&self);
    /// Which of `jobs` ([`super::released`]) run now (the rest, a test's,
    /// later).
    fn defer(&mut self, jobs: Vec<Released>) -> Vec<Released> {
        jobs
    }
    /// Which of `relays` go on now: the rest a test forwards at a later
    /// event ([`forward_held`]), other steps run between the sender's cell
    /// and the destination's.
    #[cfg(test)]
    fn hold_relays<'b>(
        &mut self,
        _table: &Arc<KeyTable>,
        relays: Vec<Relay<'b>>,
    ) -> Vec<Relay<'b>> {
        relays
    }
}

impl<'l> Reach for &'l ControlLock {
    type Held<'a>
        = ControlGuard<'l>
    where
        Self: 'a;
    fn table(&self) -> Arc<KeyTable> {
        self.table.load_full()
    }
    fn hold(&mut self) -> ControlGuard<'l> {
        self.lock()
    }
    fn bump(held: &mut ControlGuard<'l>) {
        held.bump();
    }
    fn wake(&self) {
        self.wake_timer();
    }
}

/// [`ControlLock::udp`].
pub(crate) fn udp<R: Reach>(
    mut r: R,
    lane: &mut Lane,
    now: Now,
    datagrams: Vec<(SocketAddr, &mut [u8])>,
    out: &mut impl Transmit,
) {
    let table = lane.begin_batch(&r);
    let mut verdicts = Vec::with_capacity(datagrams.len());
    table.classify_batch(&mut lane.indexes, datagrams, &mut verdicts);
    enum Handoff<'a> {
        Raw(super::keys::Raw<'a>),
        Opened(Opened<'a>),
    }
    let mut left = Vec::new();
    let mut relays: Vec<Relay<'_>> = Vec::new();
    let mut it = verdicts.into_iter().peekable();
    while let Some(v) = it.next() {
        let mut o = match v {
            Classified::Opened(o) => o,
            Classified::Raw(mut r) => {
                // Handshake-sized junk stops at the message 1 gate.
                if table.admit(&mut r, now, lane) {
                    left.push(Handoff::Raw(r));
                }
                continue;
            }
            Classified::Forged(from) | Classified::Junk(from) => {
                // As the node counts them: from an overlay address first.
                let s = &mut lane.stats;
                if table.env.is_overlay_source(from) {
                    s.rx_invalid += 1;
                } else if matches!(v, Classified::Forged(_)) {
                    s.rx_auth_failed += 1;
                } else {
                    s.rx_junk += 1;
                    #[cfg(test)]
                    {
                        lane.seen.junked += 1;
                    }
                }
                continue;
            }
        };
        let cell = o.cell;
        let mut g = cell.lock();
        for n in 1.. {
            #[cfg(test)]
            {
                lane.seen.opened += 1;
            }
            match commit(&table, &mut g, lane, now, o, out) {
                Committed::Done => {}
                Committed::Node(o) => left.push(Handoff::Opened(o)),
                Committed::Relay(r) => relays.push(r),
            }
            if n % MAX_HOLD == 0 {
                parking_lot::MutexGuard::bump(&mut g);
            }
            match it
                .next_if(|v| matches!(v, Classified::Opened(nx) if PeerCell::same(nx.cell, cell)))
            {
                Some(Classified::Opened(nx)) => o = nx,
                _ => break,
            }
        }
    }
    // Relayed packets, each run of one destination under its cell (every
    // sender's cell released), sealed after every lock.
    #[cfg(test)]
    let relays = r.hold_relays(&table, relays);
    let mut jobs = Vec::with_capacity(relays.len());
    let mut it = relays.into_iter().peekable();
    while let Some(mut rl) = it.next() {
        let cell = rl.cell;
        let mut g = cell.lock();
        for n in 1.. {
            jobs.extend(forward_on(&table, &mut g, lane, now, rl, out));
            if n % MAX_HOLD == 0 {
                parking_lot::MutexGuard::bump(&mut g);
            }
            match it.next_if(|nx| PeerCell::same(nx.cell, cell)) {
                Some(nx) => rl = nx,
                None => break,
            }
        }
    }
    let mut released = Vec::new();
    if left.is_empty() {
        post_hints(&r, &table, lane);
    } else {
        let mut g = r.hold();
        for (n, v) in left.into_iter().enumerate() {
            match v {
                Handoff::Opened(o) => {
                    #[cfg(test)]
                    {
                        lane.seen.handed += 1;
                    }
                    g.handle_opened(now, o, out)
                }
                Handoff::Raw(r) => g.handle_raw(now, r, out),
            }
            if (n + 1) % MAX_HOLD == 0 {
                R::bump(&mut g);
            }
        }
        finish(&mut g, lane, now, out);
        released = g.take_released();
    }
    run_released(&mut r, now, released, out);
    for job in jobs {
        job.send(out);
    }
    for reply in lane.replies.drain(..) {
        reply.send(out);
    }
    lane.flush_stats(&table.env);
}

/// [`ControlLock::tun`].
pub(crate) fn tun<'b, R: Reach>(
    mut r: R,
    lane: &mut Lane,
    now: Now,
    reads: impl IntoIterator<Item = TunIn<'b>>,
    out: &mut impl Transmit,
) {
    let table = lane.begin_batch(&r);
    // Keep a slot for each read so control fallback preserves send order.
    let mut jobs: Vec<Job<'_>> = recycle(std::mem::take(&mut lane.jobs));
    let mut handed = false;
    for read in reads {
        let input = match read {
            TunIn::Packet { buf, len } => {
                Payload::Packet(buf, super::HEADROOM..super::HEADROOM + len)
            }
            TunIn::Super { packet, sp } => match Segmenter::new(packet, sp) {
                Ok(s) => Payload::Segments(s),
                Err(e) => {
                    crate::rate_limited!(DEBUG, now.mono, "", "dropping bad tun superpackets", error = %e);
                    continue;
                }
            },
        };
        let job = plan_tun(&table, lane, now, input, out);
        handed |= matches!(job, Job::Control(_));
        jobs.push(job);
    }
    let mut released = Vec::new();
    if !handed {
        post_hints(&r, &table, lane);
    } else {
        let mut g = r.hold();
        for job in &mut jobs {
            let Job::Control(input) = job else { continue };
            let input = match input {
                Payload::Packet(buf, range) => Payload::Packet(std::mem::take(buf), range.clone()),
                Payload::Segments(s) => Payload::Segments(s.clone()),
            };
            *job = g.plan_input(now, input, out).map_or(Job::None, Job::Ready);
            #[cfg(test)]
            {
                lane.seen.tun_handed += 1;
            }
        }
        finish(&mut g, lane, now, out);
        released = g.take_released();
    }
    run_released(&mut r, now, released, out);
    out.unlocked(0);
    for job in jobs.drain(..) {
        match job {
            Job::Ready(j) => j.send(&mut lane.scratch, out),
            Job::None => {}
            Job::Control(_) => unreachable!("all TUN reads planned"),
        }
    }
    lane.jobs = recycle(jobs);
    lane.flush_stats(&table.env);
}

/// Runs the public-key work control steps planned ([`super::released`]) with no
/// lock held, then commits each result under the control lock, until none
/// is left.
pub(crate) fn run_released<R: Reach>(
    r: &mut R,
    now: Now,
    mut jobs: Vec<Released>,
    out: &mut impl Transmit,
) {
    loop {
        let now_jobs = r.defer(std::mem::take(&mut jobs));
        if now_jobs.is_empty() {
            return;
        }
        let done: Vec<ReleasedDone> = now_jobs.into_iter().map(Released::run).collect();
        let mut g = r.hold();
        for (n, d) in done.into_iter().enumerate() {
            if n > 0 {
                // One commit per hold: waiters go between.
                R::bump(&mut g);
            }
            g.commit_released(now, d, out);
        }
        g.handle_queued(now, out);
        jobs = g.take_released();
    }
}

/// The end of a control hold: the lane's hints, and the path work steps
/// queued.
fn finish(g: &mut Node, lane: &mut Lane, now: Now, out: &mut impl Transmit) {
    g.apply_hints(now, &mut lane.hints);
    g.handle_queued(now, out);
}

/// Posts a lane's hints for the timer, without the control lock.
fn post_hints(r: &impl Reach, table: &KeyTable, lane: &mut Lane) {
    if table.env.hints.post(&mut lane.hints) {
        r.wake();
    }
}

/// One slot per read, preserving order across control fallback.
enum Job<'a> {
    None,
    Control(Payload<'a>),
    Ready(TunJob<'a>),
}

/// An empty vector on `v`'s allocation, for elements of another lifetime
/// (the same type otherwise, so the collect reuses the allocation in
/// place): a lane keeps a burst's vectors without borrowing its buffers.
fn recycle<T, U>(mut v: Vec<T>) -> Vec<U> {
    v.clear();
    v.into_iter().map(|_| unreachable!("cleared")).collect()
}

/// What became of a session packet on its peer's cell ([`commit`]).
pub(crate) enum Committed<'b> {
    /// Delivered or dropped.
    Done,
    /// For the node, untouched.
    Node(Opened<'b>),
    /// To relay: for the destination's cell ([`forward_on`]).
    Relay(Relay<'b>),
}

/// A packet to relay, between the sender's cell and the destination's: in
/// flight, held by neither.
pub(crate) struct Relay<'b> {
    /// Borrowed from the same batch snapshot as the sender's cell.
    cell: &'b PeerCell,
    dest: IpAddr,
    /// The sender's address, stamped on the hop.
    stamp: IpAddr,
    buf: &'b mut [u8],
    inner_len: usize,
}

/// A [`Relay`] a test holds past its batch ([`Reach::hold_relays`]): its
/// own copy of the datagram, and the table its batch classified against.
#[cfg(test)]
pub(crate) struct HeldRelay {
    table: Arc<KeyTable>,
    cell: PeerCell,
    dest: IpAddr,
    stamp: IpAddr,
    buf: Vec<u8>,
    inner_len: usize,
}

#[cfg(test)]
impl HeldRelay {
    pub(crate) fn new(table: &Arc<KeyTable>, r: Relay<'_>) -> HeldRelay {
        HeldRelay {
            table: table.clone(),
            cell: r.cell.clone(),
            dest: r.dest,
            stamp: r.stamp,
            buf: r.buf.to_vec(),
            inner_len: r.inner_len,
        }
    }

    pub(crate) fn table(&self) -> &Arc<KeyTable> {
        &self.table
    }
}

/// Forwards a held relay on its destination's cell, as [`udp`] does.
#[cfg(test)]
pub(crate) fn forward_held(h: &mut HeldRelay, lane: &mut Lane, now: Now, out: &mut impl Transmit) {
    let r = Relay {
        cell: &h.cell,
        dest: h.dest,
        stamp: h.stamp,
        buf: &mut h.buf,
        inner_len: h.inner_len,
    };
    let job = {
        let mut g = h.cell.lock();
        forward_on(&h.table, &mut g, lane, now, r, out)
    };
    if let Some(job) = job {
        job.send(out);
    }
}

/// The second half of a relay, on the destination's cell: its hop session
/// (re-checked here, under the lock it lives under: a usable direct hop of
/// a live, unretired cell, else dropped as unreachable), the frame's
/// counter, timers and accounting ([`Env::hop_frame`]), as a job to seal
/// after every lock.
fn forward_on<'b>(
    table: &KeyTable,
    d: &mut PeerData,
    lane: &mut Lane,
    now: Now,
    r: Relay<'b>,
    out: &mut impl Transmit,
) -> Option<SealJob<'b>> {
    let env = &*table.env;
    let PeerData {
        shared,
        sessions,
        hints,
        retired,
        ..
    } = d;
    // The cell came from the batch's table: retired since, the node was
    // replaced and the cell is not its to send from. Read here, under the
    // cell: the path must still hop (a sending primary over a direct
    // remote), and that session be live on the cell.
    // A step that removes a session republishes the path under the same
    // cell: a hop never names a session not live.
    #[cfg(test)]
    if let Some(id) = shared.as_ref().and_then(|sh| sh.path.load().hop(now.mono)) {
        let live = sessions
            .iter()
            .find(|s| s.local_index == id)
            .is_none_or(|s| s.live);
        crate::wiretap::seam_commit(live, "a destination's hop names a session not live");
    }
    let hop = match (*retired, shared.as_mut()) {
        (true, _) => Err("relay destination retired"),
        (false, None) => Err("relay destination gone"),
        (false, Some(sh)) => {
            let snap = sh.path.load();
            match snap.hop(now.mono) {
                None => Err("relay destination does not hop"),
                Some(id) => sessions
                    .iter_mut()
                    .find(|s| s.local_index == id && s.live)
                    .map(|hi| (hi, sh, snap))
                    .ok_or("relay destination session gone"),
            }
        }
    };
    let (hi, sh, snap) = match hop {
        Ok(h) => h,
        Err(_why) => {
            lane.stats.relay_drops += 1;
            #[cfg(test)]
            {
                crate::wiretap::seam_dropped(_why);
                let sender = r.stamp;
                crate::wiretap::relay(crate::wiretap::RelayObs::Unforwardable { sender });
            }
            crate::rate_limited!(DEBUG, now.mono, r.stamp, "dropping relay packets", from = %r.stamp, to = %r.dest, why = "unreachable");
            return None;
        }
    };
    #[cfg(test)]
    {
        crate::wiretap::seam_commit(!*retired, "relayed from a retired cell");
        let hop = snap.hop(now.mono) == Some(hi.local_index);
        crate::wiretap::seam_commit(hop, "relayed off the destination's hop");
        crate::wiretap::seam_commit(hi.live, "relayed on a session not live");
    }
    let dst = snap.direct()?;
    let (c, fresh, rekey) = env.hop_frame(
        hi,
        sh,
        &snap,
        r.stamp,
        r.buf,
        r.inner_len,
        Some(out.epoch()),
        now,
        &mut lane.stats,
    )?;
    if fresh {
        env.fresh_flow_junk(sh, dst, out);
    }
    if rekey {
        let session = hi.cs.keys().epoch();
        hints.emit(
            lane,
            now,
            Hint::Rekey {
                hid: hi.local_index,
                session,
            },
        );
    }
    lane.stats.relay_forwarded += 1;
    #[cfg(test)]
    crate::wiretap::relay(crate::wiretap::RelayObs::Forwarded {
        sender: r.stamp,
        stamp: r.stamp,
        dest: r.dest,
        direct: true,
    });
    let len = wire::RELAY_PREFIX + r.inner_len;
    Some(c.hop_job(dst, &mut r.buf[..HEADER_LEN + len + TAG_LEN], len))
}

/// Commits a session packet opened by [`KeyTable::classify_batch`] on its peer's
/// cell `d`: `None` when done here (delivered or dropped), else the
/// untouched token for the node ([`Node::handle_opened`]). The token's cell
/// must be the one held.
pub(crate) fn commit<'b>(
    table: &'b KeyTable,
    d: &mut PeerData,
    lane: &mut Lane,
    now: Now,
    o: Opened<'b>,
    out: &mut impl Transmit,
) -> Committed<'b> {
    let env = &*table.env;
    #[cfg(test)]
    let retired = d.retired;
    if d.retired || env.is_overlay_source(o.from) {
        // The node was retired or replaced since the table was loaded, or
        // the packet came from an overlay address.
        #[cfg(test)]
        if d.retired {
            crate::wiretap::seam_dropped("retired cell");
        }
        lane.stats.rx_junk += u64::from(d.retired);
        lane.stats.rx_invalid += u64::from(!d.retired);
        return Committed::Done;
    }
    let PeerData {
        shared,
        sessions,
        hints,
        ..
    } = d;
    let s = sessions.iter_mut().find(|s| s.local_index == o.local_index);
    let (Some(hi), Some(sh)) = (
        s.filter(|s| s.live && s.cs.keys().epoch() == o.session),
        shared,
    ) else {
        // Removed (or replaced) since the table was published.
        #[cfg(test)]
        crate::wiretap::seam_dropped(match d_index_holder(sessions, o.local_index) {
            Some(_) => "index reused on the cell",
            None => "session gone from the cell",
        });
        lane.stats.rx_junk += 1;
        return Committed::Done;
    };
    #[cfg(test)]
    {
        crate::wiretap::seam_commit(!retired, "committed on a retired cell");
        let same = hi.cs.keys().epoch() == o.session;
        crate::wiretap::seam_commit(same, "committed to another session");
    }
    if hi.expired(now.mono) {
        return Committed::Done;
    }
    let via = Via::direct(o.from);
    // A plan with steps goes to the node untouched (only it can commit one).
    let Plan::Local(rx) = receive::plan(
        env,
        hi,
        sh,
        via,
        true,
        now,
        o.buf,
        o.header,
        |_| None,
        false,
    ) else {
        return Committed::Node(o);
    };
    // A packet to relay: its destination, if the table names a peer for
    // it (else the node, which knows more, takes it untouched).
    let relay = match rx.kept() {
        k if k.kind == Inner::RelayForward && k.refused.is_none() => {
            let plain = &o.buf[HEADER_LEN..HEADER_LEN + k.h.plain_len];
            let to = wire::get_relay_prefix(plain)
                .filter(|_| plain.len() >= wire::RELAY_PREFIX + wire::INDEX_LEN)
                .and_then(|dest| Some((dest, table.peer(dest)?)));
            let Some(to) = to else {
                return Committed::Node(o);
            };
            Some((to, k.h.plain_len - wire::RELAY_PREFIX))
        }
        _ => None,
    };
    if !rx.commit(hi, sh, via, now, &mut lane.stats) {
        return Committed::Done;
    }
    if receive::rekey_wanted(env, hi, sh, now) {
        let h = Hint::Rekey {
            hid: hi.local_index,
            session: o.session,
        };
        hints.emit(lane, now, h);
    }
    if let Some(((dest, cell), inner_len)) = relay {
        // The verified decision, reaching `dest` as the table says (the
        // destination's cell re-checks it, [`forward_on`]).
        return match env.relay_decision(hi, dest, relay::Reach::Direct, now) {
            Forward::Send { stamp } => {
                hi.relay.saw(now.mono, dest);
                Committed::Relay(Relay {
                    cell,
                    dest,
                    stamp,
                    buf: o.buf,
                    inner_len,
                })
            }
            Forward::Drop(why) => {
                lane.stats.relay_drops += 1;
                crate::rate_limited!(DEBUG, now.mono, hi.vpn_addr(), "dropping relay packets", peer = %hi.peer(), to = %dest, why = why.as_str());
                Committed::Done
            }
        };
    }
    let cache = lane.conntrack.as_mut();
    let stats = &mut lane.stats;
    if receive::deliver(env, hi, cache, stats, rx.kept(), o.buf, now, out).is_err() {
        // A reject, if one goes back (a local plan sends it only to a
        // confirmed direct remote): planned here, sealed after every lock.
        let packet = receive::plaintext(rx.kept(), o.buf);
        let snap = rx.kept().snap;
        if let Some((reply, rekey)) = env.reply(hi, sh, &snap, packet, now, stats, out) {
            lane.replies.push(reply);
            if rekey {
                let h = Hint::Rekey {
                    hid: hi.local_index,
                    session: o.session,
                };
                hints.emit(lane, now, h);
            }
        }
    }
    Committed::Done
}

/// The live session holding `index` on a cell (a test witness).
#[cfg(test)]
fn d_index_holder(sessions: &[super::session::Session], index: u32) -> Option<u64> {
    sessions
        .iter()
        .find(|s| s.local_index == index && s.live)
        .map(|s| s.cs.keys().epoch())
}

/// Both packet forms take the same route, peer lock and firewall check.
/// Only padding and counter reservation depend on segmentation.
fn plan_tun<'a>(
    table: &KeyTable,
    lane: &mut Lane,
    now: Now,
    input: Payload<'a>,
    out: &mut impl Transmit,
) -> Job<'a> {
    use super::inside::Target;
    let env = &*table.env;
    if table.retired {
        return Job::None;
    }
    let Some(packet) = input.bytes() else {
        return Job::None;
    };
    let Some((fw, dest)) = env.inside_prelude(&mut lane.stats, packet) else {
        return Job::None;
    };
    let vpn = match env.target(dest) {
        Target::Peer(vpn) => vpn,
        Target::Unroutable if matches!(input, Payload::Packet(..)) => {
            env.reject_inside(packet, &mut lane.reject, out);
            return Job::None;
        }
        _ => return Job::Control(input),
    };
    let Some(cell) = table.peer(vpn) else {
        return Job::Control(input);
    };
    let mut g = cell.lock();
    if g.retired {
        return Job::None;
    }
    // Only a live direct path with no pending machine steps can commit
    // locally. Leave the input and peer untouched until this is known.
    let PeerData {
        shared,
        sessions,
        hints,
        ..
    } = &mut *g;
    let Some(sh) = shared else {
        return Job::Control(input);
    };
    let snap = sh.path.load();
    let (Some(hid), Some(dst)) = (snap.sending(now.mono), snap.direct()) else {
        return Job::Control(input);
    };
    let Some(hi) = sessions.iter_mut().find(|s| s.local_index == hid && s.live) else {
        return Job::Control(input);
    };
    let Wants::Clear(clear) = env.send_wants(sh, &snap, now) else {
        return Job::Control(input);
    };
    let session = hi.cs.keys().epoch();
    if !env.settings.am_lighthouse && sh.timers.take_armed() {
        hints.emit(lane, now, Hint::Path { hid, session });
    }
    if !env.filter_out(
        hi,
        lane.conntrack.as_mut(),
        &mut lane.stats,
        now,
        &fw,
        dest,
        packet,
        &mut lane.reject,
        out,
    ) {
        return Job::None;
    }
    let Some(padded) = env.pad_inside(input, now, &mut lane.stats) else {
        return Job::None;
    };
    if env.rekey_on_send(hi, sh, now) {
        hints.emit(lane, now, Hint::Rekey { hid, session });
    }
    env.send_direct(clear, hi, sh, &snap, dst, padded, now, &mut lane.stats, out)
        .map_or(Job::None, Job::Ready)
}
