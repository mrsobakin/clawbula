//! Node integration for the session state machine ([`crate::node::tunnel`]):
//! feeds events under `control`, builds its snapshots, and executes actions.
//!
//! Each peer's machine is keyed by its primary VPN address, or by the dialed
//! target address until message 2 reveals its certificate.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use clawbula_machines::jitter_range;
use clawbula_machines::node::{Direct, round_direct};

#[cfg(test)]
use crate::node::HostSummary;
use crate::node::conn_state::REJECT_AFTER;
use crate::node::handshake::{Hello, Pending, PendingIndexes, Round};
use crate::node::hostmap::HostMap;
use crate::node::path::role_preference;
use crate::node::peer::PeerState;
use crate::node::peer::io::{Brought, Decided};
use crate::node::session::{PeerShared, PeerTimers, Session};
use crate::node::settings::HandshakeConfig;
use crate::node::timer_wheel::TimerWheel;
use crate::node::tunnel::{self, Action, Built, CHECK_INTERVAL, End, Event, Order, Scope, Timing};
use crate::node::{Control, Env, PkiSnapshot, Stats, Transmit, events};
use crate::book::Book;
use crate::config::Level;
use crate::handshake::cert_request;
use crate::logging::List;
use crate::time::Now;

/// Per-peer machines keyed by primary VPN address (or dialed address while
/// connecting, see [`Env::tunnel_key`]). Box the large machines so
/// growing the map only moves pointers.
pub(crate) struct Tunnels {
    pub map: HashMap<IpAddr, Box<PeerState>>,
    pub timer: TimerWheel<IpAddr>,
    timing: Timing,
}

impl Tunnels {
    pub fn new(cfg: HandshakeConfig) -> Tunnels {
        let timing = Timing::new(cfg.try_interval, cfg.retries);
        Tunnels {
            map: HashMap::new(),
            timer: TimerWheel::new(
                Duration::from_millis(50),
                cfg.timeout() + jitter_range(CHECK_INTERVAL, tunnel::CHECK_JITTER).1,
            ),
            timing,
        }
    }

    /// `key`'s peer, created if missing.
    pub fn entry(&mut self, key: IpAddr) -> &mut PeerState {
        self.map
            .entry(key)
            .or_insert_with(|| Box::new(PeerState::new(self.timing)))
    }

    pub fn get(&self, key: IpAddr) -> Option<&PeerState> {
        self.map.get(&key).map(Box::as_ref)
    }

    pub fn get_mut(&mut self, key: IpAddr) -> Option<&mut PeerState> {
        self.map.get_mut(&key).map(Box::as_mut)
    }

    pub fn attempting(&self, vpn: IpAddr) -> bool {
        self.get(vpn)
            .is_some_and(|st| st.peer.tunnel().attempting())
    }

    pub fn pending(&mut self, vpn: IpAddr) -> Option<&mut Pending> {
        self.get_mut(vpn)?.pending()
    }

    pub fn answers(&self, vpn: IpAddr, theirs: Order) -> bool {
        self.get(vpn).map(|st| st.peer.tunnel().answers(theirs)) != Some(false)
    }

    /// Returns the unconfirmed responder session waiting for its first packet, if any.
    pub fn answered(&self, vpn: IpAddr) -> Option<u32> {
        self.get(vpn)?.peer.tunnel().answered()
    }
}

impl Control {
    /// Session `id` and its peer's shared state, borrowed together.
    #[inline]
    pub(crate) fn sp(&mut self, id: u32) -> Option<(&mut Session, &mut PeerShared)> {
        self.hostmap.sp(id)
    }

    /// The data-path snapshot of session `id`'s peer.
    #[inline]
    pub(crate) fn snap_of(&self, id: u32) -> Option<crate::node::path::Snapshot> {
        Some(self.shared_of(id)?.path.load())
    }

    #[inline]
    pub(crate) fn shared_of(&self, id: u32) -> Option<&PeerShared> {
        self.hostmap.shared(self.hostmap.entry(id)?.vpn)
    }

    #[inline]
    pub(crate) fn shared_of_mut(&mut self, id: u32) -> Option<&mut PeerShared> {
        let vpn = self.hostmap.entry(id)?.vpn;
        self.hostmap.shared_mut(vpn)
    }
}

impl Env {
    /// The session machine's view of a peer at `now`: the facts of its
    /// sessions (and of a `brought` one), and its timers.
    pub(crate) fn tunnel_snapshot(
        &self,
        ctl: &Control,
        now: Now,
        st: &PeerState,
        data: Option<&crate::node::cells::PeerData>,
        brought: Option<u32>,
    ) -> tunnel::Snapshot {
        // Certificate validity is only read by the periodic check, and is the
        // one costly fact; a check never becomes due during a step.
        let check = st.peer.tunnel().check_due(now.mono);
        let timers = data.and_then(|d| d.shared.as_ref()).map(|sh| &sh.timers);
        let facts = |s: &Session| tunnel::Facts {
            id: s.local_index,
            initiator: s.cs.initiator,
            created: s.created,
            from: s.from,
            cands: s.cands,
            epoch: s.peer_epoch,
            last_rx: s.last_rx(),
            expires: s.reject_at(),
            spent: s.cs.message_counter() >= REJECT_AFTER,
            invalid: check
                .then(|| self.is_invalid_certificate(ctl, now, s))
                .flatten(),
        };
        tunnel::Snapshot {
            sessions: st
                .sessions()
                .chain(brought)
                .filter_map(|id| data?.session(id))
                .map(facts)
                .collect(),
            dead_since: timers.and_then(PeerTimers::dead_since),
            keepalive_since: timers.and_then(PeerTimers::keepalive_since),
            // Clamp the traffic stamps so the snapshot is well-formed
            // (`wf`: no traffic from the future), which the calmness proofs
            // assume.
            last_tx: timers
                .and_then(PeerTimers::last_tx)
                .map(|t| t.min(now.mono)),
            last_peer_rx: timers
                .and_then(PeerTimers::last_rx)
                .map(|t| t.min(now.mono)),
        }
    }
}

/// Builds a handshake round ([`Action::Build`]): message 1 if the address
/// book holds a usable key for the peer, a certificate request if not, and
/// both from an attempt's second message 1 on ([`Round::ask`]). Nothing while
/// the initial book sync holds the peer back ([`Node::sync_holds`]).
struct RoundBuilder<'a> {
    node: &'a Env,
    now: Now,
    vpn: IpAddr,
    pki: std::sync::Arc<PkiSnapshot>,
    pending: &'a PendingIndexes,
    hostmap: &'a HostMap,
    book: &'a Book,
    lighthouse: &'a crate::lighthouse::Lighthouse,
    hs_time: &'a mut u64,
    stats: &'a mut Stats,
    /// Our path decision epoch toward the peer ([`Env::path_epoch`]).
    epoch: u16,
    /// Held back by the initial book sync.
    held: bool,
    /// Message 1 rounds this attempt already built ([`Pending::msg1_rounds`]).
    msg1_rounds: u8,
}

impl RoundBuilder<'_> {
    /// Builds a certificate request whose derived reply ID is unused and not `taken`.
    fn ask(
        &mut self,
        psk: &crate::crypto::Psk,
        taken: Option<u32>,
    ) -> Option<(Box<cert_request::Pending>, Vec<u8>)> {
        for _ in 0..32 {
            // The same range as heads and tails, and always room for the reply.
            let len = crate::random::in_range(crate::wire::HS_FLOOR, crate::wire::MSG1_MAX);
            let (req, msg) = cert_request::request(psk, self.vpn, self.now.unix_secs(), len);
            if Some(req.id) != taken
                && crate::node::handshake::index_free(self.pending, self.hostmap, req.id)
            {
                #[cfg(test)]
                crate::wiretap::record(crate::wiretap::Sent::CertRequest, &msg);
                return Some((Box::new(req), msg));
            }
        }
        None
    }

    fn cert_request(&mut self, psk: &crate::crypto::Psk) -> Option<(Built, Round)> {
        let (req, msg) = self.ask(psk, None)?;
        let built = Built {
            index: req.id,
            order: None,
        };
        let round = Round {
            hello: Hello::CertRequest(req),
            first: msg,
            second: None,
            ask: None,
            half: None,
        };
        Some((built, round))
    }

    /// Plans the round for try `tries` of attempt `build`: a certificate
    /// request at once, or message 1 to build with the control lock
    /// released ([`crate::node::released::Msg1Job`], its index reserved by the
    /// caller), or nothing.
    fn plan(&mut self, tries: u8, build: u64) -> Planned {
        let pki = self.pki.clone();
        if self.held {
            self.stats.handshakes_held += 1;
            tracing::trace!(peer = %self.vpn, "handshake held: waiting for the initial address book sync");
            return Planned::Nothing;
        }
        let psk = pki.credential.psks.for_attempt(u32::from(tries).max(1));
        let Some(rs) = self
            .node
            .peer_entry(self.book, self.vpn, self.now)
            .and_then(|e| crate::crypto::dh::key_from_slice(e.public_key()))
        else {
            return self
                .cert_request(psk)
                .map_or(Planned::Nothing, Planned::Now);
        };
        let level = self.node.peer_level(self.book, self.vpn, self.now);
        if level == Level::None {
            return Planned::Nothing;
        }
        let Some(index) = crate::node::handshake::allocate_index(self.pending, self.hostmap) else {
            return Planned::Nothing;
        };
        let time = crate::node::handshake::next_handshake_time(self.hs_time, self.now);
        let cands = if clawbula_machines::isolation::shares_candidates(level) {
            self.lighthouse.own_candidates()
        } else {
            Vec::new()
        };
        let role = role_preference(
            self.node.settings.am_lighthouse,
            self.lighthouse.is_static_host(self.vpn),
        );
        // From the second message 1 on (the first went unanswered), attach a
        // parallel cert request so a peer that took a new key (and a newer
        // certificate) while we were away replies with it, even without a
        // lighthouse.
        let ask = if self.msg1_rounds >= 1 {
            self.ask(psk, Some(index))
        } else {
            None
        };
        Planned::Later(crate::node::released::Msg1Job {
            vpn: self.vpn,
            tries,
            build,
            psk: psk.clone(),
            pki,
            rs,
            index,
            hello: (time, role, self.epoch),
            cands,
            ask,
        })
    }
}

/// What [`RoundBuilder::plan`] made of a round.
enum Planned {
    Nothing,
    /// Built at once (a certificate request).
    Now((Built, Round)),
    /// Message 1, to build with the control lock released.
    Later(crate::node::released::Msg1Job),
}

impl Env {
    /// Resolves `vpn` to its peer's primary VPN address if any session holds it.
    pub(crate) fn tunnel_key(&self, ctl: &Control, vpn: IpAddr) -> IpAddr {
        ctl.hostmap
            .first_session(vpn)
            .and_then(|id| ctl.hostmap.entry(id))
            .map_or(vpn, |e| e.vpn)
    }

    pub(crate) fn tunnel_event(
        &self,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        ev: Event,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        self.tunnel_event_with(ctl, now, key, ev, Brought::default(), out)
    }

    /// Feeds `ev` handing over `brought` session or round payload.
    pub(crate) fn tunnel_event_with(
        &self,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        ev: Event,
        brought: Brought,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        let mut step = crate::node::peer::io::Step::begin(self, ctl, now, key, None, brought);
        step.event(ctl, crate::node::peer::Event::Tunnel(ev));
        self.finish_step(ctl, step, out)
    }

    /// Feeds `ev` handing over session `hi` (`Answered`, `Install`,
    /// `Completed`), already in the peer's cell.
    pub(crate) fn tunnel_event_on(
        &self,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        ev: Event,
        hi: u32,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        let brought = Brought {
            session: Some(hi),
            round: None,
        };
        self.tunnel_event_with(ctl, now, key, ev, brought, out)
    }

    /// Executes one session-machine action using `d` and `t`, what the
    /// action's IDs stood for when it was taken.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tunnel_action(
        &self,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        d: &mut Decided,
        a: Action,
        gone: &mut Option<u32>,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        let named = d.session(&a);
        #[cfg(test)]
        {
            use crate::wiretap::{SessionObs, session};
            let id = |hi: &Session| {
                let fingerprint = hi.cs.keys().observation.2;
                if hi.cs.initiator {
                    (hi.local_index, hi.remote_index, fingerprint)
                } else {
                    (hi.remote_index, hi.local_index, fingerprint)
                }
            };
            match (&a, named.and_then(|n| ctl.hostmap.get(n))) {
                (Action::Installed(_), Some(hi)) => {
                    let expires = hi
                        .reject_at()
                        .unwrap_or(now.mono + std::time::Duration::from_secs(1 << 30));
                    let initiator = hi.cs.initiator;
                    session(
                        key,
                        SessionObs::Installed {
                            s: id(hi),
                            expires,
                            initiator,
                        },
                    );
                }
                (Action::Removed { why, .. }, Some(s)) => session(
                    key,
                    SessionObs::Removed {
                        s: id(s),
                        evicted: *why == tunnel::Why::Evicted,
                    },
                ),
                (Action::Primary(_), p) => session(key, SessionObs::Primary { s: p.map(id) }),
                (Action::Rekeying { why }, _) => session(key, SessionObs::Rekeying { why: *why }),
                _ => {}
            }
        }
        match a {
            Action::Build { tries } => {
                let held = self.sync_holds(ctl, key);
                let epoch = self.path_epoch(ctl, key);
                // This build's number: the attempt's identity for a build
                // committed later ([`crate::node::released`]).
                let build = ctl.hs.alloc_build();
                let msg1_rounds = ctl.tunnels.pending(key).map_or(0, |p| {
                    p.build = build;
                    p.msg1_rounds
                });
                let planned = RoundBuilder {
                    node: self,
                    now,
                    vpn: key,
                    pki: self.pki.clone(),
                    pending: &ctl.hs.by_index,
                    hostmap: &ctl.hostmap,
                    book: &ctl.book.table,
                    lighthouse: &ctl.lighthouse,
                    hs_time: &mut ctl.hs.time,
                    stats: &mut ctl.stats,
                    epoch,
                    held,
                    msg1_rounds,
                }
                .plan(tries, build);
                let built = match planned {
                    Planned::Later(job) => {
                        ctl.hs.by_index.reserve(job.index);
                        ctl.released.push(crate::node::released::Job::Msg1(Box::new(job)));
                        // `Built` comes with the commit.
                        return None;
                    }
                    Planned::Now(b) => Some(b),
                    Planned::Nothing => None,
                };
                let (round, payload) = built.unzip();
                let brought = Brought {
                    session: None,
                    round: payload,
                };
                let ev = Event::Built { tries, round };
                return self.tunnel_event_with(ctl, now, key, ev, brought, out);
            }
            Action::Send {
                round,
                tries,
                scope,
            } => {
                self.send_round(ctl, now, key, d.snapshot(), round, tries, scope, out);
            }
            Action::Opened(index) => {
                let st = ctl.tunnels.get_mut(key)?;
                let round = st.round(index)?;
                let cert = matches!(round.hello, Hello::CertRequest(_));
                let ask = round.ask.as_ref().map(|(req, _)| req.id);
                ctl.hs.by_index.insert(index, key, cert);
                if let Some(p) = st.pending() {
                    if let Some(old) = std::mem::replace(&mut p.asked, ask) {
                        ctl.hs.by_index.unlist(old, key);
                    }
                    if let Some(id) = ask {
                        ctl.hs.by_index.insert(id, key, true);
                    }
                }
                ctl.deadline_moved();
            }
            Action::Shut(index) => ctl.hs.by_index.unlist(index, key),
            Action::Rekeying { why } => {
                ctl.stats.rekeys_started += 1;
                match ctl.hostmap.session_by_vpn(key) {
                    Some(hi) => tracing::debug!(
                        peer = %hi.peer(),
                        age = %crate::logging::Dur(now.mono.saturating_duration_since(hi.created)),
                        reason = %why,
                        "rekeying"
                    ),
                    None => tracing::debug!(peer = %key, reason = %why, "rekeying"),
                }
            }
            Action::Done { end, .. } => {
                let payload = d.done.take().unwrap_or_default();
                let on = named;
                if let Some(id) = payload.asked {
                    ctl.hs.by_index.unlist(id, key);
                }
                match end {
                    End::GaveUp {
                        tries,
                        started,
                        rekey,
                    } => {
                        ctl.stats.handshakes_timed_out += 1;
                        if !payload.packet_store.is_empty() {
                            tracing::trace!(peer = %key, count = payload.packet_store.len(), "dropping the queued packets");
                        }
                        let addrs = self
                            .peer_entry(&ctl.book.table, key, now)
                            .map(|e| vec![e.addr()])
                            .unwrap_or_else(|| vec![key]);
                        let lighthouse = ctl.lighthouse.is_any_lighthouse_addr(&addrs);
                        if lighthouse && self.heard_nothing_since(ctl, started) {
                            ctl.deaf = true;
                        }
                        events::log_unreachable(
                            &mut ctl.unreachable,
                            events::TimedOut {
                                vpn: key,
                                lighthouse,
                                tried: &payload.last_remotes,
                                relays: payload.last_relays.len(),
                                attempts: u32::from(tries),
                                after: now.mono.saturating_duration_since(started),
                                rekey,
                            },
                        );
                    }
                    End::Elsewhere => return Some(payload),
                    End::Completed | End::Superseded => {
                        if let Some(hid) = on
                            && !payload.packet_store.is_empty()
                        {
                            if let Some(hi) = ctl.hostmap.get(hid) {
                                tracing::trace!(peer = %hi.peer(), count = payload.packet_store.len(), "sending the queued packets");
                            }
                            let snap = d.snap(ctl, hid);
                            self.flush_cached_packets(
                                ctl,
                                now,
                                hid,
                                &snap,
                                payload.packet_store,
                                out,
                            );
                        }
                    }
                }
            }
            Action::Installed(_) => {
                if let Some(hi) = named {
                    ctl.hostmap.install(hi);
                }
            }
            Action::Removed { why, .. } => {
                let sid = named?;
                ctl.stats.tunnels_closed += 1;
                let s = ctl.hostmap.get(sid)?;
                let vpn = s.vpn_addrs[0];
                let primary = ctl.hostmap.by_vpn_addr(vpn) == Some(sid);
                if why == tunnel::Why::Expired {
                    tracing::debug!(peer = %s.peer(), local_index = s.local_index, primary, "session expired");
                } else if let tunnel::Why::Invalid(_) = why {
                    tracing::info!(peer = %s.peer(), local_index = s.local_index, fingerprint = %s.cs.peer_cert.fingerprint, reason = %why, "session removed");
                } else {
                    tracing::debug!(peer = %s.peer(), local_index = s.local_index, primary, reason = %why, "session removed");
                }
                let peer_id = s.cs.peer_id;
                if why == tunnel::Why::Expired {
                    ctl.stats.sessions_expired += 1;
                }
                ctl.hostmap.remove(sid);
                if matches!(why, tunnel::Why::Invalid(_)) {
                    self.firewall.flush_peer(peer_id);
                }
                if ctl.hostmap.by_vpn_addr(vpn).is_none() {
                    self.sync_peer_gone(ctl, vpn);
                }
                self.settle_reply(ctl, sid);
                if let Some(old) = gone.replace(sid) {
                    ctl.hostmap.discard(old);
                }
            }
            // The data path sends via the peer's `Snapshot`; hostmap maps VPN
            // addresses to the peer and stays in sync.
            Action::Primary(_) => match named {
                Some(hi) => {
                    ctl.hostmap.set_primary(hi);
                    if let Some(h) = ctl.hostmap.get(hi) {
                        tracing::debug!(peer = %h.peer(), local_index = h.local_index, "sending on this session");
                    }
                }
                None => ctl.hostmap.clear_primary(key),
            },
            // Carried by the peer's `Snapshot` (`PeerState`).
            Action::Top(_) => {}
            Action::Test(_) => {
                let hi = named?;
                let mut buf = vec![0u8; 128];
                let snap = d.snap(ctl, hi);
                self.send_test_request(ctl, now, hi, &snap, &mut buf, out);
            }
            Action::Keepalive(_) => {
                let hi = named?;
                if let Some(h) = ctl.hostmap.get(hi) {
                    tracing::trace!(peer = %h.peer(), "sending a keepalive");
                }
                let mut buf = vec![0u8; 128];
                let snap = d.snap(ctl, hi);
                self.send_keepalive(ctl, now, hi, &snap, &mut buf, out);
            }
            Action::Dead { disarm } => {
                let t = ctl.hostmap.shared_mut(key).map(|s| &mut s.timers);
                if let Some(t) = t {
                    if disarm {
                        // Only disarm the exact arming this step judged,
                        // preserving any newer arming.
                        debug_assert!(d.facts.dead_since.is_some(), "the timer fired unread");
                        if let Some(armed) = d.facts.dead_since {
                            t.disarm(armed);
                        }
                        match t.last_rx() {
                            Some(silent) => {
                                tracing::debug!(peer = %key, silent_for = %crate::logging::Dur(now.mono.saturating_duration_since(silent)), "peer did not answer")
                            }
                            None => tracing::debug!(peer = %key, "peer did not answer"),
                        }
                    }
                    t.mark_dead(now.mono);
                }
            }
            Action::Down { why } => {
                // Drop shared state with the last session so the next session
                // starts clean. `Down` fires iff no session remains
                // (`slot_safety`), and clearing traffic timestamps after `Down`
                // is permitted by the calmness environment (`calm_env`).
                let up_since = ctl
                    .hostmap
                    .held_mut(key)
                    .and_then(|d| d.shared.take())
                    .and_then(|sh| sh.up_since());
                ctl.hostmap.prune(key);
                let hid = gone.take()?;
                let addrs = ctl.hostmap.get(hid).map(|h| h.vpn_addrs.clone());
                let last = addrs
                    .as_ref()
                    .is_some_and(|a| ctl.hostmap.first_session(a[0]).is_none());
                if last {
                    self.log_tunnel_down(ctl, now, hid, up_since, why);
                    if let Some(a) = &addrs {
                        ctl.lighthouse.delete_vpn_addrs(a);
                    }
                }
                ctl.hostmap.discard(hid);
            }
        }
        None
    }

    /// Sends retry round `tries` (message 1 and/or cert request) to candidate
    /// direct addresses and through every connected lighthouse relay.
    #[allow(clippy::too_many_arguments)]
    fn send_round(
        &self,
        ctl: &mut Control,
        now: Now,
        vpn: IpAddr,
        snap: Option<&crate::node::path::Snapshot>,
        round: u32,
        tries: u8,
        scope: Scope,
        out: &mut dyn Transmit,
    ) {
        // Every destination gets its first datagrams (head, certificate
        // requests) before any gets a tail, so a tail never overtakes its
        // head on the same path and heads reach every path promptly.
        let Some(st) = ctl.tunnels.get_mut(vpn) else {
            return;
        };
        let Some(r) = st.round(round) else { return };
        let mut firsts = vec![r.first.clone()];
        firsts.extend(r.ask.as_ref().map(|(_, msg)| msg.clone()));
        let second = r.second.clone();
        let Some(p) = st.pending() else { return };
        let remotes = p.remotes.get_or_insert_with(|| vec![vpn]).clone();
        let primary = snap.and_then(|s| s.primary);
        let level = self.sending_level(&ctl.book.table, vpn, now);
        let remote = snap.and_then(|s| s.direct());
        let remote_addrs = match round_direct(level, scope, primary.is_some(), remote) {
            Direct::Nowhere => Vec::new(),
            Direct::To(r) => vec![r],
            Direct::Known { remembered } => {
                let mut a = ctl.lighthouse.remote_addrs(&remotes);
                if let (true, Some(hi)) = (remembered, primary) {
                    let mine = self
                        .with_path(ctl, hi.id, |m| m.remembered())
                        .unwrap_or_default();
                    a.extend(mine.into_iter().flatten());
                    crate::node::path::sort_addrs(&mut a);
                }
                a
            }
        };
        let n = tries;
        let hint = ctl.tunnels.pending(vpn).is_some_and(|p| {
            p.last_remotes = remote_addrs.clone();
            let hint = n as i64 >= crate::node::handshake::PSK_HINT_AFTER
                && !p.hinted
                && !remote_addrs.is_empty();
            p.hinted |= hint;
            hint
        });
        if hint {
            crate::rate_limited!(
                INFO,
                now.mono,
                vpn,
                "no answer to handshakes yet; if the peer is up, check that it uses the same pre-shared keys (compare the network ids), that it speaks our protocol version, that its overlay address is the one we have for it, and that both clocks are right (a peer drops a handshake stamped more than 5 minutes from its own clock)",
                peer = %vpn,
                attempts = n,
                network_id = %self.pki.credential.psks.network_id()
            );
        }
        let settings = &self.settings;
        for addr in &remote_addrs {
            settings.junk.send(|d| out.send_udp(*addr, d));
            for msg in &firsts {
                out.send_udp(*addr, msg);
            }
        }
        tracing::debug!(peer = %vpn, attempt = n, to = %List(&remote_addrs), rekey = scope == Scope::Remote, "handshake sent");
        let relays = self.relays_for(&ctl.lighthouse.remote_vpn_addrs(&remotes));
        let mut hops = Vec::new();
        let prior = ctl
            .tunnels
            .pending(vpn)
            .map(|p| std::mem::replace(&mut p.last_relays, relays.clone()))
            .unwrap_or_default();
        if !relays.is_empty() {
            if relays != prior {
                tracing::debug!(peer = %vpn, relays = %List(&relays), "trying relays");
            }
            for &relay in &relays {
                if relay == vpn || self.pki.state.is_vpn_addr(relay) {
                    continue;
                }
                match self.relay_hop(ctl, relay, now.mono) {
                    Some(via) => {
                        for msg in &firsts {
                            self.send_via(ctl, now, &via, vpn, msg, out);
                        }
                        hops.push(via);
                    }
                    None => self.queue_relay_connect(ctl, now, relay),
                }
            }
        }
        if let Some(tail) = &second {
            for addr in &remote_addrs {
                out.send_udp(*addr, tail);
            }
            for via in &hops {
                self.send_via(ctl, now, via, vpn, tail, out);
            }
        }
    }

    pub(crate) fn tunnels_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        ctl.tunnels.timer.advance(now.mono);
        let mut due = Vec::new();
        let mut seen = std::collections::HashSet::new();
        while ctl.timer_left > 0
            && let Some(k) = ctl.tunnels.timer.purge()
        {
            if seen.insert(k) {
                due.push(k);
                ctl.timer_left -= 1;
            }
        }
        for k in due {
            if ctl
                .tunnels
                .get(k)
                .and_then(|st| st.peer.tunnel().next_wake())
                .is_some_and(|w| w <= now.mono)
            {
                self.tunnel_event(ctl, now, k, Event::Tick, out);
            }
            // Peer by peer (see `Env::timeout`).
            ctl.hostmap.release();
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_summaries(
        &self,
        ctl: &Control,
        only: Option<IpAddr>,
    ) -> Vec<HostSummary> {
        ctl.tunnels
            .map
            .iter()
            .filter(|(k, _)| only.is_none_or(|o| o == **k))
            .filter_map(|(k, st)| {
                let m = st.peer.tunnel();
                m.attempting().then(|| {
                    let remotes = st.payload().and_then(|p| p.remotes.as_ref());
                    (
                        *k,
                        m.open_round(),
                        remotes.map(|r| ctl.lighthouse.remote_addrs(r)),
                    )
                })
            })
            .map(|(k, round, addrs)| HostSummary {
                vpn_addrs: vec![k],
                local_index: round.unwrap_or(0),
                remote_index: 0,
                remote_addrs: addrs.unwrap_or_default(),
                cert: None,
                message_counter: 0,
                current_remote: None,
                current_relay: None,
                current_relays_through_me: Vec::new(),
                psk_id: None,
            })
            .collect()
    }
}
