//! Node integration for the session state machine ([`super::tunnel`]):
//! feeds events under `control`, builds its snapshots, and executes actions.
//!
//! Each peer's machine is keyed by its primary VPN address, or by the dialed
//! target address until message 2 reveals its certificate.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use clawbula_machines::jitter_range;
use clawbula_machines::node::{Direct, round_direct};
use parking_lot::RwLock;

#[cfg(test)]
use super::HostSummary;
use super::conn_state::{REHANDSHAKE_AFTER_MESSAGES, REJECT_AFTER};
use super::handshake_mgr::{Hello, Pending, PendingIndexes, Round};
use super::path::role_preference;
use super::peer::{PeerEntry, PeerState, Tracked};
use super::peer_io::{Brought, Decided};
use super::session::{PeerTimers, Session};
use super::settings::HandshakeConfig;
use super::timer_wheel::TimerWheel;
use super::tunnel::{self, Action, Built, CHECK_INTERVAL, End, Event, Order, Scope, Timing};
use super::{Control, Node, PkiSnapshot, Transmit, events, inc};
use crate::book::Book;
use crate::config::Level;
use crate::handshake::{Initiator, Pad, cert_request};
use crate::logging::List;
use crate::time::Now;

/// Per-peer machines keyed by primary VPN address (or dialed address while
/// connecting; see [`Node::tunnel_key`]).
pub(crate) struct Tunnels {
    /// Mutated only through [`Tunnels::entry`] and [`Tunnels::remove`].
    pub map: HashMap<IpAddr, Arc<PeerEntry>>,
    /// Mirror of `map` allowing the data path to join running attempts without
    /// taking `control` ([`Node::join_attempt`]).
    shared: Arc<RwLock<HashMap<IpAddr, Arc<PeerEntry>>>>,
    pub timer: TimerWheel<IpAddr>,
    timing: Timing,
}

impl Tunnels {
    pub fn new(cfg: HandshakeConfig) -> Tunnels {
        let timing = Timing::new(cfg.try_interval, cfg.retries);
        Tunnels {
            map: HashMap::new(),
            shared: Default::default(),
            timer: TimerWheel::new(
                Duration::from_millis(50),
                cfg.timeout() + jitter_range(CHECK_INTERVAL, tunnel::CHECK_JITTER).1,
            ),
            timing,
        }
    }

    pub(crate) fn shared(&self) -> Arc<RwLock<HashMap<IpAddr, Arc<PeerEntry>>>> {
        self.shared.clone()
    }

    pub fn entry(&mut self, key: IpAddr) -> Arc<PeerEntry> {
        let timing = self.timing;
        let shared = &self.shared;
        self.map
            .entry(key)
            .or_insert_with(|| {
                let e = PeerEntry::new(timing);
                shared.write().insert(key, e.clone());
                e
            })
            .clone()
    }

    pub fn remove(&mut self, key: IpAddr, entry: &Arc<PeerEntry>) {
        if self.map.get(&key).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            self.map.remove(&key);
            self.shared.write().remove(&key);
        }
    }

    pub(crate) fn with<T>(&self, vpn: IpAddr, f: impl FnOnce(&mut PeerState) -> T) -> Option<T> {
        Some(self.map.get(&vpn)?.with(f))
    }

    pub fn attempting(&self, vpn: IpAddr) -> bool {
        self.with(vpn, |st| st.peer.tunnel().attempting()) == Some(true)
    }

    pub fn pending<T>(&self, vpn: IpAddr, f: impl FnOnce(&mut Pending) -> T) -> Option<T> {
        self.with(vpn, |st| st.pending().map(f)).flatten()
    }

    pub fn answers(&self, vpn: IpAddr, theirs: Order) -> bool {
        self.with(vpn, |st| st.peer.tunnel().answers(theirs)) != Some(false)
    }

    /// Returns the unconfirmed responder session waiting for its first packet, if any.
    pub fn answered(&self, vpn: IpAddr) -> Option<Arc<Session>> {
        self.with(vpn, |st| {
            let id = st.peer.tunnel().answered()?;
            st.session(id).cloned()
        })
        .flatten()
    }
}

impl Node {
    /// The session machine's view of a peer at `now`: the facts of its
    /// sessions (and of a `brought` one), and its timers.
    pub(crate) fn tunnel_snapshot(
        &self,
        now: Now,
        st: &PeerState,
        timers: Option<&PeerTimers>,
        brought: Option<&Arc<Session>>,
    ) -> tunnel::Snapshot {
        // Certificate validity is only read by the periodic check, and is the
        // one costly fact; a check never becomes due during a step.
        let check = st.peer.tunnel().check_due(now.mono);
        let facts = |s: &Session| {
            let counter = s.cs.message_counter();
            tunnel::Facts {
                id: s.local_index,
                initiator: s.cs.initiator,
                created: s.created,
                from: s.from,
                cands: s.cands,
                last_rx: s.last_rx(),
                expires: s.reject_at(),
                spent: counter >= REJECT_AFTER,
                invalid: check.then(|| self.is_invalid_certificate(now, s)).flatten(),
                counter_rekey: counter >= REHANDSHAKE_AFTER_MESSAGES,
            }
        };
        tunnel::Snapshot {
            sessions: st
                .sessions()
                .iter()
                .chain(brought)
                .map(|s| facts(s))
                .collect(),
            dead_since: timers.and_then(PeerTimers::dead_since),
            keepalive_since: timers.and_then(PeerTimers::keepalive_since),
            // Workers stamp these concurrently, possibly after `now` was
            // taken: clamp them so the snapshot is well-formed (`wf`: no
            // traffic from the future), which the calmness proofs assume.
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
    node: &'a Node,
    now: Now,
    vpn: IpAddr,
    pki: Arc<PkiSnapshot>,
    pending: &'a PendingIndexes,
    book: &'a Book,
    lighthouse: &'a crate::lighthouse::Lighthouse,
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
            if Some(req.id) != taken && self.node.index_free(self.pending, req.id) {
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

    fn build(&mut self, tries: u8) -> Option<(Built, Round)> {
        let pki = self.pki.clone();
        if self.held {
            inc(&self.node.stats.handshakes_held);
            tracing::trace!(peer = %self.vpn, "handshake held: waiting for the initial address book sync");
            return None;
        }
        let psk = pki.credential.psks.for_attempt(u32::from(tries).max(1));
        let Some(rs) = self
            .node
            .peer_entry(self.book, self.vpn, self.now)
            .and_then(|e| crate::crypto::dh::key_from_slice(e.public_key()))
        else {
            return self.cert_request(psk);
        };
        let level = self.node.peer_level(self.book, self.vpn, self.now);
        if level == Level::None {
            return None;
        }
        let index = self.node.allocate_index(self.pending)?;
        let time = self.node.next_handshake_time(self.now);
        let cred = &pki.credential;
        let cands = if clawbula_machines::isolation::shares_candidates(level) {
            self.lighthouse.own_candidates()
        } else {
            Vec::new()
        };
        let (init, head, tail) = match Initiator::new(
            cred,
            psk,
            &rs,
            index,
            (
                time,
                role_preference(
                    self.node.settings.load().am_lighthouse,
                    self.lighthouse.is_static_host(self.vpn),
                ),
            ),
            &cands,
            Pad::Random,
        ) {
            Ok(x) => x,
            Err(e) => {
                tracing::error!(peer = %self.vpn, error = %e, "failed to build handshake message 1");
                return None;
            }
        };
        #[cfg(test)]
        {
            crate::wiretap::record(crate::wiretap::Sent::Msg1, &head);
            crate::wiretap::record(crate::wiretap::Sent::Msg1Tail, &tail);
        }
        // From the second message 1 on (the first went unanswered), attach a
        // parallel cert request so a peer that took a new key (and a newer
        // certificate) while we were away replies with it, even without a
        // lighthouse.
        let ask = if self.msg1_rounds >= 1 {
            self.ask(psk, Some(index))
        } else {
            None
        };
        let order = Order {
            time,
            initiator: *cred.keys.public(),
        };
        let built = Built {
            index,
            order: Some(order),
        };
        let round = Round {
            hello: Hello::Msg1 {
                init: Box::new(init),
                my_cert: pki.cert.clone(),
            },
            first: head,
            second: Some(tail),
            ask,
            half: None,
        };
        Some((built, round))
    }
}

fn unlist(by_index: &mut PendingIndexes, index: u32, key: IpAddr) {
    if by_index.get(&index) == Some(&key) {
        by_index.remove(&index);
    }
}

impl Node {
    /// Resolves `vpn` to its peer's primary VPN address if any session holds it.
    pub(crate) fn tunnel_key(&self, vpn: IpAddr) -> IpAddr {
        self.hostmap
            .read()
            .host_list(vpn)
            .first()
            .map_or(vpn, |h| h.vpn_addrs[0])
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
        let entry = ctl.tunnels.entry(key);
        let ev = super::peer::Event::Tunnel(ev);
        self.peer_event(Some(ctl), now, key, &entry, None, ev, brought, out)
    }

    /// Feeds `ev` handing over session `hi` (`Answered`, `Install`, `Completed`).
    pub(crate) fn tunnel_event_on(
        &self,
        ctl: &mut Control,
        now: Now,
        key: IpAddr,
        ev: Event,
        hi: &Arc<Session>,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        let brought = Brought {
            session: Some(hi.clone()),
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
        d: &Decided,
        a: Action,
        t: Tracked,
        gone: &mut Option<Arc<Session>>,
        out: &mut dyn Transmit,
    ) -> Option<Pending> {
        let named = t.session;
        #[cfg(test)]
        {
            use crate::wiretap::{SessionObs, session};
            let id = |hi: &Session| {
                if hi.cs.initiator {
                    (hi.local_index, hi.remote_index)
                } else {
                    (hi.remote_index, hi.local_index)
                }
            };
            match (&a, named.as_deref()) {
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
                let built = RoundBuilder {
                    node: self,
                    now,
                    vpn: key,
                    pki: self.pki.load_full(),
                    pending: &ctl.hs.by_index,
                    book: &ctl.book,
                    lighthouse: &ctl.lighthouse,
                    held: self.sync_holds(ctl, key),
                    msg1_rounds: ctl.tunnels.pending(key, |p| p.msg1_rounds).unwrap_or(0),
                }
                .build(tries);
                if let Some((_, r)) = &built
                    && matches!(r.hello, Hello::Msg1 { .. })
                {
                    ctl.tunnels
                        .pending(key, |p| p.msg1_rounds = p.msg1_rounds.saturating_add(1));
                }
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
                let snap = d.snapshot().map(|s| &**s);
                self.send_round(ctl, now, key, snap, round, tries, scope, out);
            }
            Action::Opened(index) => {
                let cert = ctl
                    .tunnels
                    .with(key, |st| {
                        st.round(index)
                            .map(|r| matches!(r.hello, Hello::CertRequest(_)))
                    })
                    .flatten()
                    .unwrap_or(false);
                ctl.hs.by_index.insert(index, key, cert);
                // Replace any previous companion cert-request index in `by_index`.
                let swap = ctl.tunnels.with(key, |st| {
                    let id = st.round(index)?.ask.as_ref().map(|(req, _)| req.id);
                    let old = std::mem::replace(&mut st.pending()?.asked, id);
                    Some((old, id))
                });
                if let Some(Some((old, id))) = swap {
                    if let Some(old) = old {
                        unlist(&mut ctl.hs.by_index, old, key);
                    }
                    if let Some(id) = id {
                        ctl.hs.by_index.insert(id, key, true);
                    }
                }
            }
            Action::Shut(index) => unlist(&mut ctl.hs.by_index, index, key),
            Action::Rekeying { why } => {
                inc(&self.stats.rekeys_started);
                match self.hostmap.by_vpn_addr(key) {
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
                let payload = t.payload.unwrap_or_default();
                let on = named;
                if let Some(id) = payload.asked {
                    unlist(&mut ctl.hs.by_index, id, key);
                }
                match end {
                    End::GaveUp {
                        tries,
                        started,
                        rekey,
                    } => {
                        inc(&self.stats.handshakes_timed_out);
                        if !payload.packet_store.is_empty() {
                            tracing::trace!(peer = %key, count = payload.packet_store.len(), "dropping the queued packets");
                        }
                        let addrs = self
                            .peer_entry(&ctl.book, key, now)
                            .map(|e| vec![e.addr()])
                            .unwrap_or_else(|| vec![key]);
                        let lighthouse = ctl.lighthouse.is_any_lighthouse_addr(&addrs);
                        if lighthouse && self.heard_nothing_since(started) {
                            self.deaf.store(true, std::sync::atomic::Ordering::Relaxed);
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
                        if let Some(hi) = on
                            && !payload.packet_store.is_empty()
                        {
                            tracing::trace!(peer = %hi.peer(), count = payload.packet_store.len(), "sending the queued packets");
                            let snap = d.snap(&hi);
                            self.flush_cached_packets(now, &hi, &snap, payload.packet_store, out);
                        }
                    }
                }
            }
            Action::Installed(_) => {
                if let Some(hi) = named {
                    self.hostmap.write().install(hi);
                }
            }
            Action::Removed { why, .. } => {
                let s = named?;
                inc(&self.stats.tunnels_closed);
                let primary = self
                    .hostmap
                    .by_vpn_addr(s.vpn_addrs[0])
                    .is_some_and(|p| Arc::ptr_eq(&p, &s));
                if why == tunnel::Why::Expired {
                    inc(&self.stats.sessions_expired);
                    tracing::debug!(peer = %s.peer(), local_index = s.local_index, primary, "session expired");
                } else if let tunnel::Why::Invalid(_) = why {
                    tracing::info!(peer = %s.peer(), local_index = s.local_index, fingerprint = %s.cs.peer_cert.fingerprint, reason = %why, "session removed");
                } else {
                    tracing::debug!(peer = %s.peer(), local_index = s.local_index, primary, reason = %why, "session removed");
                }
                self.hostmap.write().remove(&s);
                if matches!(why, tunnel::Why::Invalid(_)) {
                    self.firewall.load().flush_peer(s.cs.peer_id);
                }
                if self.hostmap.by_vpn_addr(s.vpn_addrs[0]).is_none() {
                    self.sync_peer_gone(ctl, now, s.vpn_addrs[0]);
                }
                self.settle_reply(ctl, &s);
                *gone = Some(s);
            }
            // The data path sends via the peer's `Snapshot`; hostmap maps VPN
            // addresses to the peer and stays in sync under `control`.
            Action::Primary(_) => match named {
                Some(hi) => {
                    self.hostmap.write().set_primary(&hi);
                    tracing::debug!(peer = %hi.peer(), local_index = hi.local_index, "sending on this session");
                }
                None => {
                    let ours: Vec<Arc<Session>> = ctl
                        .tunnels
                        .with(key, |st| st.sessions().to_vec())
                        .unwrap_or_default();
                    let mut addrs = vec![key];
                    if let Some(g) = gone.as_ref() {
                        addrs.extend(g.vpn_addrs.iter().copied());
                    }
                    for s in &ours {
                        addrs.extend(s.vpn_addrs.iter().copied());
                    }
                    self.hostmap.write().clear_primary(&addrs, |h| {
                        h.vpn_addrs[0] == key || ours.iter().any(|s| std::ptr::eq(&**s, h))
                    });
                }
            },
            // Carried by the peer's `Snapshot` (`PeerState`).
            Action::Top(_) => {}
            Action::Test(_) => {
                let hi = named?;
                let mut buf = vec![0u8; 128];
                self.send_test_request(now, &hi, &d.snap(&hi), &mut buf, out);
            }
            Action::Keepalive(_) => {
                let hi = named?;
                tracing::trace!(peer = %hi.peer(), "sending a keepalive");
                let mut buf = vec![0u8; 128];
                self.send_keepalive(now, &hi, &d.snap(&hi), d.heard, &mut buf, out);
            }
            Action::Dead { disarm } => {
                let timers = ctl
                    .tunnels
                    .map
                    .get(&key)
                    .and_then(|e| e.with(|st| st.shared.as_ref().map(|s| s.timers.clone())));
                if let Some(t) = timers {
                    if disarm {
                        // Only disarm the exact arming this step judged, preserving
                        // any newer arming from concurrent traffic.
                        debug_assert!(d.dead.is_some(), "the timer fired unread");
                        if let Some(armed) = d.dead {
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
                if let Some(e) = ctl.tunnels.map.get(&key) {
                    e.with(|st| st.shared = None);
                }
                let hi = gone.take()?;
                hi.timers.reset_dead();
                let last = self.hostmap.read().host_list(hi.vpn_addrs[0]).is_empty();
                if last {
                    self.log_tunnel_down(ctl, now, &hi, why);
                    ctl.lighthouse.delete_vpn_addrs(&hi.vpn_addrs);
                }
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
        snap: Option<&super::path::Snapshot>,
        round: u32,
        tries: u8,
        scope: Scope,
        out: &mut dyn Transmit,
    ) {
        let lighthouse = &mut ctl.lighthouse;
        // Every destination gets its first datagrams (head, certificate
        // requests) before any gets a tail, so a tail never overtakes its
        // head on the same path and heads reach every path promptly.
        let Some(Some(((firsts, second), remotes))) = ctl.tunnels.with(vpn, |st| {
            let r = st.round(round)?;
            let mut firsts = vec![r.first.clone()];
            firsts.extend(r.ask.as_ref().map(|(_, msg)| msg.clone()));
            let second = r.second.clone();
            let p = st.pending()?;
            let remotes = p
                .remotes
                .get_or_insert_with(|| lighthouse.query_cache(&[vpn]))
                .clone();
            Some(((firsts, second), remotes))
        }) else {
            return;
        };
        let primary = snap.and_then(|s| s.primary.as_ref());
        let level = self.sending_level(&ctl.book, vpn, now);
        let remote = snap.and_then(|s| s.remote());
        let remote_addrs = match round_direct(level, scope, primary.is_some(), remote) {
            Direct::Nowhere => Vec::new(),
            Direct::To(r) => vec![r],
            Direct::Known { remembered } => {
                let mut a = remotes.copy_addrs();
                if let (true, Some(hi)) = (remembered, primary) {
                    let mine = hi.with_path(|m| m.remembered()).unwrap_or_default();
                    a.extend(mine.into_iter().flatten());
                    super::path::sort_addrs(&mut a);
                }
                a
            }
        };
        let n = tries;
        let hint = ctl.tunnels.pending(vpn, |p| {
            p.last_remotes = remote_addrs.clone();
            let hint = n as i64 >= super::handshake_mgr::PSK_HINT_AFTER
                && !p.hinted
                && !remote_addrs.is_empty();
            p.hinted |= hint;
            hint
        });
        if hint == Some(true) {
            crate::rate_limited!(
                INFO,
                now.mono,
                vpn,
                "no answer to handshakes yet; if the peer is up, check that it uses the same pre-shared keys (compare the network ids), that it speaks our protocol version, that its overlay address is the one we have for it, and that both clocks are right (a peer drops a handshake stamped more than 5 minutes from its own clock)",
                peer = %vpn,
                attempts = n,
                network_id = %self.network_id()
            );
        }
        let settings = self.settings.load();
        for addr in &remote_addrs {
            settings.junk.send(|d| out.send_udp(*addr, d));
            for msg in &firsts {
                out.send_udp(*addr, msg);
            }
        }
        tracing::debug!(peer = %vpn, attempt = n, to = %List(&remote_addrs), rekey = scope == Scope::Remote, "handshake sent");
        let relays = self.relays_for(&remotes.vpn_addrs());
        let mut hops = Vec::new();
        let prior = ctl
            .tunnels
            .pending(vpn, |p| {
                std::mem::replace(&mut p.last_relays, relays.clone())
            })
            .unwrap_or_default();
        if !relays.is_empty() {
            if relays != prior {
                tracing::debug!(peer = %vpn, relays = %List(&relays), "trying relays");
            }
            if let Some(hi) = primary {
                hi.relay_state.set_advertised(&relays);
            }
            for &relay in &relays {
                if relay == vpn || self.pki.load().state.is_vpn_addr(relay) {
                    continue;
                }
                match self.relay_hop(relay, now.mono) {
                    Some(via) => {
                        let via_hi = via.hop(now.mono).expect("a hop");
                        for msg in &firsts {
                            self.send_via(now, &via, via_hi, vpn, msg, out);
                        }
                        hops.push(via);
                    }
                    None => self.queue_relay_connect(now, relay),
                }
            }
        }
        if let Some(tail) = &second {
            for addr in &remote_addrs {
                out.send_udp(*addr, tail);
            }
            for via in &hops {
                let via_hi = via.hop(now.mono).expect("a hop");
                self.send_via(now, via, via_hi, vpn, tail, out);
            }
        }
    }

    pub(crate) fn tunnels_tick(&self, ctl: &mut Control, now: Now, out: &mut dyn Transmit) {
        ctl.tunnels.timer.advance(now.mono);
        let mut due = Vec::new();
        while let Some(k) = ctl.tunnels.timer.purge() {
            if !due.contains(&k) {
                due.push(k);
            }
        }
        for k in due {
            if ctl
                .tunnels
                .with(k, |st| st.peer.tunnel().next_wake())
                .flatten()
                .is_some_and(|w| w <= now.mono)
            {
                self.tunnel_event(ctl, now, k, Event::Tick, out);
            }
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
            .filter_map(|(k, e)| {
                e.with(|st| {
                    let m = st.peer.tunnel();
                    m.attempting().then(|| {
                        let remotes = st.payload().and_then(|p| p.remotes.as_ref());
                        (m.open_round(), remotes.map(|r| r.copy_addrs()))
                    })
                })
                .map(|(round, addrs)| (*k, round, addrs))
            })
            .map(|(k, round, addrs)| HostSummary {
                vpn_addrs: vec![k],
                local_index: round.unwrap_or(0),
                remote_index: 0,
                remote_addrs: addrs.unwrap_or_default(),
                cert: None,
                message_counter: 0,
                current_remote: None,
                current_relays_to_me: Vec::new(),
                current_relays_through_me: Vec::new(),
                psk_id: None,
            })
            .collect()
    }
}
