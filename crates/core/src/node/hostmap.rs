//! The node's session table and data-path session indexes. Sessions are
//! owned by their peer's cell ([`PeerData`], locked on first touch in a
//! control step, see [`super::cells`]) and named everywhere else by their
//! `local_index` (a `Copy` handle); the index tables are mutated only by
//! session-machine actions, under the control lock.

use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::Arc;

use rustc_hash::FxHashMap;

use super::cells::{PeerAccess, PeerCell, PeerData};
use super::conn_state::SessionKeys;
use super::session::{PeerShared, Session};
use super::shards::Sharded;

/// The control side's record of a live session: what the published key
/// table needs without locking the session's cell.
#[derive(Clone)]
pub(crate) struct Entry {
    pub(super) cell: PeerCell,
    /// The session's first VPN address (fixed for its life: orders
    /// sessions without locking their cells).
    pub vpn: IpAddr,
    pub keys: Arc<SessionKeys>,
    /// Installed in the index tables (the data path only takes installed
    /// sessions).
    pub installed: bool,
}

pub struct HostMap {
    /// Every live session by local index, installed or not (sharded as the
    /// published table's sessions are).
    pub(super) index: Sharded<u32, Entry>,
    /// The cells of the peers with sessions (or shared state).
    peers: FxHashMap<IpAddr, PeerAccess>,
    /// VPN address -> primary outbound session (sharded as the published
    /// table's peers are).
    pub(super) hosts: Sharded<IpAddr, u32>,
    /// VPN address -> all installed sessions holding it, oldest installed first.
    all: FxHashMap<IpAddr, Vec<u32>>,
    /// The peers whose cells this control step locked, to release at its
    /// end ([`HostMap::release`]) without visiting every peer.
    touched: RefCell<Vec<IpAddr>>,
}

/// Peer `vpn`'s data in `peers`, locking its cell for the rest of the
/// control step (noted in `touched`).
fn held_mut<'a>(
    peers: &'a mut FxHashMap<IpAddr, PeerAccess>,
    touched: &mut RefCell<Vec<IpAddr>>,
    vpn: IpAddr,
) -> Option<&'a mut PeerData> {
    let p = peers.get_mut(&vpn)?;
    if !p.is_held() {
        touched.get_mut().push(vpn);
    }
    Some(p.data_mut())
}

impl Default for HostMap {
    fn default() -> HostMap {
        let mut key = [0u8; 8];
        crate::random::bytes(&mut key);
        HostMap {
            index: Sharded::new(0),
            peers: FxHashMap::default(),
            hosts: Sharded::new(u64::from_le_bytes(key)),
            all: FxHashMap::default(),
            touched: RefCell::default(),
        }
    }
}

impl HostMap {
    pub fn new() -> HostMap {
        HostMap::default()
    }

    /// Peer `vpn`'s data, locking its cell for the rest of the control step.
    #[inline]
    pub(crate) fn peer_data(&self, vpn: IpAddr) -> Option<&PeerData> {
        let p = self.peers.get(&vpn)?;
        if !p.is_held() {
            self.touched.borrow_mut().push(vpn);
        }
        Some(p.data())
    }

    #[inline]
    pub(super) fn held_mut(&mut self, vpn: IpAddr) -> Option<&mut PeerData> {
        held_mut(&mut self.peers, &mut self.touched, vpn)
    }

    /// Locks every cell (a step over all peers).
    fn hold_all(&mut self) -> impl Iterator<Item = &mut PeerData> {
        let touched = self.touched.get_mut();
        self.peers.iter_mut().map(move |(vpn, p)| {
            if !p.is_held() {
                touched.push(*vpn);
            }
            p.data_mut()
        })
    }

    /// Takes ownership of a new (not yet installed) session, into its
    /// peer's cell.
    pub fn insert(&mut self, s: Session) {
        let id = s.local_index;
        let vpn = s.vpn_addrs[0];
        let keys = s.cs.keys().clone();
        self.peer_data_mut(vpn).sessions.push(s);
        let entry = Entry {
            cell: self.peers[&vpn].cell().clone(),
            vpn,
            keys,
            installed: false,
        };
        let old = self.index.insert(id, entry);
        debug_assert!(old.is_none(), "session {id} inserted twice");
    }

    /// Drops a session that is not installed.
    pub fn discard(&mut self, id: u32) -> Option<Session> {
        let e = self.index.get(&id)?;
        if e.installed {
            return None;
        }
        let vpn = e.vpn;
        self.index.remove(&id);
        #[cfg(test)]
        crate::random::index_freed(id);
        let d = self.held_mut(vpn)?;
        let i = d.sessions.iter().position(|s| s.local_index == id)?;
        let s = d.sessions.swap_remove(i);
        self.prune(vpn);
        Some(s)
    }

    /// Drops peer `vpn`'s cell once it holds nothing (its last session gone
    /// and its shared state cleared), so a new session at this address gets a fresh cell.
    pub(crate) fn prune(&mut self, vpn: IpAddr) {
        if let Some(d) = self.held_mut(vpn)
            && d.sessions.is_empty()
            && d.shared.is_none()
        {
            self.peers.remove(&vpn);
        }
    }

    /// Any live session, installed or not.
    #[inline]
    pub fn get(&self, id: u32) -> Option<&Session> {
        let e = self.index.get(&id)?;
        self.peer_data(e.vpn)?.session(id)
    }

    #[inline]
    pub fn get_mut(&mut self, id: u32) -> Option<&mut Session> {
        let vpn = self.index.get(&id)?.vpn;
        self.held_mut(vpn)?.session_mut(id)
    }

    /// Session `id` and its peer's shared state, both mutably.
    #[inline]
    pub fn sp(&mut self, id: u32) -> Option<(&mut Session, &mut PeerShared)> {
        let vpn = self.index.get(&id)?.vpn;
        self.held_mut(vpn)?.sp(id)
    }

    /// Replaces session `id`'s keys in its control record (tests that swap
    /// a session's keys in place).
    #[cfg(test)]
    pub(crate) fn set_keys(&mut self, id: u32, keys: Arc<SessionKeys>) {
        if let Some(e) = self.index.get_mut(&id) {
            e.keys = keys;
        }
    }

    /// The control record of a live session.
    #[inline]
    pub(crate) fn entry(&self, id: u32) -> Option<&Entry> {
        self.index.get(&id)
    }

    /// An installed session.
    #[inline]
    pub fn by_index(&self, id: u32) -> Option<&Session> {
        let e = self.index.get(&id).filter(|e| e.installed)?;
        self.peer_data(e.vpn)?.session(id)
    }

    /// A deferred action still refers to this installation of the index.
    pub(super) fn is_live(&self, id: u32, session: u64) -> bool {
        self.entry(id)
            .is_some_and(|e| e.installed && e.keys.epoch() == session)
    }

    pub fn contains(&self, id: u32) -> bool {
        self.index.get(&id).is_some_and(|e| e.installed)
    }

    /// The primary session of `vpn`.
    #[inline]
    pub fn by_vpn_addr(&self, vpn: IpAddr) -> Option<u32> {
        self.hosts.get(&vpn).copied()
    }

    /// The primary session of `vpn`, by reference.
    #[inline]
    pub fn session_by_vpn(&self, vpn: IpAddr) -> Option<&Session> {
        self.by_vpn_addr(vpn).and_then(|id| self.get(id))
    }

    pub fn path_to(&self, vpn: IpAddr) -> Option<super::path::Snapshot> {
        let session = self.session_by_vpn(vpn)?;
        Some(self.shared(session.vpn_addr())?.path.load())
    }

    /// Prefer the primary, then the oldest installed session.
    pub fn first_session(&self, addr: IpAddr) -> Option<u32> {
        self.by_vpn_addr(addr)
            .or_else(|| self.all.get(&addr)?.first().copied())
    }

    /// Returns every session holding `addr`, with the primary session first.
    pub fn host_list(&self, addr: IpAddr) -> Vec<u32> {
        let mut l = self.all.get(&addr).cloned().unwrap_or_default();
        if let Some(p) = self.hosts.get(&addr)
            && let Some(i) = l.iter().position(|h| h == p)
        {
            let p = l.remove(i);
            l.insert(0, p);
        }
        l
    }

    /// Installs session `id` in the index tables.
    pub fn install(&mut self, id: u32) {
        let Some(e) = self.index.get_mut(&id) else {
            debug_assert!(false, "installing unknown session {id}");
            return;
        };
        e.installed = true;
        let vpn = e.vpn;
        let Some(hi) =
            held_mut(&mut self.peers, &mut self.touched, vpn).and_then(|d| d.session_mut(id))
        else {
            return;
        };
        hi.live = true;
        let hi = &*hi;
        for addr in &hi.vpn_addrs {
            let l = self.all.entry(*addr).or_default();
            if !l.contains(&id) {
                l.push(id);
            }
        }
        tracing::trace!(peer = %hi.peer(), local_index = id, tunnels = self.hosts.len(), "session added");
    }

    /// Removes session `id` from the index tables (it stays owned until
    /// [`HostMap::discard`]). Returns true if no sessions remain for any of
    /// its VPN addresses.
    pub fn remove(&mut self, id: u32) -> bool {
        let Some(e) = self.index.get_mut(&id) else {
            return true;
        };
        e.installed = false;
        let vpn = e.vpn;
        let Some(d) = held_mut(&mut self.peers, &mut self.touched, vpn) else {
            return true;
        };
        let Some(hi) = d.session_mut(id) else {
            return true;
        };
        // The cell first: a data step that already holds the cell sees the
        // session live, one after sees it gone (see the module docs).
        hi.live = false;
        let vpn_addrs = hi.vpn_addrs.clone();
        let peer_label = hi.peer().to_string();
        if let Some(sh) = d.shared.as_mut() {
            let snap = sh.path.load();
            if snap.primary.is_some_and(|p| p.id == id)
                || snap.top.is_some_and(|(tid, _)| tid == id)
            {
                let primary = snap.primary.filter(|p| p.id != id);
                let top = snap.top.filter(|&(tid, _)| tid != id);
                sh.path.publish(snap.next(snap.gates, primary, top));
            }
        }
        let mut last = true;
        for addr in &vpn_addrs {
            if let Some(l) = self.all.get_mut(addr) {
                l.retain(|h| *h != id);
                if l.is_empty() {
                    self.all.remove(addr);
                } else {
                    last = false;
                }
            }
            if self.hosts.get(addr) == Some(&id) {
                self.hosts.remove(addr);
            }
        }
        tracing::trace!(peer = %peer_label, local_index = id, tunnels = self.hosts.len(), "session removed");
        last
    }

    /// Sets `id` as the primary outbound session for each of its addresses.
    pub fn set_primary(&mut self, id: u32) {
        let Some(hi) = self.by_index(id) else {
            return;
        };
        for addr in hi.vpn_addrs.clone() {
            self.hosts.insert(addr, id);
        }
    }

    /// Clear this peer's aliases only while they still point to its own
    /// sessions. A different peer may already have taken over an address.
    pub fn clear_primary(&mut self, vpn: IpAddr) {
        let Some(data) = held_mut(&mut self.peers, &mut self.touched, vpn) else {
            return;
        };
        for s in &data.sessions {
            for addr in &s.vpn_addrs {
                if self.hosts.get(addr) == Some(&s.local_index) {
                    self.hosts.remove(addr);
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    /// No installed session.
    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// Returns each primary session once, sorted by `(vpn_addrs[0], local_index)`
    /// for deterministic iteration.
    pub fn primaries(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.hosts.values().copied().collect();
        self.sort(&mut v);
        v.dedup();
        v
    }

    /// Returns all installed sessions sorted by `(vpn_addrs[0], local_index)`.
    #[cfg(test)]
    pub fn all(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self
            .index
            .iter()
            .filter(|(_, e)| e.installed)
            .map(|(id, _)| *id)
            .collect();
        self.sort(&mut v);
        v
    }

    fn sort(&self, v: &mut [u32]) {
        v.sort_by_cached_key(|id| (self.index.get(id).map(|e| e.vpn), *id));
    }

    /// Peer `vpn`'s cell, if it has one.
    pub(crate) fn cell(&self, vpn: IpAddr) -> Option<&PeerCell> {
        self.peers.get(&vpn).map(PeerAccess::cell)
    }

    /// Peer `vpn`'s data, mutably (its cell created if missing).
    pub(crate) fn peer_data_mut(&mut self, vpn: IpAddr) -> &mut PeerData {
        let p = self.peers.entry(vpn).or_insert_with(PeerAccess::new);
        if !p.is_held() {
            self.touched.get_mut().push(vpn);
        }
        p.data_mut()
    }

    /// Peer `vpn`'s shared state.
    #[inline]
    pub fn shared(&self, vpn: IpAddr) -> Option<&PeerShared> {
        self.peer_data(vpn)?.shared.as_ref()
    }

    #[inline]
    pub fn shared_mut(&mut self, vpn: IpAddr) -> Option<&mut PeerShared> {
        self.held_mut(vpn)?.shared.as_mut()
    }

    /// The current remote of session `hi`'s peer.
    pub fn remote_of(&self, hi: &Session) -> super::path::Remote {
        self.shared(hi.vpn_addr())
            .map_or(super::path::Remote::None, |sh| sh.path.load().remote())
    }

    /// Marks every cell retired: the data path drops everything that still
    /// reaches this node's cells.
    pub(crate) fn retire(&mut self) {
        for d in self.hold_all() {
            d.retire();
        }
    }

    #[cfg(test)]
    pub(super) fn any_held(&self) -> bool {
        self.peers.values().any(PeerAccess::is_held)
    }

    /// Ends the control step: releases every cell it locked (and only
    /// those: a step's cost does not grow with the number of peers).
    pub(crate) fn release(&mut self) {
        let HostMap { peers, touched, .. } = self;
        for vpn in touched.get_mut().drain(..) {
            if let Some(p) = peers.get_mut(&vpn) {
                p.release();
            }
        }
        // (A scan of every peer: tests only, and not in measured builds.)
        #[cfg(all(test, debug_assertions))]
        assert!(!self.any_held(), "a cell locked without being noted");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::session::test_support::session;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn chain_ids(hm: &HostMap, addr: IpAddr) -> Vec<u32> {
        assert_invariants(hm);
        hm.host_list(addr)
    }

    fn assert_invariants(t: &HostMap) {
        for (addr, list) in &t.all {
            assert!(!list.is_empty());
            for (i, h) in list.iter().enumerate() {
                assert!(!list[..i].contains(h), "duplicate in list");
                let s = t.by_index(*h).expect("installed");
                assert!(s.vpn_addrs.contains(addr));
            }
        }
        for (addr, h) in t.hosts.iter() {
            assert!(t.by_index(*h).is_some());
            assert!(t.all[addr].contains(h));
        }
        for id in t.all() {
            for va in &t.get(id).unwrap().vpn_addrs {
                assert!(t.host_list(*va).contains(&id));
            }
        }
    }

    #[test]
    fn install_primary_remove() {
        let mut hm = HostMap::default();
        let a = ip("0.0.0.1");
        for i in 1..=3 {
            hm.insert(session(&[a], i));
            hm.install(i);
        }
        assert!(hm.by_vpn_addr(a).is_none(), "nothing to send on yet");
        hm.set_primary(2);
        assert_eq!(chain_ids(&hm, a), vec![2, 1, 3]);
        assert!(!hm.remove(2));
        assert!(hm.by_vpn_addr(a).is_none(), "the primary went");
        assert_eq!(chain_ids(&hm, a), vec![1, 3]);
        hm.set_primary(2);
        assert!(
            hm.by_vpn_addr(a).is_none(),
            "never re-insert a removed session"
        );
        assert!(!hm.remove(1));
        assert!(hm.remove(3));
        assert!(chain_ids(&hm, a).is_empty());
        assert!(hm.by_index(3).is_none());
        assert!(
            hm.discard(3).is_some(),
            "uninstalled sessions are discarded"
        );
        assert!(hm.get(3).is_none());
    }

    #[test]
    fn retiring_a_peer_preserves_reassigned_aliases_and_replaces_its_cell() {
        let mut hm = HostMap::default();
        let (a, b, c) = (ip("0.0.0.1"), ip("0.0.0.2"), ip("0.0.0.3"));
        hm.insert(session(&[a, b], 1));
        hm.install(1);
        hm.set_primary(1);
        let old = hm.cell(a).unwrap().clone();
        assert_eq!(hm.by_vpn_addr(b), Some(1));

        hm.insert(session(&[c, b], 2));
        hm.install(2);
        hm.set_primary(2);
        assert_eq!(hm.by_vpn_addr(a), Some(1));
        assert_eq!(hm.by_vpn_addr(b), Some(2));
        hm.clear_primary(a);
        assert_eq!(hm.by_vpn_addr(a), None);
        assert_eq!(hm.by_vpn_addr(b), Some(2));
        assert!(!hm.remove(1));
        assert!(hm.discard(1).is_some());

        hm.insert(session(&[a], 1));
        assert!(!PeerCell::same(&old, hm.cell(a).unwrap()));
        assert_eq!(hm.by_vpn_addr(b), Some(2));
        assert_eq!(hm.by_vpn_addr(c), Some(2));
        assert_invariants(&hm);
    }

    #[test]
    fn several_vpn_addrs() {
        let mut hm = HostMap::default();
        let (a, b) = (ip("0.0.0.1"), ip("0.0.0.2"));
        hm.insert(session(&[a], 1));
        hm.insert(session(&[a, b], 2));
        hm.install(1);
        hm.install(2);
        hm.set_primary(2);
        assert_eq!(hm.by_vpn_addr(b), Some(2));
        assert_eq!(chain_ids(&hm, a), vec![2, 1]);
        assert!(hm.discard(2).is_none(), "installed sessions stay");
        hm.clear_primary(a);
        assert!(hm.by_vpn_addr(a).is_none() && hm.by_vpn_addr(b).is_none());
        assert!(!hm.remove(2));
        assert!(chain_ids(&hm, b).is_empty());
        assert!(hm.remove(1));
        assert_invariants(&hm);
    }
}
