//! Concurrency-seam interleaving model for the `ControlLock` / `PeerCell` /
//! `KeyTable` split in `clawbula-core`.
//!
//! Ghost-only specification and proofs (erased from ordinary builds). Models
//! arbitrarily stale `KeyTable` snapshots, per-peer `PeerCell` locks, control
//! membership/lifecycle (`Install`, `Remove`, `Prune`, `Shutdown`, `Reload`),
//! data-to-control hints, two-cell relay forwarding, and released handshake
//! jobs (`Msg1`, `Tail`).
//!
//! Top-level guarantees are restated in `theorems.rs`.

use vstd::prelude::*;

verus! {

pub type NodeId = nat;

pub type CellId = nat;

pub type Vpn = nat;

pub type BuildId = nat;

pub type TokenId = nat;

/// Immutable record of the session that took an ordinal (process-wide across
/// reloads).
pub struct Issued<K> {
    pub node: NodeId,
    pub cell: CellId,
    pub keys: K,
}

/// One session slot inside a `PeerCell`.
pub struct CellSession<K> {
    pub ord: nat,
    pub keys: K,
    pub live: bool,
}

/// Mutable state protected by one `PeerCell` lock.
pub struct CellState<K> {
    pub owner: NodeId,
    pub retired: bool,
    pub sessions: Map<u32, CellSession<K>>,
    /// Direct hop session index published on `PeerShared::path`, if any.
    pub hop: Option<u32>,
}

/// Control-side hostmap entry.
pub struct HostEntry<K> {
    pub cell: CellId,
    pub vpn: Vpn,
    pub ord: nat,
    pub keys: K,
}

/// Control-side state protected by `ControlLock` for one node generation.
pub struct NodeState<K> {
    pub retired: bool,
    pub hostmap: Map<u32, HostEntry<K>>,
    pub peer_cells: Map<Vpn, CellId>,
    pub reserved: Set<u32>,
    pub pending_builds: Map<Vpn, BuildId>,
    pub pending_heads: Map<u32, TokenId>,
}

/// One published immutable `KeyTable` snapshot.
pub struct TableSnap<K> {
    pub node: NodeId,
    pub retired: bool,
    pub sessions: Map<u32, HostEntry<K>>,
    pub peers: Map<Vpn, CellId>,
}

/// Opened session packet classified from some historical `KeyTable` snapshot.
pub struct OpenedTok<K> {
    pub cell: CellId,
    pub idx: u32,
    pub ord: nat,
    pub keys: K,
}

/// Hint emitted on a peer cell to be applied under `ControlLock`.
pub struct HintTok {
    pub node: NodeId,
    pub idx: u32,
    pub ord: nat,
}

/// In-flight two-cell relay handoff (sender committed, allowance not yet charged).
pub struct RelayTok {
    pub sender_ord: nat,
    pub dest_cell: CellId,
}

/// Released `Msg1Job` holding a reserved local index.
pub struct Msg1Tok {
    pub node: NodeId,
    pub vpn: Vpn,
    pub build: BuildId,
    pub idx: u32,
}

/// Released `TailJob` holding a reserved local index and waiting head token.
pub struct TailTok {
    pub node: NodeId,
    pub tail_id: u32,
    pub head_tok: TokenId,
    pub local_idx: u32,
}

/// Abstract global state of the concurrency seams across reloads.
pub struct SeamState<K> {
    /// Process-wide monotonic ordinal allocator (`Ordinals::take`, starts at 1).
    pub next_ord: nat,
    pub next_cell: nat,
    pub next_node: nat,
    pub next_build: nat,
    pub next_tok: nat,
    pub active: NodeId,
    pub nodes: Map<NodeId, NodeState<K>>,
    pub cells: Map<CellId, CellState<K>>,
    /// Every ordinal ever allocated, bound to its unique `(node, cell, keys)`.
    pub issued: Map<nat, Issued<K>>,
    /// Append-only history of published `KeyTable` snapshots.
    pub tables: Seq<TableSnap<K>>,
    /// In-flight cross-lock tokens.
    pub opened: Set<OpenedTok<K>>,
    pub hints: Set<HintTok>,
    pub relays: Set<RelayTok>,
    pub msg1_jobs: Set<Msg1Tok>,
    pub tail_jobs: Set<TailTok>,
}

pub open spec fn empty_node<K>() -> NodeState<K> {
    NodeState {
        retired: false,
        hostmap: Map::empty(),
        peer_cells: Map::empty(),
        reserved: Set::empty(),
        pending_builds: Map::empty(),
        pending_heads: Map::empty(),
    }
}

pub open spec fn snap_of<K>(nid: NodeId, n: NodeState<K>) -> TableSnap<K> {
    TableSnap {
        node: nid,
        retired: n.retired,
        sessions: n.hostmap,
        peers: n.peer_cells,
    }
}

pub open spec fn init_state<K>() -> SeamState<K> {
    let n0 = empty_node::<K>();
    SeamState {
        next_ord: 1,
        next_cell: 0,
        next_node: 1,
        next_build: 1,
        next_tok: 1,
        active: 0,
        nodes: Map::empty().insert(0nat, n0),
        cells: Map::empty(),
        issued: Map::empty(),
        tables: seq![snap_of(0nat, n0)],
        opened: Set::empty(),
        hints: Set::empty(),
        relays: Set::empty(),
        msg1_jobs: Set::empty(),
        tail_jobs: Set::empty(),
    }
}

/// Operations on the concurrency seams.
pub enum SeamOp<K> {
    Publish,
    Install { vpn: Vpn, idx: u32, keys: K },
    Remove { idx: u32 },
    Prune { vpn: Vpn },
    SetHop { cell: CellId, hop: Option<u32> },
    Shutdown,
    Reload,
    Classify { tid: int, idx: u32 },
    EmitHint { cell: CellId, idx: u32 },
    RelayIngress { tok: OpenedTok<K>, tid: int, dest_vpn: Vpn },
    PlanMsg1 { vpn: Vpn, idx: u32 },
    CommitMsg1 { msg1: Msg1Tok },
    RegisterHead { tail_id: u32 },
    PlanTail { tail_id: u32, local_idx: u32 },
    CommitTail { tail: TailTok },
}

/// Commit guard on a `PeerCell` (`PeerData::for_opened`).
pub open spec fn commit_on_cell<K>(s: SeamState<K>, tok: OpenedTok<K>) -> bool {
    &&& s.cells.contains_key(tok.cell)
    &&& !s.cells[tok.cell].retired
    &&& s.cells[tok.cell].sessions.contains_key(tok.idx)
    &&& s.cells[tok.cell].sessions[tok.idx].live
    &&& s.cells[tok.cell].sessions[tok.idx].ord == tok.ord
}

/// Commit guard for a data-to-control hint (`Node::apply_hints`).
pub open spec fn apply_hint<K>(s: SeamState<K>, h: HintTok) -> bool {
    &&& s.nodes.contains_key(h.node)
    &&& !s.nodes[h.node].retired
    &&& s.nodes[h.node].hostmap.contains_key(h.idx)
    &&& s.nodes[h.node].hostmap[h.idx].ord == h.ord
}

/// Second half of two-cell relay forwarding (`PeerData::live_hop`): returns
/// `Some((hop_idx, hop_ord))` only when the destination cell is unretired and
/// its published hop names a live session on that cell.
pub open spec fn relay_egress<K>(s: SeamState<K>, r: RelayTok) -> Option<(u32, nat)> {
    if s.cells.contains_key(r.dest_cell) && !s.cells[r.dest_cell].retired {
        match s.cells[r.dest_cell].hop {
            Some(hid) => if s.cells[r.dest_cell].sessions.contains_key(hid)
                && s.cells[r.dest_cell].sessions[hid].live
            {
                Some((hid, s.cells[r.dest_cell].sessions[hid].ord))
            } else {
                None
            },
            None => None,
        }
    } else {
        None
    }
}

/// Whether `CommitMsg1` succeeds on `job` (reservation is always released
/// either way).
pub open spec fn commit_msg1_ok<K>(s: SeamState<K>, job: Msg1Tok) -> bool {
    &&& s.nodes.contains_key(job.node)
    &&& !s.nodes[job.node].retired
    &&& s.nodes[job.node].pending_builds.contains_key(job.vpn)
    &&& s.nodes[job.node].pending_builds[job.vpn] == job.build
}

/// Whether `CommitTail` succeeds on `job` (reservation is always released
/// either way).
pub open spec fn commit_tail_ok<K>(s: SeamState<K>, job: TailTok) -> bool {
    &&& s.nodes.contains_key(job.node)
    &&& !s.nodes[job.node].retired
    &&& s.nodes[job.node].pending_heads.contains_key(job.tail_id)
    &&& s.nodes[job.node].pending_heads[job.tail_id] == job.head_tok
}

/// Retires every cell owned by `nid`.
pub open spec fn retire_cells<K>(cells: Map<CellId, CellState<K>>, nid: NodeId) -> Map<
    CellId,
    CellState<K>,
> {
    Map::new(
        cells.dom(),
        |cid: CellId|
            if cells[cid].owner == nid {
                CellState { retired: true, ..cells[cid] }
            } else {
                cells[cid]
            },
    )
}

/// One atomic transition of the concurrency-seam model.
pub open spec fn step<K>(s: SeamState<K>, op: SeamOp<K>, s1: SeamState<K>) -> bool {
    match op {
        SeamOp::Publish => {
            &&& s.nodes.contains_key(s.active)
            &&& s1 == SeamState {
                tables: s.tables.push(snap_of(s.active, s.nodes[s.active])),
                ..s
            }
        },
        SeamOp::Install { vpn, idx, keys } => {
            let n = s.nodes[s.active];
            let ord = s.next_ord;
            let reuse_cell = n.peer_cells.contains_key(vpn);
            let cid = if reuse_cell {
                n.peer_cells[vpn]
            } else {
                s.next_cell
            };
            let cell0 = if reuse_cell {
                s.cells[cid]
            } else {
                CellState {
                    owner: s.active,
                    retired: false,
                    sessions: Map::empty(),
                    hop: None,
                }
            };
            let cell1 = CellState {
                sessions: cell0.sessions.insert(idx, CellSession { ord, keys, live: true }),
                ..cell0
            };
            let entry = HostEntry { cell: cid, vpn, ord, keys };
            let n1 = NodeState {
                hostmap: n.hostmap.insert(idx, entry),
                peer_cells: n.peer_cells.insert(vpn, cid),
                ..n
            };
            &&& s.nodes.contains_key(s.active)
            &&& !n.retired
            &&& !n.hostmap.contains_key(idx)
            &&& !n.reserved.contains(idx)
            &&& s1 == SeamState {
                next_ord: ord + 1,
                next_cell: if reuse_cell {
                    s.next_cell
                } else {
                    s.next_cell + 1
                },
                nodes: s.nodes.insert(s.active, n1),
                cells: s.cells.insert(cid, cell1),
                issued: s.issued.insert(ord, Issued { node: s.active, cell: cid, keys }),
                ..s
            }
        },
        SeamOp::Remove { idx } => {
            let n = s.nodes[s.active];
            let e = n.hostmap[idx];
            let c = s.cells[e.cell];
            let c1 = CellState {
                sessions: c.sessions.insert(
                    idx,
                    CellSession { live: false, ..c.sessions[idx] },
                ),
                hop: if c.hop == Some(idx) {
                    None
                } else {
                    c.hop
                },
                ..c
            };
            let n1 = NodeState { hostmap: n.hostmap.remove(idx), ..n };
            &&& s.nodes.contains_key(s.active)
            &&& !n.retired
            &&& n.hostmap.contains_key(idx)
            &&& s.cells.contains_key(e.cell)
            &&& c.sessions.contains_key(idx)
            &&& s1 == SeamState {
                nodes: s.nodes.insert(s.active, n1),
                cells: s.cells.insert(e.cell, c1),
                ..s
            }
        },
        SeamOp::Prune { vpn } => {
            let n = s.nodes[s.active];
            let n1 = NodeState { peer_cells: n.peer_cells.remove(vpn), ..n };
            &&& s.nodes.contains_key(s.active)
            &&& !n.retired
            &&& n.peer_cells.contains_key(vpn)
            &&& (forall|i: u32|
                #[trigger] n.hostmap.contains_key(i) ==> n.hostmap[i].vpn != vpn)
            &&& s1 == SeamState { nodes: s.nodes.insert(s.active, n1), ..s }
        },
        SeamOp::SetHop { cell, hop } => {
            let c = s.cells[cell];
            let c1 = CellState { hop, ..c };
            &&& s.cells.contains_key(cell)
            &&& !c.retired
            &&& (match hop {
                Some(idx) => c.sessions.contains_key(idx) && c.sessions[idx].live,
                None => true,
            })
            &&& s1 == SeamState { cells: s.cells.insert(cell, c1), ..s }
        },
        SeamOp::Shutdown => {
            let n = s.nodes[s.active];
            let n1 = NodeState { retired: true, ..n };
            &&& s.nodes.contains_key(s.active)
            &&& s1 == SeamState {
                nodes: s.nodes.insert(s.active, n1),
                cells: retire_cells(s.cells, s.active),
                ..s
            }
        },
        SeamOp::Reload => {
            let old_id = s.active;
            let new_id = s.next_node;
            let old_n = NodeState { retired: true, ..s.nodes[old_id] };
            let new_n = empty_node::<K>();
            &&& s.nodes.contains_key(old_id)
            &&& s1 == SeamState {
                next_node: new_id + 1,
                active: new_id,
                nodes: s.nodes.insert(old_id, old_n).insert(new_id, new_n),
                cells: retire_cells(s.cells, old_id),
                tables: s.tables.push(snap_of(new_id, new_n)),
                ..s
            }
        },
        SeamOp::Classify { tid, idx } => {
            let t = s.tables[tid];
            let e = t.sessions[idx];
            let tok = OpenedTok { cell: e.cell, idx, ord: e.ord, keys: e.keys };
            &&& 0 <= tid < s.tables.len()
            &&& !t.retired
            &&& t.sessions.contains_key(idx)
            &&& s1 == SeamState { opened: s.opened.insert(tok), ..s }
        },
        SeamOp::EmitHint { cell, idx } => {
            let c = s.cells[cell];
            let cs = c.sessions[idx];
            let h = HintTok { node: c.owner, idx, ord: cs.ord };
            &&& s.cells.contains_key(cell)
            &&& !c.retired
            &&& c.sessions.contains_key(idx)
            &&& cs.live
            &&& s1 == SeamState { hints: s.hints.insert(h), ..s }
        },
        SeamOp::RelayIngress { tok, tid, dest_vpn } => {
            let t = s.tables[tid];
            let dest_cell = t.peers[dest_vpn];
            let r = RelayTok { sender_ord: tok.ord, dest_cell };
            &&& s.opened.contains(tok)
            &&& commit_on_cell(s, tok)
            &&& 0 <= tid < s.tables.len()
            &&& t.peers.contains_key(dest_vpn)
            &&& s1 == SeamState { relays: s.relays.insert(r), ..s }
        },
        SeamOp::PlanMsg1 { vpn, idx } => {
            let n = s.nodes[s.active];
            let b = s.next_build;
            let n1 = NodeState {
                reserved: n.reserved.insert(idx),
                pending_builds: n.pending_builds.insert(vpn, b),
                ..n
            };
            let job = Msg1Tok { node: s.active, vpn, build: b, idx };
            &&& s.nodes.contains_key(s.active)
            &&& !n.retired
            &&& !n.hostmap.contains_key(idx)
            &&& !n.reserved.contains(idx)
            &&& s1 == SeamState {
                next_build: b + 1,
                nodes: s.nodes.insert(s.active, n1),
                msg1_jobs: s.msg1_jobs.insert(job),
                ..s
            }
        },
        SeamOp::CommitMsg1 { msg1 } => {
            let n = s.nodes[msg1.node];
            let n1 = NodeState { reserved: n.reserved.remove(msg1.idx), ..n };
            &&& s.msg1_jobs.contains(msg1)
            &&& s.nodes.contains_key(msg1.node)
            &&& s1 == SeamState {
                nodes: s.nodes.insert(msg1.node, n1),
                msg1_jobs: s.msg1_jobs.remove(msg1),
                ..s
            }
        },
        SeamOp::RegisterHead { tail_id } => {
            let n = s.nodes[s.active];
            let tok = s.next_tok;
            let n1 = NodeState {
                pending_heads: n.pending_heads.insert(tail_id, tok),
                ..n
            };
            &&& s.nodes.contains_key(s.active)
            &&& !n.retired
            &&& s1 == SeamState {
                next_tok: tok + 1,
                nodes: s.nodes.insert(s.active, n1),
                ..s
            }
        },
        SeamOp::PlanTail { tail_id, local_idx } => {
            let n = s.nodes[s.active];
            let head_tok = n.pending_heads[tail_id];
            let n1 = NodeState { reserved: n.reserved.insert(local_idx), ..n };
            let job = TailTok { node: s.active, tail_id, head_tok, local_idx };
            &&& s.nodes.contains_key(s.active)
            &&& !n.retired
            &&& n.pending_heads.contains_key(tail_id)
            &&& !n.hostmap.contains_key(local_idx)
            &&& !n.reserved.contains(local_idx)
            &&& s1 == SeamState {
                nodes: s.nodes.insert(s.active, n1),
                tail_jobs: s.tail_jobs.insert(job),
                ..s
            }
        },
        SeamOp::CommitTail { tail } => {
            let n = s.nodes[tail.node];
            let ok = commit_tail_ok(s, tail);
            let n1 = NodeState {
                reserved: n.reserved.remove(tail.local_idx),
                pending_heads: if ok {
                    n.pending_heads.remove(tail.tail_id)
                } else {
                    n.pending_heads
                },
                ..n
            };
            &&& s.tail_jobs.contains(tail)
            &&& s.nodes.contains_key(tail.node)
            &&& s1 == SeamState {
                nodes: s.nodes.insert(tail.node, n1),
                tail_jobs: s.tail_jobs.remove(tail),
                ..s
            }
        },
    }
}

/// A multi-step trace starting at `init_state()`.
pub open spec fn trace<K>(states: Seq<SeamState<K>>, ops: Seq<SeamOp<K>>) -> bool {
    &&& states.len() == ops.len() + 1
    &&& states[0] == init_state::<K>()
    &&& forall|i: int| 0 <= i < ops.len() ==> step(states[i], ops[i], #[trigger] states[i + 1])
}

/// Core inductive invariant linking `issued`, `nodes`, `cells`, `tables`,
/// and all in-flight cross-lock tokens.
pub open spec fn inv<K>(s: SeamState<K>) -> bool {
    &&& s.next_ord >= 1
    &&& s.nodes.contains_key(s.active)
    &&& forall|nid: NodeId| #[trigger] s.nodes.contains_key(nid) ==> nid < s.next_node
    &&& forall|cid: CellId| #[trigger] s.cells.contains_key(cid) ==> cid < s.next_cell
    &&& forall|o: nat| #[trigger] s.issued.contains_key(o) ==> 1 <= o < s.next_ord
    // Every cell belongs to an existing node; a retired node's cells are retired.
    &&& forall|cid: CellId| #[trigger] s.cells.contains_key(cid) ==> {
        let c = s.cells[cid];
        &&& s.nodes.contains_key(c.owner)
        &&& (s.nodes[c.owner].retired ==> c.retired)
        &&& (forall|idx: u32| #[trigger] c.sessions.contains_key(idx) ==> {
            let cs = c.sessions[idx];
            &&& s.issued.contains_key(cs.ord)
            &&& s.issued[cs.ord] == Issued { node: c.owner, cell: cid, keys: cs.keys }
        })
    }
    // Every node's hostmap and peer_cells are consistent with `cells` and `issued`,
    // and `reserved` is disjoint from `hostmap`.
    &&& forall|nid: NodeId| #[trigger] s.nodes.contains_key(nid) ==> {
        let n = s.nodes[nid];
        &&& (forall|idx: u32| #[trigger] n.hostmap.contains_key(idx) ==> {
            let e = n.hostmap[idx];
            &&& !n.reserved.contains(idx)
            &&& s.cells.contains_key(e.cell)
            &&& s.cells[e.cell].owner == nid
            &&& s.issued.contains_key(e.ord)
            &&& s.issued[e.ord] == Issued { node: nid, cell: e.cell, keys: e.keys }
        })
        &&& (forall|vpn: Vpn| #[trigger] n.peer_cells.contains_key(vpn) ==> {
            let cid = n.peer_cells[vpn];
            &&& s.cells.contains_key(cid)
            &&& s.cells[cid].owner == nid
            &&& (n.retired ==> s.cells[cid].retired)
        })
    }
    // Every published snapshot (however stale) only records genuinely issued sessions.
    &&& forall|tid: int| 0 <= tid < s.tables.len() ==> {
        let t = #[trigger] s.tables[tid];
        &&& s.nodes.contains_key(t.node)
        &&& (forall|idx: u32| #[trigger] t.sessions.contains_key(idx) ==> {
            let e = t.sessions[idx];
            &&& s.issued.contains_key(e.ord)
            &&& s.issued[e.ord] == Issued { node: t.node, cell: e.cell, keys: e.keys }
        })
        &&& (forall|vpn: Vpn| #[trigger] t.peers.contains_key(vpn) ==> {
            s.cells.contains_key(t.peers[vpn])
        })
    }
    // Every in-flight opened token binds its ordinal to its `(cell, keys)`.
    &&& forall|tok: OpenedTok<K>| #[trigger] s.opened.contains(tok) ==> {
        &&& s.issued.contains_key(tok.ord)
        &&& s.issued[tok.ord].cell == tok.cell
        &&& s.issued[tok.ord].keys == tok.keys
    }
    // Every in-flight hint binds its ordinal to its `node`.
    &&& forall|h: HintTok| #[trigger] s.hints.contains(h) ==> {
        &&& s.issued.contains_key(h.ord)
        &&& s.issued[h.ord].node == h.node
    }
    // Every in-flight relay points to an allocated destination cell.
    &&& forall|r: RelayTok| #[trigger] s.relays.contains(r) ==> {
        s.cells.contains_key(r.dest_cell)
    }
}

pub proof fn lemma_init_inv<K>()
    ensures
        inv(init_state::<K>()),
{
}

pub proof fn lemma_step_preserves_inv<K>(s: SeamState<K>, op: SeamOp<K>, s1: SeamState<K>)
    requires
        inv(s),
        step(s, op, s1),
    ensures
        inv(s1),
        // `issued` is append-only: existing ordinal bindings never change.
        forall|o: nat| #[trigger] s.issued.contains_key(o) ==> {
            &&& s1.issued.contains_key(o)
            &&& s1.issued[o] == s.issued[o]
        },
{
    match op {
        SeamOp::Publish => {},
        SeamOp::Install { vpn, idx, keys } => {},
        SeamOp::Remove { idx } => {},
        SeamOp::Prune { vpn } => {},
        SeamOp::SetHop { cell, hop } => {},
        SeamOp::Shutdown => {},
        SeamOp::Reload => {},
        SeamOp::Classify { tid, idx } => {},
        SeamOp::EmitHint { cell, idx } => {},
        SeamOp::RelayIngress { tok, tid, dest_vpn } => {},
        SeamOp::PlanMsg1 { vpn, idx } => {},
        SeamOp::CommitMsg1 { msg1 } => {},
        SeamOp::RegisterHead { tail_id } => {},
        SeamOp::PlanTail { tail_id, local_idx } => {},
        SeamOp::CommitTail { tail } => {},
    }
}

pub proof fn lemma_trace_inv<K>(states: Seq<SeamState<K>>, ops: Seq<SeamOp<K>>)
    requires
        trace(states, ops),
    ensures
        forall|i: int| 0 <= i < states.len() ==> inv(#[trigger] states[i]),
        forall|i: int, j: int, o: nat|
            #![trigger states[i].issued.contains_key(o), states[j]]
            0 <= i <= j < states.len() && states[i].issued.contains_key(o) ==> {
                &&& states[j].issued.contains_key(o)
                &&& states[j].issued[o] == states[i].issued[o]
            },
    decreases ops.len(),
{
    if ops.len() == 0 {
        lemma_init_inv::<K>();
    } else {
        let k = ops.len() - 1;
        let ps = states.take(k + 1);
        let po = ops.take(k);
        lemma_trace_inv(ps, po);
        assert(inv(ps[k]));
        assert(ps[k] == states[k]);
        lemma_step_preserves_inv(states[k], ops[k], states[k + 1]);
        assert forall|i: int| 0 <= i < states.len() implies inv(#[trigger] states[i]) by {
            if i <= k {
                assert(inv(ps[i]));
            }
        }
        assert forall|i: int, j: int, o: nat|
            #![trigger states[i].issued.contains_key(o), states[j]]
            0 <= i <= j < states.len() && states[i].issued.contains_key(o) implies {
            &&& states[j].issued.contains_key(o)
            &&& states[j].issued[o] == states[i].issued[o]
        } by {
            if j <= k {
                assert(ps[i].issued.contains_key(o));
                assert(ps[j] == states[j]);
            } else if i <= k {
                assert(ps[i].issued.contains_key(o));
                assert(ps[k] == states[k]);
            }
        }
    }
}

/// Stale-snapshot commit soundness: any opened packet that passes
/// `commit_on_cell` commits on an unretired cell of an unretired node, to the
/// exact live session `(node, cell, ord, keys)` that opened it.
pub proof fn lemma_stale_commit_sound<K>(s: SeamState<K>, tok: OpenedTok<K>)
    requires
        inv(s),
        s.opened.contains(tok),
        commit_on_cell(s, tok),
    ensures
        !s.cells[tok.cell].retired,
        !s.nodes[s.cells[tok.cell].owner].retired,
        s.cells[tok.cell].sessions[tok.idx].live,
        s.cells[tok.cell].sessions[tok.idx].ord == tok.ord,
        s.cells[tok.cell].sessions[tok.idx].keys == tok.keys,
        s.issued.contains_key(tok.ord),
        s.issued[tok.ord] == (Issued {
            node: s.cells[tok.cell].owner,
            cell: tok.cell,
            keys: tok.keys,
        }),
{
}

/// Hint soundness: any data-to-control hint that passes `apply_hint` applies
/// only to an unretired node and the exact live session that emitted it.
pub proof fn lemma_hint_sound<K>(s: SeamState<K>, h: HintTok)
    requires
        inv(s),
        s.hints.contains(h),
        apply_hint(s, h),
    ensures
        !s.nodes[h.node].retired,
        s.nodes[h.node].hostmap[h.idx].ord == h.ord,
        s.issued.contains_key(h.ord),
        s.issued[h.ord].node == h.node,
{
}

/// Two-cell relay soundness: `relay_egress` returns `Some((hid, ord))` only
/// when the destination cell and its owning node are unretired, the cell's
/// published hop is `Some(hid)`, and `hid` is a live session bound to that
/// cell (so sender allowance is never spent on a retired or dead hop).
pub proof fn lemma_two_cell_relay_sound<K>(s: SeamState<K>, r: RelayTok)
    requires
        inv(s),
        s.relays.contains(r),
    ensures
        match relay_egress(s, r) {
            Some((hid, ord)) => {
                &&& s.cells.contains_key(r.dest_cell)
                &&& !s.cells[r.dest_cell].retired
                &&& !s.nodes[s.cells[r.dest_cell].owner].retired
                &&& s.cells[r.dest_cell].hop == Some(hid)
                &&& s.cells[r.dest_cell].sessions.contains_key(hid)
                &&& s.cells[r.dest_cell].sessions[hid].live
                &&& s.cells[r.dest_cell].sessions[hid].ord == ord
                &&& s.issued.contains_key(ord)
                &&& s.issued[ord].cell == r.dest_cell
            },
            None => true,
        },
{
}

/// Released-job soundness:
/// 1. `CommitMsg1` always releases `job.idx`.
/// 2. `CommitTail` always releases `job.local_idx`.
/// 3. If two concurrent `TailTok`s target the same `(node, tail_id, head_tok)`,
///    once the first commits, the second cannot commit.
pub proof fn lemma_released_sound<K>(s: SeamState<K>, job1: TailTok, job2: TailTok, s1: SeamState<K>)
    requires
        inv(s),
        s.tail_jobs.contains(job1),
        s.tail_jobs.contains(job2),
        job1.node == job2.node,
        job1.tail_id == job2.tail_id,
        job1.head_tok == job2.head_tok,
        commit_tail_ok(s, job1),
        step(s, SeamOp::CommitTail { tail: job1 }, s1),
    ensures
        !s1.nodes[job1.node].reserved.contains(job1.local_idx),
        !commit_tail_ok(s1, job2),
{
}

} // verus!
