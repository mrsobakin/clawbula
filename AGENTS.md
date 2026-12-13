# Commits

- **One commit per logical feature:** Keep history uncluttered (squashed-branch style); fold fixes into the feature commit rather than adding churn.
- **Conventional Commits:** Use standard types plus `proof(scope?): ...` for verification and proof changes.

# Verification Discipline

Verus checks each function against its own contract; what a proof trusts or leaves out is not checked. Structure code so the trusted glue is small, boring, and easy to verify by eye:

- **Coverage:** If you split a proof into parts or cases, their union must cover 100% of the original.
- **Trust:** No `assume`, `admit`, `axiom`, `external*`, `uninterp`, raised `rlimit`, unlisted `verifier` attribute, or unlisted `cfg`/`cfg_attr`/`cfg!` anywhere in `crates/machines/src` (`cargo xtask verus` audits every file, ignoring comments and literals); a postcondition relied on must be proved by the callee, sharing the same spec predicate.
- **Inputs & symmetry:** Proof inputs, snapshots, and test fixtures must be at least as general as production; any symmetry reduction must be an exact automorphism of the code under test.
- **Observers & non-vacuity:** Never silently drop outputs before asserting on them. Every proof with preconditions, and every seeded test, needs a witness that its interesting cases are reached (covering real branches, not just `true`).
- **Verus iteration:** Keep `--rlimit` low (`cargo xtask verus` uses 1) and check that a mutant of the code fails before trusting a new proof.
- **Theorems file:** `crates/machines/src/theorems.rs` is the reviewer-facing statement of what the crate proves; keep it small, and restate there any new top-level guarantee.
- **Minimal TCB:** Push non-trivial protocol and interleaving invariants into `crates/machines`, and make glue bugs impossible by construction with Rust types (consuming jobs, guard tokens) rather than hiding trivial checks behind boilerplate.

# Concurrency Discipline

Data-path workers read an immutable `KeyTable` snapshot (`ArcSwap`) and take per-peer `PeerCell` locks rather than sharing mutable state lock-free:

- **Contracts on types, not call sites:** Document lock ownership and invariants on the shared types (`crates/core/src/node/cells.rs`, `crates/core/src/node/mod.rs`) rather than scattering comments at call sites.
- **Lock order:** Preserve the hierarchy in `crates/core/src/node/cells.rs` (`ControlLock` -> `PeerCell` -> conntrack shard / relay allowance leaf locks). Data workers hold at most one `PeerCell` at a time, and crypto/I/O run outside locks.
- **Stale snapshots:** Anything classified or planned against a `KeyTable` snapshot must validate cell retirement and session ordinal (`crates/machines/src/ordinal.rs`) before committing under a lock.
