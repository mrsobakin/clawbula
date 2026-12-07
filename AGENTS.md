# Commits

- **One commit per logical feature:** Keep history uncluttered (squashed-branch style); fold fixes into the feature commit rather than adding churn.
- **Conventional Commits:** Use standard types plus `proof(scope?): ...` for verification and proof changes.

# Verification Discipline

Verus checks each function against its own contract; what a proof trusts or leaves out is not checked. When changing proofs or models, audit the seams:

- **Coverage:** If you split a proof into parts or cases, their union must cover 100% of the original.
- **Trust:** No `assume`, `admit`, `axiom`, `external*`, `uninterp`, raised `rlimit`, unlisted `verifier` attribute, or unlisted `cfg`/`cfg_attr`/`cfg!` anywhere in `crates/machines/src` (`cargo xtask verus` audits every file, ignoring comments and literals); a postcondition relied on must be proved by the callee, sharing the same spec predicate.
- **Inputs & symmetry:** Proof inputs, snapshots, and test fixtures must be at least as general as production; any symmetry reduction must be an exact automorphism of the code under test.
- **Observers & non-vacuity:** Never silently drop outputs before asserting on them. Every proof with preconditions, and every seeded test, needs a witness that its interesting cases are reached (covering real branches, not just `true`).
- **Verus iteration:** Keep `--rlimit` low (`cargo xtask verus` uses 1) and check that a mutant of the code fails before trusting a new proof.
- **Theorems file:** `crates/machines/src/theorems.rs` is the reviewer-facing statement of what the crate proves; keep it small, and restate there any new top-level guarantee.

# Concurrency Discipline

Data-path workers share state lock-free without Loom; correctness relies on Lipton-reducible boundaries:

- **Contracts on data, not call sites:** Document ownership and monotonicity on the shared type/field itself rather than scattering mover comments at every call site.
- **No multi-word unlocked races:** Any multi-field invariant read lock-free must be published as an immutable snapshot (`ArcSwap`), packed into one atomic word, or protected against torn reads and regression.
- **Monotonicity & lock order:** Prefer `fetch_max` / monotonic CAS so stale workers cannot regress newer state, and preserve the lock order in `crates/core/src/node/mod.rs`.
- **Commit points:** Document non-obvious atomic commit points (the non-mover in a lock-free sequence) with why reordering across them is safe.
