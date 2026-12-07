# Open work

## Verification

- **Cross-peer isolation proof:** Prove that processing an event for one peer cannot mutate another peer's state machines (lifting the per-peer proofs to the full node).
- **Outage liveness as one theorem:** Lift the per-step outage facts and the clean two-party round (`theorems.rs`) to an end-to-end bound under fair delivery, replacing the simulator's outage guard as the main evidence.
- **Verified address conversions:** Bring `SocketAddr`/`Addr`, token, and action conversions around the verified kernels into `verus!` (today checked by tests).

## Protocol

- **Post-v1 version diagnostics and upgrades:** When a protocol bump is eventually needed, try failed message 1s against older version keys (without replying) for clearer diagnostics, and decide whether rolling dual-version sessions are worth supporting.

## Performance

- **Benchmark `obfuscation.pad_data`:** Measure throughput impact with data padding enabled (especially interaction with TUN/UDP offloads).
