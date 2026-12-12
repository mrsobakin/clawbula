# Architecture

This document describes clawbula's design, threat model, implementation architecture, and verification setup. For the normative wire format and cross-peer protocol rules, see [PROTOCOL.md](PROTOCOL.md). See [README.md](../README.md) for usage, [KNOWN-ISSUES.md](KNOWN-ISSUES.md) for limitations and proof boundaries, and [TODO.md](TODO.md) for open work.

## Goal

Provide an end-to-end encrypted overlay network for Linux and Android where:

- Every peer is authenticated by its overlay address.
- Lighthouses cannot read traffic and learn no more than rendezvous and relaying require.
- Traffic between two peers uses the most direct path both allow (LAN, private network, internet, or relay) with zero per-path configuration.
- Idle tunnels send no packets.

## Threat model

Peers are authenticated, not trusted. We consider three attackers:

- **On-path observer / DPI:** inspects or blocks recognizable protocols.
- **Malicious member:** holds a valid certificate and the network PSK, may lie or spoof source addresses, but cannot complete a handshake as another member.
- **Malicious lighthouse:** observes or drops forwarded traffic and may try to redirect peers.

Out of scope (same as WireGuard): an on-path injector racing copies of a peer's genuine packets from another address (which can shift the endpoint only until the peer's next packet, a follow being never deferred; the racer is sent nothing of the node's own beyond 64 bytes meanwhile), a member spoofing a victim's source address to bounce tunnel data there, and an attacker who simply drops packets.

## Design principles

- **Quiet and unrecognizable:** idle tunnels emit nothing; datagrams carry no fixed plaintext bytes; unauthenticated traffic is dropped silently.
- **Minimal hub trust:** lighthouses never see end-to-end plaintext payloads and cannot forge peer traffic; only a peer's own authenticated packets can move a tunnel endpoint.
- **Bounded work:** unauthenticated input cannot trigger unbounded state allocation or amplification.
- **Per-peer isolation:** each node chooses locally whether a peer gets direct tunnels, relay-only tunnels, or no tunnel at all.
- **Fast data path:** per-packet encryption/decryption happens in place with no global locks and no per-packet heap allocation.
- **Verifiable state machines:** protocol decision logic lives in deterministic, sans-io state machines proved directly on the shipped code (Verus).
- **No negotiation:** a single fixed cipher suite (X25519 plus ML-KEM-768, Ed25519 certs, AES-256-GCM, SHA-256) and protocol constants, with no legacy protocol compatibility.

## Crate layout

- `crates/machines` (`no_std`): deterministic sans-io per-peer state machines (`path`, `tunnel`, `peer`, `isolation`), shared node decision functions (`node`), and the book, relay, prefix, rate-limit, and replay rules, verified with Verus (`theorems.rs` lists the top-level theorems).
- `crates/core`: sans-io protocol engine (`wire`, `crypto`, `handshake`, `codec`, `obfs`, `node`, `lighthouse`, `firewall`, `packet`, `dns`, `config`, `cert`, `pki`, `book`, `check`).
- `crates/net`: OS driver (Linux TUN, UDP sockets, policy routing via netlink, worker threads, live reload plumbing).
- `crates/daemon`: the `clawbula` CLI and daemon binary (signal/SIGHUP handling, Unix control socket, `clawbula status` and `clawbula book`).
- `crates/cert`: the `clawbula-cert` PKI utility.
- `crates/jni` and `android/`: native library (`libclawbula.so`) and Jetpack Compose `VpnService` app.
- `proverif/`: ProVerif models of the handshake.
- `crates/xtask`: build, test, verification, Android, and packaging CLI (`cargo xtask`).

## Protocol overview

The full normative wire format, cryptographic key schedule, state-machine timers, and cross-peer rules are specified in [PROTOCOL.md](PROTOCOL.md). Below are the architectural boundaries and implementation choices in `clawbula`.

### Wire format and handshake

Datagrams carry no plaintext type byte and are classified by masked session index, pending handshake index, or length plus trailing MAC ([PROTOCOL.md Sections 3 to 5](PROTOCOL.md#3-outer-datagrams-and-dispatch)). Session packets encrypt in place under AES-256-GCM with AES-128 header protection and mandatory index masking. Handshakes use `Noise_IKpsk0_25519_MLKEM768_AESGCM_SHA256` in a 2+2 datagram round trip (head/tail and `p1`/`p2`) with anonymous certificate discovery when a peer's static key is not yet in the address book.

Implementation notes:
- `libcrux-ml-kem` (formally verified) implements ML-KEM-768, always invoked through its portable backend by name so no target (aarch64 included) dispatches to unverified SIMD code; encapsulation keys are validated (FIPS 203) before use.
- Message 1's own payload stays protected by X25519 and the network PSK only ([KNOWN-ISSUES.md](KNOWN-ISSUES.md)).
- Golden wire test vectors live in `crates/core/testdata/vectors/wire.txt`.

### Sessions, path roaming, relaying, and isolation

Each peer tunnel uses a three-session model (`current`, `previous`, `next`) with WireGuard-style lifetimes, deterministic crossing resolution, and idle expiry ([PROTOCOL.md Section 6](PROTOCOL.md#6-session-packet-format-and-lifecycle)).

Path selection runs in a per-peer sans-io machine (`crates/machines/src/path/`): a verified kernel enforces safety and calmness behind an untrusted `Advice` trait that supplies heuristics (ranking on-link > private > public > relay, probe scheduling, RTT tracking, and flap holds). Decision-epoch roaming, 0-RTT follows, unconfirmed-remote anti-amplification, two-step make-before-break probing, NAT hole punching, and liveness challenges are specified in [PROTOCOL.md Sections 7 and 8](PROTOCOL.md#7-inner-messages-and-liveness).

Lighthouses act as purely stateless packet relays (`RelayForward`) with no per-pair state and no relay-initiated connections; every relay is simply another path in the path machine ([PROTOCOL.md Section 9](PROTOCOL.md#9-relaying)). Per-peer `[[isolation]]` rules (`direct`, `relay`, `none`) are enforced locally by each side, so any pair settles on the lower of the two levels ([PROTOCOL.md Section 8.5](PROTOCOL.md#85-isolation-levels)).

### Address book and overlay DNS

Every learned host certificate and keyless revocation is admitted timelessly per CA under a monotonic total order and reconciled across peers via `BookList`/`BookSummary`/`BookGet`/`BookCerts` with `book_block` digests riding every `TestRequest` and `TestReply` ([PROTOCOL.md Section 10](PROTOCOL.md#10-address-book-and-sync)).

Implementation details:
- **Storage and reload:** the book is mutated under `control` and published as an immutable `ArcSwap` snapshot (`BookSnapshot` with precomputed backward hash chains); Ed25519 signatures are verified before taking `control`. Merging a superseding key or revocation immediately evicts the peer's sessions (including live lighthouse sessions) and flushes firewall conntrack; same-key renewals keep them. For a file-backed book, one writer takes an immutable snapshot under control and releases the lock before encoding, writing, syncing, and atomically replacing the file. The writer coalesces changes, retries failures after 5 s, and makes a final attempt at shutdown. Reload carries the file, writer, and pending changes across `SIGHUP`. A cold start re-verifies saved entries. Until the next sync it can lack recently learned entries, including revocations, if a save failed.
- **Origin future-date guards:** because a future-dated certificate outranks the current one at once, `clawbula book import` refuses certificates (not revocations) with `notBefore` more than 300 s ahead unless `--force`, `clawbula-cert sign`/`revoke` refuse not-yet-valid CAs unless `--allow-future-ca`, and future-dated `book.seed` or local certificates warn on admission. Removing a CA on reload whose revocation shadowed another CA's certificate logs a warning.
- **Sync policy and CLI:** with `book.require_sync`, handshakes with non-lighthouse peers wait until every trusted CA is synced (or `book.sync_timeout` passes). The requester runs one walk at a time under `control` (with exponential peer backoff, `no_news` suppression, and lighthouse preemption), while the responder answers statelessly from the published snapshot. `clawbula book import [--force]` admits all-or-none over the control socket and triggers immediate keepalives; `clawbula book status [--json]` reports sync state and digests.
- **Overlay DNS (`crates/core/src/dns`):** an authoritative DNS server answers directly from an index of usable book winners plus the local host (never from lighthouse queries). Name collisions resolve to the local host, then the greatest `(notBefore, fingerprint)`; derived IPv6 aliases emit `AAAA` records only while the local alias is on the TUN. The index rebuilds on any book, PKI, sync, or validity-boundary change. While unsynced, misses return `SERVFAIL`; once synced, misses return `NXDOMAIN`/`NODATA` with SOA `minimum` and TTL capped to `min(dns.ttl, 5 s)`.

## Data path and concurrency

`Node` is `Send + Sync` and shared across N worker threads (each owning a TUN queue, a UDP socket, and local lookup caches) plus one timer thread. Configuration reloads build a fresh `Node` and retire the old one. Normal data packets encrypt and decrypt in place without heap allocation or global locks, using reserved `HEADROOM` (56 B) and `TAILROOM` (32 B) around TUN payloads so headers, relay prefixes, and tags are written in place.

State is layered to keep the data path lock-free in steady state (`crates/core/src/node/mod.rs`):

1. **Published snapshots (`ArcSwap`):** local networks, the address book (`BookSnapshot`), and each peer's path state (`path::Snapshot`, containing `Gates`, active remote, route tag, and generation) are published as immutable snapshots and loaded once per packet so every packet observes an atomic step.
2. **Data-plane tables (`HostMap`):** a read-mostly `RwLock` whose generation counter lets each worker's local lookup cache avoid locking in steady state.
3. **Lock-free fast path (`Peek`) and per-peer mutex:** on inbound session packets, workers first dry-run `node::receive` through `Peek` against the loaded snapshot. In steady state (same source, same epoch, nothing unacknowledged) `Peek` determines that no state-machine transition is needed and completes with lock-free monotonic atomics alone. Only when a transition or first-packet confirmation is needed does the worker acquire the per-peer mutex (`PeerEntry`, and `control` first on `FirstRx`), run the step atomically, publish a new `ArcSwap` snapshot, and execute emitted actions after unlocking.
4. **Single-word monotonic atomics:** multi-field per-session invariants read lock-free are packed into single `AtomicU64` words with monotonic `fetch_max`/CAS updates so stale workers cannot regress newer state or observe torn reads:
   - `ConnectionState::message_counter`: packs retarget generation (top 20 bits) above the 44-bit send counter.
   - `TxMark`: packs the dead-peer arming stamp and first counter into one word.
   - `MoveMark`: packs retarget generation and first counter sent under it into one word for `first_ack` confirmation.
   - `TxSize`: packs rolling 15 s window number plus previous/current max packet sizes into one word.
5. **Control mutex and lock order:** pending handshakes, timer wheels, lighthouse state, the address book, and session-machine transitions serialize under `Mutex<Control>`. Strict lock order prevents deadlock:
   `control` -> per-peer lock -> `hostmap` -> per-session locks -> `RemoteList`.
   Leaf locks (`pending_indexes`, `orphan_tails`, `msg1_limit`, `last_now`, timer, book write queue) acquire no other lock and are never held across AEAD or ML-KEM work. Firewall conntrack entries are keyed by both flow and peer key, and the CA's overlay range is excluded from all unsafe routes so one peer cannot hijack another's overlay IP.

## OS drivers

- **Linux (`crates/net`):** clawbula places its routes in a dedicated routing table and installs two policy rules keyed by `SO_MARK` so clawbula's own underlay UDP stays in `main` even under a full-tunnel (`0.0.0.0/0`, `::/0`) config. A single reconcile loop keeps kernel routes in sync with config and netlink events. Reloading via `SIGHUP` builds a fresh `Node` and swaps it in without recreating the TUN interface.
- **Android (`crates/jni`, `android/`):** `VpnService` creates the TUN interface and routes, protects every UDP socket opened by the native library, binds sockets to the active validated network (preferring Wi-Fi), and notifies the node on network changes.

## Verification and testing

- **Unit and simulation tests (`cargo xtask ci`, `cargo xtask explore`):** deterministic simulator runs thousands of seeded network scenarios (roaming, symmetric NATs, packet loss, rekeys) against shared protocol properties (`crates/core/src/check`), including outage-recovery bounds (`explore_tests/outage.rs`).
- **Verus proofs (`cargo xtask verus`):** prove the contracts in `crates/machines` directly on the shipped code at `--rlimit 1`, using the Verus release matching the pinned `vstd`. A trust audit first scans every source file in `crates/machines/src` (ignoring comments and literals) and rejects untrusted constructs (`assume`, `admit`, `axiom`, `external*`, `uninterp`, `exec_allows_no_decreases_clause`, `spinoff_prover`, raised `rlimit`, unlisted `verifier` attributes, `include!`, external `path` attributes, `cfg!`, and any `#[cfg]`/`#[cfg_attr]` outside its fixed allowlist): no `verus!` block trusts anything beyond `vstd`.
  - **Covered:** peer isolation; `node` decision functions; book admission, order, merging, and non-resurrection; stateless relay forwarding and acceptance; CIDR prefix, token-bucket, and sequential replay-window rules; the tunnel machine (`Tunnel::handle`: slot safety, exact `Down` reporting, crossing handshakes, outage progress steps, unbounded calmness); the path kernel (`Core::step`: allowed probes/replies/punches, known remotes, replies proving only their source, decision-epoch roaming, sound promotions, answer spacing, calm ticks, and challenge-expiry failover) behind an untrusted `Advice` trait; and the peer hand-offs (`Peer::step`: `NoPath` per `Rehandshake`, handshake forwarding, first round only once sendable, and combined unbounded calmness). `crates/machines/src/theorems.rs` collects the top-level theorems, including two-party properties (crossing handshakes and a clean handshake round).
  - **Outside `verus!`:** caller preconditions, `SocketAddr`/`Addr`/token/action conversions, path heuristics, and the `crates/core` glue are plain Rust covered by tests and simulation ([KNOWN-ISSUES.md](KNOWN-ISSUES.md#formal-verification-boundaries)).
- **Panic-free decoders:** `wire` and `codec` deny Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, and `expect_used` (panicking methods such as `copy_from_slice` or `split_at` are not linted), and seeded tests exercise every short input, truncation, and mutation of valid encodings. The `wire` header writers return `false` without writing if the buffer is too short, and the sender drops such packets.
- **ProVerif (`cargo xtask proverif`):** verifies handshake secrecy, authentication, forward secrecy, and outsider/malicious-member information bounds (`proverif/`). Every query's verdict is checked against its expected result.
- **End-to-end tests (`cargo xtask e2e`):** run real `clawbula` daemons in unprivileged Linux network namespaces, covering NAT punching, relaying, DNS, firewall, reload, PSK rotation, rekeying, full tunnels, and packet-capture checks verifying no fixed wire bytes.
