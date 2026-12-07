# Architecture

This document describes clawbula's design, threat model, protocol, and verification setup. See [README.md](../README.md) for usage, [KNOWN-ISSUES.md](KNOWN-ISSUES.md) for limitations and proof boundaries, and [TODO.md](TODO.md) for open work.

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

Out of scope (same as WireGuard): an on-path injector racing copies of a peer's genuine packets from another address (which can temporarily shift the endpoint until the peer's next packet), a member spoofing a victim's source address to bounce tunnel data there, and an attacker who simply drops packets.

## Design principles

- **Quiet and unrecognizable:** idle tunnels emit nothing; datagrams carry no fixed plaintext bytes; unauthenticated traffic is dropped silently.
- **Minimal hub trust:** lighthouses never see plaintext payloads or a member's other addresses; only a peer's own authenticated packets can move a tunnel endpoint.
- **Bounded work:** unauthenticated input cannot trigger unbounded state allocation or amplification.
- **Per-peer isolation:** each node chooses locally whether a peer gets direct tunnels, relay-only tunnels, or no tunnel at all.
- **Fast data path:** per-packet encryption/decryption happens in place with no global locks and no per-packet heap allocation.
- **Verifiable state machines:** protocol decision logic lives in deterministic, sans-io state machines proved directly on the shipped code (Verus).
- **No negotiation:** a single fixed cipher suite (X25519, Ed25519 certs, AES-256-GCM, SHA-256) and protocol constants, with no legacy protocol compatibility.

## Crate layout

- `crates/machines` (`no_std`): deterministic sans-io per-peer state machines (`path`, `tunnel`, `peer`, `isolation`), shared node decision functions (`node`), and the relay, prefix, rate-limit, and replay rules, verified with Verus (`theorems.rs` lists the top-level theorems).
- `crates/core`: sans-io protocol engine (`wire`, `crypto`, `handshake`, `codec`, `obfs`, `node`, `lighthouse`, `firewall`, `packet`, `dns`, `config`, `cert`, `pki`, `check`).
- `crates/net`: OS driver (Linux TUN, UDP sockets, policy routing via netlink, worker threads, live reload plumbing).
- `crates/daemon`: the `clawbula` CLI and daemon binary (signal/SIGHUP handling, Unix control socket).
- `crates/cert`: the `clawbula-cert` PKI utility.
- `crates/jni` and `android/`: native library (`libclawbula.so`) and Jetpack Compose `VpnService` app.
- `proverif/`: ProVerif models of the handshake.
- `crates/xtask`: build, test, verification, Android, and packaging CLI (`cargo xtask`).

## Wire format

There are two datagram classes and no unencrypted type byte:

- **Session packets:** a 4-byte receiver index, 5-byte counter, 3-byte acknowledgement (newest roaming packet accepted from the peer), and 4-byte path clock, all masked with AES header protection (similar to QUIC). The receiver index itself is masked using a key derived from the receiver's static public key (unless the sender disables `obfuscation.mask_index`), so packets in a flow share no fixed bytes. The AES-256-GCM payload begins with an inner type byte (IP packet, test request/reply, relay control/forward, path probe/reply, punch request, or certificate lookup/reply). Control packets include random padding; data packets can optionally be padded (`obfuscation.pad_data`) and are truncated to their IP length on receive.
- **Handshake packets:** Message 1 has no header and is padded to a random length of 400-1100 bytes. Message 2 begins with the masked initiator index and is never longer than message 1 (preventing amplification).

Optional random junk datagrams (`obfuscation.junk_count`, < 400 bytes) can be sent before new flows for middleboxes that block flows starting with a large random datagram. Receivers classify incoming packets by matching a known session index, a pending handshake index, or the trailing MAC on a message 1 / certificate request (keyed by the network PSK, plus the receiver's static key for message 1). Everything else is dropped silently. Golden test vectors live in `crates/core/testdata/vectors/wire.txt`.

## Handshake

Handshakes use `Noise_IKpsk0_25519_AESGCM_SHA256` with a mandatory network PSK, so outsiders receive no response and certificates are never sent in the clear. The initiator's ephemeral public key is also masked to avoid recognizable X25519 encodings.

Message 1 authenticates the initiator's static key and carries a timestamp. As in WireGuard, a message 1 is rejected if its timestamp is not newer than the last accepted one from that static key or differs from the receiver's clock by more than 5 minutes. Every retry generates a fresh message 1 and cancels the previous attempt; copies of the same message 1 sent to multiple addresses or lighthouses produce the same message 2 back along each path. Both messages carry the sender's reachability candidates and path-leadership preference inside the encrypted payload, so forwarding lighthouses cannot read them.

Message 1 is rate-limited, and its trailing MAC filters out junk before any Diffie-Hellman work. The protocol version is mixed into all PSK-derived keys, so nodes speaking different versions silently ignore each other.

Because IK requires the responder's static key up front, a node without a cached key sends a certificate request alongside its handshake paths. Every node answers requests forwarded through its lighthouse (proving membership); lighthouses answer all requests; ordinary nodes answer direct underlay requests only if `listen.public = true`. If a handshake attempt gives up, the peer's cached key is retained as "doubted": subsequent attempts send a certificate request alongside message 1 until a handshake succeeds or a fresh certificate reply confirms or updates the key.

## Sessions

Each peer tunnel follows WireGuard's lifecycle timings: rekey after 2 minutes of use, hard session expiry at 3 minutes, passive keepalive after 10 s of unanswered peer data, and dead-peer detection after 15 s of unanswered outbound data. Idle tunnels simply expire without sending keepalives.

Each tunnel keeps at most three session slots (`crates/machines/src/tunnel.rs`):

- `current`: active transmit/receive session.
- `previous`: receive-only grace slot for in-flight packets after a switch or displaced peer handshake.
- `next`: single pending handshake (either our outgoing attempt or a peer's incoming handshake waiting for its first packet).

Because IK authenticates message 1, crossing handshakes resolve deterministically on both ends by comparing `(timestamp, initiator_static_key)`. Switching `current` evicts `previous`, which is a deliberate three-slot tradeoff (any still-in-flight packets on the evicted session are dropped until the peer switches).

## Path selection and roaming

A per-peer path machine (`crates/machines/src/path/`) selects the outbound remote (a direct address, a lighthouse relay, or none until a handshake completes):

- **Leadership:** Both peers run identical rules, with one designated as leader: a lighthouse always follows, a host with a static address for the peer leads, and ties break by lower static public key. Either side can abandon a dead remote, only the leader promotes to a better path class, and crossing moves resolve in the leader's favor.
- **Path clock and acknowledgements:** Each packet carries a compact path clock (sender move counter, whether its last move followed the peer, and echo of the peer's counter) to distinguish genuine endpoint moves from reflected packets. Outbound data counts as answered only when the peer acknowledges a packet sent since, preventing dead remotes from looking alive due to stale inbound traffic. Moving endpoints requires no rehandshake.
- **Local network changes:** A local network change does not count as a path move; the peer follows our new source address. If a tunnel is idle when the network changes, the change is deferred until the tunnel is next used.
- **Probing and hole punching:** The leader ranks paths as on-link > private > public > relay. Candidates come from handshakes, punch requests, static config, and peer probes; a probe answered from the exact probed address proves the path. Both sides probe after handshaking to punch NATs, and send punch requests (over the tunnel and lighthouse) after network changes, idle resume, or before probing public addresses.
- **Path death:** A direct remote is declared dead only when targeted probes to that exact address go unanswered, never merely because packets arrive from another address. Resuming an idle tunnel immediately challenges its direct remote.

## Lighthouses and relaying

Lighthouses are stateless hubs aside from their active tunnels to members. Each member maintains a tunnel to its lighthouses via periodic test requests (keeping its NAT mapping alive and learning its reflexive external address from the reply).

When relaying, a lighthouse forwards inner end-to-end encrypted packets (including handshakes) by wrapping them per hop, identifying the sender strictly from the authenticated inbound session. It forwards at most one packet per received packet, only to directly reachable members, and sends an unreachable notice if delivery fails so the sender falls back promptly.

## Isolation

`[[isolation]]` rules match peer certificates and assign a level:

- `direct`: normal operation over the best mutually allowed path.
- `relay`: lighthouse-only; no candidates are exchanged and direct packets from the peer are dropped.
- `none`: handshakes from the peer are ignored.

Lighthouses remain unaware of peer policies and forward all handshakes normally; each pair settles on the lower of the two sides' levels.

## Data path and concurrency

Each worker thread owns a TUN queue, a UDP socket, and local lookup caches. Normal data packets are encrypted and decrypted in place without heap allocation or global locks.

A peer's state machines run under a per-peer mutex and publish an immutable path snapshot on each step, which the data path reads once per packet so each packet observes an atomic step. Control-plane operations (handshakes, timers, lighthouse state) serialize under a single control mutex. Firewall conntrack entries are keyed by both flow and peer key, and the CA's overlay range is excluded from all unsafe routes so one peer cannot hijack another's overlay IP.

## OS drivers

- **Linux (`crates/net`):** clawbula places its routes in a dedicated routing table and installs two policy rules keyed by `SO_MARK` so clawbula's own underlay UDP stays in `main` even under a full-tunnel (`0.0.0.0/0`, `::/0`) config. A single reconcile loop keeps kernel routes in sync with config and netlink events. Reloading via `SIGHUP` builds a fresh `Node` and swaps it in without recreating the TUN interface.
- **Android (`crates/jni`, `android/`):** `VpnService` creates the TUN interface and routes, protects every UDP socket opened by the native library, binds sockets to the active validated network (preferring Wi-Fi), and notifies the node on network changes.

## Verification and testing

- **Unit and simulation tests (`cargo xtask ci`, `cargo xtask explore`):** deterministic simulator runs thousands of seeded network scenarios (roaming, symmetric NATs, packet loss, rekeys) against shared protocol properties (`crates/core/src/check`), including outage-recovery bounds (`explore_tests/outage.rs`).
- **Verus proofs (`cargo xtask verus`):** prove the contracts in `crates/machines` directly on the shipped code at `--rlimit 1`, using the Verus release matching the pinned `vstd`. A trust audit first scans every source file in `crates/machines/src` (ignoring comments and literals) and rejects untrusted constructs (`assume`, `admit`, `axiom`, `external*`, `uninterp`, `exec_allows_no_decreases_clause`, `spinoff_prover`, raised `rlimit`, unlisted `verifier` attributes, `include!`, external `path` attributes, `cfg!`, and any `#[cfg]`/`#[cfg_attr]` outside its fixed allowlist): no `verus!` block trusts anything beyond `vstd`.
  - **Covered:** peer isolation; `node` decision functions; relay, CIDR prefix, token-bucket, and sequential replay-window rules; the tunnel machine (`Tunnel::handle`: slot safety, exact `Down` reporting, crossing handshakes, outage progress steps, unbounded calmness); the path kernel (`Core::step`: allowed probes/replies/punches, known remotes, replies proving only their source, no unechoed follow, calm ticks, and challenge-expiry failover) behind an untrusted `Advice` trait; and the peer hand-offs (`Peer::step`: `NoPath` per `Rehandshake`, handshake forwarding, first round only once sendable, and combined unbounded calmness). `crates/machines/src/theorems.rs` collects the top-level theorems, including two-party properties (crossing handshakes and a clean handshake round).
  - **Outside `verus!`:** caller preconditions, `SocketAddr`/`Addr`/token/action conversions, path heuristics, and the `crates/core` glue are plain Rust covered by tests and simulation ([KNOWN-ISSUES.md](KNOWN-ISSUES.md#formal-verification-boundaries)).
- **Panic-free decoders:** `wire` and `codec` deny Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, and `expect_used` (panicking methods such as `copy_from_slice` or `split_at` are not linted), and seeded tests exercise every short input, truncation, and mutation of valid encodings. The `wire` header writers return `false` without writing if the buffer is too short, and the sender drops such packets.
- **ProVerif (`cargo xtask proverif`):** verifies handshake secrecy, authentication, forward secrecy, and outsider/malicious-member information bounds (`proverif/`). Every query's verdict is checked against its expected result.
- **End-to-end tests (`cargo xtask e2e`):** run real `clawbula` daemons in unprivileged Linux network namespaces, covering NAT punching, relaying, DNS, firewall, reload, PSK rotation, rekeying, full tunnels, and packet-capture checks verifying no fixed wire bytes.
