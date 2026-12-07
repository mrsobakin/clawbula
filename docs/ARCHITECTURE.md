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

Out of scope (same as WireGuard): an on-path injector racing copies of a peer's genuine packets from another address (which can shift the endpoint only until the peer's next packet, a follow being never deferred; the racer is sent nothing of the node's own beyond 64 bytes meanwhile), a member spoofing a victim's source address to bounce tunnel data there, and an attacker who simply drops packets.

## Design principles

- **Quiet and unrecognizable:** idle tunnels emit nothing; datagrams carry no fixed plaintext bytes; unauthenticated traffic is dropped silently.
- **Minimal hub trust:** lighthouses never see plaintext payloads or a member's other addresses; only a peer's own authenticated packets can move a tunnel endpoint.
- **Bounded work:** unauthenticated input cannot trigger unbounded state allocation or amplification.
- **Per-peer isolation:** each node chooses locally whether a peer gets direct tunnels, relay-only tunnels, or no tunnel at all.
- **Fast data path:** per-packet encryption/decryption happens in place with no global locks and no per-packet heap allocation.
- **Verifiable state machines:** protocol decision logic lives in deterministic, sans-io state machines proved directly on the shipped code (Verus).
- **No negotiation:** a single fixed cipher suite (X25519 plus ML-KEM-768, Ed25519 certs, AES-256-GCM, SHA-256) and protocol constants, with no legacy protocol compatibility.

## Crate layout

- `crates/machines` (`no_std`): deterministic sans-io per-peer state machines (`path`, `tunnel`, `peer`, `isolation`), shared node decision functions (`node`), and the relay, prefix, rate-limit, and replay rules, verified with Verus (`theorems.rs` lists the top-level theorems).
- `crates/core`: sans-io protocol engine (`wire`, `crypto`, `handshake`, `codec`, `obfs`, `node`, `lighthouse`, `firewall`, `packet`, `dns`, `config`, `cert`, `pki`, `check`).
- `crates/net`: OS driver (Linux TUN, UDP sockets, policy routing via netlink, worker threads, live reload plumbing).
- `crates/daemon`: the `clawbula` CLI and daemon binary (signal/SIGHUP handling, Unix control socket, `clawbula status` and `clawbula book`).
- `crates/cert`: the `clawbula-cert` PKI utility.
- `crates/jni` and `android/`: native library (`libclawbula.so`) and Jetpack Compose `VpnService` app.
- `proverif/`: ProVerif models of the handshake.
- `crates/xtask`: build, test, verification, Android, and packaging CLI (`cargo xtask`).

## Wire format

There are two datagram classes and no unencrypted type byte:

- **Session packets:** a 4-byte receiver index, 5-byte counter, 5-byte acknowledgement (one past the newest roaming packet accepted from the peer, 0 for none), and 2-byte route word (the sender's 12-bit path decision epoch and two flags), all masked with AES header protection (similar to QUIC). The receiver index itself is masked using a key derived from the receiver's static public key (always), so packets in a flow share no fixed bytes. The AES-256-GCM payload begins with an inner type byte (IP packet, test request/reply, relay forward, path probe/reply, punch request, or address book sync). Control packets include random padding; data packets can optionally be padded (`obfuscation.pad_data`) and are truncated to their IP length on receive.
- **Handshake packets:** every pre-session datagram is at most 1,100 bytes. Message 1 is two datagrams: a *head* with no header (935-1,100 bytes) and a *tail* that starts with a 4-byte tail id derived from the head (935-1,100 bytes, the two together at least 2,034). Their lengths are random and independent of the peer's certificate. Message 2 is also two datagrams, `p1` and `p2`, each beginning with the masked initiator index; `p1` is never longer than the head and `p2` never longer than the tail (preventing amplification).

Optional random junk datagrams (`obfuscation.junk_count`, < 400 bytes) can be sent before new flows for middleboxes that block flows starting with a large random datagram. Receivers classify incoming packets by matching a known session index, a pending index (our round's message 2 parts or certificate reply, or a tail for a waiting head or an answered message 1), or the trailing MAC on a message 1 head / certificate request (keyed by the network PSK, plus the receiver's static key for heads). A datagram failing its index's checks is still tried as a head. Everything else is dropped silently. Golden test vectors live in `crates/core/testdata/vectors/wire.txt`.

## Handshake

Handshakes use `Noise_IKpsk0_25519_MLKEM768_AESGCM_SHA256`: Noise IKpsk0 with a mandatory network PSK, plus an ML-KEM-768 exchange whose shared secret is mixed into the transport keys, so sessions resist harvest-now-decrypt-later attacks. Outsiders receive no response and certificates (sent in full) are never in the clear. Both ephemeral X25519 keys are masked to avoid recognizable encodings.

The handshake takes one round trip. The head carries the initiator's ephemeral and static keys, its encrypted payload (certificate, candidates, timestamp) and the first part of a fresh ML-KEM encapsulation key; the tail carries the rest of that key, encrypted. The responder encapsulates to the reassembled key and answers with message 2, its ephemeral key and ML-KEM ciphertext split across `p1` and `p2` with a MAC on each, so the initiator authenticates each part as it arrives and combines them in either order. `libcrux-ml-kem` (formally verified) implements ML-KEM, always through its portable backend, called by name so no target (aarch64 included) dispatches to the unverified SIMD code the crate builds anyway; encapsulation keys are validated (FIPS 203) before use. Message 1's own payload stays protected by X25519 and the network PSK only (`docs/KNOWN-ISSUES.md`).

Message 1 authenticates the initiator's static key and carries a timestamp. As in WireGuard, a message 1 is rejected if its timestamp is not newer than the last accepted one from that static key or differs from the receiver's clock by more than 5 minutes. A verified head waits up to 2 s for its tail without touching replay state, keys or sessions (at most 1,024 heads, one per initiator key), and a tail that overtakes its head is held as long (at most 256 unmatched datagrams, 4 per source; every one held under the head's tail id is tried once the head is stored, so a forgery cannot shadow the real tail); a tail that fails to open leaves the head waiting for the real one; only the complete message 1 is judged and answered. Every retry generates a fresh message 1 and cancels the previous attempt; exact copies (same length and SHA-256) of the head sent to multiple addresses or lighthouses each get `p1`, and an exact copy of the tail gets `p2` again (at most 12 resends); anything else under a known head's ephemeral key is dropped, so a PSK holder cannot reflect `p1` with short forgeries. Both messages carry the sender's reachability candidates and path-leadership preference inside the encrypted payload, so forwarding lighthouses cannot read them.

Heads are allow-listed and rate-limited, and their trailing MAC filters out junk before any Diffie-Hellman work. The protocol version is mixed into all PSK-derived keys, so nodes speaking different versions silently ignore each other.

Because IK requires the responder's static key up front, a node without a usable key for the peer in its address book sends a certificate request alongside its handshake paths. Every node answers requests forwarded through its lighthouse (proving membership); lighthouses answer all requests; ordinary nodes answer direct underlay requests only if `listen.public = true`. From the second message 1 of an attempt on, a certificate request rides along, so a peer that took a new key while we were away (with no lighthouse to tell us) is still reached.

## Address book

Every certificate and key-less revocation a node learns (its own, handshake peers', certificate replies, book sync, `clawbula book import`, `book.seed`) is admitted after a timeless, policy-free check (the signature and constraints of a CA in the pool, expired or not; one network; a validity window inside the CA's) into a per-CA book that keeps, per overlay address, the winner under the total order `(not_before, revocation, fingerprint)` (`crates/machines/src/book.rs`, Verus-verified). Admission, merging and reconciling read no clock, so peers with different clocks hold the same book. An address resolves to the greatest winner across every CA in the pool, usable only if it is a non-blocklisted certificate inside its validity window; as that window lies inside its CA's, a usable winner is under a CA active then (`lemma_usable_ca_active`). Merges are monotonic, so an older certificate (an attacker's, or a rollback) never displaces a newer one, and a CA's entries are dropped only when the CA is removed from `pki.ca`: an expired CA's partition stays, so its entries (revocations and expired certificates alike) keep shadowing older certificates under other CAs (`lemma_no_resurrection`). On a live reload, removing a CA whose revocation shadowed a certificate under another CA logs a warning (a cold restart skips removed-CA entries at load). No timer runs at a CA's expiry; the periodic session check evicts the sessions it issued (regardless of `pki.disconnect_invalid`) and flushes firewall conntrack for the peer.

Since a certificate dated ahead outranks the address's current one at once, origins guard against it: `clawbula book import` refuses a certificate (not a revocation) whose `notBefore` is more than 300 s ahead unless `--force`; `clawbula-cert sign` and `revoke` refuse a CA not valid yet unless `--allow-future-ca`; a `book.seed` record or our own certificate dated that far ahead is admitted with a warning.

The book lives under the control mutex and is published as an immutable snapshot after each change; signatures are checked before the mutex is taken. A merge that gives an address another key or a revocation evicts its sessions at once and flushes their connection tracking (a newer certificate for a lighthouse address evicts a live lighthouse session too); a same-key renewal keeps them. A handshake is re-checked against the book under the mutex before its session is installed: a certificate the book outranks is refused. The book is written atomically to `/var/lib/clawbula/<tun>.book` (or `book.path`; RAM only if the default is not writable or `book.path = ""`) at most every 5 s and at shutdown, re-verified on load, and carried over a `SIGHUP` reload. With `book.require_sync`, handshakes with peers other than configured lighthouses wait until every trusted CA is synced (or `book.sync_timeout` passes).

### Book sync

Peers reconcile books over four session messages (`crates/core/src/codec/book.rs`): `BookList` asks for one page of a CA's listing after a cursor, `BookSummary` answers it, `BookGet` asks for the entries of up to 8 addresses, and `BookCerts` answers it (and is accepted only as that answer). Addresses use one tagged encoding (`fam(4|6) | addr(4|16)`, as in handshake candidates), so IPv4 entries stay compact. They are framed control messages (0-64 bytes of padding, bodies of at most 990 bytes), never data, and only accepted inside an authenticated session. A CA is named by `ca_id`, the first 4 bytes of its fingerprint. Each CA's entries are listed in strict descending order and hashed into a backward chain (`crates/core/src/book/snapshot.rs`), so the CA's digest and the digest of the entries after any cursor (`rest_digest`) are precomputed lookups.

- **Advertising:** every test request carries our `book_block` (`ca_id` and 12-byte digest of each CA in the pool, expired or not, at most 8 as the pool itself), and every test reply carries it after the observed candidates (none on a passive keepalive), so a change rides the next keepalive of every session and a lost keepalive is made up by the next one.
- **Responder:** stateless and lock-free: `BookList` and `BookGet` are answered from the published snapshot for any peer with a session, about any CA in the pool, expired or not (resolved by full fingerprint; an unknown or untrusted `ca_id` is dropped silently), under a shared per-peer budget of 64/s (burst 128).
- **Requester:** a single walk at a time, under the control mutex, with one request in flight, paced at the responder's rate, and retried after 1 s up to 3 times without resetting the cursor. A walk pages from the top and fetches the entries that outrank ours, stopping as soon as our digest matches the advertised one, our suffix digest after the page equals `rest_digest`, or the listing ends. A non-descending page, a bad count, or an inadmissible certificate or one naming another address or CA aborts it and backs the peer off exponentially (5 s to 5 min); so do 2,000 pages, the time limit (30 s for an unsynced CA, 15 s otherwise) or an unanswered request, but only for a walk that changed nothing (a walk that changed the book clears the backoff). The pacing bucket is kept per peer across walks, and a late answer is still taken while its resend waits on pacing. A walk that changed nothing and still disagrees suppresses that (peer, CA, digest) for 5 min (at most 256, forgotten when the peer's sessions close, kept across `SIGHUP` for CAs still trusted). Mismatches seen meanwhile queue (at most 32, one per peer and CA; an entry against a backed-off peer that is not a configured lighthouse is dropped); a configured lighthouse preempts a walk against another peer. A `BookCerts` is taken only if it answers the walk's in-flight `BookGet` (same peer, request id and CA), and taking it clears the in-flight flag before any signature check, so at most one batch per request (at the walk's pace) is verified; signatures are checked outside the control mutex, and each batch merges under it and publishes the snapshot once, then evicts or renews sessions.
- **Initial sync:** a CA counts as synced once a configured lighthouse whose certificate our book does not supersede advertises our digest, a walk against such a lighthouse finishes, every configured lighthouse advertised a `book_block` without that CA, or `book.sync_timeout` passes. Nodes without lighthouses are synced at once.
- **CLI:** `clawbula book import [--force] <cert-file>` (a PEM bundle or DER of certificates or key-less revocations) admits all entries or none (a certificate dated more than 300 s ahead needs `--force`) over the control socket and merges them; a passive keepalive with the new advert then goes at once to the connected lighthouses (or every peer with a session if none is connected), which walk us as for any other change; `clawbula book status [--json]` shows the sync state, each CA's digest and entries, and the running walk.

### Overlay DNS

The authoritative DNS server (`crates/core/src/dns`) answers from an index built from the usable book winners (not revoked, superseded, expired, or blocklisted, so under CAs active now) plus the local host, never from lighthouse answers. A name claimed by several hosts goes to the local host, then the greatest `(notBefore, fingerprint)`; a derived IPv6 alias gets an `AAAA` record only while our own alias is on the TUN. The index is rebuilt on any book, PKI (reload, blocklist) or sync change, and when an entry's validity starts or ends, so revocations, blocklist reloads and `SIGHUP` take effect at once. While the book is unsynced, misses get `SERVFAIL` rather than a cacheable `NXDOMAIN`. Once synced, the server is stateless: every query is answered at once from the index, and a miss gets `NXDOMAIN` (or `NODATA`) whose SOA `minimum` and TTL are capped to `min(dns.ttl, 5 s)`, so a name the book syncs a moment later (book changes ride every session's keepalives and test requests) resolves on the client's next try rather than after a minute of negative caching.

## Sessions

Each peer tunnel follows WireGuard's lifecycle timings: rekey after 2 minutes of use, hard session expiry at 3 minutes, and passive keepalive after 10 s of unanswered peer data (jittered to 8 to 12 s). Dead-peer detection waits 20 s of unanswered outbound data (WireGuard's 10 s keepalive plus a 10 s rekey timeout): a quiet peer's 12.5 s suspicion window outlasts the latest passive keepalive, and that window plus the longest 7 s challenge still fails the path over before the tunnel rehandshakes. Idle tunnels simply expire without sending keepalives.

Each tunnel keeps at most three session slots (`crates/machines/src/tunnel.rs`):

- `current`: active transmit/receive session.
- `previous`: receive-only grace slot for in-flight packets after a switch or displaced peer handshake, kept until the next switch evicts it or it expires (180 s after its handshake).
- `next`: single pending handshake (either our outgoing attempt or a peer's incoming handshake waiting for its first packet).

Because IK authenticates message 1, crossing handshakes resolve deterministically on both ends by comparing `(timestamp, initiator_static_key)`. Switching `current` evicts `previous`, which is a deliberate three-slot tradeoff (any still-in-flight packets on the evicted session are dropped until the peer switches).

## Path selection and roaming

A per-peer path machine (`crates/machines/src/path/`) selects the outbound remote (a direct address, a lighthouse relay, or none until a handshake completes):

- **Leadership:** Both peers run identical rules, with one designated as leader: a lighthouse always follows, a host with a static address for the peer leads, and ties break by lower static public key. Either side can abandon a dead remote, only the leader promotes to a better path class, and crossing moves resolve in the leader's favor.
- **Route word and acknowledgements (decision-epoch roaming):** Each packet carries the sender's 12-bit decision epoch, advanced only by a deliberate local move (a promotion, failover, or revert) and exchanged in handshakes so a new session starts from it (a responder answers with the epoch it holds once the handshake installs), plus two flags: its last move followed us and is unacknowledged (`F`), and please answer now (`P`). A newer epoch is followed (the peer decided), an older one never moves us, and a new source at our epoch is followed on its first packet, except the second hop of a mutual follow behind loose per-destination NATs, which is reflected. Epochs are parity coded (the leader mints odd values, the follower even ones), so crossing decisions never share one. A follow is never deferred (a flap hold steers only our own promotions and failovers), so the peer's next packet always takes the tunnel back; follows (only with data unanswered) and reflections share one pace of at most one keepalive per 150 ms. Until a remote we moved to answers, nothing the node sends there on its own exceeds 64 bytes (keepalives, test requests, and test replies go unpadded without the book block, and challenge probes go small), firewall rejects, book answers, sync requests, and punch requests wait for that answer, and it is not remembered as a direct candidate. Outbound data counts as answered only when the peer acknowledges a packet sent since, preventing dead remotes from looking alive due to stale inbound traffic. Moving endpoints requires no rehandshake.
- **Local network changes:** A local network change does not count as a path move; the peer follows our new source address. If a tunnel is idle when the network changes, the change is deferred until the tunnel is next used.
- **Probing and hole punching:** The leader ranks paths as on-link > private > public > relay. Candidates come from handshakes, punch requests, static config, and peer probes; a probe answered from the exact probed address proves the path at the smaller of the probe's and the reply's size. Discovery probes are 64 bytes; the leader promotes only to a path that carried a full-size probe (the largest recent packet), sent only within 25 s of a small probe's answer so that a datagram opening a NAT flow stays small (a failover race probes relays and paths proven within those 25 s at full size at once, and other candidates small first). Addresses a peer only names (in a handshake or punch request) are never probed when loopback, link-local, multicast, broadcast, or unspecified. Both sides probe after handshaking to punch NATs, and send punch requests (over the tunnel and lighthouse) after network changes, idle resume, or before probing public addresses.
- **Path death:** A remote (direct or relay) is declared dead only when targeted probes to it go unanswered, never merely because packets arrive from another address; if the peer is heard elsewhere meanwhile, the tunnel reverts there instead. A failover goes only to a path proven at full size during the challenge. Resuming an idle tunnel immediately challenges its remote.

## Lighthouses and relaying

Lighthouses are stateless hubs aside from their active tunnels to members. Each member maintains a tunnel to its lighthouses via periodic test requests (keeping its NAT mapping alive and learning its reflexive external address from the reply).

When relaying, a lighthouse forwards inner end-to-end encrypted packets (including handshakes) by wrapping them per hop, identifying the sender strictly from the authenticated inbound session. It keeps no relay state and opens no tunnels of its own: it forwards at most one packet per received packet, only over a direct session it already has with the destination, and silently drops what it cannot deliver (the sender's path machine finds the dead relay path by its unanswered challenge). A relay path is a path like any other, probed, failed over to, and promoted from; a relayed packet is accepted only through one of our own relays or through the relay the peer is using (our remote, or where we last heard it from).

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
  - **Covered:** peer isolation; `node` decision functions; relay, CIDR prefix, token-bucket, and sequential replay-window rules; the tunnel machine (`Tunnel::handle`: slot safety, exact `Down` reporting, crossing handshakes, outage progress steps, unbounded calmness); the path kernel (`Core::step`: allowed probes/replies/punches, known remotes, replies proving only their source, decision-epoch roaming (`NoYank`, `Roam0RTT`, `LooseNatStops`, `FollowEpoch`), sound promotions, answer spacing, calm ticks, and challenge-expiry failover) behind an untrusted `Advice` trait; and the peer hand-offs (`Peer::step`: `NoPath` per `Rehandshake`, handshake forwarding, first round only once sendable, and combined unbounded calmness). `crates/machines/src/theorems.rs` collects the top-level theorems, including two-party properties (crossing handshakes and a clean handshake round).
  - **Outside `verus!`:** caller preconditions, `SocketAddr`/`Addr`/token/action conversions, path heuristics, and the `crates/core` glue are plain Rust covered by tests and simulation ([KNOWN-ISSUES.md](KNOWN-ISSUES.md#formal-verification-boundaries)).
- **Panic-free decoders:** `wire` and `codec` deny Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, and `expect_used` (panicking methods such as `copy_from_slice` or `split_at` are not linted), and seeded tests exercise every short input, truncation, and mutation of valid encodings. The `wire` header writers return `false` without writing if the buffer is too short, and the sender drops such packets.
- **ProVerif (`cargo xtask proverif`):** verifies handshake secrecy, authentication, forward secrecy, and outsider/malicious-member information bounds (`proverif/`). Every query's verdict is checked against its expected result.
- **End-to-end tests (`cargo xtask e2e`):** run real `clawbula` daemons in unprivileged Linux network namespaces, covering NAT punching, relaying, DNS, firewall, reload, PSK rotation, rekeying, full tunnels, and packet-capture checks verifying no fixed wire bytes.
