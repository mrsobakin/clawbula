# Clawbula 2 Protocol Specification

This document is normative for the `clawbula 2` wire format and cross-peer protocol behavior. Where it says "recommended", the value is the reference implementation's local choice and peers MUST NOT depend on it.

## 1. Scope, Notation, and Constants

### 1.1 Scope

Clawbula 2 is an authenticated, encrypted overlay network. Every node holds a host certificate binding one overlay address to a static X25519 key, signed by a CA. Nodes share one or two network pre-shared keys (PSKs). Lighthouses are stateless hub nodes that relay traffic and answer certificate requests. They never see end-to-end plaintext.

The protocol has two layers:

- **Outer datagrams** (Section 3): UDP payloads with no plaintext type byte. They are classified by index lookup, length, and trailing MACs.
- **Inner messages** (Section 7): the AEAD plaintext of session packets, starting with a type byte.

### 1.2 Notation

- `MUST`, `SHOULD`, and `MAY` are used in the RFC 2119 sense.
- All integers are big-endian (network order) unless stated otherwise.
- `a || b` means concatenation, and `x[i..j]` means bytes `i` (inclusive) to `j` (exclusive).
- `~` marks a field that is masked on the wire.
- `addr(5|17)` is the unified tagged address encoding used in candidates, punches, test replies, and address book messages: `fam (1: 0x04 | 0x06) || raw (4 | 16)`. Candidate lists canonicalize IPv4-mapped IPv6 addresses to IPv4 before encoding (certificate addresses cannot be IPv4-mapped).
- `vpn16(ip)` is a fixed 16-byte address used in relay prefixes and certificate-request MACs: an IPv4 address is written in IPv4-mapped IPv6 form (`::ffff:a.b.c.d`). Decoders map IPv4-mapped addresses back to IPv4.
- Primitives are black boxes: `X25519`, `ML-KEM-768` (FIPS 203; encapsulation key 1184 B, ciphertext 1088 B, shared secret 32 B), `Ed25519`, `AES-256-GCM` (16-byte tag), `AES-128` (single block, used for masks), `SHA-256`, `HMAC-SHA256`.
- `HKDF(ikm, info, L)` is RFC 5869 HKDF-SHA256 with an **empty salt**, returning `L` bytes.
- `NoiseHKDF` is the Noise Protocol HMAC-based HKDF (`temp = HMAC(ck, ikm)`, `out1 = HMAC(temp, 0x01)`, `out2 = HMAC(temp, out1 || 0x02)`, ...).
- AEAD nonces are 12 bytes: `0x00000000 || u64(counter)`.

### 1.3 Protocol Constants

| Name | Value | Meaning |
|---|---|---|
| `VERSION` | `"clawbula 2"` | Mixed into every PSK-derived key. Versions never interoperate. |
| `PROTOCOL_NAME` | `"Noise_IKpsk0_25519_MLKEM768_AESGCM_SHA256"` | Noise protocol name |
| `INDEX_LEN` | 4 | Session or pending index |
| `HEADER_LEN` | 16 | Session header |
| `TAG_LEN` | 16 | AEAD tag |
| `MIN_SESSION_PACKET` | 33 | `HEADER_LEN + 1 + TAG_LEN` |
| `INDEX_MASKED_MIN` | 32 | Shortest datagram whose index can be masked (`HEADER_LEN + 16`) |
| `COUNTER_LIMIT` | 2^40 - 1 | First counter that is never sent or accepted (`COUNTER_MAX = 2^40 - 2`) |
| `REPLAY_WINDOW` | 8192 | Receive replay window, in counters |
| `MSG1_MIN` (= `HS_FLOOR`) | 935 | Shortest head, tail, or certificate request sent or accepted |
| `MSG1_MAX` (= `HS_MAX`) | 1100 | Largest pre-session datagram |
| `MSG1_PAIR_MIN` | 2034 | Minimum `len(head) + len(tail)` sent or accepted |
| `MAX_CERT_DER` | 680 | Largest host certificate (canonical DER) |
| `MAX_CANDIDATES` | 8 | Underlay candidates per list |
| `MAX_CLOCK_SKEW` | 300 s | Message 1 timestamp tolerance and certificate-request period length |
| `REJECT_AFTER_TIME` | 180 s | Hard session lifetime |
| `RELAY_OVERHEAD` | 49 | Hop header (16) + relay prefix (17) + hop tag (16) |
| `RELAY_FULL` | 1183 | Largest inner session packet a relay path must carry (fits 1280 B IPv6 MTU) |
| `UNCONFIRMED_MAX` | 64 | Largest self-initiated packet sent to an unconfirmed remote (`PROBE_SMALL`) |
| `REPLY_GAP` | 150 ms | Minimum probe reply spacing per path and size class (at most `PROBE_SMALL`, or larger), follow/reflect keepalive spacing, and `P`-bit poll answer spacing |
| `MAX_BOOK_BODY` | 990 | Largest address book sync message body |

### 1.4 Out of Scope / Local Policy

The following are local and do not affect interoperability: the TUN device and OS routing; the overlay DNS server; the firewall and connection tracking; book persistence, `book.seed`, and `book.require_sync` (Section 4.4); the CLI and control socket; path ranking heuristics (`Advice`, candidate classes, probe scheduling); remote allow lists; all rate-limit and cache sizes; and handshake retry timing. Recommended values are given only where they aid interoperation.

## 2. Identity and Certificates

### 2.1 Encoding

A certificate is strict, minimal DER. Lengths use at most 4 length octets, and nothing may trail the outer SEQUENCE.

```text
Certificate ::= SEQUENCE {                       -- 0x30
    details    [0] Details,                      -- 0xA0 (constructed)
    publicKey  [1] OCTET STRING OPTIONAL,        -- 0x81, absent for a revocation, never empty
    signature  [2] OCTET STRING                  -- 0x82, exactly 64 bytes
}
Details ::= SEQUENCE {   -- contents of [0], fields in this order
    name            [0]  UTF8 bytes, 1..=253     -- 0x80, required
    networks        [1]  SEQUENCE OF OCTET STRING  -- 0xA1, omitted if empty
    unsafeNetworks  [2]  SEQUENCE OF OCTET STRING  -- 0xA2, omitted if empty
    groups          [3]  SEQUENCE OF UTF8String    -- 0xA3, each 0x0C, non-empty, omitted if empty
    isCA            [4]  0xFF                    -- 0x84, present only if true
    notBefore       [5]  INTEGER contents (i64)  -- 0x85, required, minimal two's complement
    notAfter        [6]  INTEGER contents (i64)  -- 0x86, required
    issuer          [7]  issuer CA fingerprint   -- 0x87, raw bytes; absent for CAs
    critical        [8]  constructed             -- 0xA8
    derivedV6       [9]  12 bytes                -- 0x89, CA only
    ...                                          -- unknown fields, tag numbers strictly ascending
}
```

- **Network entry**: an OCTET STRING (`0x04`) of length 1..=17 holding `addr (4 or 16) || prefix_len (1)`. Host bits are kept: `10.1.0.5/16` names host `10.1.0.5` in `10.1.0.0/16`. The address MUST NOT be unspecified or IPv4-mapped IPv6, and duplicates are rejected. Receivers sort networks (IPv4 before IPv6, then by address, then by prefix length), so senders SHOULD emit them in that order.
- **Trailing fields**: after `issuer`, tag numbers MUST strictly increase. Tag number 8 MUST be `0xA8` and tag number 9 MUST be `0x89`. Other unknown fields are ignored but remain covered by the signature and fingerprint.
- **`critical`**: carries restrictions a node must understand. This version defines none, so a certificate containing `critical` MUST be rejected. A CA bundle entry with `critical` (or with a CA key that is not 32 bytes) is skipped rather than treated as a bundle error.
- **Validity**: `0 <= notBefore < notAfter` (Unix seconds). A certificate is valid at time `t` when `notBefore <= t < notAfter`.
- **Size**: a whole certificate is at most 65536 bytes. A host certificate's canonical DER is at most `MAX_CERT_DER` = 680 bytes.

### 2.2 Keys, Signature, Fingerprint

- A CA key is a 32-byte Ed25519 public key. A host key is a 32-byte X25519 public key, which is also its Noise static key.
- `signature = Ed25519(issuer_sk, raw_details || publicKey_contents)`, where `raw_details` is the full `[0]` TLV and `publicKey_contents` is the empty string for a revocation. A CA is self-signed.
- `fp32 = SHA-256(raw_details || publicKey_contents || signature)`. Because the signature length is fixed at 64 bytes, this preimage splits only one way.
- `ca_id = fp32[0..4]` of a CA.

### 2.3 Host Certificates and the Single-IP Rule

- A host certificate (no `isCA`) MUST carry **exactly one** network. Its overlay address is that network's address.
- A host certificate without `publicKey` is a **keyless revocation** of its address. It parses and enters the address book (Section 10) as a blocker, but it MUST NOT authenticate a handshake.
- IPv4 `unsafeNetworks` require an IPv4 host network.

### 2.4 CA Constraints

A host certificate `h` signed by CA `c` MUST satisfy all of the following:

| Rule | Condition |
|---|---|
| Lifetime | `c.notBefore <= h.notBefore` and `h.notAfter <= c.notAfter` |
| Groups | If `c` has groups, every group of `h` appears in `c`. |
| Networks | If `c` has networks, each network of `h` is covered by a network `s` of `c`: `s` contains `h`'s address and `s.prefix_len <= h.prefix_len`. |
| Unsafe networks | Each one is covered by an unsafe network of `c`. An empty list on `c` permits **none**. |
| IPv6 unsafe | Requires an IPv6 host network, or `c` with `derivedV6`. |

A CA MUST have at least one network. A certificate whose `isCA` flag is set never passes as a host.

### 2.5 `derivedV6`

`derivedV6` is a 12-byte `/96` prefix, allowed only on a CA that has an IPv4 network. The prefix MUST NOT overlap any of the CA's networks, nor `::/96`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `fe80::/10`, or `ff00::/8`. Each IPv4 host `v4/m` of such a CA gets the alias `(prefix || v4) / (96 + m)`. The alias resolves to the same certificate as the IPv4 address. No IPv6 host certificate can claim an alias address.

### 2.6 CA Pool Limits

| Limit | Rule |
|---|---|
| Size | At most 8 CAs (`MAX_CAS`) |
| Identity | `ca_id` (4 bytes) MUST be unique within the pool. |
| Alias isolation | A CA's `derivedV6` MUST NOT overlap any other pooled CA's networks. |
| Alias uniqueness | Two CAs whose IPv4 networks overlap MUST NOT set **different** `derivedV6` prefixes. |

Expired CAs stay in the pool: their book partitions keep shadowing older entries (Section 10). They cannot vouch for a usable certificate.

### 2.7 Use-Time Verification

A peer certificate presented in a handshake or certificate reply is accepted only if all of the following hold:

1. It parses and passes book admission (Section 10.2).
2. Its CA is not expired.
3. It is not a revocation.
4. It is usable now (`nb <= now < na`).
5. It is not blocklisted (local policy).
6. In a handshake, its public key equals the authenticated Noise static key.
7. None of its addresses is one of the receiver's own addresses.

## 3. Outer Datagrams and Dispatch

### 3.1 The Seven Outer Shapes

None of these shapes carries a fixed plaintext byte.

| Shape | Layout (Sections 4 to 6) | Sent length | Accepted length | Leading 4 bytes |
|---|---|---|---|---|
| Session packet | `idx~ \| hdr~ \| ct \| tag` | >= 33 | >= 33 | receiver index, always masked |
| Head (msg 1a) | `e~ \| sbox \| p1box \| mac1` | 935..=1100 | 935..=1100 | random (masked `e`) |
| Tail (msg 1b) | `tail_id \| tbox` | 935..=1100, `head + tail >= 2034` | 935..=1100, `head + tail >= 2034` | tail id, never masked |
| `p1` (msg 2a) | `idx~ \| e_r~ \| ctbox[..x] \| m2mac1` | `52 + x`, at most `len(head)` | 116..=`len(head)` | initiator index, always masked |
| `p2` (msg 2b) | `idx~ \| ctbox[x..] \| p2box \| m2mac2` | at most `len(tail)` | 102..=`len(tail)` | initiator index, always masked |
| Certificate request | `random \| mac` | 935..=1100 | 935..=1100 | random |
| Certificate reply | `id \| salt \| box \| tag` | `38 + cert`..=`len(request)` | 38..=`len(request)` | reply id, never masked |

**Junk** datagrams (optional, at most 16, each shorter than 400 bytes) MAY be sent before a message 1 and before a likely fresh NAT flow. Receivers drop them by length.

Any of these shapes can also travel end to end inside a `RelayForward` (Section 9). The unwrapped datagram is dispatched with the same rules, with the relay recorded as its path.

### 3.2 Index Masking (`mask_index`)

Masking hides the index from on-path observers and is **mandatory** for session packets and message 2 parts (`p1`, `p2`). Single-use ids (tails and certificate replies) are never masked.

```text
index_key(S) = AES-128 key = SHA-256("clawbula index mask" || S)[0..16]
mask         = AES-128(index_key(S), dgram[16..32])[0..4]
idx~         = idx XOR mask        (big-endian u32)
```

- `S` is the **receiver's** static public key, which the sender always knows in IK.
- The sample `dgram[16..32]` is the same window header protection uses (Section 6.2). It is final before masking and is never changed by masking.
- **Send**: senders MUST mask `idx` last, using the peer's `index_key`. For session packets the sample is ciphertext. For `p1` and `p2`, masking is applied after the part's MAC, and each part masks its own index.
- **Receive**: receivers unmask using their own `index_key` whenever `len >= 32` (`INDEX_MASKED_MIN`). Unmasked session or `p1`/`p2` indexes are not accepted.

### 3.3 Dispatch Precedence

A receiver MUST classify each datagram in this order and stop at the first match:

1. **Too short**: `len < 4` is junk and is dropped.
2. **Spoofed overlay source**: a datagram received directly (not relayed) whose UDP source address lies inside the overlay networks (including derived IPv6 aliases) is dropped.
3. **Session index**: unmask the leading 4 bytes with own `index_key` (if `len >= 32`) and look up the session table. On a hit, handle as a session packet (Section 6). If it then fails authentication it is **dropped**, never re-classified.
4. **Pending index**: check (a) the unmasked index against open handshake rounds (`Round`, Section 4.5), then (b) the raw index against single-use unmasked entries: certificate reply (`CertReply`, Section 5), waiting head (`Tail`, Section 4.4), or answered message 1 (`Reply`, Section 4.6). If a handler does not authenticate the datagram, fall through to the next candidate, then to step 5.
5. **Message 1 range** (`935 <= len <= 1100`):
   - (a) Try a head MAC under each accepted PSK (Section 4.3).
   - (b) Otherwise, if this node answers certificate requests from this path, try a certificate request MAC (Section 5).
   - (c) Otherwise, if step 4 matched no pending entry, hold the datagram briefly as a possible early tail (recommended: 2 s, at most 256 held, at most 4 per source).
   - (d) Otherwise drop.
6. **Anything else** is junk and is dropped.

Unauthenticated input MUST never produce a reply larger than itself. Recommended: rate-limit message 1 processing per source (10/s, burst 20) once a global bucket (4000/s, burst 1000) falls below half.

## 4. Handshake

### 4.1 Overview

The handshake is `Noise_IKpsk0` with an empty prologue, plus an ephemeral ML-KEM-768 exchange whose shared secret is mixed in before payload 2 and the split. Message 1 is split into a **head** and a **tail** because the encapsulation key (1184 B) does not fit beside a certificate in one datagram. Message 2 is split into **`p1`** and **`p2`**. This gives the 2+2 datagram layout.

### 4.2 Key Schedule

Per PSK (32 bytes):

```text
PSK'      = HKDF(psk,  "clawbula 2", 32)            -- Noise psk token
K_mask1   = HKDF(PSK', "clawbula e mask 1", 16)     -- AES-128
K_mask2   = HKDF(PSK', "clawbula e mask 2", 16)     -- AES-128
K_mac1    = HKDF(PSK', "clawbula msg1 mac", 32)
K_creq    = HKDF(PSK', "clawbula cert request", 32)
K_crep    = HKDF(PSK', "clawbula cert reply", 32)
```

Noise transcript (`h`, `ck`, `k`, `n` as in Noise; `MixKey` uses `NoiseHKDF`). In psk mode, `e` also does `MixKey(e)`.

```text
init:      h = ck = SHA-256(PROTOCOL_NAME); MixHash(""); MixHash(rs); MixKeyAndHash(PSK')
head:      e: MixHash(e), MixKey(e); es: MixKey(DH(e, rs)); s: EncryptAndHash(s_i);
           ss: MixKey(DH(s_i, rs)); [after ss]; EncryptAndHash(payload1)      -- nonce 0
tail:      EncryptAndHash(ek2 || zero pad)                                    -- same k, nonce 1
message 2: e: MixHash(e_r), MixKey(e_r); ee: MixKey(DH(e_r, e_i)); se: MixKey(DH(e_r, s_i));
           EncryptAndHash(ct); MixKey(ss_kem); EncryptAndHash(payload2); Split
```

- **After `ss`**, with `ck` at that point:
  - `tail_id = u32(HKDF(ck, "clawbula tail id", 4))`
  - `K_m2 = HKDF(ck, "clawbula m2 mac", 32)`
  - The initiator MUST redraw `e` until `tail_id != 0`.
- **Split**: `(k_i2r, k_r2i) = NoiseHKDF(ck_final, "")`. The header protection keys are `hp_i2r = HKDF(ck_final, "clawbula hp i2r", 16)` and `hp_r2i = HKDF(ck_final, "clawbula hp r2i", 16)`.
- **Ephemeral mask**:
  - `s16` is the 16 bytes immediately after `e`: the start of `sbox` in the head, the start of `ctbox` in message 2.
  - `e~ = e XOR (AES-128(K, s16) || AES-128(K, s16 XOR 0x00..01))`, with `K = K_mask1` for message 1 or `K_mask2` for message 2.
  - Noise hashes the unmasked `e`.
- **MACs**:
  - `mac1 = HMAC(K_mac1, rs || head_without_mac)[0..16]`, computed over the masked bytes.
  - `m2macN = HMAC(K_m2, label || body)[0..16]`, with `label` = `"p1"` or `"p2"` and `body` = the datagram after its index, before the MAC.
  - MACs are framing. The transcript does not hash them.

### 4.3 Message 1 and Payload Layouts

```text
head:  e~ (32) | sbox = Enc(s_i) (32+16) | p1box = Enc(payload1) (len+16) | mac1 (16)
tail:  tail_id (4) | tbox = Enc(ek2 || zero pad) (len+16)

payload1: index(4) | role(1) | epoch(2) | stamp(8) | cert_len(2) | cert | cands | ek1_len(2) | ek1 | zero pad
payload2: index(4) | role(1) | epoch(2) | cert_len(2) | cert | cands | zero pad
cands:    count(1, <= 8) | count * ( addr(5|17) | port(2) )
```

**Payload fields**

| Field | Rule |
|---|---|
| `index` | Sender's local session index, non-zero. The peer writes it into the session packets it sends. |
| `role` | `RolePreference` (Section 8.1): `0` Lead, `1` Either, `2` Follow. Any other value is rejected. |
| `epoch` | Sender's 12-bit path decision epoch (Section 8.2) in bits `11..0`. Bits `15..12` are sent as 0 and ignored on receipt. |
| `stamp` | Initiator's Unix time in nanoseconds, strictly increasing per static key (payload 1 only). |
| `cert` | Full canonical DER host certificate, non-empty. |
| `cands` | Up to 8 underlay addresses using tagged `addr(5|17)` plus big-endian port. Empty below isolation level `direct` (Section 8.5). Unknown family tags are rejected. |
| `ek1` | First `ek1_len` bytes of the 1184-byte ML-KEM-768 encapsulation key. The tail carries the remaining `1184 - ek1_len` bytes (`ek2`) followed by zero padding. |

For `epoch`: the initiator sends its current decision epoch for the peer (0 if none). The responder sends `payload1.epoch` if it currently has no path to the peer or if `payload1.epoch` is serially newer than its own; otherwise it sends its own epoch.

**Size bounds**

| Quantity | Value |
|---|---|
| `HEAD_BASE` (head without cert, cands, ek1, and pad) | 132 |
| `TAIL_BASE` (tail id + tag) | 20 |
| `P1_BASE` (index + `e_r` + MAC) | 52 |
| `P2_BASE` (index + `ctbox` + payload 2 fixed + tag + MAC) | 1150 |
| `ek1_len`, decoder bounds | `104..=968` (`EK1_MIN..=EK1_MAX`) |
| `ek1_len`, initiator picks uniformly in | `[104, min(968 - cert - cands, 804)]` |
| `len(head)`, initiator picks uniformly in | `[max(935, 132 + cert + cands + ek1), 1100]` |
| `len(tail)`, initiator picks uniformly in | `[max(935, 20 + 1184 - ek1, 2034 - len(head)), 1100]` |

Every message 1 satisfies `len(head) >= 935`, `len(tail) >= 935`, and `len(head) + len(tail) >= 2034`, which guarantees that every reply carrying up to `MAX_CERT_DER` (680 B) and `MAX_CANDIDATES` IPv6 candidates (152 B) fits without amplification or truncation. Lengths never depend on the peer's certificate.

### 4.4 Responder Processing

**Head.** The responder processes a head in this order and changes no state until step 7:

1. **MAC**: verify `mac1` under each accepted PSK, before any DH.
2. **Known ephemeral**: if the unmasked `e` belongs to a waiting head or an answered message 1, apply Section 4.6 and stop.
3. **Decrypt**: run the DHs and decrypt payload 1.
4. **Replay** (Section 4.7): reject if `|stamp - now| > 300 s`, `stamp < newest`, or `stamp == newest` under a new `e`.
5. **Certificate**: verify it (Section 2.7). The address book MUST NOT outrank it (Section 10).
6. **Isolation, relay path, and sync hold**: check Sections 8.5 and 9. If local policy holds non-lighthouse handshakes until initial book sync completes (`book.require_sync`), silently refuse the head.
7. **Store**: hold the head for its tail for 2 s without touching replay state, keys, or sessions (recommended: at most 1024 waiting heads total, at most one per initiator static key; a strictly newer stamp replaces the older waiting head). A `tail_id` that is 0 or already in use is never stored. Any orphan tails previously held under `tail_id` are immediately drained and fed through the tail path below.

A head refused at any step is dropped without storing state; its tail then matches nothing.

**Tail.** A datagram whose first 4 bytes equal a waiting head's `tail_id`:

1. Check the path (isolation and relay acceptance).
2. Require `935 <= len(tail) <= 1100` and `len(head) + len(tail) >= 2034`, then open `tbox`. If the length check or AEAD fails, leave the waiting head intact and fall through to step 5 of Section 3.3.
3. Rebuild `ek = ek1 || tail_plain[0..1184 - ek1_len]` and validate it (FIPS 203 modulus check). If an opened tail carries an invalid `ek`, drop the waiting head.
4. Re-judge replay. If `book.require_sync` is holding non-lighthouse handshakes, silently refuse the tail. Resolve crossing (Section 4.8). Record the stamp. Admit the certificate to the book, where it MUST be the winner for its address.
5. Allocate a fresh non-zero index. Build and send message 2 (Section 4.5).
6. The new session waits in slot `next` (Section 6.4) until the initiator's first authenticated packet arrives.

### 4.5 Message 2 Layout and the `x` Split

The responder writes `e_r~ || ctbox || p2box`, where `ctbox = Enc(ct)` (1088 + 16 = 1104 B) and `p2box = Enc(payload2)`. It splits after `32 + x` bytes:

```text
p1:  idx~ (4) | e_r~ (32) | ctbox[0..x]    | m2mac1 (16)         len = 52 + x
p2:  idx~ (4) | ctbox[x..1104] | p2box      | m2mac2 (16)         len = 1150 - x + R + pad
```

- `idx` is the **initiator's** index from payload 1, masked with the initiator's `index_key` after computing `m2mac1`/`m2mac2`.
- `R = len(cert) + len(cands entries)`.
- `x` is chosen uniformly in `[max(64, 1150 + R - len(tail)), min(1048, len(head) - 52)]`.
- `pad` is chosen uniformly in `0..=min(64, len(tail) - p2_min)`, where `p2_min = 1150 - x + R`.
- This guarantees `len(p1) <= len(head)` and `len(p2) <= len(tail)` (no amplification).
- `X_MIN = 64` and `X_MAX = 1048` ensure both `p1`'s ephemeral mask sample and `p2`'s index mask sample fall inside fresh ciphertext bytes.

The **initiator** accepts a datagram as part `P` of its open round only if all of the following hold:

1. Unmasking its leading 4 bytes with the initiator's own `index_key` yields the round's index.
2. Its length is in `116..=len(head)` for `p1`, or `102..=len(tail)` for `p2`.
3. `m2macP` verifies.

The initiator holds the first verified part until the other arrives, in either order. If a pair does not open (halves of two different replies), it keeps the newer part. On success, it verifies the certificate (Section 2.7): it MUST contain the target overlay address and pass isolation. The initiator then admits it to the book, installs the session as `current` (Section 6.4), syncs its decision epoch from `payload2.epoch`, and records `payload2.index` as the peer's index.

### 4.6 Exact-Copy Resends

The initiator sends one byte-identical head and tail per round to every destination (direct addresses and relays), all heads before any tail. A "copy" means the same length **and** the same SHA-256 (compared in constant time).

- **Head copy, head still waiting**: check path and record it (recommended: at most 4 paths). On answer, every recorded path gets `p1`, and the tail's path gets `p2`.
- **Head copy, already answered**: resend the cached `p1` along the copy's path.
- **Tail copy, already answered**: resend the cached `p2` along the copy's path.
- **Not a copy**: any other datagram under a known `e`, or under an answered `tail_id`, is dropped. A PSK holder therefore cannot reflect `p1` with shorter forgeries.
- **Budget**: resends share a budget of 12 per answered message 1 (`MAX_RESENDS`). They stop once the session is confirmed.

### 4.7 Timestamps and Replay

The responder keeps the newest accepted `stamp` per initiator static key.

- Reject message 1 if `|stamp - now| > 300 s`.
- Reject if `stamp < newest` (replay).
- If `stamp == newest`, it is a duplicate; under a new `e`, it is a replay.
- If `stamp > newest`, it is fresh. Record it when answered or crossed.

The initiator MUST send strictly increasing stamps, using `max(now, last + 1)`. If its clock jumped back by more than 300 s, it MAY reset to `now`.

### 4.8 Crossing Resolution

`Order = (stamp, initiator_static_key)`, compared lexicographically (key bytewise).

If a node receives a complete message 1 while its own round towards that peer is open:

- If its own round's `Order` is **higher**, it records the stamp and does not answer (crossed).
- Otherwise it answers and cancels its own round.

A certificate-request round has no `Order` and always yields. A node MUST NOT open a new round while an unproven session younger than `UNCONFIRMED_TIMEOUT` = 20 s exists, so both sides cannot yield to each other.

### 4.9 Dual PSK

A node holds 1 or 2 PSKs, primary first.

- **Initiator**: uses the primary for attempts 1 to 3 (`FALLBACK_AFTER = 3`), then alternates second, primary, second, and so on (attempt 4 uses the second).
- **Responders** (handshake and certificate request): try every configured PSK by MAC, at most 2 trials, and answer under the PSK that matched.
- Each session records its PSK.

### 4.10 Retries

Every retry builds a fresh message 1 (new `e`, new ML-KEM key pair, new index, new stamp) and supersedes the previous round. From an attempt's second message 1 on, a certificate request (Section 5) rides along, so a peer that changed keys is still reached. Retry spacing is local (minimum 250 ms).

## 5. Anonymous Certificate Discovery

IK needs the responder's static key up front. With no usable key in its book (Section 10), a node sends a certificate request instead of message 1. It retries message 1 as soon as a reply supplies the key.

### 5.1 Layouts

```text
request:  body (len - 16, uniformly random) | mac (16)
reply:    id (4) | salt (16) | AES-256-GCM_K( cert_len(2) | cert | zero pad ) | tag (16)

period   = floor(unix_secs / 300)
mac      = HMAC(K_creq, body || vpn16(asked) || u64(period))[0..16]
id       = u32( HMAC(K_crep, "id"  || request)[0..4] )
K        = HMAC(K_crep, "key" || salt)            -- fresh per reply; nonce 0; AAD = id || salt
```

- `asked` is the target's overlay address. It does not appear on the wire.
- Requests are sent and accepted with length in `935..=1100` (`HS_FLOOR..=HS_MAX`).
- The requester registers `id` as a pending index. Reply ids are never masked.

### 5.2 Responder Rules

- **Valid request**: `935 <= len <= 1100` and the MAC verifies under some accepted PSK, for some own overlay address, for one of `period - 1`, `period`, or `period + 1`.
- **Who answers**: a lighthouse or a node with `listen.public = true` answers any valid request. Every other node answers only requests that arrive **relayed through one of its own configured lighthouses**, which proves membership.
- **Path**: the reply goes back along the arrival path (direct, or through the same relay hop).
- **Amplification**: `len(reply)` is chosen uniformly in `[38 + len(cert), len(request)]`. If even the minimum does not fit, the responder stays silent.
- **Statelessness**: responders keep no state. Duplicate requests are answered while their period is accepted, subject to the message 1 rate limit.

### 5.3 Requester Rules

The requester accepts a reply only if all of the following hold:

1. `38 <= len <= len(request)`.
2. The raw leading 4 bytes equal `id`.
3. The AEAD opens.
4. The certificate passes Section 2.7, with no static key to compare yet.
5. The certificate is for the asked address.
6. A relayed reply came through one of its own lighthouses or a relay it sent the request through.

It then merges the certificate into its book (Section 10).

## 6. Session Packet Format and Lifecycle

### 6.1 Header

```text
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
+---------------------------------------------------------------+
|                 receiver index (32, masked)                   |  0..4
+---------------------------------------------------------------+
|                         counter (40) ...                      |  4..8
+---------------+-----------------------------------------------+
|  ... counter  |                  ack (40) ...                 |  8..12
+---------------+---------------+---+-+-+-----------------------+
|            ... ack            | r |P|F|      epoch (12)       |  12..16
+-------------------------------+---+-+-+-----------------------+
|  AES-256-GCM ciphertext (>= 1 byte) ...                       |  16..
+---------------------------------------------------------------+
|  tag (16)                                                     |
+---------------------------------------------------------------+
```

Header fields (after the 4-byte masked receiver index; `route` is bytes `14..16` as a big-endian `u16`):

| Field | Bits | Meaning |
|---|---|---|
| `counter` | bytes `4..9` (40 bits) | AEAD nonce, unique per direction per session, `<= 2^40 - 2` |
| `ack` | bytes `9..14` (40 bits) | `newest_roaming_counter + 1` accepted from the peer on this session (`0` if none). Never wraps. Side-lane packets (`PathProbe`, `PathProbeReply`, `Punch`) carry `0`. |
| `epoch` (`E`) | bits `11..0` (`0x0FFF`) of `route` | Sender's 12-bit path decision epoch (Section 8.2) |
| `F` (`followed`) | bit `12` (`0x1000`) of `route` | Sender's last move followed the peer and is unacknowledged |
| `P` (`poll`) | bit `13` (`0x2000`) of `route` | Please answer now (unacknowledged retarget, reflection, or active challenge) |
| `r` (reserved) | bits `15..14` (`0xC000`) of `route` | Sent as 0, ignored on receipt |

The plaintext is at least 1 byte, so the minimum session packet is 33 bytes (`MIN_SESSION_PACKET`).

### 6.2 Encryption and Header Protection

Send order:

1. Write the unmasked 16-byte header.
2. Encrypt with `AAD = header` and nonce `counter` under the direction key (`k_i2r` from initiator to responder, `k_r2i` the other way).
3. Append the 16-byte tag.
4. Apply header protection: `bytes[4..16] ^= AES-128(hp_dir, bytes[16..32])[0..12]`.
5. Mask the index with the peer's `index_key` (Section 3.2).

The receiver reverses these steps:

1. Unmask the index with its own `index_key` and look up the session.
2. Remove header protection.
3. Reject `counter >= 2^40 - 1` and counters outside the replay window or already seen.
4. Open the AEAD.
5. Only then record the counter in the replay window.

A packet is **newest** if its counter is strictly higher than every counter accepted before on this session.

### 6.3 Counters

- The first data counter in each direction is **3**. Counters 0 to 2 are reserved for the handshake, and the receive window starts with them marked seen.
- A sender MUST NOT send `counter >= COUNTER_LIMIT` (`2^40 - 1`). Because every sent counter is at most `2^40 - 2`, `ack = counter + 1` always fits in 40 bits without wrapping.
- A session whose send counter is exhausted is removed. Time-based rekeys replace active sessions long before exhaustion.

### 6.4 Three-Session Model

Each peer tunnel holds at most three sessions:

| Slot | Contents | May send? |
|---|---|---|
| `current` | Active session | Yes, if live. A responder session moves here only after the initiator's first packet. |
| `previous` | Receive-only grace session after a switch, or a displaced older responder session | No |
| `next` | Open handshake round, or an **unconfirmed** responder session | No |

Transitions:

- **Switch**: switching `current` evicts the old `previous`, and the old `current` becomes `previous`. `previous` stays until the next switch evicts it, it becomes invalid, or it expires at `REJECT_AFTER_TIME`.
- **First packet**: the first authenticated packet on an unconfirmed `next` session promotes it to `current`.
- **Displacement**: a newer answered handshake displaces the unconfirmed `next`. If the displaced session is younger than `UNCONFIRMED_TIMEOUT` (20 s), it is dropped as a retry of the same attempt; otherwise it moves to `previous`.
- **Orphans**: an unconfirmed responder session at least `UNCONFIRMED_TIMEOUT` (20 s) old is dropped once the peer has been heard on another session at least 20 s after it was created.

### 6.5 Confirmation and Timers

- **Responder**: MUST NOT send on a session before receiving an authenticated packet on it, except for handshake resends (Section 4.6). Otherwise a packet could overtake message 2.
- **Initiator `Confirm`**: on install, the initiator sends a `TestRequest` at once and repeats it every 1 s, 5 sends in total, until the first packet arrives.

| Timer | Value | Who |
|---|---|---|
| Rekey on send | 120 s, scaled by `1 +/- 0.15` jitter | Initiator only |
| Rekey on receive | 165 s | Initiator only |
| Hard expiry (`REJECT_AFTER_TIME`) | 180 s after creation. An expired session neither sends nor accepts packets. | Both |
| Passive keepalive (`KEEPALIVE_TIMEOUT`) | 10 s, scaled by `1 +/- 0.2` (8 to 12 s), after unanswered peer data | Both |
| Rekey timeout (`REKEY_TIMEOUT`) | 10 s | Both |
| Dead peer (`DEAD_PEER_TIMEOUT`) | 20 s (`KEEPALIVE_TIMEOUT + REKEY_TIMEOUT`) of unanswered outbound data triggers a rekey | Both |
| Unconfirmed timeout (`UNCONFIRMED_TIMEOUT`) | 20 s (crossing hold, displacement, and orphan threshold) | Both |
| Initial rekey scope | First 3 rekey tries go only to the active direct remote | Initiator |

There is no close message. Idle tunnels send nothing and simply expire.

## 7. Inner Messages and Liveness

### 7.1 Inner Type Table

The first plaintext byte selects the type. All other values (including `0x03`) are reserved, and packets carrying them MUST be dropped.

| Byte | Name | Framed | `is_data` | Roams | Body |
|---|---|---|---|---|---|
| `0x40..=0x4F`, `0x60..=0x6F` | `Ip` | no | yes | yes | IPv4/IPv6 packet, then optional zero padding |
| `0x01` | `TestRequest` | yes | yes | yes | `book_block` (Section 7.4) |
| `0x02` | `TestReply` | yes | no | yes | `cands \|\| book_block` (Section 7.4) |
| `0x04` | `RelayForward` | no | yes | yes | `vpn16(peer) \|\| outer datagram` (Section 9) |
| `0x05` | `PathProbe` | yes | no | no | token (exactly 16 bytes) |
| `0x06` | `PathProbeReply` | yes | no | no | echoed token (exactly 16 bytes) |
| `0x07` | `Punch` | yes | no | no | `cands` (Section 4.3); trailing bytes ignored |
| `0x08` | `BookList` | yes | no | yes | Section 10.5 |
| `0x09` | `BookSummary` | yes | no | yes | Section 10.5 |
| `0x0A` | `BookGet` | yes | no | yes | Section 10.5 |
| `0x0B` | `BookCerts` | yes | no | yes | Section 10.5 |

### 7.2 Framing and Padding

A framed message is `type(1) | body_len(2) | body | zero padding`. If `body_len` exceeds the remaining plaintext, the packet MUST be dropped. Trailing bytes are padding.

| Regime | Applies to | Wire sizing / padding |
|---|---|---|
| Test | `TestRequest`, `TestReply` | 16..=120 random zero bytes when remote is confirmed; unpadded (0 bytes, empty `book_block`, wire length <= 64 B) when remote is unconfirmed (Section 8.2). |
| Control | `Punch`, `Book*` | 0..=64 random zero bytes. |
| Sized | `PathProbe`, `PathProbeReply` | Zero-padded to the exact wire size requested: 64 B for small flow-opening probes, or the tested full size (up to `RELAY_FULL` = 1183 B on relays); `PathProbeReply` matches the probe's wire size. |
| Data | `Ip` (optional) | Zero bytes after the IP packet. The receiver truncates to the IP total length. |

Receivers MUST ignore padding.

### 7.3 Liveness, `is_data`, `ack`, and `P`

- **Reply obligation**: receiving an `is_data` packet obliges the receiver to send something back. A keepalive goes out after `KEEPALIVE_TIMEOUT` if nothing else was sent.
- **Immediate answers**: a `TestRequest` (subject to recommended limit 16/s, burst 32) or a main-lane packet with `P = 1` (rate-limited to at most once per `REPLY_GAP` = 150 ms per peer across all sessions) is answered immediately with a `TestReply`.
- **Dead-peer timer**: sending an `is_data` packet to the active remote or a relay arms the sender's dead-peer timer. Side-lane packets (`PathProbe`, `PathProbeReply`, `Punch`) never touch liveness timers, never roam, never advance `ack`, and carry `ack = 0`.
- **Answered**: outbound data counts as answered only if one of the following holds:
  - (a) A received packet's `ack` covers a counter `c` sent since the timer was armed (`ack > c`, exact 40-bit integer comparison with no wrap), **and** the packet's decision epoch is not serially older than our own (`!newer(my_epoch, peer_epoch)`).
  - (b) The packet is the first one on a new session.
  - (c) A probe reply resolves an active challenge of the remote (Section 8.3).
- **`ack` value**: only roaming (main-lane) packets advance the counter that `ack` reports.

### 7.4 `TestRequest` and `TestReply` Bodies

```text
book_block:        nca(1, <= 8) | nca * ( ca_id(4) | digest(12) )   -- sorted by ca_id ascending
TestRequest body:  book_block
TestReply body:    cands | book_block
```

- Every `TestRequest` carries `book_block` and every `TestReply` carries `cands | book_block`. If the body is malformed (for example empty, or candidates without `book_block`), its body is ignored (liveness and roaming bookkeeping have already run, and a `TestRequest` is still answered with a `TestReply`).
- In `TestReply`, `cands` holds the observed direct UDP source address (one entry) when answering a `TestRequest` or `P`-bit poll received directly, or `count = 0` (`0x00`) on a passive keepalive or relayed answer. A node uses the observed address only from lighthouse replies, as a reflexive candidate.
- To an unconfirmed remote (Section 8.2), senders emit an empty `book_block` (`0x00`) with zero padding so the entire session packet stays within `UNCONFIRMED_MAX` = 64 B.
- **Keepalive type**: a keepalive is a `TestRequest` while the sender's route word has `P = 1` (so the poll arms the dead-peer timer even without application traffic), and a `TestReply` otherwise.
- **Answer type**: `TestRequest` and rate-limited `P = 1` polls are always answered with `TestReply`.

### 7.5 Receive Checks Common to All Inner Types

After AEAD success, and in this order:

1. **Isolation**: at level `relay`, direct packets are dropped (Section 8.5).
2. **Relay acceptance** (Section 9.3).
3. **Type byte**: a reserved type is dropped.
4. **No nesting**: a `RelayForward` inside an unwrapped relay packet is dropped.
5. **Framing**: verify `body_len` fits for framed types.

Then liveness and roaming bookkeeping (Sections 7.3 and 8.2) runs, and finally type dispatch.

## 8. Path Roaming, Decision Epochs, Probing, and Punching

### 8.1 Leadership

Each side computes `leads = (my_role, my_static_key) < (peer_role, peer_static_key)`. Roles compare as `Lead(0) < Either(1) < Follow(2)`, and keys bytewise. Both sides therefore agree on exactly one leader.

| Sender | Role sent |
|---|---|
| Lighthouse | `Follow` |
| Node with a static underlay address configured for the peer | `Lead` |
| Any other node | `Either` |

Either side MAY abandon a dead remote. Only the leader promotes to a better path.

### 8.2 Decision-Epoch Roaming and Anti-Amplification

Each peer tunnel maintains a 12-bit **decision epoch** `E` (`0..4096`), compared by 12-bit serial arithmetic: `newer(a, b)` iff `1 <= (a - b) mod 4096 < 2048`.

- **Parity coding**: the leader mints odd epochs and the follower mints even epochs: `mint(e, leads)` is `(e + 1) mod 4096` if its parity matches `leads`, else `(e + 2) mod 4096`. Crossing local decisions therefore never share an epoch.
- **Advancement**: `E` advances ONLY on a deliberate local decision (promotion, failover, or revert), never on a follow. On a handshake, a node adopts `peer_epoch` if `newer(peer_epoch, E)` or if it has no active remote (`None`).
- **Route flags**:
  - `F` (`followed`) is set when our last move was a follow (`!mine`) and has not yet been acknowledged (`marked`).
  - `P` (`poll`) is set while `marked` (a retarget is unacknowledged), `polled` (a reflection awaits an answer), or a liveness challenge is running.
- **Evaluation**: only the **newest roaming** packet on the top session is evaluated. Let `first_ack` be true if the packet is the first on this session to acknowledge a counter sent since our last retarget (or reflection). On `first_ack`, `polled` clears, and if `marked` was set then `marked` clears and the remote becomes **confirmed**.
- **No active remote**: if the remote is `None` and the arrival path `src` is allowed, adopt `src` as the remote and adopt `pe` if `newer(pe, E)`.

Otherwise, given our epoch `e`, the packet's epoch `pe`, `edge = (src != heard)`, `at_remote = (src == remote)`, `fa = (first_ack && marked)`, our `mine` flag, and the packet's `peer_f`:

| Condition (first match) | Verdict | Action |
|---|---|---|
| `newer(pe, e)` | `FollowEpoch` | Adopt `E = pe` and clear `polled`. If `!at_remote` and `src` is allowed, move remote to `src`. |
| `pe != e` (older or antipodal) | `Hold` | Ignore (remote, `E`, and `heard` are unchanged). |
| `!edge \|\| at_remote` | `Stay` | Update `heard = src` (and clear `polled` if `at_remote`). |
| `fa && !mine && peer_f` | `Reflect` | Mutual follow behind loose per-destination NATs: stay at current remote, record `heard = src`, set `polled = true`, bump the move generation (re-arming the move mark so a subsequent `first_ack` clears `polled`), and emit a paced keepalive (at most 1 per `REPLY_GAP` = 150 ms). |
| Otherwise | `Follow` | Move remote to `src` immediately (0-RTT, if allowed). Emit a paced keepalive (at most 1 per `REPLY_GAP` = 150 ms) only if outbound data is unanswered. |

Follows are never deferred or rate-limited (flap holds steer only local promotions, failovers, and reverts), so genuine peer traffic reclaims the tunnel on the next packet. Moving endpoints needs no rehandshake. A local network change is not a path move: the peer follows our new source address.

**Unconfirmed-remote anti-amplification.** A relay remote, a direct remote adopted from a handshake, or a direct remote that is already proven starts **confirmed**. Moving to an unproven direct remote (such as a direct follow) marks it **unconfirmed** until `first_ack` or a probe reply from that exact remote confirms it. While a remote is unconfirmed:

- Keepalives, `TestRequest`, and `TestReply` go unpadded with an empty `book_block`, capped at `UNCONFIRMED_MAX` = 64 B.
- Liveness challenge probes to that remote stay at `UNCONFIRMED_PROBE` = 64 B.
- Firewall rejects, `BookList`/`BookGet` answers, book sync requests, and direct `Punch` requests are suppressed until confirmed.
- An unconfirmed follow is NOT remembered as a direct candidate.

### 8.3 Probing and Path Liveness

Every relay is a path of its own (`Remote::Relay`), probed, failed over to, and promoted from just like a direct path.

- **`PathProbe`**: carries a fresh random 16-byte token, `ack = 0`, zero-padded to the requested wire size. Sent directly to a candidate address or through the probed relay, on the primary session (or the event session if the peer already holds it).
- **Answering a probe**: if the arrival path `s` (direct UDP source or relay hop) is allowed, the receiver answers with `PathProbeReply`, echoing the same 16-byte token and `ack = 0`, zero-padded to the probe's wire size, back along `s`. Answers to a given path are spaced by at least `REPLY_GAP` = 150 ms per size class (small: at most `PROBE_SMALL` = 64 B; big: any larger probe), and overall probe/test answers per peer are subject to `REPLY_RATE` (recommended 16/s, burst 32). A direct probe's source is recorded as a reflexive candidate, and the receiver MAY probe back.
- **Proof soundness**: a reply proves a path **only if its arrival path equals the exact probed path**, at `min(probe_size, reply_size)`. A matching token from another path still resolves an active liveness challenge of the probed remote (proving forward reachability), but proves nothing else.
- **Two-step make-before-break**:
  - Discovery probes and probes to cold direct paths use `PROBE_SMALL` = 64 B so flow-opening datagrams stay small.
  - A full-size probe is sent to a direct path only within `FLOW_WARM` = 25 s of a reply on that path; relays are always warm.
  - The full size is `max(largest session packet sent in the last 15 to 30 s, FULL_MIN)` with `FULL_MIN` = 1183 B, capped at `RELAY_FULL` = 1183 B for relay paths (so a relay's full size is always 1183 B). The floor keeps every promoted path able to carry control traffic: the largest `TestReply` and book message stay within 1183 B at any padding.
  - Promotions and failovers move **only** to paths proven at full size.
  - Step two (the full-size probe of a path proven small) MAY be sent as soon as step one's reply arrives: answers are spaced per size class, so the receiver answers it even within `REPLY_GAP` of its answer to step one, and a fast path promotes in about two RTTs with no probe retry.
- **Candidate filtering**: addresses learned only on the peer's word (handshake `cands` or `Punch`) MUST satisfy `usable_candidate` (not loopback, link-local, multicast, broadcast, or unspecified). Actual packet sources satisfy `possible_source` (not multicast, broadcast, or unspecified), which admits loopback and link-local sources.
- **Path death and failover**: unanswered outbound data makes the remote suspect after `clamp(3 * RTT, 1 s..=3 s)` (`SUSPECT`), or `QUIET_SUSPECT` = 12.5 s for a quiet peer (one that answered a challenge with no peer data since). A challenge probes the remote at full size (or 64 B if unconfirmed) while setting `P = 1`, retrying at thirds until `clamp(10 * RTT, 3 s..=7 s)` (`DEATH`). If the peer is heard elsewhere during the challenge, the tunnel reverts there instead; on deadline expiry, the remote is declared dead and the tunnel fails over to the best path proven at full size during the challenge, or `None` (triggering a rehandshake).

Probes and probe replies never roam and are never data.

### 8.4 Punch

A `Punch` lists the sender's own candidates (up to 8). It is sent to a confirmed direct remote (skipped if unconfirmed) and through a relay. The receiver, if at level `direct` and within its punch rate limit (recommended `MAX_PUNCHES` = 4 per `PUNCH_WINDOW` = 2 s), probes every allowed `usable_candidate` to open its NAT. Punches are never sent to lighthouses, never roam, and are never data.

### 8.5 Isolation Levels

Each node assigns each peer a level from its certificate. The effective level of a pair is the lower of the two sides' levels, because each side enforces its own.

| Level | Accepts | Candidates in handshakes and punches |
|---|---|---|
| `direct` | Direct and relayed packets, including handshakes | Exchanged |
| `relay` | Relayed packets only. Direct ones are dropped after authentication. | Never sent. Received ones are ignored. |
| `none` | Nothing. Handshakes are ignored and no round is built. | n/a |

Before a peer's certificate is known (a certificate-request round), the most restrictive configured level applies.

## 9. Relaying

### 9.1 `RelayForward` (`0x04`)

A relay hop is an ordinary session between a node and a lighthouse. The end-to-end datagram rides inside it unframed:

```text
A -> R:  hop session packet{ 0x04 | vpn16(B) | outer datagram }    -- prefix names destination
R -> B:  hop session packet{ 0x04 | vpn16(A) | outer datagram }    -- relay stamps sender
```

- The inner datagram is any outer shape from Section 3.1, at least 4 bytes long.
- **Stamping**: the relay MUST overwrite the 16-byte prefix with the sender's primary overlay address (`sender[0]`), taken strictly from the authenticated inbound hop session and never from the packet. It re-encrypts in place for the destination's hop and keeps no per-pair state.
- **No nesting**: a non-relay node unwraps the packet and dispatches the inner datagram with `via = (hop, stamp)`. A `RelayForward` found inside an unwrapped packet MUST be dropped.

### 9.2 Relay Forwarding Rule

Relaying is purely stateless. A lighthouse forwards at most one packet per received packet, sends nothing back to the sender, and opens no tunnels of its own:

| Condition | Action |
|---|---|
| Not a lighthouse | Unwrap locally (Section 9.1) |
| Destination outside its overlay networks, equal to itself, or one of the sender's addresses | Drop |
| Destination has an active session with a direct remote | Charge the sender's budget (recommended 20,000 pkt/s), stamp `sender[0]`, and forward. Drop if over budget. |
| Destination has no session or no direct remote | Drop silently |

Because every relay is a path in the sender's path machine, an unreachable relay path is detected by its unanswered liveness challenge and failed over automatically.

### 9.3 Destination Acceptance

A relayed datagram is accepted from a peer only if both hold:

1. The hop is one of the receiver's configured lighthouses, or the relay the peer's path is using (`remote` or `heard`).
2. The stamp is one of the peer's certificate addresses.

For session packets this is checked after inner AEAD success. For handshake datagrams and certificate replies it is checked against the authenticated peer.

## 10. Address Book and Sync

### 10.1 Purpose

The book holds every certificate and keyless revocation a node has learned, partitioned per CA. Within each partition, every overlay address holds one winning entry. Admission, merging, and reconciliation read **no clock**, so peers with different clocks converge on the same book.

### 10.2 Timeless Admission

An entry is admitted if all of the following hold:

1. It is a host certificate (no `isCA`) with exactly one network.
2. Its canonical DER is at most `MAX_CERT_DER` = 680 bytes.
3. Its issuer is a pooled CA, expired or not.
4. Its Ed25519 signature is valid.
5. It meets the CA constraints (Section 2.4).
6. `0 <= nb`, `ca.nb <= nb < na <= ca.na`.

Admission ignores expiry and blocklists.

### 10.3 Order, Merging, Resolution

- **Slot order**: entry `a` outranks `b` iff `(nb, keyless, fp32, na)` of `a` is greater. A revocation (`keyless = true`) beats a certificate with the same `nb`, and `fp32` compares bytewise.
- **Merging**: a merge keeps the greater entry per slot, so an older certificate never displaces a newer one. A partition is dropped whole, and only when its CA leaves the pool.
- **Cross-CA resolution**: an address (or a derived alias) resolves to the greatest of its winners across **every** pooled CA, expired CAs included, so their revocations keep shadowing.
- **Usability**: the resolved winner is usable iff it is a certificate (not keyless), `nb <= now < na`, and it is not blocklisted.
- **Handshake keys**: an initiator takes the peer's static key from the usable winner.
- **Handshake certificates**: a handshake certificate that the book outranks MUST be refused. After merging it MUST be the winner.

### 10.4 Listing and Hash Chain

Each CA's entries `E[0..n]` are listed in **strictly descending** order of `(nb (i64), keyless, fp8 = fp32[0..8], fam, addr_bytes)`.

```text
kind     = (keyless << 7) | fam            -- 0x04, 0x06 (certificate), 0x84, 0x86 (revocation)
R[n]     = SHA-256("clawbula book 2" || ca_fp32)
R[i]     = SHA-256(R[i+1] || kind(1) || addr_bytes(4|16) || nb_be(8) || fp32(32))
digest   = R[0][0..12]                     -- empty partition: R[0][0..12] with n = 0
rest(i)  = R[i][0..12]                     -- digest of the entries from index i on
```

"After cursor" means strictly below the cursor in the listing order. An omitted cursor in `BookList` starts from the top of the listing (above every entry).

### 10.5 Sync Messages

All book messages are framed control messages carried only inside an authenticated session, with `body <= MAX_BOOK_BODY = 990` (at most 1089 B on the wire directly and 1138 B relayed).

```text
key:          keyless(1: 0 | 1) | addr(5 | 17) | nb(8) | fp8(8)
BookList:     req_id(4) | ca_id(4) | [key]
BookSummary:  req_id(4) | ca_id(4) | flags(1, bit0 = more) | count(1) | count * key | rest_digest(12)
BookGet:      req_id(4) | ca_id(4) | count(1, 1..=8) | count * addr(5 | 17)
BookCerts:    req_id(4) | ca_id(4) | count(1, >= 1) | count * ( len(2) | der(len) )
```

**Decoder rules.** Decoders MUST reject:

- trailing bytes, or bodies over `MAX_BOOK_BODY` (990 bytes);
- `keyless` values other than `0` or `1`, or address families other than `4` or `6`;
- `BookGet` counts outside `1..=8`;
- `BookCerts` with `count = 0`, or any `len > MAX_CERT_DER` (680).

Unknown flag bits in `BookSummary` are ignored.

**Responder** (stateless, for any peer with a session whose remote is **confirmed**; recommended shared budget 64/s, burst 128):

- **`BookList` -> `BookSummary`**: the page of entries after the optional cursor (or from the top if omitted), under the partition whose CA has this `ca_id` **and** matching full fingerprint. The page holds at most 255 entries within 990 bytes. `more` is set if entries remain. `rest_digest = R[end][0..12]`, where `end` is the index after the page. A missing partition gets an empty page carrying the empty-chain digest.
- **`BookGet` -> `BookCerts`**: `req_id` echoed. Entries follow the request order and form the longest prefix that fits 990 bytes. An address the responder does not hold gets a zero-length entry.
- **Unknown `ca_id` or unconfirmed remote**: drop silently.

**Requester** (one walk at a time, one request in flight; requests wait while the peer's remote is unconfirmed):

- **Walk**: page from the top (omitted key). `BookGet` the listed entries whose `(nb, keyless, fp8)` outranks the local slot.
- **Stop**: when the local digest equals the advertised one, when `!more`, or when the local `rest` after the page's last entry equals `rest_digest`.
- **Abort**: on a page that is not strictly descending below the cursor, an empty page with `more`, too many certificates, or a certificate that fails admission or names another address or CA.
- **Replies**: `BookCerts` is accepted **only** as the answer to the walk's in-flight `BookGet` (matching peer, `req_id`, and `ca_id`). Each non-empty entry MUST be admissible, under the same CA (full fingerprint), and for the asked address at its position.

### 10.6 Advertising

`book_block` (Section 7.4) lists `(ca_id, digest)` for every pooled CA, expired or not (at most 8), sorted by `ca_id`.

- Every `TestRequest` and `TestReply` (including passive keepalives) carries `book_block`, except to an unconfirmed remote where it carries an empty `book_block` (`0x00`).
- A receiver whose digest for an advertised `ca_id` differs SHOULD start (or queue) a walk against that peer.
