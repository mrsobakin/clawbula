#!/usr/bin/env python3
"""Checks what an observer of the underlay sees, from pcap captures.

Usage: wirecheck.py --roles NAME=IP[,NAME=IP...] [--prober IP]
                    [--keys NAME=PUBLIC_KEY_HEX[,...]]
                    [--relay-pairs IN_SRC>IN_DST:OUT_SRC>OUT_DST ...]
                    [--cert FILE ...] PCAP...

Every PCAP holds the egress UDP traffic of one interface (tcpdump filter
"udp and src host <ip>"), so each datagram appears once. An observer cannot
tell a session's packets apart: their index is masked (checked here: no
first four bytes repeat). To classify them the checker unmasks the index as
the receiver does, with the receivers' public keys (--keys; `openssl` does
the AES): an index that repeats within one direction is a session's
(session packets), a one-off of 400..1100 bytes is a handshake message 1
datagram (a head or a tail; checked to be 933..1100), a one-off shorter
datagram junk. Message 2 is
the first two packets (p1, p2) of a new index, answering the head and tail
the other way just before.

Prints one "PASS <desc>" or "FAIL <desc>" line per check and "info ..."
lines; exits non-zero if anything failed.
"""
import argparse
import hashlib
import math
import random
import struct
import subprocess
import sys
from collections import Counter, defaultdict

# One-offs of these lengths are taken for message 1 datagrams; anything
# shorter than `HS_FLOOR` among them fails the length check below.
MSG1_MIN, MSG1_MAX = 400, 1100
# Heads, tails and certificate requests (`wire::HS_FLOOR`, `wire::HS_MAX`),
# and the least a head and its tail add up to (`handshake::MSG1_PAIR_MIN`):
# what keeps message 2 (`p1` + `p2`) from amplifying.
HS_FLOOR, HS_MAX = 933, 1100
HS_PAIR_MIN = 2033
assert MSG1_MAX == HS_MAX
# Junk datagrams are shorter than MSG1_MIN (`obfs::Junk::MAX_SIZE`).
JUNK_MAX = MSG1_MIN - 1


def expected_distinct(m, n):
    """How many distinct values n draws uniform over m values take on
    average."""
    return m * (1 - (1 - 1 / m) ** n)

failed = 0


def check(ok, desc):
    global failed
    print(("PASS " if ok else "FAIL ") + desc)
    if not ok:
        failed += 1


def info(msg):
    print("info " + msg)


def read_pcap(path):
    """Yields (time, src_ip, dst_ip, payload) for IPv4/UDP packets."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        return
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        e = "<"
    else:
        e = ">"
        magic = struct.unpack(">I", data[:4])[0]
    nano = magic == 0xA1B23C4D
    linktype = struct.unpack(e + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(e + "IIII", data[off : off + 16])
        pkt = data[off + 16 : off + 16 + incl]
        off += 16 + incl
        t = sec + frac / (1e9 if nano else 1e6)
        if linktype == 1:  # Ethernet
            if len(pkt) < 14:
                continue
            etype = struct.unpack(">H", pkt[12:14])[0]
            ip = pkt[14:]
            if etype != 0x0800:
                continue
        elif linktype == 113:  # Linux cooked
            if len(pkt) < 16 or struct.unpack(">H", pkt[14:16])[0] != 0x0800:
                continue
            ip = pkt[16:]
        elif linktype == 276:  # Linux cooked v2
            if len(pkt) < 20 or struct.unpack(">H", pkt[0:2])[0] != 0x0800:
                continue
            ip = pkt[20:]
        else:
            continue
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 15) * 4
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        udp = ip[ihl:]
        if len(udp) < 8:
            continue
        ulen = struct.unpack(">H", udp[4:6])[0]
        yield t, src, dst, udp[8:ulen]


def bit_balance(samples, lo, hi, sigmas):
    """Every bit of bytes lo..hi is set in about half the samples."""
    n = len(samples)
    bad = []
    for byte in range(lo, hi):
        for bit in range(8):
            ones = sum(1 for s in samples if s[byte] & (0x80 >> bit))
            if abs(ones - n / 2) > sigmas * math.sqrt(n) / 2:
                bad.append((byte, bit, ones))
    return bad


P25519 = 2**255 - 19


def on_curve25519(key):
    """Whether 32 bytes decode (RFC 7748) to the u-coordinate of a point on
    Curve25519 rather than its twist: u^3 + 486662 u^2 + u is a square. A
    real X25519 public key always is, random bytes about half the time."""
    u = (int.from_bytes(key, "little") & (2**255 - 1)) % P25519
    rhs = (u * u * u + 486662 * u * u + u) % P25519
    return rhs == 0 or pow(rhs, (P25519 - 1) // 2, P25519) == 1


def about_half(hits, n, sigmas=4.5):
    return abs(hits - n / 2) <= sigmas * math.sqrt(n) / 2


def index_masks(public_key, samples):
    """The index masks a node with `public_key` (bytes) expects for the
    16-byte `samples`: the first four bytes of AES-128 of each, under the
    first half of SHA-256("clawbula index mask" | key) (`wire::index_key`)."""
    key = hashlib.sha256(b"clawbula index mask" + public_key).digest()[:16]
    out = subprocess.run(
        ["openssl", "enc", "-aes-128-ecb", "-nopad", "-K", key.hex()],
        input=b"".join(samples), capture_output=True, check=True,
    ).stdout
    return [out[i : i + 4] for i in range(0, len(out), 16)]


def shares_run(a, b, k=16):
    if len(a) < k or len(b) < k:
        return False
    wins = {a[i : i + k] for i in range(len(a) - k + 1)}
    return any(b[i : i + k] in wins for i in range(len(b) - k + 1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--roles", required=True)
    ap.add_argument("--prober")
    ap.add_argument("--keys", default="")
    ap.add_argument("--relay-pairs", nargs="*", default=[])
    ap.add_argument("--cert", nargs="*", default=[])
    ap.add_argument("--min-msg1", type=int, default=60)
    ap.add_argument("pcaps", nargs="+")
    a = ap.parse_args()
    roles = dict(kv.split("=") for kv in a.roles.split(","))
    name = {ip: n for n, ip in roles.items()}

    pkts = []
    for p in a.pcaps:
        pkts.extend(read_pcap(p))
    pkts.sort(key=lambda x: x[0])
    info(f"{len(pkts)} datagrams in {len(a.pcaps)} captures")

    # ---- the index --------------------------------------------------------
    # What an observer sees: no first four bytes that repeat in a direction
    # (by chance two packets in tens of thousands may share them, not three).
    raw = Counter((s, d, p[:4]) for _, s, d, p in pkts if len(p) >= 32)
    most = max(raw.values(), default=0)
    check(most < 3, f"no first four bytes repeat within a direction (at most {most} alike)")
    # Unmasked as each receiver does: `index[i]` is datagram i's index (its
    # first four bytes as they are for a short one, or to an unknown node).
    keys = {roles[n]: bytes.fromhex(k) for n, k in (kv.split("=") for kv in a.keys.split(",") if kv)}
    index = [p[:4] for *_, p in pkts]
    for dst, key in keys.items():
        at = [i for i, (_, _, d, p) in enumerate(pkts) if d == dst and len(p) >= 32]
        masks = index_masks(key, [pkts[i][3][16:32] for i in at])
        for i, m in zip(at, masks):
            index[i] = bytes(x ^ y for x, y in zip(pkts[i][3][:4], m))

    # ---- classification ----------------------------------------------
    # An index that repeats within one direction is a session's; those are
    # session packets. Message 2 is found the same way, by index, so it
    # is indistinguishable from data on the wire (as intended) except that
    # it is the *first* packet of its session (the responder sends it before
    # anything else). A one-off of message 1 length is a message 1 (read as
    # an index, its first bytes never recur). Junk is a shorter one-off.
    prefix_count = Counter((s, d, ix) for (_, s, d, _), ix in zip(pkts, index))
    session, msg1, short_oneoff, coalesced = [], [], [], []
    of_session = defaultdict(list)
    for (t, s, d, p), ix in zip(pkts, index):
        c = prefix_count[(s, d, ix)]
        if c >= 3:
            session.append((t, s, d, p))
            of_session[(s, d, ix)].append((t, p))
        elif c == 1 and MSG1_MIN <= len(p) <= MSG1_MAX:
            msg1.append((t, s, d, p))
        elif c == 1 and MSG1_MAX < len(p) <= 2 * MSG1_MAX:
            # A head and tail sent back to back to one address may leave as
            # one GSO superpacket (the capture shows it before segmentation).
            coalesced.append((t, s, d, p))
        elif c == 1 and len(p) < MSG1_MIN:
            short_oneoff.append((t, s, d, p))
    # A message 2 is the first two packets of a session (p1 then p2), each
    # no longer than a handshake datagram. Sent back to back to one address,
    # p1 and p2 may leave as one GSO superpacket (p2 no longer than p1),
    # whose boundary the capture does not show: kept whole (p2 None). A
    # session starting with any other superpacket is skipped.
    msg2 = []
    for (s, d, _), ps in of_session.items():
        ps.sort(key=lambda x: x[0])
        if len(ps) >= 2 and all(len(p) <= MSG1_MAX for _, p in ps[:2]):
            msg2.append((ps[0][0], s, d, ps[0][1], ps[1][1]))
        elif ps and MSG1_MAX < len(ps[0][1]) <= 2 * MSG1_MAX:
            msg2.append((ps[0][0], s, d, ps[0][1], None))
    # A lighthouse's answer to a certificate request (a one-off of message
    # 1 length too) follows the request within a round trip and is no
    # longer; it is no message 1.
    def cert_reply(m):
        t, s, d, p = m
        return name.get(s, "").startswith("lighthouse") and any(
            rs == d and rd == s and 0 <= t - rt < 0.5 and len(p) <= len(rp) for rt, rs, rd, rp in msg1
        )
    replies = [m for m in msg1 if cert_reply(m)]
    msg1 = [m for m in msg1 if not cert_reply(m)]
    # Junk sent back to back before a message 1 may leave as one GSO
    # superpacket too: shorter than any handshake datagram, and the message
    # 1 it precedes leaves to the same address at once. That is junk.
    def junk_pair(m):
        t, s, d, p = m
        return len(p) < HS_FLOOR and len(p) <= 2 * JUNK_MAX and any(
            s1 == s and d1 == d and 0 <= t1 - t < 0.01 and len(p1) >= HS_FLOOR for t1, s1, d1, p1 in msg1
        )
    junk_pairs = [m for m in msg1 if junk_pair(m)]
    msg1 = [m for m in msg1 if not junk_pair(m)]
    short_oneoff.extend(junk_pairs)
    # The prober's replays of certificate requests get certificate replies
    # (its requests are not captured), which coalesce as well: no message
    # 1s, nor heads and tails.
    replies += [m for m in msg1 if m[2] == a.prober]
    msg1 = [m for m in msg1 if m[2] != a.prober]
    coalesced = [m for m in coalesced if m[2] != a.prober]
    info(
        f"{len(session)} session packets, {len(msg1)} message 1s, "
        f"{len(msg2)} sessions' first two packets (message 2 candidates), "
        f"{len(replies)} certificate replies, "
        f"{len(coalesced)} coalesced heads and tails, "
        f"{len(short_oneoff)} short one-off datagrams (junk, {len(junk_pairs)} of them coalesced pairs)"
    )

    # ---- message 1 --------------------------------------------------------
    # One round's head and tail go to every address of the peer: the same
    # bytes to several destinations. Every other datagram is different.
    seen, uniq = set(), []
    for m in msg1:
        if m[3] not in seen:
            seen.add(m[3])
            uniq.append(m)
    info(f"{len(uniq)} distinct message 1s")
    msg1 = uniq
    check(len(msg1) >= a.min_msg1, f"at least {a.min_msg1} message 1s captured ({len(msg1)})")
    heads = [p[:16] for *_, p in msg1]
    check(len(set(heads)) == len(heads), "no two message 1s share their first 16 bytes")
    bad = bit_balance([p for *_, p in msg1], 0, 16, 4.5)
    check(not bad, f"bytes 0..16 of message 1s look uniform (bits off: {bad[:4]})")
    lens = [len(p) for *_, p in msg1]
    check(
        all(HS_FLOOR <= n <= HS_MAX for n in lens),
        f"every message 1 datagram is {HS_FLOOR}..{HS_MAX} bytes ({min(lens, default=0)}..{max(lens, default=0)})",
    )
    # Heads, tails and certificate requests are drawn uniform over at most
    # the HS_MAX - HS_FLOOR + 1 = 168 lengths (a head over fewer when its
    # certificate is long, a tail over what its head leaves), so their
    # distinct lengths saturate. Half the count expected of draws over all
    # 168 leaves room for both without passing a constant length.
    span = HS_MAX - HS_FLOOR + 1
    spread = 0.5 * expected_distinct(span, len(lens))
    check(
        len(set(lens)) >= spread,
        f"message 1 sizes vary ({len(set(lens))} distinct of {len(lens)}, at least {spread:.0f} expected)",
    )
    tops = Counter(p[31] >> 7 for *_, p in msg1)
    check(tops[0] > 0 and tops[1] > 0, f"top bit of the ephemeral key varies ({dict(tops)})")
    # The ephemeral key is masked: bytes 0..32 are a point on the curve only
    # about half the time (always, for a bare X25519 key).
    points = sum(on_curve25519(p[:32]) for *_, p in msg1)
    check(
        about_half(points, len(msg1)),
        f"the ephemeral key of message 1 is not a curve point more often than chance ({points} of {len(msg1)})",
    )

    # ---- message 2 -------------------------------------------------------
    # Pair each session's first two packets (p1, p2) with the newest two
    # message 1 datagrams the other way just before them (head, tail): p1
    # is never longer than the head, p2 never longer than the tail. Where
    # either side was coalesced, the totals are compared.
    pairs = []
    for t2, s2, d2, p1, p2 in msg2:
        before = sorted(
            (t1, m, whole)
            for whole, ms in ((False, msg1), (True, coalesced))
            for t1, s1, d1, m in ms
            if s1 == d2 and d1 == s2 and 0 <= t2 - t1 < 2.0
        )
        if before and before[-1][2]:
            pairs.append(((before[-1][1], None), (p1, p2)))
        elif len(before) >= 2 and not before[-2][2]:
            pairs.append(((before[-2][1], before[-1][1]), (p1, p2)))
    info(f"{len(pairs)} message 1 / message 2 pairs")
    # The direct ones (a relayed message 2 leaves from elsewhere): each
    # member's with its lighthouse (moves to a direct path take none).
    check(len(pairs) >= 3, "answered handshakes found")
    def fits(h, t, p1, p2):
        if t is None or p2 is None:
            return len(p1) + len(p2 or b"") <= len(h) + len(t or b"")
        return len(p1) <= len(h) and len(p2) <= len(t)

    check(
        all(fits(h, t, p1, p2) for (h, t), (p1, p2) in pairs),
        "p1 is never longer than its head, p2 never longer than its tail (together, if coalesced)",
    )
    # Coalescing hides a superpacket's boundary, so only whole pairs check
    # each datagram on its own; at least one must have been checked.
    whole = sum(1 for (h, t), (p1, p2) in pairs if t is not None and p2 is not None)
    check(whole >= 1, f"some pair checked datagram by datagram ({whole} of {len(pairs)} uncoalesced)")
    sums = [len(h) + len(t or b"") for (h, t), _ in pairs]
    check(
        all(n >= HS_PAIR_MIN for n in sums),
        f"every answered head and tail add up to at least {HS_PAIR_MIN} bytes (least {min(sums, default=0)})",
    )
    # A superpacket is a whole round (a tail never longer than its head).
    check(
        all(HS_PAIR_MIN <= len(p) <= 2 * HS_MAX for *_, p in coalesced),
        f"every coalesced head and tail is {HS_PAIR_MIN}..{2 * HS_MAX} bytes",
    )
    points = sum(on_curve25519(p1[4:36]) for _, (p1, _) in pairs)
    check(
        about_half(points, len(pairs)),
        f"the ephemeral key of message 2 is not a curve point more often than chance ({points} of {len(pairs)})",
    )

    # ---- session packets ---------------------------------------------------
    sample = session if len(session) <= 4000 else random.Random(1).sample(session, 4000)
    check(len(sample) >= 200, f"session packets captured ({len(session)})")
    bad = bit_balance([p for *_, p in sample], 0, 16, 5)
    check(not bad, f"bytes 0..16 (masked index and counter, ciphertext) of session packets look uniform (bits off: {bad[:4]})")
    check(
        min((len(p) for *_, p in session), default=0) >= 29,
        "every session packet is at least 29 bytes",
    )
    per_dir = defaultdict(set)
    session_counts = Counter()
    for _, s, d, p in session:
        per_dir[(s, d)].add(len(p))
        session_counts[(s, d)] += 1
    check(
        all(len(v) >= 2 for k, v in per_dir.items() if session_counts[k] >= 20),
        "session packet sizes vary in every busy direction",
    )

    # ---- junk ------------------------------------------------------------
    # wire_obfs has a junk before every message 1 of a's.
    heads = [p[:8] for _, s, d, p in short_oneoff]
    check(len(short_oneoff) >= 2, f"junk seen ({len(short_oneoff)})")
    check(len(set(heads)) == len(heads), "junk datagrams share no leading bytes")

    # ---- relays ----------------------------------------------------------
    for spec in a.relay_pairs:
        ins, outs = spec.split(":")
        i_s, i_d = (roles[x] for x in ins.split(">"))
        o_s, o_d = (roles[x] for x in outs.split(">"))
        inbound = [(t, p) for t, s, d, p in pkts if s == i_s and d == i_d]
        outbound = [(t, p) for t, s, d, p in pkts if s == o_s and d == o_d]
        checked = shared = 0
        j = 0
        for t, p in outbound:
            # The forwarded packet: the latest one of the same length that
            # came in just before this one went out.
            while j < len(inbound) and inbound[j][0] <= t:
                j += 1
            for k in range(j - 1, max(j - 400, -1), -1):
                if inbound[k][0] < t - 0.05:
                    break
                if len(inbound[k][1]) == len(p):
                    checked += 1
                    if shares_run(inbound[k][1], p):
                        shared += 1
                    break
        # And a random sample of all pairs.
        rng = random.Random(7)
        for _ in range(300):
            if inbound and outbound:
                checked += 1
                if shares_run(rng.choice(inbound)[1], rng.choice(outbound)[1]):
                    shared += 1
        check(
            len(outbound) >= 20 and checked > 300 and shared == 0,
            f"relay {ins} -> {outs}: {len(inbound)} in, {len(outbound)} out, no 16-byte run shared ({checked} pairs)",
        )

    # ---- certificates ----------------------------------------------------
    for path in a.cert:
        der = open(path, "rb").read()
        leaked = [
            1
            for *_, p in pkts
            if len(p) >= 16 and any(der[i : i + 16] in p for i in range(0, len(der) - 16, 4))
        ]
        check(not leaked, f"no 16-byte piece of {path.rsplit('/', 1)[-1]} on the wire")

    # ---- prober ----------------------------------------------------------
    if a.prober:
        # A lighthouse answers copies of certificate requests (statelessly);
        # nobody else answers. (Their sizes are not checked here: with
        # offloads, replies to one address leave as one superpacket.)
        answered = [
            (name.get(s, s), len(p))
            for _, s, d, p in pkts
            if d == a.prober and not name.get(s, "").startswith("lighthouse")
        ]
        check(not answered, f"nothing but certificate replies was sent to the prober {a.prober} ({answered[:5]})")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
