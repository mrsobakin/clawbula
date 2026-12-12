#!/usr/bin/env python3
"""Helpers for the bench scenarios.

  benchfmt.py iperf FILE.json        -> "<Gbit/s> <retransmits>" (TCP) or
                                        "<recv pps> <loss%> <sent pps>" (UDP)
  benchfmt.py ping FILE.txt          -> "min avg max mdev loss%"
  benchfmt.py cputicks PID...        -> total utime+stime ticks of the PIDs
  benchfmt.py threads PID            -> "tid utime stime name" per thread
  benchfmt.py threadsdiff A B SECS HZ [PREFIX]
                                     -> CPU per thread between two `threads`
                                        snapshots, as % of one core (user/sys);
                                        with PREFIX, also how many threads so
                                        named were busy (>= 40%)
  benchfmt.py table FILE.tsv         -> pretty table from tab separated rows
"""
import json
import os
import re
import sys


def iperf(path):
    with open(path) as f:
        d = json.load(f)
    if "error" in d:
        print("error", d["error"].replace(" ", "_"))
        return 1
    end = d["end"]
    if "sum_received" in end and d["start"]["test_start"]["protocol"] == "TCP":
        bps = end["sum_received"]["bits_per_second"]
        rtx = end.get("sum_sent", {}).get("retransmits", 0)
        print("%.2f %d" % (bps / 1e9, rtx))
        return 0
    # UDP: the client's JSON carries the receiver's view in sum_received
    # (iperf >= 3.10) or in sum (older).
    recv = end.get("sum_received") or end["sum"]
    sent = end.get("sum_sent") or end["sum"]
    secs = recv.get("seconds") or sent["seconds"]
    pk = recv.get("packets", 0)
    lost = recv.get("lost_packets", 0)
    sent_pk = sent.get("packets", pk)
    got = max(pk - lost, 0)
    loss = 100.0 * lost / pk if pk else 100.0
    print("%d %.1f %d" % (got / secs, loss, sent_pk / (sent.get("seconds") or secs)))
    return 0


def ping(path):
    txt = open(path).read()
    m = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", txt)
    l = re.search(r"([\d.]+)% packet loss", txt)
    if not m:
        print("error no_rtt")
        return 1
    print(" ".join(m.groups()) + " " + (l.group(1) if l else "?"))
    return 0


def cputicks(pids):
    total = 0
    for p in pids:
        try:
            with open("/proc/%s/stat" % p) as f:
                s = f.read()
        except OSError:
            continue
        fields = s[s.rindex(")") + 2 :].split()
        total += int(fields[11]) + int(fields[12])  # utime, stime
    print(total)
    return 0


def threads(pid):
    base = "/proc/%s/task" % pid
    for tid in os.listdir(base):
        try:
            with open("%s/%s/comm" % (base, tid)) as f:
                name = f.read().strip()
            with open("%s/%s/stat" % (base, tid)) as f:
                s = f.read()
        except OSError:
            continue
        fields = s[s.rindex(")") + 2 :].split()
        print(tid, fields[11], fields[12], name)
    return 0


def threadsdiff(before, after, secs, hz, prefix=""):
    def load(path):
        out = {}
        for line in open(path):
            tid, u, s, name = line.rstrip("\n").split(" ", 3)
            out[tid] = (name, int(u), int(s))
        return out

    a, b = load(before), load(after)
    scale = 100.0 / (float(hz) * float(secs))
    rows = []
    for tid, (name, u, s) in b.items():
        _, u0, s0 = a.get(tid, (name, 0, 0))
        du, ds = (u - u0) * scale, (s - s0) * scale
        if du + ds >= 1.0:
            rows.append((du + ds, name, du, ds))
    rows.sort(reverse=True)
    out = "total %.0f%%: " % sum(r[0] for r in rows)
    out += " ".join("%s=%.0f%%(u%.0f/s%.0f)" % (n, t, du, ds) for t, n, du, ds in rows)
    if prefix:
        busy = sum(1 for t, n, _, _ in rows if n.startswith(prefix) and t >= 40.0)
        out += " | busy %s: %d" % (prefix, busy)
    print(out)
    return 0


def table(path):
    rows = [l.rstrip("\n").split("\t") for l in open(path) if l.strip()]
    w = [max(len(r[i]) if i < len(r) else 0 for r in rows) for i in range(max(map(len, rows)))]
    for n, r in enumerate(rows):
        print("  " + "  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip())
        if n == 0:
            print("  " + "  ".join("-" * x for x in w))
    return 0


def main(a):
    if a[1] == "iperf":
        return iperf(a[2])
    if a[1] == "ping":
        return ping(a[2])
    if a[1] == "cputicks":
        return cputicks(a[2:])
    if a[1] == "threads":
        return threads(a[2])
    if a[1] == "threadsdiff":
        return threadsdiff(*a[2:7])
    if a[1] == "table":
        return table(a[2])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
