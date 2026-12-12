# End-to-end tests and benchmarks

Runs real `clawbula` daemons in isolated Linux network namespaces using unprivileged `unshare` (user, net, mount, and pid namespaces), requiring no root and leaving no host state behind on crashes.

## Usage

```sh
tests/e2e/run.sh                 # run all functional scenarios
tests/e2e/run.sh basic relay     # run selected scenarios
tests/e2e/run.sh --list          # list available scenario names
tests/e2e/run.sh bench           # iperf3 and ping: raw veth vs. clawbula
tests/e2e/run.sh bench_hub       # four peers loading one hub, CPU by thread
tests/e2e/run.sh bench_flood     # one peer's TCP under unauthenticated junk
tests/e2e/run.sh bench_relay     # two pairs through one relay
OFFLOADS=1 tests/e2e/run.sh      # run with TUN and UDP offloads enabled
```

## Prerequisites

`unshare`, `ip`, `ss`, `nft`, `ping`, `pkill`, `python3`, `timeout`, `tcpdump` and `openssl` (for `wire_obfs`), `iperf3` (for the `bench` scenarios and `promote`), a C compiler `cc` (for `bench_flood`), unprivileged user namespaces, and `/dev/net/tun`.

## How it works

`run.sh` builds release binaries unless given `--no-build` (or overrides via `CLAWBULA`, `CLAWBULA_CERT`, `NODE_A_BIN`, etc.), generates a fresh CA and PSK per run, and reports `PASS`/`FAIL` per check. Failed runs keep their temp directory (configs, logs, `--test` output, PKI, and namespace dumps); pass `--keep` to retain passing runs as well.

Scenarios live in `scenarios/`: `basic`, `ipv6`, `firewall`, `punch`, `nat_move`, `relay`, `unsafe_routes`, `full_tunnel`, `roaming`, `promote`, `promote_relay`, `reload`, `dns`, `book`, `psk_mismatch`, `psk_rotation`, `rekey` (~5 min, tests real session lifetimes), and `wire_obfs` (verifies packet captures contain no fixed bytes). Because the wire format has no plaintext header bytes, nftables counters classify packets by size (`lib/common.sh`).

Benchmark tuning env vars: `BENCH_TIME`, `BENCH_MTU`, `BENCH_ROUTINES`, `BENCH_OFFLOADS`, `BENCH_UDP_LEN`, `BENCH_OUT`. Other options: `--timeout SEC`, `LOG_LEVEL=debug`, `E2E_TMPDIR`.

## Multi-node benchmarks

`bench` measures one tunnel. Three more scenarios load one node from several peers and report that node's CPU by thread (`lib/benchlib.sh`, `lib/benchfmt.py threadsdiff`):

- `bench_hub`: four peers send to, and receive from, one hub at once. Each peer's flow lands on one of the hub's sockets by the kernel's 4-tuple hash, so a run uses two, three or four of the hub's workers by chance and the totals follow that count. The table says how many workers were busy; only compare runs with the same count, and repeat the scenario for more samples.
- `bench_flood`: one peer's TCP to the hub while an attacker without credentials floods the hub's port with random datagrams (`lib/flood.c`), 128 bytes and 1000 bytes (the length of a handshake message 1). Each repetition uses fresh attacker ports; the damage depends on whether the flood shares a worker with the peer, so expect spread between repetitions.
- `bench_relay`: two pairs behind NATs with their direct paths blocked, so their data goes through the lighthouse as relay. A relay forwards a bounded packet rate per peer, so the throughput is that limit; the relay's CPU for it is the number to compare.

In these, `BENCH_ROUTINES` (default 4) is the loaded node's worker count, `BENCH_PEER_ROUTINES` (default 2) that of the nodes driving it, and `BENCH_OFFLOADS` defaults to 1. `BENCH_FW_ACTION` (`drop` or `reject`, default `drop`) sets the hub's `firewall.inbound_action` in `bench_hub` and `bench_flood`; `BENCH_PAIRS` (1 to 4, default 2) the number of pairs in `bench_relay`; `BENCH_FLOOD_LENS` (default `"128 1000"`) and `BENCH_FLOOD_REPS` (default 3) tune `bench_flood`.

All of these are noisy on a shared or virtual machine. To compare two builds, alternate them (`CLAWBULA=... tests/e2e/run.sh --no-build bench_hub`) over several runs instead of trusting one run of each.

To add a scenario, create `scenarios/<name>.sh` defining `ROLES=(...)` and `scenario_main` using helpers from `lib/common.sh` and `lib/topo.sh`. Note that the NAT routers in `punch` also drop unsolicited inbound UDP so Linux conntrack does not prematurely confirm entries and rewrite ports like a symmetric NAT.
