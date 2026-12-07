# End-to-end tests and benchmarks

Runs real `clawbula` daemons in isolated Linux network namespaces using unprivileged `unshare` (user, net, mount, and pid namespaces), requiring no root and leaving no host state behind on crashes.

## Usage

```sh
tests/e2e/run.sh                 # run all functional scenarios
tests/e2e/run.sh basic relay     # run selected scenarios
tests/e2e/run.sh --list          # list available scenario names
tests/e2e/run.sh bench           # iperf3 and ping: raw veth vs. clawbula
OFFLOADS=1 tests/e2e/run.sh      # run with TUN and UDP offloads enabled
```

## Prerequisites

`unshare`, `ip`, `ss`, `nft`, `ping`, `pkill`, `python3`, `timeout`, `tcpdump` and `openssl` (for `wire_obfs`), `iperf3` (for `bench` and `promote`), unprivileged user namespaces, and `/dev/net/tun`.

## How it works

`run.sh` builds release binaries unless given `--no-build` (or overrides via `CLAWBULA`, `CLAWBULA_CERT`, `NODE_A_BIN`, etc.), generates a fresh CA and PSK per run, and reports `PASS`/`FAIL` per check. Failed runs keep their temp directory (configs, logs, `--test` output, PKI, and namespace dumps); pass `--keep` to retain passing runs as well.

Scenarios live in `scenarios/`: `basic`, `ipv6`, `firewall`, `punch`, `nat_move`, `relay`, `unsafe_routes`, `full_tunnel`, `roaming`, `promote`, `promote_relay`, `reload`, `dns`, `book`, `psk_mismatch`, `psk_rotation`, `rekey` (~5 min, tests real session lifetimes), and `wire_obfs` (verifies packet captures contain no fixed bytes). Because the wire format has no plaintext header bytes, nftables counters classify packets by size (`lib/common.sh`).

Benchmark tuning env vars: `BENCH_TIME`, `BENCH_MTU`, `BENCH_ROUTINES`, `BENCH_OFFLOADS`, `BENCH_UDP_LEN`, `BENCH_OUT`. Other options: `--timeout SEC`, `LOG_LEVEL=debug`, `E2E_TMPDIR`.

To add a scenario, create `scenarios/<name>.sh` defining `ROLES=(...)` and `scenario_main` using helpers from `lib/common.sh` and `lib/topo.sh`. Note that the NAT routers in `punch` also drop unsolicited inbound UDP so Linux conntrack does not prematurely confirm entries and rewrite ports like a symmetric NAT.
