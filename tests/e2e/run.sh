#!/usr/bin/env bash
# End-to-end test and benchmark harness for clawbula.
# See tests/e2e/README.md. Usage: tests/e2e/run.sh [options] [scenario...]
set -u -o pipefail

E2E_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$E2E_DIR/../.." && pwd)

FUNCTIONAL=(basic ipv6 firewall punch nat_move relay unsafe_routes full_tunnel roaming promote promote_relay reload dns book psk_mismatch psk_rotation rekey wire_obfs)
BENCH=(bench bench_hub bench_flood bench_relay)
ALL=("${FUNCTIONAL[@]}" "${BENCH[@]}")

usage() {
	cat <<EOF
Usage: $0 [options] [scenario...]

Scenarios: ${ALL[*]}
  (default: all functional scenarios; 'all' also includes the bench scenarios)

Options:
  --no-build            do not run cargo build (use the binaries as they are)
  --keep                keep run directories of passing scenarios too
  --timeout SEC         per-scenario timeout (default 180, promote* 300, rekey 360, bench* 420)
  --list                list scenarios and exit
  -h, --help            this help

Environment:
  CLAWBULA, CLAWBULA_CERT   binary paths (default: target/release/clawbula and
                        target/release/clawbula-cert, built with cargo first)
  LIGHTHOUSE_BIN RELAY_BIN NODE_A_BIN NODE_B_BIN NODE_C_BIN   per-node binary override
  LOG_LEVEL (info|debug),
  OFFLOADS (0|1: tun.use_offloads + listen.udp_offloads on every node)
  ROUTINES (N: routines on every node unless a scenario sets it)
  E2E_TMPDIR            parent of the per-run directory (default \$TMPDIR or /tmp)
  BENCH_TIME, BENCH_MTU, BENCH_ROUTINES, BENCH_OFFLOADS   bench tuning (more in
                        tests/e2e/README.md)
EOF
}

build=1
keep=0
timeout_override=""
scenarios=()
while (($#)); do
	case $1 in
	--no-build) build=0 ;;
	--keep) keep=1 ;;
	--timeout) timeout_override=$2; shift ;;
	--timeout=*) timeout_override=${1#*=} ;;
	--list) printf '%s\n' "${ALL[@]}"; exit 0 ;;
	-h | --help) usage; exit 0 ;;
	-*) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
	all) scenarios+=("${ALL[@]}") ;;
	*) scenarios+=("$1") ;;
	esac
	shift
done
((${#scenarios[@]} == 0)) && scenarios=("${FUNCTIONAL[@]}")
for s in "${scenarios[@]}"; do
	[[ -f $E2E_DIR/scenarios/$s.sh ]] || { echo "unknown scenario: $s (try --list)" >&2; exit 2; }
done

# ------------------------------------------------------------ prerequisites
missing=()
for t in unshare ip ping pkill nft ss python3 timeout; do command -v "$t" >/dev/null || missing+=("$t"); done
[[ " ${scenarios[*]} " == *" bench"* || " ${scenarios[*]} " == *" promote "* ]] && { command -v iperf3 >/dev/null || missing+=(iperf3); }
[[ " ${scenarios[*]} " == *" bench_flood "* ]] && { command -v cc >/dev/null || missing+=(cc); }
((${#missing[@]})) && { echo "missing tools: ${missing[*]}" >&2; exit 2; }
[[ -c /dev/net/tun ]] || { echo "/dev/net/tun missing" >&2; exit 2; }

# ----------------------------------------------------------------- binaries
if ((build)) && [[ -z ${CLAWBULA:-} || -z ${CLAWBULA_CERT:-} ]]; then
	echo "building clawbula and clawbula-cert (release) ..."
	(cd "$REPO_ROOT" && cargo build --release -p clawbula-daemon -p clawbula-cert) || { echo "cargo build failed" >&2; exit 2; }
fi
CLAWBULA=${CLAWBULA:-$REPO_ROOT/target/release/clawbula}
CLAWBULA_CERT=${CLAWBULA_CERT:-$REPO_ROOT/target/release/clawbula-cert}
for b in "$CLAWBULA" "$CLAWBULA_CERT" ${LIGHTHOUSE_BIN:-} ${RELAY_BIN:-} ${NODE_A_BIN:-} ${NODE_B_BIN:-} ${NODE_C_BIN:-}; do
	[[ -x $b ]] || { echo "binary not found: $b" >&2; exit 2; }
done
export CLAWBULA CLAWBULA_CERT E2E_DIR

# ---------------------------------------------------------------------- run
PARENT=${E2E_TMPDIR:-${TMPDIR:-/tmp}}
RUN_ROOT=$(mktemp -d "$PARENT/clawbula-e2e.XXXXXX")
echo "run root: $RUN_ROOT"
echo "clawbula: $CLAWBULA"

results=()
nfail=0
interrupted=0
trap 'interrupted=1' INT
for s in "${scenarios[@]}"; do
	((interrupted)) && break
	dir="$RUN_ROOT/$s"
	mkdir -p "$dir"
	t=${timeout_override:-180}
	[[ $s == bench* && -z $timeout_override ]] && t=420
	[[ $s == rekey && -z $timeout_override ]] && t=360
	[[ $s == promote* && -z $timeout_override ]] && t=300
	echo
	echo "=== $s"
	start=$SECONDS
	RUN_DIR="$dir" SCENARIO_TIMEOUT="$t" \
		timeout -k 10 $((t + 30)) \
		unshare -rnmpf --kill-child --mount-proc --propagation private \
		bash "$E2E_DIR/lib/inner.sh" "$s" 2>&1 | tee "$dir/output.log"
	rc=${PIPESTATUS[0]}
	dur=$((SECONDS - start))
	if ((rc == 0)) && [[ $(cat "$dir/result" 2>/dev/null) == PASS ]]; then
		res=PASS
		((keep)) || rm -rf "$dir"
	else
		res=FAIL
		((rc == 124)) && res="FAIL(timeout)"
		nfail=$((nfail + 1))
	fi
	echo "=== $s: $res (${dur}s)"
	results+=("$(printf '%-14s %-14s %4ss' "$s" "$res" "$dur")")
	[[ $res != PASS ]] && results[-1]+="  logs: $dir"
done

echo
echo "================================ summary ================================"
printf '%s\n' "${results[@]}"
if ((nfail)); then
	echo "$nfail scenario run(s) FAILED; logs kept under $RUN_ROOT"
	exit 1
fi
((keep)) || rm -rf "$RUN_ROOT"
((interrupted)) && { echo "interrupted"; exit 130; }
echo "all ${#results[@]} scenario run(s) PASSED"
