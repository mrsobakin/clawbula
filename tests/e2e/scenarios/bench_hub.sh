# shellcheck shell=bash
# bench_hub: four peers load one hub at once; throughput, packet rate and the
# hub's CPU by thread. This is the scaling benchmark: the hub runs
# BENCH_ROUTINES workers (default 4), each peer its own tunnel.
#
# Reading the result: each peer's flow lands on one hub socket by the
# kernel's 4-tuple hash, so a run uses two, three or four of the hub's
# workers by chance, and the totals follow that count. The last column says
# how many workers were busy; only compare runs with the same count.
#
# Tunables: BENCH_TIME, BENCH_MTU, BENCH_UDP_LEN, BENCH_ROUTINES (hub),
# BENCH_PEER_ROUTINES, BENCH_OFFLOADS, BENCH_FW_ACTION (the hub's
# firewall.inbound_action, drop|reject), BENCH_OUT (see lib/benchlib.sh).
source "$E2E_DIR/lib/topo.sh"
source "$E2E_DIR/lib/benchlib.sh"
ROLES=(hub p1 p2 p3 p4)

# hub_run LABEL WORKERS ARGS...: all four peers run iperf3 with ARGS;
# WORKERS is the thread name prefix doing the work on the hub.
hub_run() {
	local label=$1 workers=$2
	shift 2
	threads_begin hub
	iperf_many "$label" "$HUB_CLIENTS" "$@" || return 1
	threads_end hub "$workers"
	many_fmt "$@"
	row "$label"$'\t'"$MANY_CELLS"$'\t'"${THREADS_STR#* | busy }"$'\t'"${THREADS_STR% | busy *}"
	info "$label: ${MANY_CELLS//$'\t'/ | } | $THREADS_STR"
}

scenario_main() {
	command -v iperf3 >/dev/null || die "iperf3 not installed"
	hub_topology
	bench_info
	row "test"$'\t'"total"$'\t'"per peer"$'\t'"busy workers"$'\t'"hub CPU by thread (% of one core, user/sys)"
	check "TCP upload, 4 peers -> hub" hub_run "TCP upload" udp-rx
	check "TCP download, hub -> 4 peers" hub_run "TCP download" tun-rx -R
	check "UDP ${BENCH_UDP_LEN}B packet rate, 4 peers -> hub" hub_run "UDP ${BENCH_UDP_LEN}B" udp-rx -u -b 0 -l "$BENCH_UDP_LEN"
	bench_table "hub results: 4 peers, one hub"
}
