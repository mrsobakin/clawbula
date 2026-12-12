# shellcheck shell=bash
# bench_flood: what an unauthenticated flood costs a legitimate peer. The hub
# of bench_hub, one peer (p1) running TCP to it, and an attacker with no
# credentials sending random UDP datagrams to the hub's port from four flows.
#
# Two junk sizes by default: 128 bytes (matches nothing, dropped at once)
# and 1000 bytes (the length of a handshake message 1, so the hub has to
# look closer). Each repetition uses fresh attacker ports, so the flood
# lands on different hub workers; the damage depends on whether it shares a
# worker with p1, which is why results vary between repetitions.
#
# Tunables: BENCH_FLOOD_LENS (default "128 1000"), BENCH_FLOOD_REPS
# (default 3), and those of lib/benchlib.sh. Needs a C compiler (`cc`).
source "$E2E_DIR/lib/topo.sh"
source "$E2E_DIR/lib/benchlib.sh"
ROLES=(hub p1 p2 p3 p4)
BENCH_FLOOD_LENS=${BENCH_FLOOD_LENS:-128 1000}
BENCH_FLOOD_REPS=${BENCH_FLOOD_REPS:-3}

# flood_run LEN REP: p1's TCP rate while four flood flows of LEN bytes run.
flood_run() {
	local len=$1 rep=$2 i pids=() rate=0 r
	for i in 1 2 3 4; do
		ip netns exec att "$RUN_DIR/flood" "${UL[hub]}" "$FIXED_PORT" $((BENCH_TIME + 2)) "$len" \
			$((len * 100 + rep * 10 + i)) >"$RUN_DIR/flood.$i.out" 2>"$RUN_DIR/flood.$i.err" &
		pids+=($!)
	done
	sleep 1
	threads_begin hub
	iperf_many "flood-$len-$rep" "p1=$OVL_NET.1:5201" || return 1
	threads_end hub
	for i in "${pids[@]}"; do wait "$i" || true; done
	for i in 1 2 3 4; do
		r=$(cat "$RUN_DIR/flood.$i.out")
		rate=$(awk -v a="$rate" -v b="${r:-0}" 'BEGIN{print a+b}')
	done
	row "junk ${len}B, rep $rep"$'\t'"$(fmt_k "$rate") pps"$'\t'"$MANY_TOTAL Gbit/s"$'\t'"$THREADS_STR"
	info "junk ${len}B rep $rep: flood $(fmt_k "$rate") pps | p1 $MANY_TOTAL Gbit/s | $THREADS_STR"
}

scenario_main() {
	command -v iperf3 >/dev/null || die "iperf3 not installed"
	command -v cc >/dev/null || die "cc (a C compiler) not installed"
	cc -O2 -o "$RUN_DIR/flood" "$E2E_DIR/lib/flood.c" || die "building lib/flood.c"
	hub_topology att
	bench_info
	row "test"$'\t'"flood sent"$'\t'"p1 TCP"$'\t'"hub CPU by thread (% of one core, user/sys)"
	local len rep
	for len in $BENCH_FLOOD_LENS; do
		threads_begin hub
		must "p1 TCP without flood" iperf_many "base-$len" "p1=$OVL_NET.1:5201"
		threads_end hub
		row "no flood"$'\t'"-"$'\t'"$MANY_TOTAL Gbit/s"$'\t'"$THREADS_STR"
		for ((rep = 1; rep <= BENCH_FLOOD_REPS; rep++)); do
			check "p1 TCP under ${len}B junk, rep $rep" flood_run "$len" "$rep"
		done
	done
	bench_table "flood results: one peer's TCP to the hub under unauthenticated junk"
}
