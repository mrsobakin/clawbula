# shellcheck shell=bash
# Helpers shared by the multi-node bench scenarios (bench_hub, bench_flood,
# bench_relay). Sourced by them after topo.sh.

BENCH_TIME=${BENCH_TIME:-10}
BENCH_MTU=${BENCH_MTU:-1300}
BENCH_UDP_LEN=${BENCH_UDP_LEN:-64}
# The node under load gets BENCH_ROUTINES workers, the nodes driving it
# BENCH_PEER_ROUTINES; offloads are on unless BENCH_OFFLOADS=0.
BENCH_ROUTINES=${BENCH_ROUTINES:-4}
BENCH_PEER_ROUTINES=${BENCH_PEER_ROUTINES:-2}
BENCH_OFFLOADS=${BENCH_OFFLOADS:-1}
# firewall.inbound_action of the loaded node (drop|reject).
BENCH_FW_ACTION=${BENCH_FW_ACTION:-drop}
BF="$E2E_DIR/lib/benchfmt.py"
CLK_TCK=$(getconf CLK_TCK)
TABLE="$RUN_DIR/bench.tsv"

row() { printf '%s\n' "$1" >>"$TABLE"; }
fmt_k() { awk -v n="$1" 'BEGIN{ if (n>=1e6) printf "%.2fM", n/1e6; else printf "%.0fk", n/1e3 }'; }

bench_info() {
	info "nproc $(nproc), $(awk -F': ' '/model name/{print $2; exit}' /proc/cpuinfo)"
	info "tun mtu=$BENCH_MTU routines=$BENCH_ROUTINES (peers $BENCH_PEER_ROUTINES) offloads=$BENCH_OFFLOADS fw_action=$BENCH_FW_ACTION time=${BENCH_TIME}s"
}

bench_table() {
	echo
	echo "  $1 (tun mtu $BENCH_MTU, routines $BENCH_ROUTINES, offloads $BENCH_OFFLOADS, ${BENCH_TIME}s per run)"
	python3 "$BF" table "$TABLE"
	echo
	[[ -n ${BENCH_OUT:-} ]] && python3 "$BF" table "$TABLE" >"$BENCH_OUT"
	return 0
}

# threads_begin NODE / threads_end NODE [PREFIX]: CPU of NODE's clawbula
# threads over a measurement, into THREADS_STR (benchfmt.py threadsdiff).
threads_begin() {
	TH_T0=$EPOCHREALTIME
	python3 "$BF" threads "${NODE_PID[$1]}" >"$RUN_DIR/threads.0"
}
threads_end() {
	python3 "$BF" threads "${NODE_PID[$1]}" >"$RUN_DIR/threads.1"
	THREADS_STR=$(python3 "$BF" threadsdiff "$RUN_DIR/threads.0" "$RUN_DIR/threads.1" \
		"$(awk -v a="$TH_T0" -v b="$EPOCHREALTIME" 'BEGIN{print b-a}')" "$CLK_TCK" "${2:-}")
}

# iperf_many NAME "NS=DST:PORT ..." ARGS...: one iperf3 client per spec, all
# at once. Sets MANY_TOTAL and MANY_EACH: Gbit/s for TCP, received packets
# per second when ARGS contain -u.
iperf_many() {
	local name=${1//[^A-Za-z0-9_.-]/_} specs=$2
	shift 2
	local pids=() spec ns dst i=0 p
	for spec in $specs; do
		ns=${spec%%=*}
		dst=${spec#*=}
		timeout $((BENCH_TIME + 30)) ip netns exec "$ns" iperf3 -J -c "${dst%:*}" -p "${dst##*:}" \
			-t "$BENCH_TIME" "$@" >"$RUN_DIR/$name.$i.json" 2>"$RUN_DIR/$name.$i.err" &
		pids+=($!)
		i=$((i + 1))
	done
	for p in "${pids[@]}"; do wait "$p"; done
	local n=$i res v
	MANY_EACH=""
	MANY_TOTAL=0
	for ((i = 0; i < n; i++)); do
		res=$(python3 "$BF" iperf "$RUN_DIR/$name.$i.json") || {
			info "$name client $i: $res $(head -c 300 "$RUN_DIR/$name.$i.err")"
			return 1
		}
		read -r v _ <<<"$res"
		MANY_EACH+="${MANY_EACH:+ }$v"
		MANY_TOTAL=$(awk -v a="$MANY_TOTAL" -v b="$v" 'BEGIN{print a+b}')
	done
}

# many_fmt ARGS...: MANY_TOTAL and MANY_EACH as table cells (total, each).
many_fmt() {
	if [[ " $* " == *" -u "* ]]; then
		local e="" v
		for v in $MANY_EACH; do e+="${e:+ }$(fmt_k "$v")"; done
		MANY_CELLS="$(fmt_k "$MANY_TOTAL") pps"$'\t'"$e"
	else
		MANY_CELLS="$(awk -v t="$MANY_TOTAL" 'BEGIN{printf "%.2f", t}') Gbit/s"$'\t'"$MANY_EACH"
	fi
}

# hub_topology [EXTRA_NS...]: hub and p1..p4 on one switch, every peer with a
# static route to the hub, tunnels up, and one iperf3 server per peer on the
# hub (ports 5201..5204). EXTRA_NS get a namespace on the switch and no node.
hub_topology() {
	lan_topology hub p1 p2 p3 p4 "$@"
	pki_ca
	node_cert hub "$OVL_NET.1/24"
	local i statics=""
	for i in 1 2 3 4; do
		node_cert "p$i" "$OVL_NET.$((i + 1))/24"
		statics+="${statics:+,}$OVL_NET.$((i + 1))=${UL[p$i]}:$FIXED_PORT"
	done
	node_config hub port=$FIXED_PORT mtu="$BENCH_MTU" routines="$BENCH_ROUTINES" \
		offloads="$BENCH_OFFLOADS" fw_action="$BENCH_FW_ACTION" static="$statics"
	for i in 1 2 3 4; do
		node_config "p$i" port=$FIXED_PORT mtu="$BENCH_MTU" routines="$BENCH_PEER_ROUTINES" \
			offloads="$BENCH_OFFLOADS" static="$OVL_NET.1=${UL[hub]}:$FIXED_PORT"
	done
	node_start hub
	for i in 1 2 3 4; do node_start "p$i"; done
	for i in 1 2 3 4; do must "p$i -> hub tunnel up" wait_ping "p$i" "$OVL_NET.1" 15; done
	HUB_CLIENTS=""
	for i in 1 2 3 4; do
		bg hub iperf3 -s -p $((5200 + i)) >"$RUN_DIR/iperf-server-$i.log" 2>&1
		HUB_CLIENTS+="${HUB_CLIENTS:+ }p$i=$OVL_NET.1:$((5200 + i))"
	done
	must "iperf3 servers listening" wait_until 10 bash -c "[[ \$(ip netns exec hub ss -Htln | grep -cE ':520[1-4] ') == 4 ]]"
}
