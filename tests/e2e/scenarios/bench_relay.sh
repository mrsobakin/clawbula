# shellcheck shell=bash
# bench_relay: relayed traffic. BENCH_PAIRS pairs of nodes (default 2: a<->b
# and c<->d), every node behind its own NAT router with the direct path
# between the two of a pair blocked, so all their data goes through the
# lighthouse acting as relay. Reports what the pairs get and what it costs
# the relay.
#
#   a -- natA --+               +-- natB -- b
#   c -- natC --+-- pub -- lighthouse (relay)
#               +-- natD -- d
#
# A relay forwards a bounded packet rate per peer (RELAY_MAX_PPS), so the
# throughput here is that limit, not what the relay could do; the relay's
# CPU for that traffic is the number to compare between builds. More pairs
# put more of the relay's workers to work.
#
# Tunables: BENCH_PAIRS (1..4), and those of lib/benchlib.sh (BENCH_ROUTINES
# is the relay's).
source "$E2E_DIR/lib/topo.sh"
source "$E2E_DIR/lib/benchlib.sh"
BENCH_PAIRS=${BENCH_PAIRS:-2}
NODES=(a b c d e f g h)
NODES=("${NODES[@]:0:$((BENCH_PAIRS * 2))}")
ROLES=(lighthouse "${NODES[@]}")
PUB=203.0.113

# block NAT PUBIP: NAT drops everything to and from PUBIP (no direct path).
block() {
	nsx "$1" nft -f - <<NFT || die "nft direct block in $1"
table inet e2edirect {
	chain blockfwd {
		type filter hook forward priority -400; policy accept;
		ip daddr $2 drop
		ip saddr $2 drop
	}
}
NFT
}

relay_run() {
	local label=$1
	shift
	threads_begin lighthouse
	iperf_many "$label" "$RELAY_CLIENTS" "$@" || return 1
	threads_end lighthouse
	many_fmt "$@"
	row "$label"$'\t'"$MANY_CELLS"$'\t'"$THREADS_STR"
	info "$label: ${MANY_CELLS//$'\t'/ | } | relay $THREADS_STR"
}

scenario_main() {
	command -v iperf3 >/dev/null || die "iperf3 not installed"
	((BENCH_PAIRS >= 1 && BENCH_PAIRS <= 4)) || die "BENCH_PAIRS must be 1..4"
	sw_add pub
	ns_add lighthouse
	sw_attach pub lighthouse eth0 "$PUB.1/24"
	local n i
	for i in "${!NODES[@]}"; do
		n=${NODES[$i]}
		nat_router "nat-$n" "$n" "10.$((i + 1)).0" "$PUB.$(((i + 1) * 10))"
	done
	# Pair k is NODES[2k] <-> NODES[2k+1]; the first one's NAT blocks the other.
	for ((i = 0; i < BENCH_PAIRS * 2; i += 2)); do
		block "nat-${NODES[$i]}" "$PUB.$(((i + 2) * 10))"
	done

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	for i in "${!NODES[@]}"; do node_cert "${NODES[$i]}" "$OVL_NET.$((i + 2))/24"; done
	node_config lighthouse lighthouse=1 mtu="$BENCH_MTU" routines="$BENCH_ROUTINES" offloads="$BENCH_OFFLOADS"
	for n in "${NODES[@]}"; do
		node_config "$n" port=$FIXED_PORT hosts="$OVL_NET.1" static="$OVL_NET.1=$PUB.1:$LH_PORT" \
			mtu="$BENCH_MTU" routines="$BENCH_PEER_ROUTINES" offloads="$BENCH_OFFLOADS"
	done
	node_start lighthouse
	for n in "${NODES[@]}"; do node_start "$n"; done
	for n in "${NODES[@]}"; do must "$n registered with the lighthouse" wait_ping "$n" "$OVL_NET.1" 15; done

	# One iperf3 server on the second node of each pair, its client on the first.
	RELAY_CLIENTS=""
	local from to port
	for ((i = 0; i < BENCH_PAIRS * 2; i += 2)); do
		from=${NODES[$i]} to=${NODES[$((i + 1))]} port=$((5201 + i / 2))
		must "$from -> $to through the relay within 30s" wait_ping "$from" "$OVL_NET.$((i + 3))" 30
		bg "$to" iperf3 -s -p "$port" >"$RUN_DIR/iperf-server-$to.log" 2>&1
		must "iperf3 server in $to listening" wait_until 10 bash -c "ip netns exec $to ss -Htln | grep -q ':$port '"
		RELAY_CLIENTS+="${RELAY_CLIENTS:+ }$from=$OVL_NET.$((i + 3)):$port"
	done

	bench_info
	row "test"$'\t'"total"$'\t'"per pair"$'\t'"relay CPU by thread (% of one core, user/sys)"
	check "TCP, first of each pair sends" relay_run "TCP"
	check "TCP reverse, second of each pair sends" relay_run "TCP -R" -R
	check "UDP ${BENCH_UDP_LEN}B, senders unthrottled" relay_run "UDP ${BENCH_UDP_LEN}B" -u -b 0 -l "$BENCH_UDP_LEN"
	bench_table "relay results: $BENCH_PAIRS pair(s) through one relay"
}
