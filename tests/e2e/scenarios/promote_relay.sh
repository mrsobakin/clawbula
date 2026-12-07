# shellcheck shell=bash
# promote_relay: a tunnel relayed by the lighthouse goes direct on both
# sides, and back to the lighthouse when the direct path dies. a and b are
# each behind their own NAT router (like punch); the lighthouse is on the
# public segment. natA first drops everything between the two NATs, so the
# tunnel comes up through the lighthouse. Lifting that block must take both
# sides direct (path probes, the other side follows) with the lighthouse no
# longer carrying data; putting it back must make both fall back to it
# within seconds.
#
#   a(10.1.0.2) -- natA(203.0.113.10) --+-- pub -- lighthouse(203.0.113.1)
#   b(10.2.0.2) -- natB(203.0.113.20) --+
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)
# Counts handshakes or rekeys, which log at debug.
LOG_LEVEL=debug

PUB=203.0.113

# direct on|off: natA forwards (or drops) traffic between the two NATs.
direct() {
	if [[ $1 == off ]]; then
		nsx nat-a nft -f - <<EOF || die "nft direct block"
table inet e2edirect {
	chain blockfwd {
		type filter hook forward priority -400; policy accept;
		ip daddr $PUB.20 drop
		ip saddr $PUB.20 drop
	}
}
EOF
	else
		nsx nat-a nft delete table inet e2edirect || die "nft direct unblock"
	fi
}

scenario_main() {
	sw_add pub
	ns_add lighthouse
	sw_attach pub lighthouse eth0 "$PUB.1/24"
	nat_router nat-a a 10.1.0 "$PUB.10"
	nat_router nat-b b 10.2.0 "$PUB.20"
	direct off

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_config lighthouse lighthouse=1
	local lhs="$OVL_NET.1=$PUB.1:$LH_PORT"
	node_config a port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs"
	node_config b port=$FIXED_PORT hosts="$OVL_NET.1" static="$lhs"

	ctr_add lighthouse relayed_in in "$NEB_BIG"
	ctr_add nat-a direct_ab fwd ip daddr "$PUB.20" "$NEB_BIG"
	ctr_add nat-b direct_ba fwd ip daddr "$PUB.10" "$NEB_BIG"

	local n
	for n in lighthouse a b; do node_start "$n"; done
	for n in a b; do
		must "$n registered with the lighthouse" wait_ping "$n" "$OVL_NET.1" 15
	done
	must "a -> b through the lighthouse within 30s" wait_ping a "$OVL_NET.3" 30
	check "a -> b 20 pings through the lighthouse" ping_n a "$OVL_NET.3" 20 1200
	check "the lighthouse carried the data" ctr_ge lighthouse relayed_in 20

	bg a ping -n -q -i 0.05 -s 1200 -w 170 "$OVL_NET.3" >"$RUN_DIR/ping-a.txt" 2>&1
	local pa=$BG_LAST
	bg b ping -n -q -i 0.05 -s 1200 -w 170 "$OVL_NET.2" >"$RUN_DIR/ping-b.txt" 2>&1
	local pb=$BG_LAST

	# ---- the direct path opens: both sides go direct
	info "opening the direct path"
	direct on
	check "a sends data directly within 60s" wait_until 60 ctr_ge nat-a direct_ab 50
	check "b sends data directly within 10s after" wait_until 10 ctr_ge nat-b direct_ba 50
	sleep 2
	ctr_reset lighthouse relayed_in
	sleep 3
	# Both sides send 20 big pings/s each (~240 packets in 3 s). The
	# lighthouse's own tunnels to a and b still remember the 1,309-byte
	# relayed ping size, so a liveness challenge on either tunnel can send
	# a probe/reply that matches NEB_BIG (at most 4 packets total).
	check "the lighthouse carries no data any more" ctr_le lighthouse relayed_in 4
	check "a's tunnel to b is direct" status_ok a 'peer("b")["relay"] is None'
	check "b's tunnel to a is direct" status_ok b 'peer("a")["relay"] is None'
	local sw_a sw_b
	# A side moves by its own decision (path switched) or follows the
	# peer's packets (path roamed with the peer).
	sw_a=$(grep -E 'path (switched|roamed)' "${NODE_LOG[a]}" | grep -vc 'to=relay')
	sw_b=$(grep -E 'path (switched|roamed)' "${NODE_LOG[b]}" | grep -vc 'to=relay')
	info "going direct: switches a=$sw_a b=$sw_b"
	check "both sides switched to the direct path" test "$sw_a" -ge 1 -a "$sw_b" -ge 1

	# ---- the direct path dies: back to the lighthouse
	info "closing the direct path"
	local hs_a
	hs_a=$(handshakes a)
	direct off
	local t0=$EPOCHREALTIME
	check "a falls back to the lighthouse within 15s" wait_until 15 grep -qE 'path (switched|died, switched|roamed with the peer).*to=relay' "${NODE_LOG[a]}"
	check "b falls back to the lighthouse within 15s" wait_until 15 grep -qE 'path (switched|died, switched|roamed with the peer).*to=relay' "${NODE_LOG[b]}"
	info "fallback after $(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN{printf "%.1f", b-a}')s"
	ctr_reset lighthouse relayed_in
	check "a -> b 20 pings through the lighthouse again" ping_n a "$OVL_NET.3" 20 1200
	check "b -> a 20 pings through the lighthouse again" ping_n b "$OVL_NET.2" 20 1200
	check "the lighthouse carries the data again" ctr_ge lighthouse relayed_in 40
	# The fallback is a decision of the side that found the path dead: one
	# handshake through the lighthouse (two if both found it at once).
	check "at most a decision's handshake per side" test "$(handshakes a)" -le "$((hs_a + 2))"
	kill -INT "$pa" "$pb" 2>/dev/null
	wait "$pa" "$pb" 2>/dev/null
	info "background pings: a: $(grep -E 'transmitted' "$RUN_DIR/ping-a.txt") b: $(grep -E 'transmitted' "$RUN_DIR/ping-b.txt")"
}
