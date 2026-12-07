# shellcheck shell=bash
# roaming: a's underlay address changes while traffic is flowing.
#   phase 1: a pings b; a's eth0 (192.168.50.2) goes down and a comes back on
#            a second interface eth1 with 192.168.50.12. The existing tunnel
#            must carry traffic again (b learns a's new address from a's
#            authenticated packets), no new tunnel needed from a's side.
#   phase 2: b pings a; a moves again (eth1 down, eth0 up with 192.168.50.22).
#            Now a is the passive side: its network change sends b a test
#            request from the new address, on which b roams (no NAT here, so
#            at once; behind one, b's own test request answering a's punch
#            request one punch delay later gets in, and b roams on a's
#            reply). The dead peer timer would take 20 s and more.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

ROAM1=$LAN_NET.12
ROAM2=$LAN_NET.22

scenario_main() {
	lan_topology lighthouse a b
	sw_attach lan a eth1
	ip -n a link set eth1 down

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	lighthouse_node
	std_node a port=0 lh_interval=5
	std_node b port=0 lh_interval=5

	ctr_add b b_from_roam1 in ip saddr "$ROAM1" "$NEB_ANY"
	ctr_add b b_to_roam1 out ip daddr "$ROAM1" "$NEB_ANY"
	ctr_add b b_to_roam2 out ip daddr "$ROAM2" "$NEB_ANY"

	for n in lighthouse a b; do node_start "$n"; done
	must "a -> b tunnel up" wait_ping a "$OVL_NET.3" 15
	check "a -> b 20 pings before roaming" ping_n a "$OVL_NET.3" 20

	# ---- phase 1: active side roams
	local plog="$RUN_DIR/ping-phase1.txt"
	bg a ping -n -i 0.1 -c 100 -W 1 "$OVL_NET.3" >"$plog" 2>&1
	local ppid=$BG_LAST
	sleep 1
	info "phase 1: moving a from eth0/${UL[a]} to eth1/$ROAM1"
	ip -n a link set eth0 down
	ip -n a addr flush dev eth0
	ip -n a link set eth1 up
	addr_add a eth1 "$ROAM1/24"
	RECOVERY=""
	check "phase 1: a -> b recovers within 10s after a's address change" recovery_time a "$OVL_NET.3" 10
	[[ -n $RECOVERY ]] && info "phase 1: first reply ${RECOVERY}s after the move"
	wait "$ppid" 2>/dev/null
	info "phase 1 background ping: $(grep -E 'packets transmitted' "$plog")"
	check "phase 1: b received a's packets from the new address $ROAM1" ctr_ge b b_from_roam1 5
	check "phase 1: b now sends to $ROAM1" ctr_ge b b_to_roam1 5
	check "phase 1: b -> a 20 pings after roaming" ping_n b "$OVL_NET.2" 20

	# ---- phase 2: passive side roams while the peer is sending
	plog="$RUN_DIR/ping-phase2.txt"
	bg b ping -n -i 0.2 -c 300 -W 1 "$OVL_NET.2" >"$plog" 2>&1
	ppid=$BG_LAST
	sleep 1
	info "phase 2: moving a from eth1/$ROAM1 to eth0/$ROAM2 while b pings a"
	ip -n a link set eth1 down
	ip -n a addr flush dev eth1
	ip -n a link set eth0 up
	addr_add a eth0 "$ROAM2/24"
	RECOVERY=""
	check "phase 2: b -> a recovers within 6s (network change punch request)" recovery_time b "$OVL_NET.2" 6
	[[ -n $RECOVERY ]] && info "phase 2: first reply ${RECOVERY}s after the move"
	kill "$ppid" 2>/dev/null
	wait "$ppid" 2>/dev/null
	check "phase 2: b sends to a's new address $ROAM2" ctr_ge b b_to_roam2 1
	check "phase 2: a -> b 20 pings after second move" ping_n a "$OVL_NET.3" 20
}
