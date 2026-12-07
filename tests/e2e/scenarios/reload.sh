# shellcheck shell=bash
# reload: b starts with a firewall allowing ICMP + tcp/5001 (reject action).
# Its config is rewritten to allow tcp/5002 instead and b gets SIGHUP while a
# pings it. A reload builds a new node in the same process: the new rules
# must take effect, the new node handshakes with b's peers, and
# connectivity must be back within about 2 s.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

hs_total() { echo $(($(ctr_get b b_hs_in) + $(ctr_get b b_hs_out))); }

# Both ends of a <-> b are on a direct path.
direct_ab() {
	status_ok a 'peer("b") is not None and peer("b")["remote"] and peer("b")["relay"] is None' &&
		status_ok b 'peer("a") is not None and peer("a")["remote"] and peer("a")["relay"] is None'
}

scenario_main() {
	lan_topology lighthouse a b
	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	lighthouse_node
	std_node a port=0
	std_node b port=0 fw_action=reject fw="icmp:any:host=any" fw="tcp:5001:host=any"

	# Handshake-sized datagrams; only small pings flow while they count.
	ctr_add b b_hs_in in "$NEB_HS_SIZED"
	ctr_add b b_hs_out out "$NEB_HS_SIZED"

	for n in lighthouse a b; do node_start "$n"; done
	serve b tcp 5001 5002
	local B=$OVL_NET.3
	must "a -> b tunnel up" wait_ping a "$B" 15
	check "before reload: tcp/5001 allowed" expect_tcp a "$B" 5001 open 2
	check "before reload: tcp/5002 rejected" expect_tcp a "$B" 5002 refused 1
	# Handshake-sized datagrams are counted only once the tunnel left the
	# relay: a promotion probes the direct path at full size first.
	must "a <-> b on a direct path" wait_until 15 direct_ab

	# A config that does not load is refused and changes nothing.
	local good_cfg="$RUN_DIR/b-good.toml"
	cp "${NODE_CFG[b]}" "$good_cfg"
	printf '\n[[firewall.inbound]]\nproto = "tcp"\nport = 7\n' >>"${NODE_CFG[b]}"
	local hs_bad
	hs_bad=$(hs_total)
	node_reload b
	check "broken config: reload refused" wait_until 5 grep -q 'keeping the running config' "${NODE_LOG[b]}"
	check "broken config: tcp/5001 still allowed" expect_tcp a "$B" 5001 open 2
	check "broken config: no new handshakes" test "$(hs_total)" -eq "$hs_bad"
	cp "$good_cfg" "${NODE_CFG[b]}"

	local hs_before pid_before=${NODE_PID[b]}
	hs_before=$(hs_total)
	local plog="$RUN_DIR/ping-reload.txt"
	bg a ping -n -i 0.05 -c 100 -W 1 "$B" >"$plog" 2>&1
	local ppid=$BG_LAST
	sleep 1

	std_node b port=0 fw_action=reject fw="icmp:any:host=any" fw="tcp:5002:host=any"
	must "new b config passes --test" node_configtest b
	info "sending SIGHUP to b (pid ${NODE_PID[b]})"
	node_reload b
	local t0=$EPOCHREALTIME
	check "b runs a new node" wait_until 5 grep -q ' config reloaded ' "${NODE_LOG[b]}"
	check "after reload: a reaches b again within 2s" wait_until 2 ping_once a "$B"
	info "reachable again after $(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN{printf "%.2f", b-a}')s"
	check "after reload: tcp/5002 allowed" wait_until 5 expect_tcp a "$B" 5002 open 1
	check "after reload: tcp/5001 rejected" expect_tcp a "$B" 5001 refused 1
	wait "$ppid" 2>/dev/null
	local hs_after
	hs_after=$(hs_total)
	check "after reload: TCP 1 MiB on tcp/5002" xfer a "$B" 5002 1048576

	# 20 pings per second: a 2 s interruption loses at most 40.
	local stats sent got
	stats=$(grep -E 'packets transmitted' "$plog")
	info "ping across the reload: $stats"
	sent=$(awk '{print $1}' <<<"$stats")
	got=$(awk '{print $4}' <<<"$stats")
	check "at most 2s of pings lost across the reload" test $((${sent:-0} - ${got:-0})) -le 40
	check "b is still the same process (pid $pid_before)" node_alive b
	[[ ${NODE_PID[b]} == "$pid_before" ]] || fail "b pid changed"
	info "handshake packets at b: before reload $hs_before, after $hs_after"
	check "the new node made new handshakes" test "$hs_after" -gt "$hs_before"
}
