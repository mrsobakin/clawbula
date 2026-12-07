# shellcheck shell=bash
# full_tunnel: a routes everything (unsafe routes 0.0.0.0/0 and ::/0) through
# the exit, whose certificate carries both and which NATs overlay traffic to
# an "internet" host inet. Both have IPv4 overlay certs; their IPv6 is the
# CA-derived alias. a reaches the lighthouse and the exit through its
# default route, the very route the tunnel shadows, so only the socket mark
# keeps clawbula's own UDP in the underlay.
#
#   h(192.168.77.2) -- a eth1 (192.168.77.1, a directly attached LAN)
#   a(10.50.1.2) -- nat-a(10.50.1.1 | PUB.2) --+-- pub switch -- lighthouse(PUB.1)
#                                              +-- b(PUB.4)       (overlay peer)
#                                              +-- exit(PUB.3) eth1(172.31.0.1, fd77::1) -- inet(172.31.0.2, fd77::2)
#
# nat-a also routes 172.31.0.0/24 via the exit's public address, so a
# packet leaking out of a's underlay would reach inet too: the fail closed
# check means something.
#
# Checks: inet is reached through the exit (IPv4, IPv6, TCP), NATed there;
# a's underlay to the lighthouse and the exit keeps working; strict reverse
# path filtering on a's default route interface gets a warning (the next
# route check after it is set), and its end a note; the LAN host is
# reached directly, not through the tunnel; overlay peers are reached
# directly, not via the exit; with the exit down, internet traffic is
# dropped, not leaked; the exit coming back restores it; a backup default
# route per family through the tun backs the full tunnel, so with the real
# ones deleted by hand inet stays in the tunnel, and clawbula puts them
# back; a reload changing the full tunnel's metric and MTU whose IPv6
# routes the kernel refuses (IPv6 off on the tun) is reported and retried
# until it works, the device's IPv6 address included; a's shutdown removes
# its rules and routes; after a crash inet is reached through the
# underlay, and the next start clears the leftover rules.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b exit)

PUB=198.51.100
INET4=172.31.0.2
INET6=fd77::2

scenario_main() {
	sw_add pub
	ns_add lighthouse
	sw_attach pub lighthouse eth0 "$PUB.1/24"
	ns_add b
	sw_attach pub b eth0 "$PUB.4/24"
	ns_add exit
	sw_attach pub exit eth0 "$PUB.3/24"
	nat_router nat-a a 10.50.1 "$PUB.2"
	UL[lighthouse]=$PUB.1

	# The internet behind the exit, which NATs everything leaving eth1.
	ns_add inet
	link_add exit eth1 inet eth0
	addr_add exit eth1 172.31.0.1/24 fd77::1/64
	addr_add inet eth0 "$INET4/24" "$INET6/64"
	forwarding_on exit
	nsx exit nft -f - <<'EOF' || die "nft masquerade in exit"
table inet e2enat {
	chain post {
		type nat hook postrouting priority 100; policy accept;
		oifname "eth1" masquerade
	}
}
EOF
	ip -n nat-a route add 172.31.0.0/24 via "$PUB.3"

	# a's LAN.
	ns_add h
	link_add a eth1 h eth0
	addr_add a eth1 192.168.77.1/24
	addr_add h eth0 192.168.77.2/24

	check "underlay: a reaches inet without clawbula (a leak would get through)" ping_once a "$INET4"
	check "underlay: a reaches the lighthouse through its default route" ping_once a "$PUB.1"

	CA_UNSAFE_NETWORKS=0.0.0.0/0,::/0
	CA_DERIVED_V6=fd00:200::/96
	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert exit "$OVL_NET.3/24" "" 0.0.0.0/0,::/0
	node_cert b "$OVL_NET.4/24"
	lighthouse_node
	std_node a port=0 unsafe="0.0.0.0/0@$OVL_NET.3" unsafe="::/0@$OVL_NET.3"
	# The exit's inbound rules must cover non-local destinations. Its eth1
	# is not a path for peers.
	std_node exit port=0 fw="any:any:host=any" \
		fw="any:any:host=any,local_cidr=0.0.0.0/0" fw="any:any:host=any,local_cidr=::/0" \
		extra=$'[lighthouse.local_allow_list.interfaces]\neth1 = false'
	std_node b port=0

	# Leaks: anything for inet leaving a's underlay interface.
	ctr_add a leak4 out oifname eth0 ip daddr "$INET4"
	ctr_add a leak6 out oifname eth0 ip6 daddr "$INET6"
	ctr_add inet via_exit4 in ip saddr 172.31.0.1
	ctr_add inet via_exit6 in ip6 saddr fd77::1
	ctr_add inet any4 in ip daddr "$INET4"
	# Data-sized datagrams from a's NAT at the exit and at b.
	ctr_add exit data_from_a in ip saddr "$PUB.2" "$NEB_BIG"
	ctr_add b data_from_a in ip saddr "$PUB.2" "$NEB_BIG"
	ctr_add exit lan_at_exit fwd ip daddr 192.168.77.2
	ctr_add h from_a_lan in ip saddr 192.168.77.1
	ctr_add h from_a_overlay in ip saddr "$OVL_NET.2"
	# a's UDP to the lighthouse and the exit, out of its NAT.
	ctr_add nat-a udp_to_lh fwd ip daddr "$PUB.1" meta l4proto udp
	ctr_add nat-a udp_to_exit fwd ip daddr "$PUB.3" meta l4proto udp

	for n in lighthouse exit b a; do node_start "$n"; done
	ctr_reset a leak4
	ctr_reset a leak6

	must "a -> lighthouse over clawbula" wait_ping a "$OVL_NET.1" 15
	check "a's own UDP reached the lighthouse through the underlay" ctr_ge nat-a udp_to_lh 1
	check "the kernel routes inet into the tun" \
		bash -c "ip -n a route get $INET4 | grep -q 'dev clawbula1'"
	check "... but marked traffic (ours) to the lighthouse through eth0" \
		bash -c "ip -n a route get $PUB.1 mark 42420 | grep -q 'dev eth0'"
	check "a has the policy rules" \
		bash -c "ip -n a rule show | grep -q 'not from all fwmark 0xa5b4 lookup 42420'"
	check "a's LAN has a throw route in table 42420" \
		bash -c "ip -n a route show table 42420 | grep -q 'throw 192.168.77.0/24'"

	# The internet, through the exit.
	must "a -> inet ($INET4) through the exit within 20s" wait_ping a "$INET4" 20
	# The tunnel to the exit starts through the lighthouse, until the
	# probes after the handshake proved the direct path.
	sleep 2
	ctr_reset exit data_from_a
	check "a -> inet 20 pings, 0% loss" ping_n a "$INET4" 20 1200
	check "the pings went through the exit tunnel" ctr_ge exit data_from_a 20
	check "inet saw them from the exit's address (NAT on the exit)" ctr_ge inet via_exit4 20
	check "a -> inet over IPv6 ($INET6) 10 pings" ping_n a "$INET6" 10
	check "inet saw IPv6 from the exit's address" ctr_ge inet via_exit6 10
	serve inet tcp 5001
	check "TCP 4 MiB a -> inet through the exit, sha256 verified" xfer a "$INET4" 5001 4194304
	check "a's underlay to the exit keeps working" ctr_ge nat-a udp_to_exit 20
	check "nothing for inet left a's underlay interface" ctr_le a leak4 0

	# The directly attached LAN stays outside the tunnel.
	check "a -> h (its LAN) 10 pings" ping_n a 192.168.77.2 10
	check "h saw a's LAN address, not its overlay address" ctr_ge h from_a_lan 10
	check "h saw nothing from a's overlay address" ctr_le h from_a_overlay 0
	check "nothing for the LAN reached the exit" ctr_le exit lan_at_exit 0
	check "the kernel routes the LAN out of eth1" \
		bash -c "ip -n a route get 192.168.77.2 | grep -q 'dev eth1'"
	# The throw routes follow the main table. Strict reverse path filtering
	# (which drops the replies to a's UDP) on eth0, a's default route
	# interface, meanwhile: the route check after the new LAN warns.
	# Clear `all.rp_filter` first because Linux takes max(all, iface) and
	# Ubuntu defaults `all.rp_filter` to 2 (loose), which would mask 1.
	nsx a sysctl -qw net.ipv4.conf.all.rp_filter=0 || fail "all.rp_filter in a"
	nsx a sysctl -qw net.ipv4.conf.eth0.rp_filter=1 || fail "rp_filter in a"
	addr_add a eth1 192.168.88.1/24
	check "a new LAN gets its throw route within 5s" wait_until 5 \
		bash -c "ip -n a route show table 42420 | grep -q 'throw 192.168.88.0/24'"
	check "strict rp_filter: a warns about eth0 within 5s" wait_until 5 \
		grep -q 'strict reverse path filtering.*interfaces=eth0' "${NODE_LOG[a]}"
	nsx a sysctl -qw net.ipv4.conf.eth0.rp_filter=2 || fail "rp_filter in a"
	ip -n a addr del 192.168.88.1/24 dev eth1
	check "... which goes with the LAN" wait_until 5 \
		bash -c "! ip -n a route show table 42420 | grep -q 'throw 192.168.88.0/24'"
	check "loose rp_filter again: a says so" wait_until 5 \
		grep -q 'strict reverse path filtering is off again' "${NODE_LOG[a]}"
	check "strict rp_filter: warned once" \
		test "$(grep -c 'strict reverse path filtering (rp_filter=1)' "${NODE_LOG[a]}")" -eq 1

	# Overlay peers are reached directly, never via the exit.
	must "a -> b over clawbula" wait_ping a "$OVL_NET.4" 15
	sleep 2
	ctr_reset exit data_from_a
	ctr_reset b data_from_a
	check "a -> b 20 pings, 0% loss" ping_n a "$OVL_NET.4" 20 1200
	check "a's data went straight to b" ctr_ge b data_from_a 20
	check "none of it went through the exit" ctr_le exit data_from_a 0

	# Fail closed: without the exit the routes stay and packets drop.
	node_stop exit
	local before
	before=$(ctr_get inet any4)
	check "exit down: a -> inet is dropped" not wait_ping a "$INET4" 3
	check "exit down: a -> inet over IPv6 is dropped" not wait_ping a "$INET6" 2
	check "exit down: nothing for inet left a's underlay" ctr_le a leak4 0
	check "exit down: nothing for inet over IPv6 left a's underlay" ctr_le a leak6 0
	check "exit down: inet got nothing" ctr_le inet any4 "$before"
	check "exit down: the kernel still routes inet into the tun" \
		bash -c "ip -n a route get $INET4 | grep -q 'dev clawbula1'"
	check "exit down: the lighthouse is still reachable over clawbula" ping_once a "$OVL_NET.1"

	node_start exit
	check "exit back: a -> inet within 30s" wait_ping a "$INET4" 30

	# A backup default route per family through the tun, with the worst
	# metric but one, backs the full tunnel's real one.
	local T4="ip -n a route show table 42420" T6="ip -n a -6 route show table 42420"
	local BK="metric 4294967294"
	check "a's table has a backup default route (IPv4)" \
		bash -c "$T4 | grep -q '^default dev clawbula1 .*$BK'"
	check "a's table has a backup default route (IPv6)" \
		bash -c "$T6 | grep -q '^default dev clawbula1 .*$BK'"
	# The real default routes deleted by hand: the backup keeps inet in the
	# tunnel (checked at once: the route thread puts the real ones back
	# 100 ms after it sees them go).
	check "real IPv4 default deleted: the kernel still routes inet into the tun" \
		bash -c "ip -n a route del default table 42420 dev clawbula1 metric 0 && ip -n a route get $INET4 | grep -q 'dev clawbula1'"
	check "real IPv6 default deleted: the kernel still routes inet into the tun" \
		bash -c "ip -n a -6 route del default table 42420 dev clawbula1 metric 1024 && ip -n a -6 route get $INET6 | grep -q 'dev clawbula1'"
	check "... and clawbula puts both back within 2s" wait_until 2 \
		bash -c "[[ \$($T4 | grep '^default' | grep -vc '$BK') == 1 && \$($T6 | grep '^default' | grep -vc '$BK') == 1 ]]"
	check "routes back: a -> inet 5 pings" ping_n a "$INET4" 5
	check "routes back: nothing for inet left a's underlay" ctr_le a leak4 0

	# A reload that changes the full tunnel's metric and MTU while IPv6 is
	# off on the tun device, so the kernel dropped the device's IPv6
	# address and routes and refuses new ones: the reload reports it, IPv4
	# works with the new route; once IPv6 is back on, the retry puts the
	# address (without a prefix route) and the routes back.
	local installed
	installed=$(grep -c 'tun routes installed' "${NODE_LOG[a]}")
	nsx a sysctl -qw net.ipv6.conf.clawbula1.disable_ipv6=1 || fail "disabling IPv6 on a's tun"
	std_node a port=0 unsafe="0.0.0.0/0@$OVL_NET.3" unsafe="::/0@$OVL_NET.3"
	awk '{print} /^route = "(0\.0\.0\.0\/0|::\/0)"$/ {print "metric = 50"; print "mtu = 1280"}' \
		"${NODE_CFG[a]}" >"${NODE_CFG[a]}.new" && mv "${NODE_CFG[a]}.new" "${NODE_CFG[a]}"
	must "a's new config passes --test" node_configtest a
	node_reload a
	check "failed routes: the reload says so" \
		wait_until 5 grep -q 'failed to reprogram the tun routes' "${NODE_LOG[a]}"
	check "failed routes: a's IPv4 default route has the new metric and MTU" \
		bash -c "$T4 | grep -q '^default dev clawbula1 .*metric 50 .*mtu 1280'"
	check "failed routes: a -> inet within 20s" wait_ping a "$INET4" 20
	check "failed routes: nothing for inet over IPv6 left a's underlay" ctr_le a leak6 0
	check "failed routes: nothing for inet left a's underlay" ctr_le a leak4 0
	nsx a sysctl -qw net.ipv6.conf.clawbula1.disable_ipv6=0 || fail "enabling IPv6 on a's tun"
	check "retry: the routes are installed within 15s" wait_until 15 \
		bash -c "[[ \$(grep -c 'tun routes installed' ${NODE_LOG[a]}) -gt $installed ]]"
	check "retry: a's IPv6 address is back" \
		bash -c "ip -n a -6 addr show dev clawbula1 | grep -q '$(node_ip a 6)/120 .*noprefixroute'"
	check "retry: a's IPv6 default route has the new metric and MTU" \
		bash -c "$T6 | grep -q '^default dev clawbula1 .*metric 50 .*mtu 1280'"
	check "retry: one real and one backup default route per family" \
		bash -c "for t in '$T4' '$T6'; do [[ \$(\$t | grep '^default' | grep -vc '$BK') == 1 && \$(\$t | grep -c '^default .*$BK') == 1 ]] || exit 1; done"
	check "retry: a -> inet over IPv6 within 10s" wait_ping a "$INET6" 10
	check "after the reload: a -> inet 10 pings" ping_n a "$INET4" 10
	check "after the reload: nothing for inet left a's underlay" ctr_le a leak4 0
	check "after the reload: nothing for inet over IPv6 left a's underlay" ctr_le a leak6 0

	# An orderly shutdown takes our rules and table along.
	node_stop a
	check "a stopped: no rules of ours left" \
		bash -c "! ip -n a rule show | grep -q 42420 && ! ip -n a -6 rule show | grep -q 42420"
	check "a stopped: table 42420 is empty" \
		bash -c "[[ -z \$($T4) && -z \$($T6) ]]"
	check "a stopped: inet is reached through the underlay again" ping_once a "$INET4"

	# A crash: the routes go with the device, so the host falls back to
	# main (like wg-quick); the next start clears the leftover rules.
	node_start a
	# node_start returns once the device is up; the routes follow the
	# startup lookups.
	must "a restarted: its routing is installed within 10s" wait_until 10 \
		bash -c "ip -n a rule show | grep -q 'lookup 42420'"
	must "a restarted: a -> inet through the exit within 20s" wait_ping a "$INET4" 20
	kill -KILL "${NODE_PID[a]}"
	wait "${NODE_PID[a]}" 2>/dev/null
	NODE_PID[a]=""
	check "a killed: its rules are left behind" \
		bash -c "ip -n a rule show | grep -q 'lookup 42420'"
	check "a killed: no route of ours through a device left" \
		bash -c "! $T4 | grep -q clawbula1 && ! $T6 | grep -q clawbula1"
	check "a killed: inet is reached through the underlay" ping_once a "$INET4"
	node_start a
	check "a started after the crash: one rule per family and kind within 10s" wait_until 10 \
		bash -c "[[ \$(ip -n a rule show | grep -c 0xa5b4) == 2 && \$(ip -n a -6 rule show | grep -c 0xa5b4) == 2 ]]"
	check "a started after the crash: a -> inet through the exit within 20s" wait_ping a "$INET4" 20
	node_stop a
}
