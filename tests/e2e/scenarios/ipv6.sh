# shellcheck shell=bash
# ipv6: IPv6-only underlay. lighthouse, a and b have IPv4 overlay certs and
# reach each other over IPv6 too through the CA-derived aliases; c and d
# have IPv6-only overlay certs, and d is c's lighthouse (a lighthouse only
# introduces hosts inside its own networks).
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b c d)

UL6=fd00:50
OV6=fd00:100

scenario_main() {
	sw_add lan
	local i=1 n
	declare -gA UL6ADDR
	for n in lighthouse a b c d; do
		ns_add "$n"
		sw_attach lan "$n" eth0 "$UL6::$i/64"
		UL6ADDR[$n]=$UL6::$i
		i=$((i + 1))
	done

	CA_DERIVED_V6=fd00:200::/96
	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_cert c "$OV6::4/64"
	node_cert d "$OV6::5/64"
	local lh="[${UL6ADDR[lighthouse]}]:$LH_PORT"
	node_config lighthouse lighthouse=1
	for n in a b; do
		node_config "$n" port=0 hosts="$OVL_NET.1" static="$OVL_NET.1=$lh"
	done
	node_config d lighthouse=1
	node_config c port=0 hosts="$OV6::5" static="$OV6::5=[${UL6ADDR[d]}]:$LH_PORT"
	local a6 b6
	a6=$(node_ip a 6)
	b6=$(node_ip b 6)

	ctr_add a a_to_b out ip6 daddr "${UL6ADDR[b]}" "$NEB_ANY"
	ctr_add c c_to_d out ip6 daddr "${UL6ADDR[d]}" "$NEB_ANY"
	ctr_add a a_v4_ul out meta nfproto ipv4 meta l4proto udp

	for n in lighthouse d a b c; do node_start "$n"; done

	check "a has its derived alias on the tun" \
		bash -c "ip -n a -6 addr show dev clawbula1 | grep -q '$a6/120 .*noprefixroute'"
	must "a -> b over the v6 alias (first ping within 15s)" wait_ping a "$b6" 15
	check "a -> b v6 alias, 20 pings" ping_n a "$b6" 20
	check "a -> b v4 overlay, 20 pings" ping_n a "$OVL_NET.3" 20
	check "b -> a v6 alias, 20 pings" ping_n b "$a6" 20
	check "b -> a v4 overlay, 20 pings" ping_n b "$OVL_NET.2" 20
	must "c -> d (v6-only certs) within 15s" wait_ping c "$OV6::5" 15
	check "d -> c within 15s" wait_ping d "$OV6::4" 15
	check "c -> d, 20 pings" ping_n c "$OV6::5" 20
	check "a cannot reach c outside its networks" not wait_ping a "$OV6::4" 2
	check "direct a -> b tunnel over the v6 underlay" ctr_ge a a_to_b 40
	check "direct c -> d tunnel over the v6 underlay" ctr_ge c c_to_d 20
	check "a sent no UDP over IPv4 underlay" ctr_le a a_v4_ul 0

	serve b tcp 5001
	check "TCP 8 MiB a -> b over the v6 alias, sha256 verified" xfer a "$b6" 5001 8388608
	check "TCP 8 MiB a -> b over v4 overlay, sha256 verified" xfer a "$OVL_NET.3" 5001 8388608
	serve d tcp 5001
	check "TCP 2 MiB c -> d over v6 overlay, sha256 verified" xfer c "$OV6::5" 5001 2097152
}
