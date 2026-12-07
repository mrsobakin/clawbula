# shellcheck shell=bash
# dns: the lighthouse serves the overlay zone mynet.internal on its overlay
# address. a (cert "laptop.roam") and b (cert "Phone.Roam") register with
# it; the CA derives their IPv6 aliases, answered as AAAA. Checks A/AAAA/PTR/NXDOMAIN/NODATA/REFUSED,
# case-insensitivity, TCP and EDNS locally on the lighthouse and over the
# overlay from a; b runs a DNS server without a suffix (bare names, from
# the certificates it verified: its tunnels' and the lighthouse's answers
# to its lookups); a SIGHUP moves the lighthouse to a new suffix and port.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b)

DNSQ="$E2E_DIR/lib/dnsq.py"

# named_cert ROLE CERT_NAME NETWORKS: like node_cert, with a cert name that
# differs from the role (the files are still ROLE.crt / ROLE.key).
named_cert() {
	local role=$1 name=$2 nets=$3
	timeout 30 "$CLAWBULA_CERT" sign --ca-crt "$PKI/ca.crt" --ca-key "$PKI/ca.key" --name "$name" \
		--networks "$nets" --out-crt "$PKI/$role.crt" --out-key "$PKI/$role.key" >"$PKI/$role.log" 2>&1 ||
		die "clawbula-cert sign $name ($(cat "$PKI/$role.log"))"
	NODE_NETS[$role]=$nets
}

dnsq() {
	local ns=$1
	shift
	timeout 15 ip netns exec "$ns" python3 "$DNSQ" "$@"
}

# dns_has NS SERVER NAME TYPE PATTERN [dnsq args]: some output line of the
# query matches the extended regex PATTERN.
dns_has() {
	local ns=$1 srv=$2 name=$3 type=$4 pat=$5 out
	shift 5
	out=$(dnsq "$ns" "$srv" "$name" "$type" "$@")
	grep -qE -- "$pat" <<<"$out" && return 0
	info "dnsq @$srv $name $type $* from $ns: $(tr '\n' '|' <<<"$out")"
	return 1
}

lh_dns() {
	printf '[dns]\nenabled = true\nsuffix = "%s"\nttl = "30s"\n%s\n' "$1" "${2:-}"
}

scenario_main() {
	lan_topology lighthouse a b
	CA_DERIVED_V6=fd00:200::/96
	pki_ca
	local L=$OVL_NET.1 A=$OVL_NET.2 B=$OVL_NET.3 A6
	A6=$(derived_ip "$A")
	named_cert lighthouse lighthouse "$L/24"
	named_cert a laptop.roam "$A/24"
	named_cert b Phone.Roam "$B/24"
	lighthouse_node extra="$(lh_dns mynet.internal)"
	std_node a port=0
	std_node b port=0 extra=$'[dns]\nenabled = true'
	for n in lighthouse a b; do node_start "$n"; done

	must "a reaches the lighthouse" wait_ping a "$L" 15
	must "b reaches the lighthouse" wait_ping b "$L" 15
	local Z=mynet.internal
	must "lighthouse answers on $L:53 for its own name" \
		wait_until 10 dns_has lighthouse "$L" "lighthouse.$Z" A "^answer A lighthouse\.$Z\. $L\$"
	check "A laptop.roam.$Z" dns_has lighthouse "$L" "laptop.roam.$Z" A "^answer A laptop\.roam\.$Z\. $A\$"
	check "AAAA laptop.roam.$Z (derived alias)" \
		dns_has lighthouse "$L" "laptop.roam.$Z" AAAA "^answer AAAA laptop\.roam\.$Z\. $A6\$"
	check "ANY laptop.roam.$Z has the A record" \
		dns_has lighthouse "$L" "laptop.roam.$Z" ANY "^answer A laptop\.roam\.$Z\. $A\$"
	check "A phone.roam.$Z (cert name Phone.Roam)" \
		dns_has lighthouse "$L" "phone.roam.$Z" A "^answer A phone\.roam\.$Z\. $B\$"
	check "case-insensitive: LAPTOP.Roam.MyNet.INTERNAL" \
		dns_has lighthouse "$L" LAPTOP.Roam.MyNet.INTERNAL A "^answer A laptop\.roam\.$Z\. $A\$"
	check "PTR $A" dns_has lighthouse "$L" "$A" PTR "^answer PTR 2\.0\.100\.10\.in-addr\.arpa\. laptop\.roam\.$Z\.\$"
	check "PTR $A6" dns_has lighthouse "$L" "$A6" PTR "^answer PTR [0-9a-f.]+ip6\.arpa\. laptop\.roam\.$Z\.\$"
	check "PTR $B" dns_has lighthouse "$L" "$B" PTR "^answer PTR .* phone\.roam\.$Z\.\$"
	check "unknown name: NXDOMAIN" dns_has lighthouse "$L" "tablet.roam.$Z" A "^status NXDOMAIN aa\$"
	check "NXDOMAIN carries the zone SOA" dns_has lighthouse "$L" "tablet.roam.$Z" A \
		"^authority SOA $Z\. lighthouse\.$Z\. hostmaster\.$Z\. [0-9]+ 3600 600 86400 30\$"
	check "unknown overlay address: PTR NXDOMAIN" dns_has lighthouse "$L" "$OVL_NET.77" PTR "^status NXDOMAIN aa\$"
	check "known name without TXT: NODATA" dns_has lighthouse "$L" "phone.roam.$Z" TXT "^status NOERROR aa\$"
	check "NODATA has no answer" not dns_has lighthouse "$L" "phone.roam.$Z" TXT "^answer"
	check "empty non-terminal roam.$Z: NODATA" dns_has lighthouse "$L" "roam.$Z" A "^status NOERROR aa\$"
	check "zone apex SOA" dns_has lighthouse "$L" "$Z" SOA "^answer SOA $Z\. lighthouse\.$Z\. "
	check "zone apex NS with glue" dns_has lighthouse "$L" "$Z" NS "^additional A lighthouse\.$Z\. $L\$"
	check "out of zone: REFUSED" dns_has lighthouse "$L" example.com A "^status REFUSED\$"
	check "bare cert name with a suffix configured: REFUSED" dns_has lighthouse "$L" laptop.roam A "^status REFUSED\$"
	check "PTR outside the overlay: REFUSED" dns_has lighthouse "$L" 192.168.50.2 PTR "^status REFUSED\$"
	check "TCP query" dns_has lighthouse "$L" "laptop.roam.$Z" A "^answer A laptop\.roam\.$Z\. $A\$" --tcp
	check "EDNS OPT echoed" dns_has lighthouse "$L" "laptop.roam.$Z" A "^additional OPT \. " --edns 1232

	check "a -> lighthouse DNS over the overlay (UDP)" \
		dns_has a "$L" "phone.roam.$Z" A "^answer A phone\.roam\.$Z\. $B\$"
	check "a -> lighthouse DNS over the overlay (TCP)" \
		dns_has a "$L" "laptop.roam.$Z" AAAA "^answer AAAA laptop\.roam\.$Z\. $A6\$" --tcp
	if command -v dig >/dev/null; then
		local out
		out=$(timeout 10 ip netns exec a dig +time=2 +tries=2 +short @"$L" "laptop.roam.$Z" A)
		check "dig +short A laptop.roam.$Z = $A (got '$out')" test "$out" = "$A"
		out=$(timeout 10 ip netns exec a dig +time=2 +tries=2 +short @"$L" -x "$B")
		check "dig -x $B = phone.roam.$Z. (got '$out')" test "$out" = "phone.roam.$Z."
	else
		info "dig not installed, skipping the dig cross-check"
	fi

	# b: a normal node, no suffix, default listen address ($B:53).
	check "b answers bare names: phone.roam" dns_has b "$B" phone.roam A "^answer A phone\.roam\. $B\$"
	check "b answers bare names: lighthouse" dns_has b "$B" lighthouse A "^answer A lighthouse\. $L\$"
	# Without a tunnel to a, b looks laptop.roam up through the
	# lighthouse (a certificate it verifies itself); the first query goes
	# unanswered meanwhile.
	check "b finds laptop.roam with no tunnel to a" \
		wait_until 5 dns_has b "$B" laptop.roam A "^answer A laptop\.roam\. $A\$" --timeout 1
	check "b: a name nobody has is NXDOMAIN once looked up" \
		wait_until 5 dns_has b "$B" tablet.roam A "^status NXDOMAIN aa\$" --timeout 1
	must "a -> b tunnel up" wait_ping a "$B" 15
	check "b knows laptop.roam with a tunnel to a" \
		dns_has b "$B" laptop.roam A "^answer A laptop\.roam\. $A\$"

	# Reload: new suffix and port. The lighthouse runs a new node and a new
	# DNS server; its hosts are told and report to the new node at once, so
	# the names are back within a few seconds.
	lighthouse_node extra="$(lh_dns other.internal "listen = \"$L:5353\"")"
	must "new lighthouse config passes --test" node_configtest lighthouse
	local pid_before=${NODE_PID[lighthouse]}
	node_reload lighthouse
	check "after reload: laptop.roam.other.internal on port 5353" \
		wait_until 5 dns_has a "$L" laptop.roam.other.internal A "^answer A laptop\.roam\.other\.internal\. $A\$" --port 5353
	check "after reload: the old suffix is REFUSED" \
		dns_has a "$L" "laptop.roam.$Z" A "^status REFUSED\$" --port 5353
	check "after reload: nothing answers on port 53 any more" \
		not dns_has a "$L" "laptop.roam.$Z" A "^status" --timeout 1
	check "lighthouse is still the same process" test "${NODE_PID[lighthouse]}" = "$pid_before"
	check "lighthouse still alive" node_alive lighthouse
}
