# shellcheck shell=bash
# wire_obfs: what an observer of the underlay sees. Every node's egress UDP
# is captured with tcpdump across handshakes, data, keepalives, junk and
# relaying, and lib/wirecheck.py checks the capture: message 1s share no
# leading bytes and their first 16 bytes look uniform, their sizes vary,
# message 2's p1 is never longer than the head and p2 never longer than the
# tail, session packets have no fixed
# bytes (their index is masked: the checker unmasks it with the nodes'
# public keys to tell the packets apart), the two hops of a relayed packet share no 16-byte
# run, and no certificate bytes are in the clear. A prober sends random datagrams to every node and replays what the
# node received so far (session packets, the message 1s it answered, the
# certificate requests the lighthouse answered); nothing may be sent back to
# it but the lighthouse's stateless answers to the copied certificate
# requests. (Replaying a message 1 after five minutes is covered by the
# simulator tests.)
#
#   net1 192.168.70.0/24: lighthouse .1, a .2, b .3, prober .9
#   net2 192.168.71.0/24: lighthouse .1, c .2  (c only via the lighthouse)
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b c)

N1=192.168.70
N2=192.168.71

# capture NS IF IP: egress UDP of IP on NS/IF into RUN_DIR/cap-NS-IF.pcap.
CAPS=()
capture() {
	local f="$RUN_DIR/cap-$1-$2.pcap"
	bg "$1" tcpdump -i "$2" -U -Z root -s 0 -w "$f" "udp and src host $3"
	CAPS+=("$f")
}

# port_of NAME: the UDP port NAME's clawbula listens on.
port_of() {
	nsx "${NODE_NS[$1]}" ss -Hulnp 2>/dev/null | awk '/clawbula/ {n = split($4, a, ":"); print a[n]; exit}'
}

scenario_main() {
	sw_add net1
	sw_add net2
	local n
	for n in lighthouse a b c prober; do ns_add "$n"; done
	sw_attach net1 lighthouse eth0 "$N1.1/24"
	sw_attach net2 lighthouse eth1 "$N2.1/24"
	sw_attach net1 a eth0 "$N1.2/24"
	sw_attach net1 b eth0 "$N1.3/24"
	sw_attach net2 c eth0 "$N2.2/24"
	sw_attach net1 prober eth0 "$N1.9/24"

	pki_ca
	node_cert lighthouse "$OVL_NET.1/24"
	node_cert a "$OVL_NET.2/24"
	node_cert b "$OVL_NET.3/24"
	node_cert c "$OVL_NET.5/24"
	local lh="$OVL_NET.1=$N1.1:$LH_PORT,$N2.1:$LH_PORT"
	# The veths stand in for real NICs: advertise them (virtual links are
	# left out by default), so the handshakes carry addresses to probe.
	local ifs=$'[lighthouse.local_allow_list.interfaces]\n"eth[0-9]+" = true\n'
	# The lighthouse and b send without UDP offloads, so b's handshake with
	# the lighthouse is never coalesced and its datagrams are checked one by
	# one; a and c keep them (coalesced junk, heads and tails).
	node_config lighthouse lighthouse=1 offloads=0
	# a: junk before every message 1, and three unreachable static hosts it
	# keeps trying (many message 1s for the statistics).
	node_config a port=0 hosts="$OVL_NET.1" static="$lh" \
		static="$OVL_NET.97=$N1.97:$LH_PORT" static="$OVL_NET.98=$N1.98:$LH_PORT" \
		static="$OVL_NET.99=$N1.99:$LH_PORT" \
		extra=$'[obfuscation]\njunk_count = 2\njunk_size = [120, 300]\n'"$ifs"
	# b drops inbound UDP (so a's UDP stream is one-way: b answers with
	# keepalives only).
	node_config b port=0 hosts="$OVL_NET.1" static="$lh" offloads=0 \
		fw="icmp:any:host=any" fw="tcp:any:host=any" extra="$ifs"
	node_config c port=0 hosts="$OVL_NET.1" static="$OVL_NET.1=$N2.1:$LH_PORT" extra="$ifs"

	capture lighthouse eth0 "$N1.1"
	capture lighthouse eth1 "$N2.1"
	capture a eth0 "$N1.2"
	capture b eth0 "$N1.3"
	capture c eth0 "$N2.2"
	# Anything at all that reaches the prober.
	local probecap="$RUN_DIR/cap-prober.pcap"
	bg prober tcpdump -i eth0 -U -Z root -s 0 -w "$probecap" "udp and dst host $N1.9"
	sleep 1

	for n in lighthouse a b c; do node_start "$n"; done
	must "a registered with the lighthouse" wait_ping a "$OVL_NET.1" 15
	must "b registered with the lighthouse" wait_ping b "$OVL_NET.1" 15
	must "c registered with the lighthouse" wait_ping c "$OVL_NET.1" 15

	# Unanswered handshakes, all the time: three static hosts whose
	# addresses resolve (static neighbour entries) but never answer.
	local g
	for g in 97 98 99; do
		ip -n a neigh replace "$N1.$g" lladdr "02:00:00:00:00:$g" dev eth0 nud permanent
		bg a ping -n -i 0.5 -W 1 "$OVL_NET.$g"
	done

	# Direct: data both ways, then one-way UDP (keepalives from b).
	must "a -> b direct" wait_ping a "$OVL_NET.3" 15
	check "a <-> b pings" ping_n a "$OVL_NET.3" 20
	check "a <-> b big pings" ping_n b "$OVL_NET.2" 20 1200
	serve b tcp 5001
	check "TCP 2 MiB a -> b" xfer a "$OVL_NET.3" 5001 2097152
	# The replay corpus: snapshot the captures now, so every datagram in it
	# is long delivered by the time the prober replays it (a fresh packet
	# not yet delivered would authenticate and is not what we test here).
	sleep 1
	mkdir -p "$RUN_DIR/replay"
	cp "${CAPS[@]}" "$RUN_DIR/replay/"
	info "one-way UDP a -> b for 25 s"
	nsx a bash -c 'for i in $(seq 250); do echo "one way $i" >/dev/udp/'"$OVL_NET.3"'/9999; sleep 0.1; done' 2>/dev/null
	# Idle: nothing keeps the tunnels alive.
	sleep 12

	# Relayed: a <-> c through the lighthouse.
	must "a -> c via the lighthouse" wait_ping a "$OVL_NET.5" 30
	check "a <-> c pings via the lighthouse" ping_n a "$OVL_NET.5" 20 1200
	serve c tcp 5001
	check "TCP 2 MiB a -> c via the lighthouse" xfer a "$OVL_NET.5" 5001 2097152

	# The prober: random datagrams to every node, and replays of what that
	# node received so far (session packets, the message 1s it answered).
	local targets="" p
	local -A ul=([lighthouse]=$N1.1 [a]=$N1.2 [b]=$N1.3)
	for n in lighthouse a b; do
		p=$(port_of "$n")
		[[ -n $p ]] || die "no port for $n"
		targets+="${ul[$n]}:$p "
	done
	info "probing ${targets}"
	nsx prober python3 - "$RUN_DIR/replay" $targets <<'PY'
import glob, os, random, socket, sys, time
sys.path.insert(0, os.environ["E2E_DIR"] + "/lib")
from wirecheck import read_pcap
caps, targets = glob.glob(sys.argv[1] + "/*.pcap"), sys.argv[2:]
got = [(d, p) for c in caps for _, _, d, p in read_pcap(c)]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 40000))
rng = random.Random(3)
n = 0
for t in targets:
    host, port = t.rsplit(":", 1)
    dst = (host, int(port))
    for length in list(range(0, 1300, 13)) + [400, 401, 1100, 1200, 1201]:
        s.sendto(os.urandom(length), dst)
        n += 1
    replay = [p for d, p in got if d == host]
    for p in rng.sample(replay, min(300, len(replay))):
        s.sendto(p, dst)
        n += 1
    time.sleep(0.2)
print(f"sent {n} probe datagrams", file=sys.stderr)
PY
	sleep 3
	check "the tunnels still work after the probes" ping_n a "$OVL_NET.3" 5

	# Stop the captures and check them.
	pkill -INT tcpdump
	wait_until 10 not pgrep tcpdump >/dev/null
	local certs=() keys="" c k
	for c in lighthouse a b c; do
		grep -v -- '-----' "$PKI/$c.crt" | base64 -d >"$RUN_DIR/$c.der" 2>/dev/null
		certs+=("$RUN_DIR/$c.der")
		k=$("$CLAWBULA_CERT" print --json "$PKI/$c.crt" |
			python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["public_key"])') ||
			die "no public key of $c"
		keys+="$c=$k,"
		[[ $c == lighthouse ]] && keys+="lighthouse2=$k,"
	done
	local out rc line
	out=$(python3 "$E2E_DIR/lib/wirecheck.py" \
		--roles "lighthouse=$N1.1,lighthouse2=$N2.1,a=$N1.2,b=$N1.3,c=$N2.2,prober=$N1.9" \
		--prober "$N1.9" \
		--keys "${keys%,}" \
		--relay-pairs "a>lighthouse:lighthouse2>c" "c>lighthouse2:lighthouse>a" \
		--cert "${certs[@]}" \
		-- "${CAPS[@]}" 2>&1)
	rc=$?
	while IFS= read -r line; do
		case $line in
		PASS\ *) pass "wire: ${line#PASS }" ;;
		FAIL\ *) fail "wire: ${line#FAIL }" ;;
		*) info "wire: ${line#info }" ;;
		esac
	done <<<"$out"
	check "wirecheck.py exited cleanly" test "$rc" -eq 0
	local probed
	probed=$(python3 -c "import sys; sys.path.insert(0, '$E2E_DIR/lib'); from wirecheck import read_pcap; print(sum(1 for _, s, _, p in read_pcap('$probecap') if s != '$N1.1'))")
	check "nothing but the lighthouse's certificate replies reached the prober's interface ($probed others)" test "$probed" -eq 0
}
