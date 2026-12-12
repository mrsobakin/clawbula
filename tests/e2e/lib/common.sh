# shellcheck shell=bash
# Shared helpers for the clawbula e2e harness. Sourced by lib/inner.sh,
# which runs inside a private user+net+mount(+pid) namespace, so everything
# here may freely create network namespaces, veths, bridges and TUN devices.
#
# Conventions:
#   - every external command that can block is wrapped in `timeout`
#   - readiness is detected by polling (wait_until), not fixed sleeps
#   - check/must print PASS/FAIL lines; must aborts the scenario

set -o pipefail

: "${E2E_DIR:?}" "${RUN_DIR:?}"
NETTOOL="$E2E_DIR/lib/nettool.py"
PKI="$RUN_DIR/pki"
FAILED=0
CHECKS=0
BG_PIDS=()
declare -A NODE_NS NODE_CFG NODE_LOG NODE_PID NODE_NETS NODE_PORT
NODE_ORDER=()
NS_LIST=()

# nft matchers. The wire format has no fixed bytes, so datagrams can only be
# told apart by size (udp length = payload + 8):
#   NEB_ANY       any clawbula datagram
#   NEB_BIG       payload over 1232 bytes: only data (handshake, book sync,
#                 control and relayed RELAY_FULL probes are at most 1183 + 49 =
#                 1232 bytes); send big pings (ping_n ... 1200, payload >= 1260)
#                 or TCP to produce such packets
#   NEB_HS_SIZED  payload 240..2200 bytes: handshake datagrams (including a
#                 GSO-coalesced head+tail or p1+p2 pair on veth); large book
#                 sync replies can also match when digests differ, so callers
#                 count during steady-digest windows where only small pings flow
NEB_ANY='meta l4proto udp'
NEB_BIG='meta l4proto udp udp length > 1240'
NEB_HS_SIZED='meta l4proto udp udp length >= 248 udp length <= 2208'

# Listen ports: lighthouses (and the other fixed-port nodes) use a port that
# looks plausible for UDP; everything else a random one.
LH_PORT=443
FIXED_PORT=47017

# ---------------------------------------------------------------- output ---

# csv "a,b,c" -> "a b c" (for word-splitting loops; items never contain spaces)
csv() { echo "${1//,/ }"; }

ts() { date +%H:%M:%S.%3N; }
log() { printf '%s  ....  %s\n' "$(ts)" "$*"; }

# handshakes NODE: handshakes NODE completed or answered, from its log (they
# log at debug; scenarios that count them set LOG_LEVEL=debug).
handshakes() { grep -cE ' handshake (completed|answered) ' "${NODE_LOG[$1]}" || true; }
pass() { CHECKS=$((CHECKS + 1)); printf '%s  PASS  %s\n' "$(ts)" "$*"; }
fail() { CHECKS=$((CHECKS + 1)); FAILED=$((FAILED + 1)); printf '%s  FAIL  %s\n' "$(ts)" "$*"; }
die() { fail "$*"; exit 1; }
info() { printf '%s  info  %s\n' "$(ts)" "$*"; }

# recovery_time NS DST TIMEOUT: wait for a ping reply; RECOVERY is the seconds
# it took.
recovery_time() {
	local t0=$EPOCHREALTIME
	wait_ping "$1" "$2" "$3" || return 1
	RECOVERY=$(awk -v a="$t0" -v b="$EPOCHREALTIME" 'BEGIN{printf "%.2f", b-a}')
}

# check DESC CMD...: run CMD, record PASS/FAIL, continue.
check() {
	local desc=$1
	shift
	if "$@"; then pass "$desc"; else fail "$desc"; fi
}
# must DESC CMD...: like check but aborts the scenario on failure.
must() {
	local desc=$1
	shift
	if "$@"; then pass "$desc"; else die "$desc"; fi
}
# not CMD...: invert a command's status (for use with check/must).
not() { ! "$@"; }

# wait_until TIMEOUT_SEC CMD...: poll CMD every 100ms until it succeeds.
wait_until() {
	local t=$1
	shift
	local deadline=$((SECONDS + t))
	# SECONDS has 1s granularity; also count iterations for sub-second waits.
	local n=0 max=$((t * 10))
	while :; do
		if "$@"; then return 0; fi
		n=$((n + 1))
		if ((n >= max || SECONDS > deadline)); then return 1; fi
		sleep 0.1
	done
}

# ------------------------------------------------------------- namespaces ---

nsx() {
	local ns=$1
	shift
	ip netns exec "$ns" "$@"
}

ns_add() {
	local ns=$1
	ip netns add "$ns" || die "ip netns add $ns"
	NS_LIST+=("$ns")
	ip -n "$ns" link set lo up
	# No DAD delays for IPv6 addresses, no router solicitation noise.
	nsx "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 \
		net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0 >/dev/null 2>&1 || true
}

# addr_add NS DEV CIDR...
addr_add() {
	local ns=$1 dev=$2
	shift 2
	local c
	for c in "$@"; do
		if [[ $c == *:* ]]; then
			ip -n "$ns" addr add "$c" dev "$dev" nodad || die "addr add $c on $ns/$dev"
		else
			ip -n "$ns" addr add "$c" dev "$dev" || die "addr add $c on $ns/$dev"
		fi
	done
}

# link_add NS1 IF1 NS2 IF2: a veth pair between two namespaces (both up).
link_add() {
	ip link add "$2" netns "$1" type veth peer name "$4" netns "$3" || die "veth $1/$2 <-> $3/$4"
	ip -n "$1" link set "$2" up
	ip -n "$3" link set "$4" up
}

# sw_add NAME: an L2 switch (bridge br0 in namespace sw-NAME).
sw_add() {
	local sw="sw-$1"
	ns_add "$sw"
	ip -n "$sw" link add br0 type bridge || die "bridge in $sw"
	nsx "$sw" sysctl -qw net.ipv6.conf.br0.disable_ipv6=1 >/dev/null 2>&1 || true
	ip -n "$sw" link set br0 up
}

# sw_attach SWITCH NS IFNAME [CIDR...]: plug NS into the switch via IFNAME.
SW_PORT_N=0
sw_attach() {
	local sw="sw-$1" ns=$2 ifn=$3
	shift 3
	SW_PORT_N=$((SW_PORT_N + 1))
	local port="p${SW_PORT_N}"
	link_add "$ns" "$ifn" "$sw" "$port"
	ip -n "$sw" link set "$port" master br0 || die "attach $port to $sw/br0"
	(($# > 0)) && addr_add "$ns" "$ifn" "$@"
	return 0
}

forwarding_on() {
	nsx "$1" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 >/dev/null ||
		die "enable forwarding in $1"
}

# nat_masquerade NS OUT_IF: source NAT everything leaving OUT_IF (Linux
# conntrack: endpoint-independent mapping, address+port dependent filtering,
# unsolicited inbound is not forwarded).
nat_masquerade() {
	local ns=$1 oif=$2
	forwarding_on "$ns"
	nsx "$ns" nft -f - <<EOF || die "nft masquerade in $ns"
table ip e2enat {
	chain post {
		type nat hook postrouting priority 100; policy accept;
		oifname "$oif" masquerade
	}
}
EOF
}

# ---------------------------------------------------------- nft counters ---

ctr_init() {
	local ns=$1
	nsx "$ns" nft -f - <<'EOF' || die "nft counters in $ns"
table inet e2ectr {
	chain c_in { type filter hook input priority -300; policy accept; }
	chain c_out { type filter hook output priority -300; policy accept; }
	chain c_fwd { type filter hook forward priority -300; policy accept; }
}
EOF
}

# ctr_add NS NAME CHAIN MATCH...: count packets matching MATCH in CHAIN (in|out|fwd).
ctr_add() {
	local ns=$1 name=$2 chain=$3
	shift 3
	nsx "$ns" nft list table inet e2ectr >/dev/null 2>&1 || ctr_init "$ns"
	nsx "$ns" nft add counter inet e2ectr "$name" || die "nft counter $name"
	# shellcheck disable=SC2068
	nsx "$ns" nft add rule inet e2ectr "c_$chain" $@ counter name "$name" || die "nft rule $name: $*"
}

ctr_get() {
	nsx "$1" nft list counter inet e2ectr "$2" 2>/dev/null | awk '/packets/ {print $2; exit}'
}

ctr_reset() {
	nsx "$1" nft reset counter inet e2ectr "$2" >/dev/null 2>&1
}

# ------------------------------------------------------------------ PKI ---

# Every node gets the network pre-shared key "net" unless its node_config
# says otherwise (a node without a key does not start).

# The CA's networks are the overlay range: every scenario's overlay
# addresses (10.100.0.0/24 and fd00:100::/64) lie in it. A CA without unsafe
# networks allows none; scenarios with unsafe routes set CA_UNSAFE_NETWORKS
# before pki_ca. Scenarios giving IPv4 hosts an IPv6 alias set
# CA_DERIVED_V6 (a /96 written with a trailing "::", see derived_ip).
CA_NETWORKS=10.100.0.0/16,fd00:100::/32
CA_UNSAFE_NETWORKS=
CA_DERIVED_V6=

pki_ca() {
	mkdir -p "$PKI"
	local args=(--networks "$CA_NETWORKS")
	[[ -n $CA_UNSAFE_NETWORKS ]] && args+=(--unsafe-networks "$CA_UNSAFE_NETWORKS")
	[[ -n $CA_DERIVED_V6 ]] && args+=(--derived-v6 "$CA_DERIVED_V6")
	timeout 30 "$CLAWBULA_CERT" ca --name "e2e-ca" --duration 24h "${args[@]}" \
		--out-crt "$PKI/ca.crt" --out-key "$PKI/ca.key" >"$PKI/ca.log" 2>&1 ||
		die "clawbula-cert ca ($(cat "$PKI/ca.log"))"
	info "CA generated"
	[[ -e $PKI/net.psk ]] || die "clawbula-cert ca did not write $PKI/net.psk"
	info "network pre-shared key: $PKI/net.psk"
	return 0
}

# psk_gen NAME: a fresh pre-shared key in $PKI/NAME.psk.
psk_gen() {
	timeout 30 "$CLAWBULA_CERT" psk --out "$PKI/$1.psk" >"$PKI/$1.psk.log" 2>&1 ||
		die "clawbula-cert psk ($(cat "$PKI/$1.psk.log"))"
}

# psk_value NAME: the base64 key in $PKI/NAME.psk.
psk_value() { tr -d '\n' <"$PKI/$1.psk"; }

# node_cert NAME NETWORKS [GROUPS] [UNSAFE_NETWORKS]
node_cert() {
	local name=$1 nets=$2 groups=${3:-} unsafe=${4:-}
	local args=(sign --ca-crt "$PKI/ca.crt" --ca-key "$PKI/ca.key" --name "$name"
		--networks "$nets" --out-crt "$PKI/$name.crt" --out-key "$PKI/$name.key")
	[[ -n $groups ]] && args+=(--groups "$groups")
	[[ -n $unsafe ]] && args+=(--unsafe-networks "$unsafe")
	timeout 30 "$CLAWBULA_CERT" "${args[@]}" >"$PKI/$name.log" 2>&1 ||
		die "clawbula-cert sign $name ($(cat "$PKI/$name.log"))"
	NODE_NETS[$name]=$nets
}

# derived_ip V4: the CA_DERIVED_V6 alias of an overlay IPv4 address.
derived_ip() {
	local o
	IFS=. read -r -a o <<<"$1"
	printf '%s%x:%x\n' "${CA_DERIVED_V6%/96}" $(((o[0] << 8) | o[1])) $(((o[2] << 8) | o[3]))
}

# node_ip NAME [4|6]: the node's overlay address of that family; for 6, an
# IPv4 host's derived alias when the CA has one.
node_ip() {
	local fam=${2:-4} n
	for n in $(csv "${NODE_NETS[$1]}"); do
		if [[ $fam == 6 && $n == *:* ]] || [[ $fam == 4 && $n != *:* ]]; then
			echo "${n%/*}"
			return 0
		fi
	done
	if [[ $fam == 6 && -n $CA_DERIVED_V6 ]] && n=$(node_ip "$1" 4); then
		derived_ip "$n"
		return 0
	fi
	return 1
}

# -------------------------------------------------------------- binaries ---

role_var() {
	case $1 in
	lighthouse | lh) echo LIGHTHOUSE ;;
	relay) echo RELAY ;;
	*) echo "NODE_${1^^}" ;;
	esac
}

# bin_for NAME: the node's binary (NODE_A_BIN etc. override $CLAWBULA).
bin_for() {
	local v
	v=$(role_var "$1")
	local b="${v}_BIN"
	echo "${!b:-$CLAWBULA}"
}

bin_label() {
	local b
	b=$(bin_for "$1")
	if [[ $b == "$CLAWBULA" ]]; then echo clawbula; else echo "custom:$(basename "$b")"; fi
}

# ---------------------------------------------------------------- config ---

LOG_LEVEL=${LOG_LEVEL:-info}

# toml_list A,B,C: a TOML array of strings, ["A", "B", "C"].
toml_list() {
	local out="" x
	for x in $(csv "$1"); do out+="${out:+, }\"$x\""; done
	echo "[$out]"
}

toml_bool() { if [[ $1 == 1 || $1 == true ]]; then echo true; else echo false; fi; }

# fw_rules TABLE RULE...: [[firewall.TABLE]] entries for PROTO:PORT:K=V[,K=V] specs.
fw_rules() {
	local table=$1 item proto rport sel x
	shift
	for item in "$@"; do
		proto=${item%%:*}
		rport=${item#*:}
		rport=${rport%%:*}
		sel=${item#*:*:}
		echo "[[firewall.$table]]"
		echo "proto = \"$proto\""
		if [[ $proto != icmp ]]; then
			if [[ $rport =~ ^[0-9]+$ ]]; then echo "port = $rport"; else echo "port = \"$rport\""; fi
		fi
		for x in $(csv "$sel"); do
			# groups is a list; one group per spec is enough here.
			if [[ ${x%%=*} == groups ]]; then echo "groups = [\"${x#*=}\"]"; else echo "${x%%=*} = \"${x#*=}\""; fi
		done
		echo
	done
}

# node_config NAME [key=value...]: writes RUN_DIR/NAME.toml
#   ns=NS               namespace (default NAME)
#   port=N              listen port (default $LH_PORT; 0 = random)
#   listen=IP           listen host (default "::")
#   lighthouse=1        am_lighthouse
#   public=0|1          listen.public (default: 1 without hosts, else 0: a
#                       node without lighthouses is public to its static peers)
#   hosts=IP[,IP]       lighthouse.hosts
#   static=NEBIP=ADDR[,ADDR]   static_host_map entry (repeatable)
#   fw=PROTO:PORT:K=V[,K=V]    inbound rule (repeatable; default any:any:host=any)
#   fw_out=PROTO:PORT:K=V[,K=V] outbound rule (repeatable; default any:any:host=any)
#   fw_action=drop|reject      firewall.inbound_action (default drop)
#   unsafe=CIDR@VIA     tun.unsafe_routes entry (repeatable)
#   mtu=N  lh_interval=SEC
#   routines=N          top-level routines (default: $ROUTINES, unset)
#   offloads=0|1        tun.use_offloads + listen.udp_offloads (default: $OFFLOADS, unset)
#   psk=NAME[,NAME]     psk.key_files from $PKI/NAME.psk, primary first
#                       (default: "net")
#   psk_inline=NAME[,NAME]   the same keys written inline as psk.keys
#   extra=TOML          raw TOML appended verbatim (tables only)
node_config() {
	local name=$1
	shift
	local ns=$name port=$LH_PORT listen="::" am_lh=false hosts=""
	local fw_action=drop mtu=1300 routines=${ROUTINES:-} lh_interval=10 extra="" offloads=${OFFLOADS:-}
	local psk=net psk_inline="" public=""
	local -a statics=() fws=() fws_out=() unsafes=()
	local kv k v
	for kv in "$@"; do
		k=${kv%%=*}
		v=${kv#*=}
		case $k in
		ns) ns=$v ;;
		port) port=$v ;;
		listen) listen=$v ;;
		lighthouse) [[ $v == 1 ]] && am_lh=true ;;
		hosts) hosts=$v ;;
		public) public=$v ;;
		static) statics+=("$v") ;;
		fw) fws+=("$v") ;;
		fw_out) fws_out+=("$v") ;;
		fw_action) fw_action=$v ;;
		unsafe) unsafes+=("$v") ;;
		mtu) mtu=$v ;;
		routines) routines=$v ;;
		offloads) offloads=$v ;;
		psk) psk=$v ;;
		psk_inline) psk_inline=$v psk=none ;;
		lh_interval) lh_interval=$v ;;
		extra) extra=$v ;;
		*) die "node_config: unknown key $k" ;;
		esac
	done
	((${#fws[@]} == 0)) && fws=("any:any:host=any")
	((${#fws_out[@]} == 0)) && fws_out=("any:any:host=any")

	local cfg="$RUN_DIR/$name.toml"
	local item
	{
		if [[ -n $routines ]]; then
			echo "routines = $routines"
			echo
		fi
		echo "[pki]"
		echo "ca = \"$PKI/ca.crt\""
		echo "cert = \"$PKI/$name.crt\""
		echo "key = \"$PKI/$name.key\""
		echo
		if [[ $psk != none ]]; then
			local files="" n
			for n in $(csv "$psk"); do files+="${files:+,}$PKI/$n.psk"; done
			echo "[psk]"
			echo "key_files = $(toml_list "$files")"
			echo
		elif [[ -n $psk_inline ]]; then
			local keys="" n
			for n in $(csv "$psk_inline"); do keys+="${keys:+,}$(psk_value "$n")"; done
			echo "[psk]"
			echo "keys = $(toml_list "$keys")"
			echo
		fi
		echo "[static_host_map]"
		for item in "${statics[@]}"; do
			echo "\"${item%%=*}\" = $(toml_list "${item#*=}")"
		done
		echo
		echo "[lighthouse]"
		echo "am_lighthouse = $am_lh"
		echo "interval = \"${lh_interval}s\""
		echo "hosts = $(toml_list "$hosts")"
		echo
		echo "[listen]"
		echo "host = \"$listen\""
		echo "port = $port"
		[[ -n $offloads ]] && echo "udp_offloads = $(toml_bool "$offloads")"
		if [[ -z $public ]]; then
			public=0
			[[ -z $hosts && $am_lh == false ]] && public=1
		fi
		echo "public = $(toml_bool "$public")"
		echo
		echo "[tun]"
		echo "disabled = false"
		echo "dev = \"clawbula1\""
		echo "mtu = $mtu"
		[[ -n $offloads ]] && echo "use_offloads = $(toml_bool "$offloads")"
		for item in "${unsafes[@]}"; do
			echo
			echo "[[tun.unsafe_routes]]"
			echo "route = \"${item%@*}\""
			echo "via = \"${item#*@}\""
		done
		echo
		echo "[control]"
		echo "socket = \"$RUN_DIR/$name.sock\""
		echo
		echo "[logging]"
		echo "level = \"$LOG_LEVEL\""
		echo "format = \"text\""
		echo
		echo "[firewall]"
		echo "outbound_action = \"drop\""
		echo "inbound_action = \"$fw_action\""
		echo
		echo "[firewall.conntrack]"
		echo "tcp_timeout = \"12m\""
		echo "udp_timeout = \"3m\""
		echo "default_timeout = \"10m\""
		echo
		fw_rules outbound "${fws_out[@]}"
		fw_rules inbound "${fws[@]}"
		[[ -n $extra ]] && printf '%s\n' "$extra"
	} >"$cfg"

	NODE_NS[$name]=$ns
	NODE_CFG[$name]=$cfg
	NODE_LOG[$name]="$RUN_DIR/$name.log"
	NODE_PORT[$name]=$port
	local seen=0 n
	for n in "${NODE_ORDER[@]}"; do [[ $n == "$name" ]] && seen=1; done
	((seen)) || NODE_ORDER+=("$name")
}

# --------------------------------------------------------------- process ---

node_alive() {
	local pid=${NODE_PID[$1]:-}
	[[ -n $pid ]] && kill -0 "$pid" 2>/dev/null
}

node_has_tun() {
	local ip
	ip=$(node_ip "$1" 4 || node_ip "$1" 6)
	ip -n "${NODE_NS[$1]}" -o addr show dev clawbula1 2>/dev/null | grep -qF " $ip/"
}

node_listening() {
	local p=${NODE_PORT[$1]}
	[[ $p == 0 ]] && return 0
	nsx "${NODE_NS[$1]}" ss -Hulnp 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$p\$"
}

node_ready() {
	node_alive "$1" || return 2
	node_has_tun "$1" && node_listening "$1"
}

node_configtest() {
	local name=$1 bin
	bin=$(bin_for "$name")
	if ! timeout 20 ip netns exec "${NODE_NS[$name]}" "$bin" --test --config "${NODE_CFG[$name]}" \
		>"$RUN_DIR/$name.configtest.log" 2>&1; then
		sed 's/^/    | /' "$RUN_DIR/$name.configtest.log" | tail -n 20
		return 1
	fi
}

# node_start NAME: validate config with --test, start, wait until tun+socket are up.
node_start() {
	local name=$1 bin
	bin=$(bin_for "$name")
	[[ -x $bin ]] || die "binary for $name not executable: $bin"
	must "$name: config accepted by '$(bin_label "$name") --test'" node_configtest "$name"
	nsx "${NODE_NS[$name]}" "$bin" --config "${NODE_CFG[$name]}" >>"${NODE_LOG[$name]}" 2>&1 &
	NODE_PID[$name]=$!
	local rc=0
	wait_until 20 node_ready "$name" || rc=1
	if ! node_alive "$name"; then
		die "$name ($(bin_label "$name")) exited during startup, see ${NODE_LOG[$name]}"
	fi
	((rc == 0)) || die "$name ($(bin_label "$name")) not ready within 20s (tun/udp socket)"
	info "$name started ($(bin_label "$name"), pid ${NODE_PID[$name]}, ns ${NODE_NS[$name]})"
}

node_stop() {
	local name=$1 pid=${NODE_PID[$1]:-}
	[[ -z $pid ]] && return 0
	kill -TERM "$pid" 2>/dev/null
	local i
	for i in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
	kill -KILL "$pid" 2>/dev/null
	wait "$pid" 2>/dev/null
	NODE_PID[$name]=""
}

node_reload() {
	local pid=${NODE_PID[$1]:-}
	[[ -n $pid ]] || die "reload: $1 not running"
	kill -HUP "$pid"
}

# node_status NAME [ARGS...]: `clawbula status` of NAME through its control
# socket (JSON with --json).
node_status() {
	local name=$1
	shift
	timeout 10 "$(bin_for "$name")" status --socket "$RUN_DIR/$name.sock" "$@"
}

# status_ok NAME EXPR: the Python expression EXPR is true for NAME's status,
# with `s` the parsed JSON and `peer(name)` one of its peers (None if absent).
status_ok() {
	local json
	json=$(node_status "$1" --json) || return 1
	python3 -c '
import json, sys
s = json.loads(sys.argv[1])
peer = lambda n: next((p for p in s["peers"] if p["name"] == n), None)
sys.exit(0 if eval(sys.argv[2]) else 1)
' "$json" "$2"
}

# bg NS CMD...: start a background helper in NS, remembered for cleanup.
BG_LAST=""
bg() {
	local ns=$1
	shift
	nsx "$ns" "$@" &
	BG_LAST=$!
	BG_PIDS+=("$BG_LAST")
}

# serve NS PROTO PORT...: start nettool server and wait until it listens.
serve() {
	local ns=$1 proto=$2
	shift 2
	bg "$ns" python3 "$NETTOOL" serve "$proto" "$@" >/dev/null 2>&1
	local p
	local flag=-Htln
	[[ $proto == udp ]] && flag=-Huln
	for p in "$@"; do
		wait_until 10 bash -c "ip netns exec '$ns' ss $flag | awk '{print \$4}' | grep -qE '[:.]$p\$'" ||
			die "nettool $proto server on $ns:$p did not start"
	done
}

# ------------------------------------------------------------ net checks ---

# ping_once NS DST [extra ping args]
ping_once() {
	local ns=$1 dst=$2
	shift 2
	timeout 5 ip netns exec "$ns" ping -n -q -c 1 -W 1 "$@" "$dst" >/dev/null 2>&1
}

# wait_ping NS DST TIMEOUT
wait_ping() { wait_until "$3" ping_once "$1" "$2"; }

# ping_n NS DST COUNT [SIZE]: all COUNT pings (SIZE payload bytes, default
# 56) must succeed (0% loss).
ping_n() {
	local out
	out=$(timeout $(($3 + 10)) ip netns exec "$1" ping -n -q -c "$3" -i 0.05 -W 1 -s "${4:-56}" "$2" 2>&1)
	if ! grep -q ' 0% packet loss' <<<"$out"; then
		info "ping $1 -> $2: $(grep -E 'transmitted|ping:' <<<"$out" | tr '\n' ' ')"
		return 1
	fi
}

tcp_probe() { timeout 30 ip netns exec "$1" python3 "$NETTOOL" probe-tcp "$2" "$3" "${4:-3}"; }
udp_probe() { timeout 30 ip netns exec "$1" python3 "$NETTOOL" probe-udp "$2" "$3" "${4:-3}"; }

# expect_tcp NS HOST PORT RESULT MAX_SEC: probe result must be RESULT within MAX_SEC.
expect_probe() {
	local kind=$1 ns=$2 host=$3 port=$4 want=$5 maxs=$6 out res secs
	local pt
	pt=$(awk -v m="$maxs" 'BEGIN{print m+2}')
	[[ $want == timeout ]] && pt=$maxs
	out=$("${kind}_probe" "$ns" "$host" "$port" "$pt")
	res=${out%% *}
	secs=${out##* }
	PROBE_OUT=$out
	if [[ $res != "$want" ]]; then
		info "$kind $host:$port from $ns: got '$out', wanted '$want'"
		return 1
	fi
	if [[ $want != timeout ]] && awk -v s="$secs" -v m="$maxs" 'BEGIN{exit !(s>m)}'; then
		info "$kind $host:$port from $ns: '$want' but took ${secs}s (> ${maxs}s)"
		return 1
	fi
	info "$kind $host:$port from $ns: $out"
}
expect_tcp() { expect_probe tcp "$@"; }
expect_udp() { expect_probe udp "$@"; }

# xfer NS HOST PORT BYTES: TCP transfer with sha256 round trip check.
xfer() {
	local out
	out=$(timeout 60 ip netns exec "$1" python3 "$NETTOOL" xfer "$2" "$3" "$4" 30)
	local rc=$?
	info "tcp transfer $1 -> $2:$3: $out"
	((rc == 0)) && [[ $out == ok* ]]
}

# ctr_ge NS NAME MIN: counter value >= MIN
ctr_ge() {
	local v
	v=$(ctr_get "$1" "$2")
	[[ -n $v ]] && ((v >= $3))
}
ctr_le() {
	local v
	v=$(ctr_get "$1" "$2")
	[[ -n $v ]] && ((v <= $3))
}

# ---------------------------------------------------------------- cleanup ---

dump_diagnostics() {
	local d="$RUN_DIR/diag" ns
	mkdir -p "$d"
	for ns in "${NS_LIST[@]}"; do
		{
			echo "### $ns: addr"
			ip -n "$ns" addr 2>&1
			echo "### $ns: route"
			ip -n "$ns" route 2>&1
			ip -n "$ns" -6 route 2>&1
			echo "### $ns: sockets"
			nsx "$ns" ss -anup 2>&1
			echo "### $ns: nft"
			nsx "$ns" nft list ruleset 2>&1
		} >"$d/$ns.txt" 2>&1
	done
	local n
	for n in "${NODE_ORDER[@]}"; do
		[[ -f ${NODE_LOG[$n]:-} ]] || continue
		echo "----- last 40 log lines of $n ($(bin_label "$n")): ${NODE_LOG[$n]}"
		tail -n 40 "${NODE_LOG[$n]}"
	done
	echo "----- namespace state saved in $d"
}

cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	((FAILED > 0)) && rc=1
	if ((rc != 0)); then
		((FAILED == 0)) && fail "scenario aborted (exit $rc)"
		dump_diagnostics
	fi
	local n p
	for n in "${NODE_ORDER[@]}"; do node_stop "$n" >/dev/null 2>&1; done
	for p in "${BG_PIDS[@]}"; do kill -KILL "$p" 2>/dev/null; done
	wait 2>/dev/null
	if ((rc == 0)); then echo PASS >"$RUN_DIR/result"; else echo FAIL >"$RUN_DIR/result"; fi
	exit "$rc"
}
