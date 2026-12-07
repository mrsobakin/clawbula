# shellcheck shell=bash
# book: the address book through `clawbula book`. Every node keeps its book
# in a file (book.path). c syncs the lighthouse's book, which learned a and
# b from their handshakes (`book status`, text and --json). An untrusted
# certificate is refused by `book publish`; a key-less revocation of b
# (`clawbula-cert revoke`) published on a reaches c through the lighthouse
# and evicts c's tunnel to b. The book survives restarts: c and the
# lighthouse come back (c while the lighthouse is down) with b revoked.
source "$E2E_DIR/lib/topo.sh"
ROLES=(lighthouse a b c)

L=$OVL_NET.1
A=$OVL_NET.2
B=$OVL_NET.3
C=$OVL_NET.4

book_cfg() { printf '[book]\npath = "%s"\n' "$RUN_DIR/$1.book"; }

# node_book NAME ARGS...: `clawbula book ARGS` through NAME's control socket.
node_book() {
	local name=$1 cmd=$2
	shift 2
	timeout 10 "$(bin_for "$name")" book "$cmd" --socket "$RUN_DIR/$name.sock" "$@"
}

# book_ok NAME EXPR: the Python expression EXPR is true for NAME's book
# status, with `s` the parsed JSON, `at(ip)` the entries for ip, and
# `usable(ip)` / `revoked(ip)` whether ip resolves to a usable certificate
# or a winning revocation.
book_ok() {
	local json
	json=$(node_book "$1" status --json) || return 1
	python3 -c '
import json, sys
s = json.loads(sys.argv[1])
at = lambda ip: [e for e in s["entries"] if e["addr"] == ip]
usable = lambda ip: any(e["kind"] == "cert" and e["status"] == "usable" for e in at(ip))
revoked = lambda ip: any(e["kind"] == "revocation" and e["status"] == "revoked" for e in at(ip))
ok = eval(sys.argv[2])
if not ok:
    print("book of", sys.argv[3], "does not match:", sys.argv[2], file=sys.stderr)
    print(json.dumps(s), file=sys.stderr)
sys.exit(0 if ok else 1)
' "$json" "$2" "$1" 2>"$RUN_DIR/book_ok.last"
}

# publish NAME FILE: `clawbula book publish FILE` on NAME; PUB_OUT and
# PUB_ERR hold its output, the status is its exit status.
publish() {
	local rc=0
	PUB_OUT=$(node_book "$1" publish "$2" 2>"$RUN_DIR/publish.err") || rc=$?
	PUB_ERR=$(cat "$RUN_DIR/publish.err")
	info "book publish $2 on $1 (exit $rc): $(tr '\n' '|' <<<"$PUB_OUT$PUB_ERR")"
	return "$rc"
}

scenario_main() {
	lan_topology lighthouse a b c
	pki_ca
	node_cert lighthouse "$L/24"
	node_cert a "$A/24"
	node_cert b "$B/24"
	node_cert c "$C/24"
	lighthouse_node extra="$(book_cfg lighthouse)"
	local n
	for n in a b c; do std_node "$n" port=0 extra="$(book_cfg "$n")"; done
	for n in lighthouse a b; do node_start "$n"; done
	must "a reaches the lighthouse" wait_ping a "$L" 15
	must "b reaches the lighthouse" wait_ping b "$L" 15
	must "the lighthouse's book has a and b" wait_until 10 book_ok lighthouse \
		'usable("'"$A"'") and usable("'"$B"'") and usable("'"$L"'")'
	node_start c
	must "c reaches the lighthouse" wait_ping c "$L" 15

	# (a) c learns a and b from the lighthouse without a tunnel to them.
	check "c's book: every CA synced, a and b learned through the lighthouse" wait_until 20 book_ok c \
		's["synced"] and s["cas"] and all(x["synced"] and x["active"] for x in s["cas"]) and usable("'"$A"'") and usable("'"$B"'") and usable("'"$L"'") and usable("'"$C"'")'
	check "c's book: the file, no walk left, CA entry count" book_ok c \
		's["path"] == "'"$RUN_DIR/c.book"'" and s["walk"] is None and s["cas"][0]["entries"] == 4 and s["cas"][0]["name"] == "e2e-ca"'
	check "c has no tunnel to a or b yet" status_ok c 'peer("a") is None and peer("b") is None'
	local text
	text=$(node_book c status)
	info "book status on c:"$'\n'"$text"
	check "book status text: the book file" grep -qx "book: $RUN_DIR/c.book" <<<"$text"
	check "book status text: synced" grep -qx "  synced: yes" <<<"$text"
	check "book status text: the CA row" grep -qE '^  [0-9a-f]{8}  e2e-ca  [0-9a-f]{16}  yes  +yes  +4  +[0-9a-f]{24}$' <<<"$text"
	check "book status text: b's entry with dates" \
		grep -qE "^  $B +b +[0-9a-f]{8} +cert +usable +[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z +[0-9-]{10}T" <<<"$text"

	must "c -> b tunnel up" wait_ping c "$B" 15
	check "c's status lists the tunnel to b" status_ok c 'peer("b") is not None'

	# Refused: an untrusted CA's certificate for b's address, and junk.
	must "a's book has b (synced from the lighthouse)" wait_until 20 book_ok a 'usable("'"$B"'")'
	mkdir -p "$PKI/other"
	timeout 30 "$CLAWBULA_CERT" ca --name other --duration 24h --networks "$CA_NETWORKS" \
		--out-crt "$PKI/other/ca.crt" --out-key "$PKI/other/ca.key" >"$PKI/other/ca.log" 2>&1 ||
		die "clawbula-cert ca other ($(cat "$PKI/other/ca.log"))"
	timeout 30 "$CLAWBULA_CERT" sign --ca-crt "$PKI/other/ca.crt" --ca-key "$PKI/other/ca.key" \
		--name rogue --networks "$B/24" --out-crt "$PKI/other/rogue.crt" --out-key "$PKI/other/rogue.key" \
		>"$PKI/other/rogue.log" 2>&1 || die "clawbula-cert sign rogue ($(cat "$PKI/other/rogue.log"))"
	check "publish of an untrusted certificate fails" not publish a "$PKI/other/rogue.crt"
	check "  with the daemon's reason" grep -q '^publish failed: certificate 1: ' <<<"$PUB_ERR"
	echo "not a certificate" >"$RUN_DIR/junk.crt"
	check "publish of junk fails before reaching the daemon" not publish a "$RUN_DIR/junk.crt"
	check "  naming the file" grep -q "junk.crt: certificate 1: " <<<"$PUB_ERR"
	check "a's book still has b usable" book_ok a 'usable("'"$B"'")'

	# (b) Revoke b on a; c hears of it through the lighthouse.
	timeout 30 "$CLAWBULA_CERT" revoke --ca-crt "$PKI/ca.crt" --ca-key "$PKI/ca.key" \
		--cert "$PKI/b.crt" --out-crt "$PKI/b.revoked.crt" >"$PKI/b.revoked.log" 2>&1 ||
		die "clawbula-cert revoke b ($(cat "$PKI/b.revoked.log"))"
	must "publish of b's revocation on a succeeds" publish a "$PKI/b.revoked.crt"
	check "  outcome: revoked" grep -qE "^  $B +b +revocation +revoked$" <<<"$PUB_OUT"
	check "  pushed to the lighthouse" grep -qE "^pushed to: (.*, )?$L(,|$)" <<<"$PUB_OUT"
	check "a's book: b revoked" book_ok a 'revoked("'"$B"'") and not usable("'"$B"'")'
	check "the lighthouse's book: b revoked" wait_until 10 book_ok lighthouse 'revoked("'"$B"'")'
	check "c's book: b revoked (through the lighthouse)" wait_until 30 book_ok c 'revoked("'"$B"'")'
	check "c's tunnel to b is evicted" wait_until 10 status_ok c 'peer("b") is None'
	check "c can no longer reach b" not wait_until 5 ping_once c "$B"
	check "c still reaches a" wait_ping c "$A" 15
	check "c still has no tunnel to b" status_ok c 'peer("b") is None'
	text=$(node_book c status)
	check "book status text: b's revocation" grep -qE "^  $B +b +[0-9a-f]{8} +revocation +revoked " <<<"$text"
	check "republishing the revocation changes nothing" publish a "$PKI/b.revoked.crt"
	check "  outcome: unchanged" grep -qE "^  $B +b +revocation +unchanged$" <<<"$PUB_OUT"
	check "  nothing evicted" grep -qx "evicted: 0 sessions" <<<"$PUB_OUT"

	# (c) Persistence: c restarts while the lighthouse is down, so its book
	# can only come from its file; then the lighthouse restarts.
	node_stop lighthouse
	node_stop c
	check "c wrote its book file" test -s "$RUN_DIR/c.book"
	check "the lighthouse wrote its book file" test -s "$RUN_DIR/lighthouse.book"
	node_start c
	check "restarted c's book (lighthouse down): b revoked, a, c and the lighthouse usable" book_ok c \
		'revoked("'"$B"'") and usable("'"$A"'") and usable("'"$C"'") and usable("'"$L"'")'
	node_start lighthouse
	check "restarted lighthouse's book: b revoked, a usable" book_ok lighthouse \
		'revoked("'"$B"'") and usable("'"$A"'")'
	check "c reaches the restarted lighthouse" wait_ping c "$L" 20
	check "c syncs again" wait_until 20 book_ok c 's["synced"] and revoked("'"$B"'")'
	check "c still cannot reach b" not wait_until 5 ping_once c "$B"
}
