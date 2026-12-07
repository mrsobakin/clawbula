#!/usr/bin/env bash
# Regenerates the certificate fixtures with clawbula-cert.
#
#   cargo build --release -p clawbula-cert
#   crates/core/testdata/certs/gen.sh
#
# CAs are valid for 100 years so the fixtures do not expire; ca-expired is
# valid for one second and is expired by the time the script finishes.
set -euo pipefail

cd "$(dirname "$0")"
CC=${CLAWBULA_CERT:-$(pwd)/../../../../target/release/clawbula-cert}
rm -f -- *.crt *.key *.pub

"$CC" ca --no-psk --name "ca 25519" --duration 100y \
    --groups ops,web,db --networks 10.0.0.0/8,fd00::/16 --unsafe-networks 192.168.0.0/16,fd99::/16 \
    --derived-v6 fd42:25::/96 --out-crt ca-25519.crt --out-key ca-25519.key
# An IPv4 host whose CA's derivedV6 gives it an IPv6 alias and IPv6 unsafe networks.
"$CC" sign --ca-crt ca-25519.crt --ca-key ca-25519.key --name host1 \
    --networks 10.1.0.5/16 --unsafe-networks 192.168.10.0/24,fd99:1::/64 --groups ops,web \
    --out-crt host-25519.crt --out-key host-25519.key
# A key-less revocation of host1's address.
"$CC" revoke --ca-crt ca-25519.crt --ca-key ca-25519.key --cert host-25519.crt \
    --out-crt revoked-25519.crt

# A CA without group limits, with an IPv6-only host and a host signed from a
# public key.
"$CC" ca --no-psk --name "open ca" --duration 100y --networks 100.64.0.0/10,fd12:3456::/32 --out-crt ca-open.crt --out-key ca-open.key
"$CC" sign --ca-crt ca-open.crt --ca-key ca-open.key --name v6only --networks fd12:3456::7/48 \
    --out-crt host-open-v6.crt --out-key host-open-v6.key
"$CC" keygen --out-key host-open-pub.key --out-pub host-open-pub.pub
"$CC" sign --ca-crt ca-open.crt --ca-key ca-open.key --name "from pubkey" --networks 100.64.0.1/10 \
    --in-pub host-open-pub.pub --out-crt host-open-pub.crt

"$CC" ca --no-psk --name "expired ca" --duration 1s --networks 10.0.0.0/8 --out-crt ca-expired.crt --out-key ca-expired.key
sleep 2
