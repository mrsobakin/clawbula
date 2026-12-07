# clawbula-cert

CLI tool for creating, signing, inspecting, and verifying clawbula certificates (ASN.1 DER, Ed25519 CA signatures, X25519 host keys) and network pre-shared keys. Run `clawbula-cert <command> --help` for all flags.

## Common commands

```sh
# Create a CA (valid 1 year) and a network key (net.psk, kept if already present)
clawbula-cert ca --name "Example CA" --networks 10.1.0.0/16

# Create a CA with explicit unsafe-network and group constraints, whose IPv4
# hosts also get the IPv6 alias fd42:1::<ipv4> (10.1.0.5 is fd42:1::a01:5)
clawbula-cert ca --name "Example CA" --duration 5y \
    --networks 10.1.0.0/16 --derived-v6 fd42:1::/96 \
    --unsafe-networks 0.0.0.0/0,::/0 --groups servers,laptops

# Encrypt the CA private key with a passphrase (prompted on the terminal)
clawbula-cert ca --name "Example CA" --networks 10.1.0.0/16 --encrypt

# Sign a host certificate (writes host1.crt and host1.key)
clawbula-cert sign --name host1 --networks 10.1.0.5/16 --groups laptops

# Sign an exit node certificate (IPv6 unsafe networks on an IPv4 host need a
# CA with --derived-v6)
clawbula-cert sign --name exit1 --networks 10.1.0.1/16 \
    --unsafe-networks 0.0.0.0/0,::/0

# Keep the private key on the target host and sign only the public key
clawbula-cert keygen --out-key host2.key --out-pub host2.pub
clawbula-cert sign --name host2 --networks 10.1.0.6/16 --in-pub host2.pub

clawbula-cert print host1.crt            # pass --json for JSON output
clawbula-cert verify --ca ca.crt --crt host1.crt
clawbula-cert check old/*.crt            # audit existing certificates against the current rules

# Revoke a host (or an address with --ip 10.1.0.5/16): a key-less certificate
# for the same address, newer than the one it replaces
clawbula-cert revoke --cert host1.crt --out-crt host1-revoked.crt
clawbula-cert psk --out net.psk          # generate a standalone network key
```

## Notes

- `--networks` on a CA defines the overlay IP range and is required. `--unsafe-networks` and `--groups` restrict what the CA may sign (omitting `--unsafe-networks` disallows unsafe networks; omitting `--groups` allows any group).
- A host certificate has exactly one network and at most 680 bytes of DER. A CA's `--derived-v6` `/96` (typically a ULA prefix under `fd00::/8`, outside the CA's networks and reserved IPv6 ranges) gives every IPv4 host the computed alias `prefix | ipv4`.
- `sign` rejects networks outside the CA's limits, unsafe networks overlapping the overlay range (including `--derived-v6`), and lifetimes past the CA's expiry (default: CA expiry, half-open `[notBefore, notAfter)`). Certificates are backdated 60 seconds (clamped to the CA's start) for clock skew; pass `--no-backdate` (after waiting at least 1 s) when re-signing an address revoked less than a minute ago.
- `revoke` refuses a certificate signed by another CA unless `--allow-other-issuer` is passed; `--force` only allows overwriting `--out-crt`.
- Use a unique keypair per host: certifying the same public key for two different overlay addresses lets another member confuse handshakes between them.
- For encrypted CA keys, `sign` prompts for the passphrase on the terminal (so `--ca-key -` can still read the key from stdin). For automation, pass `--passphrase-file` (reads the first line) to `ca --encrypt` and `sign`.
- Durations combine `<number><unit>` parts using `s`, `m`, `h`, `d`, `w`, `y` (e.g. `1y`, `1h30m`).
- Existing files are not overwritten without `--force`. Private keys are written with mode `0600`.
- Exit codes: `0` ok, `1` error or failed verification, `2` invalid arguments.
