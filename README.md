# Clawbula

A peer-to-peer, end-to-end encrypted overlay network without a trusted control plane.

## Why?

For years, I have been dreaming about having a _perfect_ VPN setup. Existing solutions come close, but always force some tradeoff. WireGuard is "peer-to-peer E2EE" only if every peer has a reachable endpoint, and in a hub-and-spoke configuration, the hub sees all your plaintext traffic. Tailscale solves NAT traversal and key distribution, but relies on a central control node that can impersonate peers or MITM traffic if it gets compromised. Nebula has a good trust model, but lacks full-tunnel/exit-node support and requires manual configuration for LAN routing.

So I built my own, taking Slack's [nebula](https://github.com/slackhq/nebula) as a starting point. Here's what Clawbula has:

- **Trustless peer discovery:** instead of distributing keys manually or trusting the hub, hosts are signed by your CA, and hubs help them discover each other without being able to impersonate or eavesdrop on them.
- **Automatic path selection:** seamless roaming between LAN, private and public addresses, and relayed paths with zero configuration.
- **Built-in networking & policy:** default-deny firewall, per-peer isolation, subnet routing and exit nodes, and authoritative overlay DNS.
- **Stealthy wire protocol:** zero fixed wire bytes, no keepalives on idle tunnels, and optional DPI obfuscation.
- **Formally verified core:** state-machine contracts are proved with Verus, the handshake with ProVerif, and the real node runs thousands of simulated scenarios.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for protocol and design details, and [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md) for current limitations and proof boundaries.

## Building and installation

Build from source (produces `target/release/clawbula` and `target/release/clawbula-cert`):

```sh
cargo build --release
```

See [packaging/README.md](packaging/README.md) for Arch, Debian, Nix, OpenWrt/LuCI, and systemd setup, and [android/README.md](android/README.md) for the Android app. For declarative NixOS installation, see [Install with a NixOS flake](packaging/README.md#install-with-a-nixos-flake).

## Quick start

Generate a CA, network key, and host certificates:

```sh
clawbula-cert ca --name "Example CA" --networks 10.100.0.0/24  # writes ca.crt, ca.key, net.psk
clawbula-cert sign --name lighthouse --networks 10.100.0.1/24
clawbula-cert sign --name laptop --networks 10.100.0.2/24
```

Copy `ca.crt`, `net.psk`, and each host's `.crt`/`.key` into `/etc/clawbula/` on its machine. Minimal host config (`config.toml`):

```toml
[pki]
ca = "/etc/clawbula/ca.crt"
cert = "/etc/clawbula/laptop.crt"
key = "/etc/clawbula/laptop.key"

[psk]
key_files = ["/etc/clawbula/net.psk"]

[static_host_map]
"10.100.0.1" = ["203.0.113.10:17260"]

[lighthouse]
# On non-lighthouse nodes, list your lighthouses:
hosts = ["10.100.0.1"]
# On a lighthouse, replace `hosts` above with:
# am_lighthouse = true

# On a lighthouse, also bind a fixed reachable port:
# [listen]
# port = 17260

[[firewall.outbound]]
port = "any"
proto = "any"
host = "any"

[[firewall.inbound]]
port = "any"
proto = "icmp"
host = "any"
```

Run:

```sh
sudo clawbula --config config.toml  # SIGHUP reloads config
```

Ping the lighthouse from the laptop, then inspect active peers, paths, and traffic:

```sh
ping 10.100.0.1
sudo clawbula status
```

See [examples/config.toml](examples/config.toml) for all options (subnet routing/`unsafe_routes`, exit nodes, overlay DNS, peer isolation, firewall rules, obfuscation, and key rotation) and [crates/cert/README.md](crates/cert/README.md) for certificate management.

## Testing and verification

Designing distributed protocols is hard. Harder still is verifying that the stuff you've proved in Lean or TLA+ holds for the actual implementation, and that code that gets run in release builds is correct. That's why we try to prove as much as possible directly on the code instead of abstract specifications.

The core protocol decision logic is isolated into concrete `no_std` sans-io state machines (`crates/machines`) whose contracts are proved with Verus directly on the code that ships. The real node runs them in a deterministic simulator against protocol invariants, and the packet decoders deny Clippy's indexing, slicing, unchecked-arithmetic, and `unwrap`/`expect` lints and are checked by seeded mutation tests (every truncation and random mutations of valid encodings).

The cryptographic handshake is checked separately with ProVerif.

```sh
cargo xtask ci        # fmt, clippy, unit and integration tests
cargo xtask e2e       # e2e test with real daemons
cargo xtask explore   # randomized simulator scenarios and outage regression guard
cargo xtask verus     # Verus proofs of crates/machines, and their trust audit
cargo xtask proverif  # ProVerif cryptographic handshake models
```

See [docs/TODO.md](docs/TODO.md) for open verification and protocol work.

## What's with the name?

_Clawbula_ is a multi-level portmanteau of _Nebula_, from which the idea for this project was originally derived, and an homage to _OpenClaw_ (because initially this project was supposed to be just a slop fork), which is in turn a reference to _Claude_. Interestingly enough, despite its name, _OpenClaw_ has nothing to do with Rust. Clawbula does, so I've deliberately appropriated its crab imagery to introduce one more layer of jokes.

## License

MIT. Derived from Slack's [nebula](https://github.com/slackhq/nebula), see [LICENSE](LICENSE).
