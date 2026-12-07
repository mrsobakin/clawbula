# Packaging and deployment

Package definitions for Arch Linux (`arch/`), Debian (`debian/`), Nix (`nix/`), and OpenWrt (`openwrt/`), plus shared systemd files (`systemd/`).

## Building packages

From the repository root:

```sh
cargo xtask dist                          # tarball, Arch, Debian, OpenWrt, and Android APK in dist/
cargo xtask dist linux arch deb openwrt   # skip the APK (which requires signing-key.jks and SIGNING_PASSWORD)
```

Cross-packaging requires the `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` rustup targets, `rustup component add llvm-tools`, `musl`, `clang`, and `makepkg`.

## Nix

From the repository root, build with the `nixpkgs` entry in your Nix search path.

```sh
nix-build --expr 'let pkgs = import <nixpkgs> {}; in pkgs.callPackage ./packaging/nix {}'
```

The result contains `bin/clawbula`, `bin/clawbula-cert`, and an example configuration at `share/doc/clawbula/config.toml`.

### Install on NixOS from a local checkout without flakes

Add this to your NixOS configuration with the absolute path to your checkout.

```nix
environment.systemPackages = [
  (pkgs.callPackage /path/to/clawbula/packaging/nix { })
];
```

### Install with a NixOS flake

Add the Clawbula repository as a source input in your system's `flake.nix`.

```nix
inputs.clawbula = {
  url = "github:mrsobakin/clawbula";
  flake = false;
};
```

To test a committed local checkout before pushing, use `git+file:///path/to/clawbula` as the input URL. Use the repository root as the path.

Add `clawbula` to the arguments of your `outputs` function, then add this inline module to your host's `modules` list.

```nix
({ pkgs, ... }: {
  environment.systemPackages = [
    (pkgs.callPackage (clawbula.outPath + "/packaging/nix") { })
  ];
})
```

From your system flake directory, run `nix flake lock` and commit `flake.nix` and `flake.lock` to pin the Clawbula revision. Replace `YOUR_HOST` with the name under `nixosConfigurations` when you apply the configuration.

```sh
sudo nixos-rebuild switch --flake .#YOUR_HOST
```

This installs `clawbula` and `clawbula-cert` system-wide. The unit files in `packaging/systemd/` assume `/usr/bin` and don't work on NixOS as-is; running the daemon at boot requires a NixOS service definition, which this package does not yet provide.

## Linux (systemd)

Each `/etc/clawbula/<name>.toml` defines an instance. Make configs and keys readable by group `clawbula` (e.g. `0640 root:clawbula`):

```sh
sudo pacman -U dist/clawbula-*.pkg.tar.zst   # or: sudo apt install ./dist/clawbula_*_amd64.deb
sudo systemctl enable --now clawbula@home    # uses /etc/clawbula/home.toml; reload sends SIGHUP
```

## OpenWrt

OpenWrt packages target `aarch64_cortex-a53`:

```sh
opkg install clawbula_*.ipk luci-proto-clawbula_*.ipk
/etc/init.d/network restart
```

After restarting `network`, configure nodes like WireGuard interfaces under **Network -> Interfaces -> Add new interface** (protocol `clawbula`) by pasting the TOML config. The interface name becomes the TUN device and the certificate networks become its addresses. **Status -> clawbula** shows active nodes. Opening the listen port and assigning a firewall zone is left to your OpenWrt firewall config.
