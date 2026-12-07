{ lib, rustPlatform }:

let
  cargoPackageFlags = [
    "-p"
    "clawbula-daemon"
    "-p"
    "clawbula-cert"
  ];
in
rustPlatform.buildRustPackage {
  pname = "clawbula";
  version = (lib.importTOML ../../Cargo.toml).workspace.package.version;

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../.cargo
      ../../Cargo.toml
      ../../Cargo.lock
      ../../crates
      ../../examples/config.toml
      ../../LICENSE
    ];
  };

  cargoLock.lockFile = ../../Cargo.lock;
  cargoBuildFlags = cargoPackageFlags;
  cargoTestFlags = cargoPackageFlags;
  checkType = "debug";

  postInstall = ''
    install -Dm644 examples/config.toml "$out/share/doc/clawbula/config.toml"
    install -Dm644 LICENSE "$out/share/licenses/clawbula/LICENSE"
  '';

  meta = {
    description = "Overlay VPN node";
    homepage = "https://github.com/mrsobakin/clawbula";
    license = lib.licenses.mit;
    mainProgram = "clawbula";
    platforms = lib.platforms.linux;
  };
}
