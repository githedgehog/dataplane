{
  src,
  rustPlatform,
  ...
}:
# The fork's campaign tool, from the same source as cargo-bolero and the
# bolero crates the workspace pins.
rustPlatform.buildRustPackage (final: {
  pname = "bolero-campaign";
  version =
    (builtins.fromTOML (builtins.readFile "${final.src}/bin/bolero-campaign/Cargo.toml"))
    .package.version;
  inherit src;
  sourceRoot = "source/bin";
  cargoLock.lockFile = "${final.src}/bin/Cargo.lock";
  cargoBuildFlags = [
    "--package"
    "bolero-campaign"
  ];
  cargoTestFlags = [
    "--package"
    "bolero-campaign"
  ];
})
