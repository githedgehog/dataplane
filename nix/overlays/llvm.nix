# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors
{
  sources,
  platform,
  profile,
  nightly,
  ...
}:
final: prev:
let
  helpers.addToEnv =
    new: orig:
    orig
    // (
      with builtins; (mapAttrs (var: val: (toString (orig.${var} or "")) + " " + (toString val)) new)
    );
  adapt = final.stdenvAdapters;
  bintools = final.pkgsBuildHost.llvmPackages'.bintools;
  lld = final.pkgsBuildHost.llvmPackages'.lld;
  # Nix hashes even unused environment variables. Keep Rust flags out of
  # C and C++ derivations so Rust-only changes can reuse the sysroot.
  added-to-env = helpers.addToEnv platform.override.stdenv.env (
    final.lib.filterAttrs (name: _: final.lib.hasPrefix "NIX_" name) profile
  );
  stdenv' = adapt.addAttrsToDerivation (orig: {
    doCheck = false;
    # separateDebugInfo = true;
    env = helpers.addToEnv added-to-env (orig.env or { });
    nativeBuildInputs = (orig.nativeBuildInputs or [ ]) ++ [
      bintools
      lld
    ];
  }) final.llvmPackages'.stdenv;
  # note: rust-bin comes from oxa's overlay, not nixpkgs.  This overlay only works if you have a rust overlay as well.
  rust-toolchain = final.pkgsBuildHost.rust-bin.fromRustupToolchain {
    # `components` are extensions *on top of* a profile, and the profile
    # defaults to rustup's `default`, which already carries rust-docs.  Deleting
    # "rust-docs" from the list below therefore removes nothing by itself -- the
    # profile has to be named too, or the default puts it straight back.  That
    # is 727MB of prebuilt HTML nothing in CI reads, in the closure every
    # dev-shell job pulls over the network into a cold /nix.
    profile = "minimal";
    channel = if nightly == "true" then "nightly" else sources.rust.version;
    components = [
      "cargo"
      "clippy"
      "llvm-tools"
      "rust-analyzer"
      "rust-src"
      "rust-std"
      "rustc"
      "rustfmt"
    ]
    ++ (if nightly == "true" then [ "miri" ] else [ ]);
    targets = [
      platform.info.target
      "wasm32-wasip1"
    ];
  };
  # Some nixpkgs packages (cargo-llvm-cov, for example) look up the LLVM that rustc was built
  # against through rustPlatform.rust.rustc.llvmPackages. The rust-overlay toolchain does not
  # carry that attribute, so attach the matching LLVM package set here.
  rustc' = rust-toolchain // {
    llvmPackages = final.llvmPackages';
  };
  rustPlatform' = final.makeRustPlatform {
    stdenv = stdenv';
    cargo = rust-toolchain;
    rustc = rustc';
  };
  rustPlatform'-dev = final.makeRustPlatform {
    stdenv = final.llvmPackages'.stdenv;
    cargo = rust-toolchain;
    rustc = rustc';
  };
  # It is essential that we always use the same version of llvm that our rustc is backed by.
  # To minimize maintenance burden, we explicitly compute the version of LLVM we need by asking rustc
  # which version it is using.
  # This is significantly less error prone than hunting around for all versions of pkgs.llvmPackages_${version}
  # every time rust updates.
  # Unfortunately, this is also IFD, so it slows down the nix build a bit :shrug:
  llvm-version = builtins.readFile (
    final.runCommand "llvm-version-for-our-rustc"
      {
        RUSTC = "${rust-toolchain.out}/bin/rustc";
        GREP = "${final.pkgsBuildHost.gnugrep}/bin/grep";
        SED = "${final.pkgsBuildHost.gnused}/bin/sed";
      }
      ''
        $RUSTC --version --verbose | \
          $GREP '^LLVM version:' | \
          $SED -z 's|LLVM version: \([0-9]\+\)\.[0-9]\+\.[0-9]\+\n|\1|' > $out
      ''
  );
in
{
  inherit
    rust-toolchain
    rustPlatform'
    rustPlatform'-dev
    stdenv'
    ;
  llvmPackages' = prev."llvmPackages_${llvm-version}";
  # Build compiler-rt's libFuzzer with the same C++ ABI as Bolero's.
  # The default build uses libstdc++, but fuzz archives link libc++.
  libfuzzer-rt = final.llvmPackages'.compiler-rt.override {
    stdenv = final.llvmPackages'.libcxxStdenv;
  };
}
