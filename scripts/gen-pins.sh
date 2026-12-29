#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors


set -euxo pipefail

pushd "$(dirname "${BASH_SOURCE[0]}")/.."

npins init --bare

# Floats on pin bump with the "unstable" version of the channel.
# NOTE: "unstable" does not refer to package stability but package version instability.
npins add channel --name nixpkgs nixpkgs-unstable

# This is just here to get an official source for the current version of rust.
# The version of rust will automatically bump with pin updates on rust releases.
# NOTE: this is in no way the same thing as saying the "stable" branch.
# If you walk the git history back in time then the rust version will walk back as well (as it should).
npins add github rust-lang rust

# oxalica (aka oxa) maintains an excellent overlay which lets us break away from the (potentially quite old) version of
# rust shipped with nixpkgs.
# The overlay itself floats on pin bumps.
# Note that rustc is pinned by rust-lang/rust, so all that really changes with the pin bump is the mechanics of the
# overlay itself.
npins add github oxalica rust-overlay --branch master

# Tool which is very helpful in building rust artifacts from nix.  It is designed to cooperate with oxa's overlay.
# Will pick highest tag / release on pin bump.
npins add github ipetkov crane

# Our fork supports Clang LTO and fixes librspreload symbol versioning on musl.
# When upgrading, check the provider archive names in dpdk-sys/build.rs.
npins add github githedgehog rdma-core --branch fix-lto-66.0

# dpdk has a trivially side-stepped problem with cross compilation (it fails to identify the correct version of ar when
# cross compiling due to a bug in their meson.build).  I hope to submit the fix to DPDK soon, at which point we can
# pin to the official dpdk github instead of our fork / branch.
npins add github githedgehog dpdk --branch v26.07-hh

# Project does not cut releases or tags. Float with master on pin bump.
# Normally I would say that is not reasonable, but we only use this in testing and it is still technically pinned so
# :shrug:
npins add github linux-rdma perftest --branch master

# Kopium is needed for our build to generate rust data structures from CRDs.
# Will pick highest tag on pin bump.
npins add github kube-rs kopium

# The fabric is needed to define the CRD we use for code generation at build time.
# The fabric should be pinned to a specific and manually changed version, the best way to reach this goal is to pin the
# release and freeze it with npins. Then you can manually update with `npins update --frozen` instead of repeatedly
# editing the script or otherwise fighting the update process.
npins add github githedgehog fabric # Will pick highest tagged version on pin bump
npins freeze fabric

npins add github FRRouting frr --upper-bound 10.8 --release-prefix frr- # floats within 10.7.x on pin bump
npins add github --name frr-dp githedgehog frr --branch hh-master-10.7.1 # floats with branch on pin bump

# FRR 10.7 does not build against libyang >= 6 (which nixpkgs now ships), so keep libyang on 3.x.
# TODO: remove this pin (and the libyang src override in nix/overlays/frr.nix) once we move to an FRR release which
# supports libyang >= 6.
npins add github CESNET libyang --upper-bound 4 # floats within 3.x on pin bump

# QEMU before 11.2.0 can hang the receive queues of its emulated igb and e1000e, and nixpkgs is still on 11.1.
# The release tarball, not a git tag: it bundles the subprojects that the build needs.
# TODO: remove this pin (and the qemu_test override in nix/overlays/dataplane-dev.nix) once nixpkgs has 11.2.0.
npins add url --name qemu https://download.qemu.org/qemu-11.2.0.tar.xz --frozen

npins add github githedgehog frr-agent --branch master # floats with branch on pin bump
npins add github githedgehog dplane-rpc --branch hh-master-10.7 # floats with branch on pin bump
npins add github githedgehog dplane-plugin --branch pr/daniel-noland/addr-install-no-hold # floats with branch on pin bump

npins add github githedgehog duvet --branch v0.4.3-hh # floats with branch on pin bump

npins add github opengrep opengrep
npins add github mermaid-js mermaid --release-prefix "mermaid@"
npins add github KaTeX KaTeX

# Git dependencies of the cargo workspace.
# Cargo.lock records a checksum for registry packages but only a commit id for git sources, so default.nix takes the
# Nix hash of each git source from the npins pin of the same repository at the locked revision (see
# `cargoGitOutputHashes`).
# These pins must sit at exactly the revision Cargo.lock locks, so rather than floating they are generated from
# Cargo.lock and frozen. Cargo.toml names each direct git dependency by `rev`, so that `cargo update` cannot move the
# lock away from the pin; `[workspace.metadata.git-branches]` in Cargo.toml records the branch the pin follows, and
# its comment there says how to move one. Transitive git dependencies (named by branch in our forks' own manifests) still
# carry their branch in Cargo.lock.
git_branches="$(tomlq -c '.workspace.metadata."git-branches" // {}' Cargo.toml)"
# shellcheck disable=SC2016 # `$src` and `$branches` are jq variables; the program is single-quoted on purpose
tomlq -r --argjson branches "${git_branches}" '
  [.package[].source // empty | select(startswith("git+"))] | unique[]
  | . as $src
  | (capture("^git\\+https://github\\.com/(?<owner>[^/]+)/(?<repo>[^/?#]+?)(?:\\.git)?\\?(?<kind>branch|rev)=(?<ref>[^&#]+)#(?<rev>[0-9a-f]{40})$")
      // error("Cargo.lock git source \($src) is not a GitHub repository by branch or rev; pin it by hand"))
  | .branch = (
      if .kind == "branch" then .ref | gsub("%2[Ff]"; "/") # Cargo.lock percent-encodes it (e.g. `/` as `%2F`)
      else $branches[.repo] // error("Cargo.lock git source \($src) has no branch in [workspace.metadata.git-branches]")
      end)
  | [.owner, .repo, .branch, .rev]
  | @tsv
' Cargo.lock | while IFS=$'\t' read -r owner repo branch rev; do
  npins add github "${owner}" "${repo}" --branch "${branch}" --at "${rev}" --name "crate-${repo}" --frozen
done

# The guest kernels, which npins cannot discover releases of on its own: each script picks the version from an upstream
# index and checks what it pins against the digest upstream publishes.
# - linux-fancy, built from kernel.org source: the newest release of one longterm series.
./scripts/linux-pins.sh
# - The Flatcar kernel and PXE image the `flatcar` kernel profile boots: the newest stable release.
./scripts/flatcar-pins.sh
# - The Ubuntu kernel the `ubuntu` kernel profile boots: the newest generic kernel in one suite.
./scripts/ubuntu-kernel-pins.sh
