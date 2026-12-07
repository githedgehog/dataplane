#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors
#
# Refresh the hashes in nix/pkgs/gungraun-runner/default.nix after the gungraun
# version changes in Cargo.toml. We cannot compute them without fetching, so we
# let Nix do it: set a placeholder hash, build, and take the hash Nix reports.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

declare -r nix_file="nix/pkgs/gungraun-runner/default.nix"
declare -r fake="sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

# src first, cargoDeps depends on it
for pair in hash:src cargoHash:cargoDeps; do
    key="${pair%%:*}"
    attr="${pair#*:}"
    sed -i "s|${key} = \"sha256-[^\"]*\"|${key} = \"${fake}\"|" "${nix_file}"
    got="$(nix-build --no-out-link -A "pkgs.pkgsBuildBuild.gungraun-runner.${attr}" 2>&1 \
        | sed -n 's/^[[:space:]]*got:[[:space:]]*//p')" || true
    if [[ -z "${got}" ]]; then
        echo "gungraun-runner: failed to get the hash for ${attr}" >&2
        exit 1
    fi
    sed -i "s|${fake}|${got}|" "${nix_file}"
done
