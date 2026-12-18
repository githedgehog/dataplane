#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

# Nextest runs this wrapper once per test. A shared corpus can make slow
# properties time out replaying other tests' inputs before fuzzing starts.
#
# Create a separate corpus for each test because libFuzzer needs the
# directory at startup. The recipe cleans up unused logs afterward.

set -euo pipefail

: "${FUZZ_CAMPAIGN_ROOT:?set by just fuzz-archive: where per-property directories go}"
: "${FUZZ_LIBFUZZER_FLAGS:?set by just fuzz-archive: libFuzzer flags shared by the run}"
: "${NEXTEST_BINARY_ID:?set by nextest for each test}"
: "${NEXTEST_TEST_NAME:?set by nextest for each test}"

# Map binary IDs and test names to directory names.
slug() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9_.-' '_'
}

declare -r dir="${FUZZ_CAMPAIGN_ROOT}/$(slug "${NEXTEST_BINARY_ID}")/$(slug "${NEXTEST_TEST_NAME}")"
mkdir -p "${dir}/corpus" "${dir}/artifacts"
# Keep the original names for the report.
printf '%s\t%s\n' "${NEXTEST_BINARY_ID}" "${NEXTEST_TEST_NAME}" > "${dir}/id"

# Bolero splits on spaces. The recipe checks the root and slug handles the rest.
export BOLERO_LIBFUZZER_ARGS="${FUZZ_LIBFUZZER_FLAGS} -artifact_prefix=${dir}/artifacts/ ${dir}/corpus"

# Libtest's 60-second warning can inflate process-wide coverage.
# Use one test thread on the host and in guests to suppress it.
# Nextest still runs separate processes in parallel.
export RUST_TEST_THREADS=1
export N_VM_FORWARD_ENV="${N_VM_FORWARD_ENV:+${N_VM_FORWARD_ENV},}RUST_TEST_THREADS"

# Save libFuzzer's stderr and Bolero's stdout for fuzz-stats.
# Redirect stderr first so its tee still writes to nextest's stderr.
exec 2> >(tee "${dir}/stderr.log" >&2)
exec > >(tee "${dir}/stdout.log")

exec "$@"
