#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

# Nextest runs this wrapper once per test. A shared corpus can make slow
# properties time out replaying other tests' inputs before fuzzing starts.
#
# Create a separate corpus for each test because libFuzzer needs the
# directory at startup. `just fuzz-archive` cleans up unused logs afterward.

set -euo pipefail

: "${FUZZ_CAMPAIGN_ROOT:?set by just fuzz-archive: where per-property directories go}"
: "${FUZZ_LIBFUZZER_FLAGS:?set by just fuzz-archive: libFuzzer flags shared by the run}"
: "${FUZZ_SECONDS:?set by just fuzz-archive: the time budget for each property}"
: "${NEXTEST_BINARY_ID:?set by nextest for each test}"
: "${NEXTEST_TEST_NAME:?set by nextest for each test}"

# Match the directory names in scripts/ts/lib/fuzz.ts (`slug`), which
# calibration and pruning use.
slug() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9_.-' '_'
}

declare -r dir="${FUZZ_CAMPAIGN_ROOT}/$(slug "${NEXTEST_BINARY_ID}")/$(slug "${NEXTEST_TEST_NAME}")"
mkdir -p "${dir}/corpus" "${dir}/artifacts"
# A local campaign root outlives its runs; drop the last run's records.
rm -f "${dir}/report.json" "${dir}/minimized" "${dir}/merge.log"
# Keep the original names for the report.
printf '%s\t%s\n' "${NEXTEST_BINARY_ID}" "${NEXTEST_TEST_NAME}" > "${dir}/id"

# Without calibration all properties get the base budget. With it,
# extend the budget for missing keys and entries marked `finding`.
declare budget="${FUZZ_SECONDS}" reason="uniform" key
if [ -n "${FUZZ_CALIBRATED:-}" ]; then
    key="$(slug "${NEXTEST_BINARY_ID}")/$(slug "${NEXTEST_TEST_NAME}")"
    reason="$(awk -F '\t' -v key="${key}" '$1 == key { print $2; exit }' "${FUZZ_CALIBRATED}")"
    case "${reason}" in
        known) ;;
        finding) budget=$(( FUZZ_SECONDS * ${FUZZ_NEW_FACTOR:?} )) ;;
        *)
            reason="new"
            budget=$(( FUZZ_SECONDS * ${FUZZ_NEW_FACTOR:?} ))
            ;;
    esac
fi
printf '%s\t%s\n' "${budget}" "${reason}" > "${dir}/budget"

# Bolero splits on spaces. `just fuzz-archive` checks the root and slug
# handles the rest.
export BOLERO_LIBFUZZER_ARGS="${FUZZ_LIBFUZZER_FLAGS} -max_total_time=${budget} -artifact_prefix=${dir}/artifacts/ ${dir}/corpus"

# Libtest's 60-second warning can inflate process-wide coverage.
# Use one test thread on the host and in guests to suppress it.
# Nextest still runs separate processes in parallel.
export RUST_TEST_THREADS=1
export N_VM_FORWARD_ENV="${N_VM_FORWARD_ENV:+${N_VM_FORWARD_ENV},}RUST_TEST_THREADS"

# Save libFuzzer's stderr and Bolero's stdout for fuzz-stats.
# Redirect stderr first so its tee still writes to nextest's stderr.
exec 2> >(tee "${dir}/stderr.log" >&2)
exec > >(tee "${dir}/stdout.log")

# Bolero writes its report when libFuzzer's loop ends normally; fuzz-stats
# reads the log only for runs without one. Set it for this run alone, so the
# merge below cannot replace it.
declare -i status=0
BOLERO_REPORT="${dir}/report.json" "$@" || status="$?"

# libFuzzer keeps every input that ever added a feature, so a corpus carried
# over between campaigns only grows, and every replay pays for all of it.
# Merge it into the smallest set with the same features. A merge relaunches
# the test binary, and Bolero's patched libFuzzer passes the test name to the
# relaunch only when these two variables are set. Keep the old corpus unless
# libFuzzer reports success: a merge that ran the wrong test, or could not
# relaunch at all (in a VM guest, say), must not empty it.
minimize() {
    local -r merged="${dir}/corpus.merged" scratch="$(mktemp -d)"
    local -i before after started="${SECONDS}"
    rm -rf "${merged}"
    mkdir "${merged}"
    before="$(find "${dir}/corpus" -type f | wc -l)"
    if BOLERO_LIBTEST_HARNESS=1 BOLERO_TEST_NAME="${NEXTEST_TEST_NAME}" \
        BOLERO_LIBFUZZER_ARGS="${FUZZ_LIBFUZZER_FLAGS} -merge=1 -artifact_prefix=${scratch}/ ${merged} ${dir}/corpus" \
        timeout --kill-after=30 "${FUZZ_MERGE_SECONDS:-600}" "$@" > "${dir}/merge.log" 2>&1 \
        && grep -q '^MERGE-OUTER: successful' "${dir}/merge.log"; then
        after="$(find "${merged}" -type f | wc -l)"
        if (( after > 0 )); then
            rm -rf "${dir}/corpus"
            mv "${merged}" "${dir}/corpus"
            printf '%d\t%d\t%d\n' "${before}" "${after}" "$(( SECONDS - started ))" > "${dir}/minimized"
        fi
    else
        >&2 echo "::warning::could not minimize the corpus of ${NEXTEST_TEST_NAME}; keeping it (see ${dir}/merge.log)"
    fi
    rm -rf "${merged}" "${scratch}"
}

# Only a passing property that fuzzed has a corpus worth merging.
if (( status == 0 )) && (( ${FUZZ_MERGE_SECONDS:-600} > 0 )) \
    && [ -n "$(find "${dir}/corpus" -type f -print -quit)" ]; then
    minimize "$@"
fi
exit "${status}"
