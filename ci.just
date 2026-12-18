# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

set unstable := true
set shell := ["/usr/bin/env", "bash", "-euo", "pipefail", "-c"]
set script-interpreter := ["/usr/bin/env", "bash", "-euo", "pipefail"]

# Reproducible entry points for `.github/workflows/dev.yml` jobs. Keep
# job-specific build settings here instead of duplicating workflow variables.

debug_justfile := env("CI_DEBUG_JUSTFILE", "false")

# The container cannot discover its ten-core cgroup limit. Keep `jobs * cores`
# within that budget and give single large derivations all of it.
jobs := "1"

cores := "10"

# Limit nextest to the cgroup's CPU budget; host core detection would oversubscribe it.
# Export this limit to nested `just` invocations.
export NEXTEST_TEST_THREADS := cores

# Without a link limit, each Cargo job can launch a memory-intensive
# ThinLTO link. Four jobs peaked at 14 GiB in local tests, below CI's 20 GiB limit.
# Release tests cap links separately (see release_test_cores).
# Changing --cores leaves the Nix derivation hash unchanged.
lto_cores := "4"

# Release test archives cap ThinLTO at two links with five threads each
# (default.nix). With 16 codegen units per crate, the archive build peaked
# at about 7 GiB, so this step can use all 10 CPUs within the 20 GiB limit.
release_test_cores := "10"

[private]
_lab-common := " docker_sock=/run/docker/docker.sock" + " oci_repo=ghcr.io" + " debug_justfile=" + debug_justfile

[private]
_lab := "jobs=" + jobs + " cores=" + cores + _lab-common

# For the profiles that link with ThinLTO. See `lto_cores`.
[private]
_lab-lto := "jobs=" + jobs + " cores=" + lto_cores + _lab-common

# See `release_test_cores`.
[private]
_lab-release-test := "jobs=" + jobs + " cores=" + release_test_cores + _lab-common

[default]
[private]
@default:
    just --list --justfile {{ justfile() }}

# Separate recipes keep failures visible as individual workflow steps.
# `cargo fmt` is profile-independent, so `check-fmt` accepts no profile.
check-fmt:
    just {{ _lab }} fmt --check

check-test profile:
    just {{ if profile == "debug" { _lab } else if profile == "release" { _lab-release-test } else { _lab-lto } }} profile={{ profile }} test

check-clippy profile:
    just {{ _lab }} profile={{ profile }} clippy

check-doctest profile:
    just {{ if profile == "debug" { _lab } else { _lab-lto } }} profile={{ profile }} doctest

check-docs profile:
    just {{ _lab }} profile={{ profile }} docs

sanitize san profile="checked":
    just {{ if profile == "debug" { _lab } else { _lab-lto } }} profile={{ profile }} sanitize={{ san }} test

# Each package checked on its own, all targets, in one derivation; see `check-each` in
# `default.nix`. It replaces building and running each package's tests separately, which
# recompiled the shared workspace crates once per package and never reused the results.
check-each profile="debug":
    just {{ _lab }} profile={{ profile }} check-each-target

# An instrumented link of the whole program is the heaviest the lab runs with or without LTO, so
# every profile gets the smaller link budget.
coverage profile="debug":
    just {{ _lab-lto }} profile={{ profile }} instrument=coverage coverage-archive

# Use a per-property budget. Labeled PRs can extend it using cached
# statistics. Scheduled runs give each property the same budget.
# The .started marker lets pruning and calibration reject stale output.
[doc("Run a libFuzzer campaign over every bolero property")]
fuzz time="20s" profile="checked":
    mkdir -p "{{ fuzz_campaign }}"
    touch "{{ fuzz_campaign }}/.started"
    just {{ _lab }} profile={{ profile }} fuzz-archive tests.all {{ time }}

# Cache only */*/corpus. Upload crash inputs from artifacts/ separately.
fuzz_campaign := env("FUZZ_CORPUS_ROOT", justfile_directory() / ".fuzz-corpus") / "tests.all"

# Cache calibration separately so corpus pruning cannot remove it.
fuzz_calibration_file := env("FUZZ_CORPUS_ROOT", justfile_directory() / ".fuzz-corpus") / "calibration" / "tests.all.jsonl"

# Use only statistics written during this campaign.
[doc("Keep this campaign's statistics as the next campaigns' calibration")]
[script]
fuzz-calibrate:
    declare -r stats="{{ fuzz_campaign }}/stats.jsonl"
    declare -r marker="{{ fuzz_campaign }}/.started"
    if [ ! -s "${stats}" ] || [ ! "${stats}" -nt "${marker}" ]; then
      >&2 echo "::error::no statistics from this campaign (${stats}); not calibrating"
      exit 1
    fi
    mkdir -p "$(dirname "{{ fuzz_calibration_file }}")"
    cp "${stats}" "{{ fuzz_calibration_file }}"
    echo "calibration: $(wc -l < "{{ fuzz_calibration_file }}") properties -> {{ fuzz_calibration_file }}"

# Prune against the archive's test list so interrupted campaigns keep
# inputs for tests they never reached. Require a fresh list and at least
# one new stderr.log before deleting anything.
[doc("Drop corpora of tests the archive no longer holds, before caching the rest")]
[script]
fuzz-prune:
    declare -r root="{{ fuzz_campaign }}"
    declare -r marker="${root}/.started"
    declare -r tests="${root}/.tests"
    if [ ! -e "${marker}" ]; then
      >&2 echo "::error::${marker} is missing; no campaign started here"
      exit 1
    fi
    if [ ! "${tests}" -nt "${marker}" ] || [ ! -s "${tests}" ]; then
      >&2 echo "::error::no test list from this campaign (${tests}); not caching its corpus"
      exit 1
    fi
    declare -A known=()
    while IFS= read -r rel; do
      known["${rel}"]=1
    done < "${tests}"
    declare -i ran=0
    declare -a gone=()
    for dir in "${root}"/*/*/; do
      dir="${dir%/}"
      [ -d "${dir}/corpus" ] || continue
      if [ "${dir}/stderr.log" -nt "${marker}" ]; then
        ran+=1
      fi
      if [ -z "${known["${dir#"${root}"/}"]:-}" ]; then
        gone+=("${dir}")
      fi
    done
    if [ "${ran}" -eq 0 ]; then
      >&2 echo "::error::no property ran this campaign; not caching its corpus"
      exit 1
    fi
    if [ "${#gone[@]}" -gt 0 ]; then
      rm -r -- "${gone[@]}"
    fi
    declare -r corpora="$(find "${root}" -mindepth 3 -maxdepth 3 -type d -name corpus ! -empty | wc -l)"
    declare -r inputs="$(find "${root}" -path '*/corpus/*' -type f | wc -l)"
    declare -r bytes="$(find "${root}" -path '*/corpus/*' -type f -printf '%s\n' | awk '{ s += $1 } END { print s + 0 }')"
    declare -r summary="fuzz corpus: ${corpora} corpora, ${inputs} inputs, $(( bytes / 1048576 )) MiB; ${ran} tests ran; dropped ${#gone[@]} the archive no longer holds"
    echo "${summary}"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      printf '%s\n' "${summary}" >> "${GITHUB_STEP_SUMMARY}"
    fi

# Optimized fuzz builds let schedule explorers cover more interleavings.
shuttle profile="checked":
    just {{ if profile == "debug" { _lab } else { _lab-lto } }} profile={{ profile }} features=shuttle test

loom profile="checked":
    just {{ if profile == "debug" { _lab } else { _lab-lto } }} profile={{ profile }} features=loom test

wasm:
    just {{ _lab }} platform=wasm32-wasip1 profile=release libc=none check

cross platform libc +args:
    just {{ _lab }} platform={{ platform }} libc={{ libc }} profile=debug {{ args }}

# Bound individual tests when running them under qemu-user.
cross-test platform libc:
    NEXTEST_PROFILE=cross-qemu just {{ _lab }} platform={{ platform }} libc={{ libc }} profile=debug test

# Publish both content-derived and discoverable per-commit tags.
[script]
push-container target profile version:
    declare platform="x86-64-v3"
    if [ "{{ target }}" = "validator" ]; then
      platform="wasm32-wasip1"
    fi
    declare -ra base=( {{ _lab }} profile="{{ profile }}" platform="${platform}" )
    just "${base[@]}" push-container "{{ target }}"
    just "${base[@]}" version="{{ version }}-{{ profile }}" push-container "{{ target }}"
