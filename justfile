# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

set unstable := true
set shell := ["/usr/bin/env", "bash", "-euo", "pipefail", "-c"]
set script-interpreter := ["/usr/bin/env", "bash", "-euo", "pipefail"]

mod ci
mod miri

# enable to debug just recipes
debug_justfile := "false"

[private]
_just_debuggable_ := if debug_justfile == "true" { "set -x" } else { "" }

# number of nix derivations to build concurrently
jobs := "8"

# threads each nix derivation may use ("0" means every core on the machine).
#
# nix hands this to the builder as NIX_BUILD_CORES, which crane turns into
# CARGO_BUILD_JOBS and nixpkgs' enableParallelBuilding turns into make -j, so
# it is the cap on concurrent compile/link jobs *within* one derivation. The
# cap on the whole build is therefore `jobs` x `cores`; a runner with fewer
# cores than that will oversubscribe itself.
cores := "0"

# libc
libc := if platform == "wasm32-wasip1" { "none" } else { "gnu" }

# kernel (linux or wasip1)
kernel := if platform == "wasm32-wasip1" { "wasip1" } else { "linux" }

# List out the available commands
[private]
[default]
@default:
    just --list --justfile {{ justfile() }}

# cargo build profile (debug/release/checked)
profile := "debug"

export callgrind_package := "dataplane-routing"
export callgrind_bench := "fib_lookup_callgrind"

# sanitizers to use, comma-separated (address/cfi/leak/safe-stack/shadow-stack/thread/"")
sanitize := ""

# Native runs use each property's duration or iteration count.
# A time cap overrides `.with_test_time` and can truncate `.with_iterations`.
# Sanitized, emulated and feature-gated runs default to four seconds to bound runtime.
# Explicit numeric values take precedence.
# Empty or nonnumeric values select the defaults below.
_bolero_test_time_ms := env("BOLERO_RANDOM_TEST_TIME_MS", "")
export BOLERO_RANDOM_TEST_TIME_MS := if _bolero_test_time_ms =~ "^[0-9]+$" { _bolero_test_time_ms } else if sanitize != "" { "4000" } else if features != "" { "4000" } else if platform !~ "^x86-64" { "4000" } else { "" }

bolero_coverage_test_time_ms := env("BOLERO_COVERAGE_TEST_TIME_MS", "15000")

# comma-separated list of cargo features to enable (e.g. "shuttle")
features := ""

fuzz_max_input_length := env("FUZZ_MAX_INPUT_LENGTH", "65536")

fuzz_corpus_root := env("FUZZ_CORPUS_ROOT", justfile_directory() / ".fuzz-corpus")
# The campaign whose corpora `test` and `coverage-archive` replay through
# scripts/corpus-replay-wrapper.sh. Set it empty to replay none.
fuzz_replay_root := env("FUZZ_REPLAY_ROOT", fuzz_corpus_root / "tests.all")

fuzz_jobs := env("FUZZ_JOBS", `echo $(( ($(nproc) + 1) / 2 ))`)

fuzz_len_control := env("FUZZ_LEN_CONTROL", "0")

# After the minimum run count, stop when executions have doubled this many
# times without a new edge. Set fuzz_plateau_doublings to 0 to disable early stopping.
fuzz_plateau_doublings := env("FUZZ_PLATEAU_DOUBLINGS", "2")
fuzz_plateau_min_runs := env("FUZZ_PLATEAU_MIN_RUNS", "16384")

# Use a previous stats.jsonl to extend the budget for new properties
# and those with prior findings.
fuzz_calibration := env("FUZZ_CALIBRATION", "")
fuzz_new_factor := env("FUZZ_NEW_FACTOR", "4")

# After a campaign, each property's corpus is merged down to the inputs that
# cover its features (scripts/fuzz-wrapper.sh). This bounds each merge; one
# that runs out keeps the corpus as it was. 0 disables the merge.
fuzz_merge_seconds := env("FUZZ_MERGE_SECONDS", "600")

# whether to include default cargo features for this workspace (set to "false" to disable)
default_features := "true"

# Private computed cargo flag groups for consistent invocations.
# Recipes should compose these as needed (not all cargo subcommands accept all flags).
[private]
_cargo_feature_flags := \
    (if default_features == "false" { "--no-default-features " } else { "" }) \
    + (if features != "" { "--features " + features } else { "" })

[private]
_cargo_profile_flag := if profile == "debug" { "" } else { "--profile " + profile }

# filters for nextest
#
# Under `shuttle`, the legacy `dataplane-quiescent` test layout had a
# `shuttle` binary that hosted the bolero x shuttle suite, and we used
# `--package=shuttle` (now an `-E 'package(shuttle)'`-style filter
# embedded in nextest's argv) to isolate it.  Today that suite is the
# `quiescent_shuttle` module of `concurrency/tests/integration/`, so its
# test names carry that prefix; matching the substring `shuttle` is good
# enough.
#
# Under `loom`, the legacy filter `-E 'binary(loom)'` matched
# `quiescent_loom`, the single integration-test binary that opted into
# `loom::model`.  After the concurrency rework, loom-compatible tests
# are spread across several modules (`quiescent_model`, `thread_scope`,
# `arc_weak`, `stress_dispatch`); the rest are gated with
# `#![cfg(not(any(feature = "loom", ...)))]` and compile down to zero
# tests under the loom feature.  The `#[concurrency::test]`-routed tests
# run under a `loom::model` body and are named for it, which is what the
# filter matches.
# Match all shuttle variants (`shuttle`, plus the additive
# `shuttle_dfs` opt-in).
# Under any shuttle backend, `concurrency::sync` types ARE shuttle
# primitives, and touching them outside a `shuttle::check_*`-wrapped
# body panics with `ExecutionState NotSet`. Tests that are designed
# to run under shuttle either go through `#[concurrency::test]` (which
# emits a `concurrency_model::<backend>` leaf -- the substring matches)
# or live in a `*_shuttle` module / `*shuttle*` binary by convention.
# Other workspace tests would fail spuriously without this filter.
filter := if features =~ "^shuttle" { "shuttle" } else if features =~ "^loom" { "::concurrency_model::loom" } else { "" }

# instrumentation to add, comma-separated (none/coverage/fuzz)
instrument := "none"


# target platform (x86-64-v3/bluefield2)
platform := "x86-64-v3"

version_extra := ""
version_platform := if platform == "x86-64-v3" { "" } else { "-" + platform }
version_profile := if profile == "release" { "" } else { "-" + profile }
version_san := if sanitize == "" { "" } else { "-san." + replace(sanitize, ",", ".") }
version_feat := if features == "" { "" } else { "-feat." + replace(features, ",", ".") }
version := env("VERSION", `git describe --tags --dirty --always` + version_platform + version_profile + version_san + version_feat + version_extra)

# Print version that will be used in the build
version:
  @echo "Using version: {{version}}"

# OCI repo to push images to

oci_repo := "127.0.0.1:30000"
# Set to "true" to push without verifying the registry's TLS certificate
oci_insecure := ""
# Set to "http" to push to an OCI registry over plain HTTP (no TLS)
oci := ""
[private]
nightly := "false"

[private]
docker_sock := "/var/run/docker.sock"

# Directory the Docker daemon can see, when it cannot see this checkout's
# /nix/store. Empty -- the ordinary case -- means the daemon runs on this host
# and resolves store paths itself.
#
# n-vm's container tier hands the daemon bind-mount *sources*, and the daemon
# resolves them in its own mount namespace. On a CI runner that is itself a
# container talking to the host's daemon, /nix belongs to the runner image and
# the bare metal has nothing at those paths. Because every mount asks Docker to
# create a missing mount point, the daemon answers by creating an *empty*
# directory rather than failing, so the guest root comes up empty and the first
# mount beneath it dies on a read-only filesystem.
#
# Set this to a directory on a filesystem both sides share -- under this
# workspace, which is the one path a containerised runner and its host agree on
# -- and `setup-roots` will export the roots' closure into it. `n-vm` reads the
# same variable and rewrites the mount sources; the targets stay `/nix/store`,
# so rpaths in the guest are unaffected.
n_vm_host_share := env("N_VM_HOST_SHARE_DIR", "")

# Shared default.nix arguments for build, setup-roots and shell.
# quote() escapes each value, so interpolate these variables unquoted.
#
# Keep features and tag separate because setup-roots omits both feature
# arguments and pins the tag to "guest" for testroot and vmroot.
[private]
_nix_args := \
    "--argstr instrumentation " + quote(instrument) \
    + " --argstr kernel " + quote(kernel) \
    + " --argstr libc " + quote(libc) \
    + " --argstr nightly " + quote(nightly) \
    + " --argstr platform " + quote(platform) \
    + " --argstr profile " + quote(profile) \
    + " --argstr sanitize " + quote(sanitize)
[private]
_nix_feature_args := \
    "--argstr default-features " + quote(default_features) \
    + " --argstr features " + quote(features)
[private]
_nix_tag_args := "--argstr tag " + quote(version)

# Pass the justfile's derived settings to TypeScript.
[private]
_ts_settings := \
    "--profile=" + quote(profile) \
    + " --sanitize=" + quote(sanitize) \
    + " --instrument=" + quote(instrument) \
    + " --libc=" + quote(libc) \
    + " --kernel=" + quote(kernel) \
    + " --platform=" + quote(platform) \
    + " --features=" + quote(features) \
    + " --default-features=" + quote(default_features) \
    + " --nightly=" + quote(nightly) \
    + " --tag=" + quote(version) \
    + " --jobs=" + quote(jobs) \
    + " --cores=" + quote(cores) \
    + " --filter=" + quote(filter) \
    + " --n-vm-host-share=" + quote(n_vm_host_share) \
    + " --docker-sock=" + quote(docker_sock) \
    + " --oci-repo=" + quote(oci_repo) \
    + " --oci=" + quote(oci) \
    + " --oci-insecure=" + quote(oci_insecure)

# Build a nix derivation with standard build arguments
build target="containers.dataplane" *args: _ts
    @{{ _node }} scripts/ts/bin/build.ts {{ _ts_settings }} -- {{ quote(target) }} {{ args }}

# run formatters for the code used in this project
[script]
fmt *args:
    {{ _just_debuggable_ }}
    cargo fmt {{args}}

# run a series of pre-flight checks to catch most problems you might find in CI early
[script]
pre-flight: (fmt "--check") (test) (lint) (doctest)
    {{ _just_debuggable_ }}
    echo "pre flight checks pass"

# Run nextest on a package or the full suite. Extra arguments go to Nix.
test package="tests.all" *args: _ts (setup-roots)
    @FUZZ_REPLAY_ROOT={{ quote(fuzz_replay_root) }} {{ _node }} scripts/ts/bin/test.ts {{ _ts_settings }} -- {{ quote(package) }} {{ args }}

# List the bolero targets `just fuzz` can run. Args go to `cargo bolero list`
[script]
fuzz-list *args="":
    {{ _just_debuggable_ }}
    cargo bolero list --profile checked {{ _cargo_feature_flags }} {{ args }}

# Fuzz one bolero target under libfuzzer. See development/code/running-tests.md
[script]
fuzz target time="60s" *args="":
    {{ _just_debuggable_ }}
    # libfuzzer wants a nightly compiler for its sanitizer coverage flags, while the
    # pinned toolchain is stable; --rustc-bootstrap bridges that. cargo-bolero already
    # builds with the fuzz profile and links AddressSanitizer unless told otherwise, so
    # a plain `just fuzz` is already an asan run. Findings land under
    # `{{ fuzz_corpus_root }}` (`.fuzz-corpus` unless `FUZZ_CORPUS_ROOT` says otherwise),
    # not in a `__fuzz__` directory beside the test -- that moved when the coverage corpora
    # were isolated from the unit tests.
    #
    # `sanitize=thread` additionally rebuilds std: thread instrumentation changes the
    # ABI, so a std left uninstrumented fails the build on a mismatch against `core`.
    # asan does not need that, and skipping the std rebuild keeps it far quicker.
    # `sanitize=NONE` drops instrumentation altogether, which buys roughly four times
    # the executions per second in exchange for only catching what the test asserts.
    case "{{ sanitize }}" in
      "") want=address ;;
      NONE) want=none ;;
      *) want="{{ sanitize }}" ;;
    esac
    sysroot="${DATAPLANE_SYSROOT:-}"
    if [ -n "${sysroot}" ] && [ -r "${sysroot}/.sanitize" ]; then
      built_with="$(cat "${sysroot}/.sanitize")"
      built_with="${built_with:-none}"
      if [ "${want}" != "${built_with}" ] && [ -z "{{ sanitize }}" ]; then
        printf 'warning: rust is built with %s and this sysroot with %s, so the C dependencies -- dpdk above all -- are not instrumented.\n' \
          "${want}" "${built_with}" >&2
        printf '         `just sanitize=NONE fuzz ...` instruments neither and runs about four times quicker.\n' >&2
      elif [ "${want}" != "${built_with}" ]; then
        printf 'refusing to fuzz: sanitize=%s was asked for, but this sysroot was built with sanitize=%s.\n' \
          "{{ sanitize }}" "${built_with:-<none>}" >&2
        printf 'rebuild the C dependencies and re-enter the shell with:\n' >&2
        printf '  just sanitize=%s setup-roots && nix-shell --argstr sanitize %s\n' \
          "{{ sanitize }}" "{{ sanitize }}" >&2
        exit 1
      fi
    elif [ -n "{{ sanitize }}" ] && [ "{{ sanitize }}" != "NONE" ]; then
      # A sanitizer run requires a readable stamp to verify the sysroot's instrumentation.
      printf 'refusing to fuzz: cannot verify sanitize=%s without a readable\n' \
        "{{ sanitize }}" >&2
      printf '.sanitize stamp (DATAPLANE_SYSROOT=%s).\n' \
        "${sysroot:-<unset>}" >&2
      printf 'rebuild the sysroot and re-enter the shell with:\n' >&2
      printf '  just sanitize=%s setup-roots && nix-shell --argstr sanitize %s\n' \
        "{{ sanitize }}" "{{ sanitize }}" >&2
      exit 1
    fi
    inherited="$(cargo config get -Zunstable-options --format json-value build.rustflags 2>/dev/null | jq -r 'join(" ")')"
    export RUSTFLAGS="${inherited} ${RUSTFLAGS:-}"

    sancov_rt="$(clang -print-file-name=libclang_rt.fuzzer_no_main-$(uname -m).a 2>/dev/null || true)"
    if [ -f "${sancov_rt}" ]; then
      export RUSTFLAGS="${RUSTFLAGS} -Clink-arg=${sancov_rt} -Clink-arg=-lstdc++"
    else
      printf 'warning: no libFuzzer runtime beside clang; packages with a non-bolero test binary will not link.\n' >&2
    fi

    corpus_dir="{{ fuzz_corpus_root }}/$(printf '%s' '{{ target }}' | tr -c 'A-Za-z0-9_.-' '_')"
    mkdir -p "${corpus_dir}"
    cargo bolero test '{{ target }}' --rustc-bootstrap -T '{{ time }}' \
        --profile checked \
        --corpus-dir "${corpus_dir}" \
        -l '{{ fuzz_max_input_length }}' \
        -E='-len_control={{ fuzz_len_control }}' \
        -j '{{ fuzz_jobs }}' \
        {{ if sanitize != "" { "--sanitizer " + sanitize } else { "" } }} \
        {{ if sanitize == "thread" { "--build-std" } else { "" } }} \
        {{ _cargo_feature_flags }} {{ args }}

[private]
[script]
_bench-release-only:
    {{ _just_debuggable_ }}
    if [ '{{ profile }}' != "release" ]; then
      echo "error: benchmarks want profile=release, not '{{ profile }}'" >&2
      echo "       run: just profile=release bench" >&2
      exit 1
    fi

[doc("Wall-clock time, via criterion")]
[script]
bench *args: _bench-release-only (build "benches")
    {{ _just_debuggable_ }}
    shopt -s nullglob
    for bench in ./results/benches/bin/*; do
      case "${bench}" in
        *_callgrind) continue ;;
      esac
      "${bench}" --bench {{ args }}
    done
    if [ -f target/criterion/report/index.html ]; then
      echo
      echo "html report: target/criterion/report/index.html"
    fi

[doc("Instructions and cache traffic, via callgrind")]
[script]
bench-callgrind *args:
    {{ _just_debuggable_ }}
    cargo bench -p "${callgrind_package}" --bench "${callgrind_bench}" {{ args }}

[doc("Compare against a baseline and print a markdown report")]
[script]
bench-compare baseline="base" *args: _ts
    {{ _just_debuggable_ }}
    mkdir -p results/bench
    # Scope baseline detection to this suite, allowing an optional target triple.
    # Keep benchmark failures out of the save-baseline path.
    scope="*/${callgrind_package}/${callgrind_bench}/*"
    if find target/gungraun -type f -path "${scope}" -name '*base@{{ baseline }}*' -print -quit 2>/dev/null | grep -q .; then
      cargo bench -p "${callgrind_package}" --bench "${callgrind_bench}" -- \
        --baseline='{{ baseline }}' --output-format=json > results/bench/run.jsonl
    else
      echo "no baseline '{{ baseline }}' for ${callgrind_package}/${callgrind_bench}; recording one" >&2
      cargo bench -p "${callgrind_package}" --bench "${callgrind_bench}" -- \
        --save-baseline='{{ baseline }}' --output-format=json > results/bench/run.jsonl
    fi
    {{ _node }} scripts/ts/bench-report.ts results/bench/run.jsonl {{ args }}

[doc("Record a baseline for `bench-compare`, without reporting")]
[script]
bench-baseline name="base":
    {{ _just_debuggable_ }}
    cargo bench -p "${callgrind_package}" --bench "${callgrind_bench}" -- \
      --save-baseline='{{ name }}' > /dev/null
    echo "recorded baseline '{{ name }}'"

[doc("Serve the criterion html report over http")]
[script]
bench-serve port="8080":
    {{ _just_debuggable_ }}
    just serve ./target/criterion '{{ port }}' report/index.html

[script]
build-each *args: (build "workspace" args)
    {{ _just_debuggable_ }}

[script]
check package="" *args: (build (if package == "" { "check" } else { "check." + package }) args)
    {{ _just_debuggable_ }}

[script]
check-each *args: (build "check" args)
    {{ _just_debuggable_ }}

# Check every package on its own, all targets, without building or running anything; see
# `check-each` in `default.nix`.
[script]
check-each-target *args: (build "check-each" args)
    {{ _just_debuggable_ }}

# Run each package's test archive with nextest. Pass extra arguments to Nix.
test-each *args: _ts (setup-roots)
    @FUZZ_REPLAY_ROOT={{ quote(fuzz_replay_root) }} {{ _node }} scripts/ts/bin/test-each.ts {{ _ts_settings }} -- {{ args }}

[script]
docs package="" *args: (build (if package == "" { "docs.all" } else { "docs.pkg." + package }) args)
    {{ _just_debuggable_ }}

# Build the rustdoc HTML (all crates, or one by directory name) and open it in a browser
[script]
docs-open package="" *args: (docs package args)
    {{ _just_debuggable_ }}
    index="results/{{ if package == "" { "docs.all" } else { "docs.pkg." + package } }}/index.html"
    echo "docs: file://$(realpath "${index}")"
    xdg-open "${index}"

# Like docs-open, but runs cargo doc in the dev shell rather than nix, so edits rebuild incrementally.
# Args go to cargo doc (e.g. --document-private-items)
[script]
docs-quick package="" *args:
    {{ _just_debuggable_ }}
    # Appended rather than set: the dev shell's RUSTDOCFLAGS already carries the KaTeX/Mermaid header.
    export RUSTDOCFLAGS="${RUSTDOCFLAGS:-} -Zunstable-options --enable-index-page"
    export RUSTC_BOOTSTRAP=1
    cargo doc --no-deps {{ _cargo_profile_flag }} {{ _cargo_feature_flags }} \
        {{ if package == "" { "--workspace" } else { "--manifest-path " + package / "Cargo.toml" } }} {{ args }}
    index="target/${CARGO_BUILD_TARGET:+${CARGO_BUILD_TARGET}/}doc/index.html"
    echo "docs: file://$(realpath "${index}")"
    xdg-open "${index}"

# Remove test containers n-vm left behind. Args go to n-vm-reap (--force, --list, --all)
[script]
reap *args:
    {{ _just_debuggable_ }}
    # The host tier cleans up after itself on every route it can reach,
    # including SIGTERM and SIGINT, so this is only needed after a SIGKILL, an
    # OOM kill, or a reboot -- none of which give a process the chance to tidy
    # up. Containers whose creating process is still alive are left alone
    # unless `--all` is passed, so this is safe to run while other tests are
    # going. Without a tty it refuses to remove anything; CI should pass
    # `--force`.
    cargo run --quiet -p dataplane-n-vm --features reap --bin n-vm-reap -- {{ args }}

[doc("Link development tools, test environments and npm dependencies")]
setup-roots *args: _ts
    @{{ _node }} scripts/ts/bin/roots.ts {{ _ts_settings }} -- setup {{ args }}

# Copy the scratch roots' nix closure somewhere the Docker daemon can read it.
# See `n_vm_host_share`; a no-op unless that is set.
export-scratch-roots *extra: _ts
    @{{ _node }} scripts/ts/bin/roots.ts {{ _ts_settings }} -- export {{ extra }}

# Load a container image into Docker or build the WASM validator.
build-container target="dataplane" *args: _ts
    @{{ _node }} scripts/ts/bin/container.ts {{ _ts_settings }} -- build {{ quote(target) }} {{ args }}

# WARNING: The resulting image must NEVER be pushed to a shared registry.
# NOTE: this recipe intentionally does not depend on build-container "debug-tools" to make the call fast.
# Quick (non-sterile) container build using local cargo artifacts
[script]
build-container-quick:
    {{ _just_debuggable_ }}
    docker build \
        --file ./Dockerfile \
        --build-arg PROFILE="{{profile}}" \
        --label sterile="false" \
        --annotation sterile="false" \
        --tag "dataplane:dev" \
        .
    echo "imported dataplane:dev"

# Build and publish a container image or the WASM validator.
push-container target="dataplane" *args: _ts
    @{{ _node }} scripts/ts/bin/container.ts {{ _ts_settings }} -- push {{ quote(target) }} {{ args }}

# Publish release builds of dataplane and the WASM validator.
push: _ts
    {{ _node }} scripts/ts/bin/container.ts {{ _ts_settings }} -- release

# Print the tagged dataplane image reference.
print-container-tags: _ts
    @{{ _node }} scripts/ts/bin/container.ts {{ _ts_settings }} -- tags

# Check dependency licenses, bans, sources and security advisories
[arg("advisories", long="no-advisories", value="false")]
[script]
check-dependencies advisories="true":
    {{ _just_debuggable_ }}
    # cargo-deny has no option to skip a check, list the others instead.
    cargo deny {{ _cargo_feature_flags }} check {{ if advisories == "false" { "licenses bans sources" } else { "" } }}

# Check security advisories, failing only on those not already reported for "base".
#
# Unlike the other cargo-deny checks, advisories change over time: a new RUSTSEC entry for a
# crate already used on main would otherwise fail every PR and merge queue run. Advisories
# already present on the base are reported as warnings, and passed as output "result" in GitHub
# Actions. With "--all", fail on all advisories instead, without comparing with the base.
[arg("all", long="all", value="true")]
check-advisories base="origin/main" all="false": _ts
    {{ _node }} scripts/ts/bin/check.ts {{ _ts_settings }} -- advisories {{ quote(base) }} {{ quote(all) }}

# Ensure the shared dependency derivations stay reusable across revisions.
#
# Two things break that, and they are different kinds of thing, so they take
# different questions.
#
# The workspace source is a store path, so "the dependency build must not
# depend on it" is a statement about the derivation graph and nix can answer it
# outright: instantiate once and read the inputs. That is exact, it names the
# offending path, and it needs no edit to the working tree.
#
# The git version is a string. It reaches a derivation as an environment
# variable and never as an input path, so no graph walk can see it; the only
# way to ask is to instantiate under two tags and compare.
#
# Both have regressed before, and both surface as a slow cache miss rather than
# a failure, which is why they are checked at all.
check-deps-reuse: _ts
    {{ _node }} scripts/ts/bin/check.ts {{ _ts_settings }} -- deps-reuse

[script]
opengrep:
    {{ _just_debuggable_ }}
    opengrep scan --experimental --verbose --error --config .semgrep/rules

[script]
pinact *args="--check --verify":
    {{ _just_debuggable_ }}
    pinact run {{ args }}

[script]
zizmor *args="":
    {{ _just_debuggable_ }}
    zizmor --persona=pedantic {{args}} .

# Run the CI-equivalent cached lint; direct Cargo remains the fast inner loop.
clippy package="" *args: (build (if package == "" { "clippy.all" } else { "clippy.pkg." + package }) args)
    {{ _just_debuggable_ }}

[script]
actionlint:
    {{ _just_debuggable_ }}
    actionlint

# Keep default.nix formatted without adopting legacy files under nix/.
[script]
nixfmt *args="--check":
    {{ _just_debuggable_ }}
    nixfmt {{ args }} default.nix

# Use the dev shell's Node even outside the shell.
_node := "results/node/bin/node"

[doc("Link Nix-built Node and npm dependencies into the repository")]
node-modules: (_ts "always")

# Link Node and npm packages before running TypeScript. Reuse the links
# while the input stamp matches unless `just node-modules` forces a refresh.
[private]
[script]
_ts when="if-stale":
    {{ _just_debuggable_ }}
    declare -r stamp_file="results/.ts-stamp"
    declare stamp
    stamp="$(cat scripts/ts/package.json scripts/ts/package-lock.json scripts/ts/.npmrc npins/sources.json default.nix | sha256sum)"
    if [[ "{{ when }}" != "always" && -x {{ _node }} && -d scripts/ts/node_modules ]] \
        && [[ "$(cat "${stamp_file}" 2>/dev/null)" == "${stamp}" ]]; then
      exit 0
    fi
    # Invalidate the stamp so an interrupted refresh gets retried.
    mkdir -p results
    rm -f "${stamp_file}"
    nix build -f default.nix scripts-node-modules --out-link scripts/ts/node_modules
    nix build -f default.nix pkgs.pkgsBuildBuild.nodejs-slim --out-link results/node
    printf '%s\n' "${stamp}" > "${stamp_file}"

[doc("Refresh the npm lockfile and link the updated dependencies")]
[positional-arguments]
[script]
npm-lock *args:
    {{ _just_debuggable_ }}
    # Even with --package-lock-only, npm tries to write to the read-only
    # node_modules directory. Work on copies so a failure leaves the link intact.
    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp}"' EXIT
    cp scripts/ts/package.json "${tmp}/"
    if [[ -f scripts/ts/package-lock.json ]]; then
      cp scripts/ts/package-lock.json "${tmp}/"
    fi
    # .npmrc maps the @jsr scope to JSR's npm registry.
    cp scripts/ts/.npmrc "${tmp}/"
    (cd "${tmp}" && npm install --package-lock-only --ignore-scripts --no-audit --no-fund "$@")
    cp "${tmp}"/package{,-lock}.json scripts/ts/
    just node-modules

[doc("Type-check, test and check formatting of TypeScript scripts")]
[script]
lint-ts: _ts
    {{ _just_debuggable_ }}
    tsc -p scripts/ts
    {{ _node }} --test 'scripts/ts/**/*.test.ts'
    prettier --check scripts/ts

# Cargo skips unit tests in targets with `test = false`. Scan their source
# directories for common test attributes and Bolero checks.
check-test-targets: _ts
    {{ _node }} scripts/ts/bin/check.ts {{ _ts_settings }} -- test-targets

# Check the CI workflow for missing lint recipes and unused lint outcomes.
check-lint-wiring: _ts
    {{ _node }} scripts/ts/bin/check.ts {{ _ts_settings }} -- lint-wiring

# Images are per-revision, so verify that each realized image and its
# dockerTools assembly paths are rejected by the actual Cachix push filter.
check-push-filter: _ts
    {{ _node }} scripts/ts/bin/check.ts {{ _ts_settings }} -- push-filter

# Limit linting to tracked Markdown so generated files cannot affect CI.
[script]
markdownlint *args:
    {{ _just_debuggable_ }}
    git ls-files -z '*.md' | xargs -0 markdownlint-cli2 {{ args }}

[script]
license-headers:
    {{ _just_debuggable_ }}
    declare -i res=0
    for f in $(git ls-files '*.rs' '*.sh' '*.ts' justfile); do
        if ! head "${f}" | grep -wq 'SPDX'; then
            echo "::error::Missing SPDX license header in file ${f}"
            res=1
        fi
        if ! head "${f}" | grep -wqi 'copyright'; then
            echo "::error::Missing copyright notice in file ${f}"
            res=1
        fi
    done
    exit ${res}

# NOTE: commitlint-rs's `--from`/`--to` flags are unusable in any
# non-interactive shell (CI, this recipe, etc): its arg-handling checks stdin
# before checking --from/--to, and stdin is never a TTY there, so it silently
# lints empty/stray stdin content instead of the requested commit range.
# See https://github.com/KeisukeYamashita/commitlint-rs/blob/main/cli/src/args.rs
# Work around it by feeding each commit's message to commitlint individually
# over stdin, which is the one invocation mode that actually works.
[script]
commitlint base="origin/main":
    {{ _just_debuggable_ }}
    declare -i status=0
    while IFS= read -r sha; do
        if ! git log -1 --format=%B "${sha}" | commitlint; then
            echo "::error::commit ${sha} failed commitlint" >&2
            status=1
        fi
    done < <(git log --format=%H --no-merges "{{base}}"..HEAD)
    exit "${status}"

# Run linters
[script]
lint: \
    (fmt "--check") \
    (clippy) \
    (commitlint) \
    (check-dependencies "false") \
    (check-advisories) \
    (opengrep) \
    (zizmor) \
    (pinact "--fix=false" "--no-api") \
    (actionlint) \
    (markdownlint) \
    (nixfmt) \
    (lint-ts) \
    (check-lint-wiring) \
    (check-test-targets) \
    (check-push-filter) \
    (license-headers) \
    (duvet-check)
    {{ _just_debuggable_ }}

# Cargo cannot archive doctests, so run them inside the Nix sandbox.
doctest package="" *args: (build (if package == "" { "doctests.all" } else { "doctests.pkg." + package }) args)
    {{ _just_debuggable_ }}


# Run instrumented tests and report coverage. Args are forwarded to nextest; for example,
# `just coverage -p dataplane-nat` scopes the run to this crate.
coverage *args: _ts (setup-roots)
    BOLERO_RANDOM_TEST_TIME_MS={{ quote(bolero_coverage_test_time_ms) }} \
        {{ _node }} scripts/ts/bin/coverage.ts {{ _ts_settings }} -- {{ args }}

serve_host := "127.0.0.1"

[doc("Serve a directory of generated html over http")]
[script]
serve dir port="8080" index="index.html":
    {{ _just_debuggable_ }}
    if [ ! -d '{{ dir }}' ]; then
      echo "error: no such directory: {{ dir }}" >&2
      exit 1
    fi
    server="$(command -v static-web-server || true)"
    if [ -z "${server}" ] && [ -x ./devroot/bin/static-web-server ]; then
      server="$(pwd)/devroot/bin/static-web-server"
    fi
    if [ -z "${server}" ]; then
      echo "error: static-web-server not found; re-enter the dev shell, or \`just setup-roots\`" >&2
      exit 1
    fi
    echo "serving {{ dir }} at http://{{ serve_host }}:{{ port }}/{{ index }} (ctrl-c to stop)"
    "${server}" --root '{{ dir }}' --host '{{ serve_host }}' --port '{{ port }}' --log-level warn

serve-coverage port="8080": (serve "./target/nextest/coverage/html" port)

[script]
duvet *args:
    {{ _just_debuggable_ }}
    duvet report {{ args }}

[script]
duvet-check:
    {{ _just_debuggable_ }}
    for input in .duvet/config.toml .duvet/snapshot.txt; do
      if [ ! -f "${input}" ]; then
        echo "error: ${input} is missing; this check has nothing to compare and cannot pass" >&2
        exit 1
      fi
    done
    committed="$(mktemp -d)"
    trap 'rm -rf "${committed}"' EXIT
    cp -a .duvet/requirements "${committed}/requirements"
    cp -a .duvet/snapshot.txt "${committed}/snapshot.txt"
    trap 'rm -rf .duvet/requirements .duvet/snapshot.txt; \
          mv "${committed}/requirements" .duvet/requirements; \
          mv "${committed}/snapshot.txt" .duvet/snapshot.txt; \
          rmdir "${committed}"' EXIT
    duvet report
    stale=0
    diff -u "${committed}/snapshot.txt" .duvet/snapshot.txt || stale=1
    diff -ru "${committed}/requirements" .duvet/requirements || stale=1
    if [ "${stale}" != 0 ]; then
      echo "error: the duvet report is stale; run \`just duvet\` and commit the result" >&2
      exit 1
    fi

[script]
mutants *args:
    {{ _just_debuggable_ }}
    cargo mutants --test-tool nextest {{ args }}

[script]
spec-interlock *args: _ts
    {{ _just_debuggable_ }}
    {{ _node }} scripts/ts/spec-interlock.ts {{ args }}

[script]
duvet-summary *args: _ts
    {{ _just_debuggable_ }}
    {{ _node }} scripts/ts/duvet-summary.ts {{ args }} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"

# Run a test archive with coverage and write reports to target/coverage.
# Coverage replays every input of each property's fuzz corpus, not only the
# ones that fit its iteration budget.
coverage-archive package="tests.all" *args: _ts (setup-roots)
    @FUZZ_REPLAY_ROOT={{ quote(fuzz_replay_root) }} BOLERO_CORPUS_REPLAY="${BOLERO_CORPUS_REPLAY:-all}" {{ _node }} scripts/ts/bin/coverage-archive.ts {{ _ts_settings }} -- {{ quote(package) }} {{ args }}

# Nix instruments Rust and native dependencies such as DPDK. Nextest runs
# each property in its own process because Bolero exits after fuzzing.
# The time budget applies per property. Coverage can plateau sooner.
[doc("Fuzz a whole Nix-built archive under libFuzzer. See development/code/running-tests.md")]
[script]
fuzz-archive package="tests.all" time="60s" *args: _ts (setup-roots)
    {{ _just_debuggable_ }}
    declare -r target="{{ if package == "tests.all" { "tests.all" } else { "tests.pkg." + package } }}"
    just \
        jobs="{{jobs}}" \
        cores="{{cores}}" \
        debug_justfile="{{debug_justfile}}" \
        profile="{{profile}}" \
        libc="{{libc}}" \
        sanitize="{{sanitize}}" \
        features="{{features}}" \
        default_features="{{default_features}}" \
        platform="{{platform}}" \
        nightly="{{nightly}}" \
        instrument=fuzz \
        build "${target}"
    # The fuzz profile excludes the only tests that need the gateway image.
    unset DATAPLANE_TEST_GATEWAY_ROOTFS

    declare -r root="$(pwd)"

    # Make the count below see zero instead of a literal unmatched glob.
    shopt -s nullglob
    declare -ra archives=( "results/${target}"/*.tar.zst )
    shopt -u nullglob
    if [ "${#archives[@]}" -ne 1 ]; then
        >&2 echo "::error::expected exactly one archive in results/${target}, found ${#archives[@]}"
        exit 1
    fi
    declare -r archive="${archives[0]}"

    # Plain archives have the same filename but run Bolero in random mode.
    # Require the instrumentation stamp from default.nix.
    declare -r stamp="results/${target}/instrumentation"
    if [ ! -r "${stamp}" ]; then
        >&2 echo "::error::${stamp} is missing; ${archive} was not built with instrument=fuzz"
        exit 1
    fi
    if ! grep -qw fuzz "${stamp}"; then
        >&2 echo "::error::${archive} was instrumented for '$(cat "${stamp}")', not fuzz"
        exit 1
    fi

    # Convert common `just fuzz` durations to whole seconds for libFuzzer.
    declare -r spelled="{{ time }}"
    declare -i seconds
    if [[ "${spelled}" =~ ^([0-9]+)(s|sec|secs|m|min|mins|h|hr|hrs)?$ ]]; then
        declare -ri count="${BASH_REMATCH[1]}"
        case "${BASH_REMATCH[2]}" in
            h*) seconds=$(( count * 3600 )) ;;
            m*) seconds=$(( count * 60 )) ;;
            *)  seconds="${count}" ;;
        esac
    else
        >&2 echo "::error::time '${spelled}' is not <n>[s|m|h]"
        exit 1
    fi
    if [ "${seconds}" -le 0 ]; then
        >&2 echo "::error::time '${spelled}' resolves to ${seconds} seconds"
        exit 1
    fi

    # The nextest wrapper creates separate corpus and artifact directories
    # for each property so slow tests avoid replaying unrelated inputs.
    declare -r campaign_root="{{ fuzz_corpus_root }}/${target}"
    mkdir -p "${campaign_root}"

    # Bolero splits arguments on spaces without quoting. The wrapper
    # sanitizes the test name, so check the root here.
    case "${campaign_root}" in
        *[[:space:]]*)
            >&2 echo "::error::${campaign_root} contains whitespace; BOLERO_LIBFUZZER_ARGS cannot quote it"
            exit 1
            ;;
    esac
    export FUZZ_CAMPAIGN_ROOT="${campaign_root}"

    # Let nextest handle parallelism. libFuzzer's -jobs and -fork would
    # restart the test binary outside nextest's filter.
    # Share the plateau thresholds with fuzz-stats. The wrapper sets
    # -max_total_time separately for each property.
    export FUZZ_PLATEAU_DOUBLINGS="{{ fuzz_plateau_doublings }}"
    export FUZZ_PLATEAU_MIN_RUNS="{{ fuzz_plateau_min_runs }}"
    export FUZZ_LIBFUZZER_FLAGS="-max_len={{ fuzz_max_input_length }} -len_control={{ fuzz_len_control }} -plateau_doublings=${FUZZ_PLATEAU_DOUBLINGS} -plateau_min_runs=${FUZZ_PLATEAU_MIN_RUNS} -print_final_stats=1"
    export FUZZ_SECONDS="${seconds}"
    export FUZZ_MERGE_SECONDS="{{ fuzz_merge_seconds }}"

    # Index the previous report by the wrapper's directory names. Only
    # extend budgets for new properties and those with findings. Without
    # a report, every property gets the base budget.
    declare -i longest="${seconds}"
    declare -r calibration="{{ fuzz_calibration }}"
    unset FUZZ_CALIBRATED
    if [ -n "${calibration}" ] && [ -s "${calibration}" ]; then
        declare -ri factor="{{ fuzz_new_factor }}"
        export FUZZ_NEW_FACTOR="${factor}"
        export FUZZ_CALIBRATED="${campaign_root}/.calibrated"
        jq -r '[.binary, .test, (if (.classes | index("finding")) then "finding" else "known" end)] | @tsv' "${calibration}" \
            | LC_ALL=C awk -F '\t' '{ b = $1; t = $2; gsub(/[^A-Za-z0-9_.-]/, "_", b); gsub(/[^A-Za-z0-9_.-]/, "_", t); print b "/" t "\t" $3 }' \
            > "${FUZZ_CALIBRATED}"
        longest=$(( seconds * factor ))
        echo "calibration: ${calibration} ($(wc -l < "${FUZZ_CALIBRATED}") properties); new ones get ${longest}s"
    elif [ -n "${calibration}" ]; then
        echo "calibration: ${calibration} is missing or empty; every property gets ${seconds}s"
    fi

    # VM tests need the same host paths as `just test`.
    if [[ -e testroot && -e vmroot ]]; then
        export N_VM_TEST_ROOT="${root}/testroot"
        export N_VM_VM_ROOT="${root}/vmroot"
    fi
    cargo fetch --locked

    echo "campaign:  ${campaign_root}/<binary>/<test>/{corpus,artifacts}"

    # Allow ten extra minutes for seed replay and VM startup and shutdown,
    # plus the corpus merge.
    # Pass the timeout via --tool-config-file because --config goes to Cargo.
    declare -ri deadline=$(( longest + 600 + {{ fuzz_merge_seconds }} ))
    declare tool_config
    tool_config="$(mktemp --suffix=.toml)"
    declare -r tool_config
    trap 'rm -f "${tool_config}"' EXIT
    printf '[profile.fuzz]\nslow-timeout = { period = "%ds", terminate-after = 1 }\n' "${deadline}" > "${tool_config}"

    # List tests before running them so ci::fuzz-prune keeps inputs for
    # tests skipped by an interrupted run. Match the wrapper's slug function.
    cargo nextest list \
        --profile fuzz \
        --archive-file "${archive}" \
        --workspace-remap "${root}" \
        --message-format oneline \
        | LC_ALL=C awk '{ b = $1; t = $2; gsub(/[^A-Za-z0-9_.-]/, "_", b); gsub(/[^A-Za-z0-9_.-]/, "_", t); print b "/" t }' \
        > "${campaign_root}/.tests"

    declare -i status=0
    cargo nextest run \
        --profile fuzz \
        --tool-config-file "fuzz-archive:${tool_config}" \
        --archive-file "${archive}" \
        --workspace-remap "${root}" \
        --no-tests pass \
        {{ filter }} {{ args }} || status="$?"

    # Discard logs for tests that never started libFuzzer unless they
    # have saved inputs or artifacts.
    declare test_dir
    while IFS= read -r -d '' test_dir; do
        if ! grep -q 'INFO: Seed:' "${test_dir}/stderr.log" 2>/dev/null \
            && [ -z "$(find "${test_dir}" -mindepth 2 -type f -print -quit)" ]; then
            rm -f "${test_dir}/stderr.log" "${test_dir}/stdout.log" "${test_dir}/id"
        fi
    done < <(find "${campaign_root}" -mindepth 2 -maxdepth 2 -type d -print0)
    find "${campaign_root}" -mindepth 1 -type d -empty -delete

    # Preserve nextest's exit status if reporting fails.
    {{ _node }} scripts/fuzz-stats.ts "${campaign_root}" || >&2 echo "::warning::fuzz-stats could not summarise ${campaign_root}"

    # Exclude slow inputs from the list of failure reproducers.
    declare -a findings=()
    mapfile -t findings < <(find "${campaign_root}" -path '*/artifacts/*' -type f ! -name 'slow-unit-*' | sort)
    if (( ${#findings[@]} > 0 )); then
        printf 'reproducers (BOLERO_LIBFUZZER_ARGS=<file> <test binary> --exact <test>):\n'
        printf '  %s\n' "${findings[@]}"
    fi
    exit "${status}"

# Regenerate the report from the saved logs.
[doc("Summarise a fuzz-archive campaign per property. See development/code/running-tests.md")]
fuzz-stats package="tests.all" *args: _ts
    FUZZ_PLATEAU_DOUBLINGS="{{ fuzz_plateau_doublings }}" FUZZ_PLATEAU_MIN_RUNS="{{ fuzz_plateau_min_runs }}" \
        {{ _node }} scripts/fuzz-stats.ts "{{ fuzz_corpus_root }}/{{ if package == "tests.all" { "tests.all" } else { "tests.pkg." + package } }}" {{ args }}

# Regenerate the dependency graph for the project
[script]
depgraph:
    {{ _just_debuggable_ }}
    cargo depgraph --exclude dataplane-test-utils,dataplane-dpdk-sysroot-helper --workspace-only \
      | sed 's/dataplane-//g' \
      | dot -Grankdir=TD -Gsplines=polyline -Granksep=1.5 -Tsvg > workspace-deps.svg

# Verify and pin guest kernels (linux, flatcar, ubuntu). Defaults to all three.
pin-kernels *kernels: _ts
    {{ _node }} scripts/ts/bin/pins.ts kernels {{ kernels }}

# Update npins, the Opengrep hash, guest kernels and the rustdoc header.
bump-pins: _ts
    {{ _node }} scripts/ts/bin/pins.ts bump

# Regenerate the rustdoc header for the pinned KaTeX and Mermaid versions.
update-doc-headers: _ts
    {{ _node }} scripts/ts/bin/doc-headers.ts

[script]
bump-actions:
    {{ _just_debuggable_ }}
    pinact run --update

export GITHUB_STEP_SUMMARY := env("GITHUB_STEP_SUMMARY", "")
export GITHUB_OUTPUT := env("GITHUB_OUTPUT", "")

# Update Cargo.lock, then commit each changed package's upgrades together.
bump-cargo-deps: _ts
    {{ _node }} scripts/ts/bin/bump-cargo.ts

# Bump the minor version in Cargo.toml and reset patch version to 0
[script]
bump_minor_version:
    CURRENT_VERSION="$(tomlq --raw-output '.workspace.package.version' Cargo.toml)"
    echo "Current version: ${CURRENT_VERSION}"
    MAJOR_VNUM="$(cut -d. -f1 <<<"${CURRENT_VERSION}")"
    MINOR_VNUM="$(cut -d. -f2 <<<"${CURRENT_VERSION}")"
    NEW_VERSION="${MAJOR_VNUM}.$((MINOR_VNUM + 1)).0"
    just bump_version "${NEW_VERSION}"

# Bump the version in Cargo.toml to the specified version (for example, "1.2.3")
[script]
bump_version version:
    declare -r new_version="{{ version }}"
    echo "New version: ${new_version}"
    sed -i "s/^version = \".*\"/version = \"${new_version}\"/" Cargo.toml
    cargo update --workspace

# Enter nix-shell
[script]
shell:
   nix-shell {{ _nix_args }} {{ _nix_feature_args }} {{ _nix_tag_args }}
