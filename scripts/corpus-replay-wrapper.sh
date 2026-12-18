#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

# Nextest runs this wrapper once per test. It points Bolero's test engine at
# the corpus a fuzz campaign kept for this test, so an ordinary run replays
# it. By default the replayed inputs count against the test's own iteration
# budget; `BOLERO_CORPUS_REPLAY=all` replays every input.
#
# Without `FUZZ_REPLAY_ROOT`, or without a corpus for this test, the test runs
# unchanged.

set -euo pipefail

if [[ -n "${FUZZ_REPLAY_ROOT:-}" ]]; then
    # Match the directory names in scripts/fuzz-wrapper.sh.
    slug() {
        printf '%s' "$1" | tr -c 'A-Za-z0-9_.-' '_'
    }
    corpus="${FUZZ_REPLAY_ROOT}/$(slug "${NEXTEST_BINARY_ID:?}")/$(slug "${NEXTEST_TEST_NAME:?}")/corpus"
    if [[ -d "${corpus}" ]]; then
        export BOLERO_CORPUS_DIRS="${corpus}"
    fi
fi

exec "$@"
