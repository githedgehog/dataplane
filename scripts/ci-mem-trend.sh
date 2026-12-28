#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

# Peak memory and CPU use of CI steps over recent runs, read back out of the `ci-mem:` lines that
# `ci-mem.sh stop` leaves in each step's log.
#
#   ci-mem-trend.sh [runs] [job regex] [branch]
#
# e.g. `ci-mem-trend.sh 20 '^check/release$' main`.  Needs `gh`, authenticated for the repository.

set -euo pipefail

declare -r runs="${1:-10}"
declare -r job_re="${2:-.}"
declare -r branch="${3:-}"
declare -r workflow="${CI_MEM_WORKFLOW:-dev.yml}"

declare -a list_args=(--workflow "${workflow}" --limit "${runs}" --json "databaseId,createdAt,headBranch,event")
if [ -n "${branch}" ]; then
  list_args+=(--branch "${branch}")
fi

printf '%-16s %-12s %-26s %8s %8s %8s %5s %6s %6s %5s  %s\n' date run job "peak GiB" "job GiB" "limit" oom CPUs quota thr% step
gh run list "${list_args[@]}" --jq '.[] | "\(.databaseId) \(.createdAt[:16])"' |
  while read -r run created; do
    gh run view "${run}" --json jobs --jq ".jobs[] | select(.name | test(\"${job_re}\")) | select(.conclusion != \"skipped\") | \"\(.databaseId)\t\(.name)\"" |
      while IFS=$'\t' read -r job name; do
        gh run view --job "${job}" --log 2> /dev/null |
          grep -o 'ci-mem: secs=.*' |
          awk -v d="${created}" -v r="${run}" -v j="${name}" '
            function gib(k) { return k < 0 ? "n/a" : sprintf("%.2f", k / 1048576) }
            # Older lines carry no CPU fields; -1 means the runner could not say.
            function na(x) { return (x == "" || x == -1) ? "n/a" : x }
            {
              for (i = 2; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2]; if (kv[1] == "label") break }
              label = substr($0, index($0, "label=") + 6)
              printf "%-16s %-12s %-26s %8s %8s %8s %5s %6s %6s %5s  %s\n", d, r, j, gib(v["peak_rss_kib"]), gib(v["cgroup_job_peak_kib"]), gib(v["limit_kib"]), v["oom_kills"], na(v["cpus_avg"]), na(v["cpu_quota"]), na(v["throttled_pct"]), label
            }' || true
      done
  done
