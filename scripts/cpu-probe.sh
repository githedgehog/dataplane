#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

# Throwaway: how much CPU does a CI job actually get?
#
# Part 1 prints what the job is told (visible CPUs, affinity, cgroup quota, cpuset, weight).
# Part 2 measures what it is given: for each k, run k busy loops for a fixed time and report
# the CPU time the cgroup was charged per second of wall time (the CPUs actually delivered),
# throttling, and the loops' combined iteration count (throughput).

set -euo pipefail

declare -r dur="${PROBE_SECONDS:-8}"
declare -r ks="${PROBE_KS:-1 2 4 6 8 9 10 11 12 13 14 16 20}"

section() { printf '\n=== %s ===\n' "$1"; }

cgroup_dir() {
  local rel
  rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2> /dev/null || true)"
  printf '/sys/fs/cgroup%s\n' "${rel%/}"
}

show() {
  local f="$1"
  if [ -r "${f}" ]; then
    printf '%-48s %s\n' "${f}" "$(tr '\n' ' ' < "${f}")"
  else
    printf '%-48s (unreadable)\n' "${f}"
  fi
}

section "identity"
printf 'hostname: %s\nrunner: %s\nkernel: %s\nloadavg: %s\n' \
  "$(hostname)" "${RUNNER_NAME:-?}" "$(uname -r)" "$(cat /proc/loadavg)"

section "what the job is told"
printf 'nproc: %s\n' "$(nproc)"
printf 'nproc --all: %s\n' "$(nproc --all)"
printf 'getconf _NPROCESSORS_ONLN: %s\n' "$(getconf _NPROCESSORS_ONLN)"
printf '/proc/cpuinfo processors: %s\n' "$(grep -c '^processor' /proc/cpuinfo)"
printf 'cpu model: %s\n' "$(sed -n 's/^model name\s*: //p' /proc/cpuinfo | sort | uniq -c | tr -s ' ')"
grep -E '^Cpus_allowed_list' /proc/self/status
if command -v lscpu > /dev/null; then
  lscpu | grep -E '^(CPU\(s\)|On-line|Thread|Core|Socket|NUMA node\(s\)|Model name|CPU max MHz)' || true
fi

section "cgroup"
cat /proc/self/cgroup
cg="$(cgroup_dir)"
printf 'cgroup dir: %s\n' "${cg}"
for f in cpu.max cpu.max.burst cpu.weight cpu.idle cpuset.cpus cpuset.cpus.effective cpuset.mems.effective \
  memory.max memory.high cpu.stat cpu.pressure; do
  show "${cg}/${f}"
done
# cgroup v1, in case
for f in /sys/fs/cgroup/cpu/cpu.cfs_quota_us /sys/fs/cgroup/cpu/cpu.cfs_period_us /sys/fs/cgroup/cpu/cpu.shares \
  /sys/fs/cgroup/cpuset/cpuset.effective_cpus; do
  [ -e "${f}" ] && show "${f}"
done

stat_field() { awk -v k="$1" '$1 == k { print $2 }' "${cg}/cpu.stat"; }

section "what the job is given"
printf '%3s %8s %10s %10s %12s %14s %14s\n' k wall_s cpus_used throttled thr_ms iters_total iters_per_loop
for k in ${ks}; do
  u0="$(stat_field usage_usec)"
  n0="$(stat_field nr_throttled || echo 0)"
  t0="$(stat_field throttled_usec || echo 0)"
  w0="$(date +%s%N)"
  out="$(mktemp)"
  for _ in $(seq "${k}"); do
    # A busy loop that reports how many iterations it got through when its time is up.
    # shellcheck disable=SC2016 # the inner script expands its own variables.
    timeout -s TERM "${dur}" bash -c 'n=0; trap "echo \$n; exit 0" TERM; while :; do n=$((n + 1)); done' >> "${out}" &
  done
  wait
  w1="$(date +%s%N)"
  u1="$(stat_field usage_usec)"
  n1="$(stat_field nr_throttled || echo 0)"
  t1="$(stat_field throttled_usec || echo 0)"
  awk -v k="${k}" -v w0="${w0}" -v w1="${w1}" -v u0="${u0}" -v u1="${u1}" -v n0="${n0}" -v n1="${n1}" \
    -v t0="${t0}" -v t1="${t1}" '
      { s += $1; c++ }
      END {
        wall = (w1 - w0) / 1e9
        printf "%3d %8.2f %10.2f %10d %12.0f %14d %14d\n", k, wall, (u1 - u0) / 1e6 / wall, n1 - n0, (t1 - t0) / 1e3, s, (c ? s / c : 0)
      }' "${out}"
  rm -f "${out}"
done

section "after"
show "${cg}/cpu.stat"
show "${cg}/cpu.pressure"
printf 'loadavg: %s\n' "$(cat /proc/loadavg)"
