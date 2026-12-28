#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors

# Record the peak memory and the CPU use of a CI step.
#
#   ci-mem.sh start <label>   start sampling in the background
#   ci-mem.sh stop            stop, then report
#
# Every CI job installs nix itself, so the nix daemon and every build it runs live in the job's
# container: the processes are all visible here, and the container's cgroup is the limit that
# OOM-kills them.  Every `CI_MEM_INTERVAL` seconds the sampler records
#
# - the summed RSS of every process, and at each new high the largest of them;
# - the cgroup's `memory.current`, split into anon, file and shmem (files on a tmpfs count against
#   the same limit as the processes do);
# - the host's 1-minute load and runnable tasks (`/proc/loadavg` is not namespaced), which show
#   whether other jobs on the same node compete for its cores.
#
# CPU use comes from the cgroup's `cpu.stat`, read at `start` and at `stop`: CPU time over wall
# time is how many CPUs the step kept busy, against the quota in `cpu.max`.  A lab job sees every
# CPU of its node (`nproc` says 32) but may use only its quota (10), so the throttled share says
# how often the step asked for more than it could have.
#
# The running peak is kept in `CI_MEM_DIR`, so `stop` can report it from an EXIT trap after a
# failure -- including one the OOM killer caused by killing a compiler.  If the whole runner dies
# instead, nothing runs at the end, so above `CI_MEM_ANNOUNCE_GIB` the sampler also logs each new
# whole GiB as it is reached.
#
# `stop` prints one `ci-mem:` line (what `ci-mem-trend.sh` reads back out of the logs) and, under
# GitHub Actions, a table in the step summary, with a warning past `CI_MEM_WARN_PERCENT` of the
# cgroup's limit.

set -euo pipefail

declare -r dir="${CI_MEM_DIR:-${RUNNER_TEMP:-/tmp}/ci-mem}"
declare -r interval="${CI_MEM_INTERVAL:-2}"
declare -r announce_gib="${CI_MEM_ANNOUNCE_GIB:-12}"
declare -r warn_percent="${CI_MEM_WARN_PERCENT:-80}"
declare -r top="${CI_MEM_TOP:-8}"

# The cgroup this step runs in.  Inside a container with its own cgroup namespace that is
# /sys/fs/cgroup itself.  `CI_MEM_CGROUP` overrides it, e.g. to point at nix-daemon's cgroup on a
# workstation, where the builds do not run in the caller's.
cgroup() {
  if [ -n "${CI_MEM_CGROUP:-}" ]; then
    printf '%s\n' "${CI_MEM_CGROUP}"
    return
  fi
  local rel
  rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null || true)"
  printf '/sys/fs/cgroup%s\n' "${rel%/}"
}

gib() {
  awk -v k="$1" 'BEGIN { printf "%.2f", k / 1048576 }'
}

# One sample: "<epoch> <rss KiB> <procs> <cgroup KiB> <anon KiB> <file KiB> <shmem KiB>".
# Cgroup fields are -1 where the file is not readable.
sample() {
  local cg="$1" now rss procs cur anon file shmem
  now="$(date +%s)"
  read -r rss procs < <(ps -eo rss= | awk '{ s += $1; n++ } END { print s + 0, n + 0 }')
  cur=-1 anon=-1 file=-1 shmem=-1
  if [ -r "${cg}/memory.current" ]; then
    cur=$(($(cat "${cg}/memory.current") / 1024))
  fi
  if [ -r "${cg}/memory.stat" ]; then
    read -r anon file shmem < <(awk '
      $1 == "anon" { a = $2 } $1 == "file" { f = $2 } $1 == "shmem" { s = $2 }
      END { print int(a / 1024), int(f / 1024), int(s / 1024) }' "${cg}/memory.stat")
  fi
  printf '%s %s %s %s %s %s %s\n' "${now}" "${rss}" "${procs}" "${cur}" "${anon}" "${file}" "${shmem}"
}

# "<usage usec> <periods> <throttled periods> <throttled usec>" from the cgroup's cpu.stat.  Usage
# is -1 where the file is not readable; the period counts are 0 without a quota.
cpu_snapshot() {
  local cg="$1"
  if [ -r "${cg}/cpu.stat" ]; then
    awk '
      $1 == "usage_usec" { u = $2 } $1 == "nr_periods" { p = $2 }
      $1 == "nr_throttled" { n = $2 } $1 == "throttled_usec" { t = $2 }
      END { print (u == "" ? -1 : u), p + 0, n + 0, t + 0 }' "${cg}/cpu.stat"
  else
    printf '%s\n' "-1 0 0 0"
  fi
}

# How many CPUs the cgroup's quota allows, or -1 without one.
cpu_quota() {
  local cg="$1" quota period
  if [ -r "${cg}/cpu.max" ] && read -r quota period < "${cg}/cpu.max" && [ "${quota}" != max ]; then
    awk -v q="${quota}" -v p="${period}" 'BEGIN { printf "%.2f", q / p }'
  else
    printf '%s' -1
  fi
}

run_sampler() {
  local cg best=0 best_cg=0 next_announce line rss cur
  cg="$(cgroup)"
  # Announce from the threshold, or from the first whole GiB above where the step started,
  # whichever is higher: what is already in use is not news.
  read -r _ rss _ < <(sample "${cg}")
  next_announce=$((announce_gib * 1048576))
  if [ $(((rss / 1048576 + 1) * 1048576)) -gt "${next_announce}" ]; then
    next_announce=$(((rss / 1048576 + 1) * 1048576))
  fi
  while true; do
    line="$(sample "${cg}")"
    printf '%s\n' "${line}" >> "${dir}/samples"
    # "<1-minute load> <runnable>/<total>", the host's, not the job's.
    cut -d ' ' -f 1,4 /proc/loadavg >> "${dir}/load" || true
    read -r _ rss _ cur _ <<< "${line}"
    if [ "${rss}" -gt "${best}" ]; then
      best="${rss}"
      # Written whole, then renamed, so `stop` never reads half of one.
      {
        printf '%s\n' "${line}"
        # `head` closing the pipe early is the point, not an error.
        ps -eo rss=,comm=,args= --sort=-rss | head -n "${top}" | cut -c1-160 || true
      } > "${dir}/peak.tmp"
      mv "${dir}/peak.tmp" "${dir}/peak"
    fi
    if [ "${cur}" -gt "${best_cg}" ]; then
      best_cg="${cur}"
      printf '%s\n' "${line}" > "${dir}/peak-cgroup.tmp"
      mv "${dir}/peak-cgroup.tmp" "${dir}/peak-cgroup"
    fi
    while [ "${rss}" -ge "${next_announce}" ]; do
      printf 'ci-mem: %s GiB summed RSS reached at %s (%s)\n' \
        "$((next_announce / 1048576))" "$(date -u +%H:%M:%S)" "$(cat "${dir}/label")"
      next_announce=$((next_announce + 1048576))
    done
    sleep "${interval}"
  done
}

start() {
  local label="${1:-${GITHUB_JOB:-step}}"
  rm -rf "${dir}"
  mkdir -p "${dir}"
  printf '%s\n' "${label}" > "${dir}/label"
  date +%s > "${dir}/start"
  printf '%s %s\n' "$(date +%s%N)" "$(cpu_snapshot "$(cgroup)")" > "${dir}/cpu-start"
  run_sampler &
  printf '%s\n' "$!" > "${dir}/pid"
  disown
}

stop() {
  if [ ! -r "${dir}/pid" ]; then
    printf 'ci-mem: not started (no %s/pid)\n' "${dir}" >&2
    return 0
  fi
  kill "$(cat "${dir}/pid")" 2> /dev/null || true
  rm -f "${dir}/pid"

  local cg label secs peak_rss=0 procs=0 at_cg=-1 at_anon=-1 at_file=-1 at_shmem=-1
  local cg_peak=-1 cg_max=max oom=-1 cg_peak_sampled=-1
  cg="$(cgroup)"
  label="$(cat "${dir}/label")"
  secs=$(($(date +%s) - $(cat "${dir}/start")))
  if [ -r "${dir}/peak" ]; then
    read -r _ peak_rss procs at_cg at_anon at_file at_shmem < "${dir}/peak"
  fi
  if [ -r "${dir}/peak-cgroup" ]; then
    read -r _ _ _ cg_peak_sampled _ < "${dir}/peak-cgroup"
  fi
  # `memory.peak` covers the cgroup's whole life (the job, not just this step); the sampled
  # high is this step's alone.
  if [ -r "${cg}/memory.peak" ]; then
    cg_peak=$(($(cat "${cg}/memory.peak") / 1024))
  fi
  if [ -r "${cg}/memory.max" ]; then
    cg_max="$(cat "${cg}/memory.max")"
  fi
  if [ -r "${cg}/memory.events" ]; then
    oom="$(awk '$1 == "oom_kill" { print $2 }' "${cg}/memory.events")"
  fi

  local limit_kib=-1 percent=-1
  if [ "${cg_max}" != max ]; then
    limit_kib=$((cg_max / 1024))
    percent=$((peak_rss * 100 / limit_kib))
  fi

  # CPU: what the cgroup was charged between `start` and now, against its quota.  -1 where unknown.
  local ns0=0 u0=-1 p0=0 n0=0 t0=0 u1 p1 n1 t1 ns1
  local cpu_secs cpus_avg throttled_pct throttled_secs quota load_max run_mean run_max host_cpus
  if [ -r "${dir}/cpu-start" ]; then
    read -r ns0 u0 p0 n0 t0 < "${dir}/cpu-start"
  fi
  read -r u1 p1 n1 t1 < <(cpu_snapshot "${cg}")
  ns1="$(date +%s%N)"
  read -r cpu_secs cpus_avg throttled_pct throttled_secs < <(
    awk -v ns0="${ns0}" -v ns1="${ns1}" -v u0="${u0}" -v u1="${u1}" -v p0="${p0}" -v p1="${p1}" \
      -v n0="${n0}" -v n1="${n1}" -v t0="${t0}" -v t1="${t1}" 'BEGIN {
        if (u0 < 0 || u1 < 0 || ns1 <= ns0) { print -1, -1, -1, -1; exit }
        cpu = (u1 - u0) / 1e6
        printf "%.1f %.2f %d %.1f\n", cpu, cpu / ((ns1 - ns0) / 1e9),
          (p1 > p0 ? 100 * (n1 - n0) / (p1 - p0) : 0), (t1 - t0) / 1e6
      }'
  )
  quota="$(cpu_quota "${cg}")"
  read -r load_max run_mean run_max < <(
    awk '{ split($2, r, "/"); if ($1 > lm) lm = $1; s += r[1]; if (r[1] > rm) rm = r[1]; n++ }
      END { if (n) printf "%.2f %.1f %d\n", lm, s / n, rm; else print -1, -1, -1 }' "${dir}/load" 2> /dev/null ||
      printf '%s\n' "-1 -1 -1"
  )
  # Every CPU of the node, quota or not: newer `nproc`s honour cpu.max, so it would not say.
  host_cpus="$(grep -c '^processor' /proc/cpuinfo 2> /dev/null || printf '%s' -1)"

  # The label goes last: it may contain spaces, and everything after `label=` is it.
  printf 'ci-mem: secs=%s peak_rss_kib=%s procs_at_peak=%s cgroup_at_peak_kib=%s anon_kib=%s file_kib=%s shmem_kib=%s cgroup_step_peak_kib=%s cgroup_job_peak_kib=%s limit_kib=%s oom_kills=%s cpu_secs=%s cpus_avg=%s cpu_quota=%s throttled_pct=%s throttled_secs=%s host_cpus=%s host_load1_max=%s host_runnable_mean=%s host_runnable_max=%s label=%s\n' \
    "${secs}" "${peak_rss}" "${procs}" "${at_cg}" "${at_anon}" "${at_file}" "${at_shmem}" \
    "${cg_peak_sampled}" "${cg_peak}" "${limit_kib}" "${oom}" \
    "${cpu_secs}" "${cpus_avg}" "${quota}" "${throttled_pct}" "${throttled_secs}" \
    "${host_cpus}" "${load_max}" "${run_mean}" "${run_max}" "${label}"
  if [ "${cpu_secs}" != -1 ]; then
    printf 'ci-mem: cpu: %s CPUs busy on average (%s CPU-s in %s s), quota %s; throttled in %s%% of periods (%s s, summed over CPUs)\n' \
      "${cpus_avg}" "${cpu_secs}" "${secs}" "$([ "${quota}" != -1 ] && echo "${quota}" || echo none)" \
      "${throttled_pct}" "${throttled_secs}"
  fi
  if [ "${load_max}" != -1 ]; then
    printf 'ci-mem: host: %s CPUs, 1-minute load up to %s, runnable tasks %s on average, %s at most\n' \
      "${host_cpus}" "${load_max}" "${run_mean}" "${run_max}"
  fi
  # A step shorter than one interval has no sample, and so no peak to list.
  if [ -r "${dir}/peak" ]; then
    printf 'ci-mem: largest processes at the peak:\n'
    tail -n +2 "${dir}/peak" | awk '{ printf "ci-mem:   %7.2f GiB  %s\n", $1 / 1048576, substr($0, index($0, $2)) }'
  fi

  if [ "${percent}" -ge "${warn_percent}" ]; then
    printf '::warning title=memory::%s peaked at %s GiB summed RSS, %s%% of the %s GiB limit\n' \
      "${label}" "$(gib "${peak_rss}")" "${percent}" "$(gib "${limit_kib}")"
  fi

  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    local na='n/a'
    {
      # shellcheck disable=SC2016 # Markdown backticks, not a command substitution.
      printf '#### Resources: `%s`\n\n' "${label}"
      printf '| | GiB |\n|---|---|\n'
      printf '| peak summed RSS (%s processes) | %s |\n' "${procs}" "$(gib "${peak_rss}")"
      if [ "${at_cg}" -ge 0 ]; then
        printf '| cgroup at that moment (anon / file / shmem) | %s (%s / %s / %s) |\n' \
          "$(gib "${at_cg}")" "$(gib "${at_anon}")" "$(gib "${at_file}")" "$(gib "${at_shmem}")"
      fi
      if [ "${cg_peak_sampled}" -ge 0 ]; then
        printf '| cgroup peak, this step (sampled) | %s |\n' "$(gib "${cg_peak_sampled}")"
      fi
      printf '| cgroup peak, whole job | %s |\n' "$([ "${cg_peak}" -ge 0 ] && gib "${cg_peak}" || echo "${na}")"
      printf '| cgroup limit | %s |\n' "$([ "${limit_kib}" -ge 0 ] && gib "${limit_kib}" || echo "${na}")"
      printf '| OOM kills in the cgroup | %s |\n\n' "$([ "${oom}" -ge 0 ] && echo "${oom}" || echo "${na}")"
      if [ "${cpu_secs}" != -1 ]; then
        printf '| CPU | |\n|---|---|\n'
        printf '| CPUs busy, on average (CPU-seconds) | %s (%s) |\n' "${cpus_avg}" "${cpu_secs}"
        printf '| CPU quota | %s |\n' "$([ "${quota}" != -1 ] && echo "${quota}" || echo none)"
        printf '| periods throttled (time throttled, summed over CPUs) | %s%% (%s s) |\n' "${throttled_pct}" "${throttled_secs}"
        if [ "${load_max}" != -1 ]; then
          printf '| host: CPUs / max 1-minute load / runnable tasks, mean (max) | %s / %s / %s (%s) |\n' \
            "${host_cpus}" "${load_max}" "${run_mean}" "${run_max}"
        fi
        printf '\n'
      fi
      if [ -r "${dir}/peak" ]; then
        printf '<details><summary>largest processes at the peak</summary>\n\n```\n'
        tail -n +2 "${dir}/peak" | awk '{ printf "%7.2f GiB  %s\n", $1 / 1048576, substr($0, index($0, $2)) }'
        printf '```\n</details>\n\n'
      fi
    } >> "${GITHUB_STEP_SUMMARY}"
  fi
}

case "${1:-}" in
  start) start "${2:-}" ;;
  stop) stop ;;
  *)
    printf 'usage: %s start <label> | stop\n' "$0" >&2
    exit 2
    ;;
esac
