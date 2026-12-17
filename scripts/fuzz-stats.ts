#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import { readFile, readdir, writeFile } from "node:fs/promises";

const isNotFound = (e: unknown): boolean =>
  (e as NodeJS.ErrnoException).code === "ENOENT";

// Run `fuzz-stats.ts <campaign-root> [--top N]` to write stats.tsv and
// stats.jsonl with one row per property.
//
// Read libFuzzer progress and final statistics from stderr. If a run
// ends early, use the last progress line. Bolero reports generator
// validity on stdout only when it rejects inputs, so missing reports
// leave the validity unknown.
//
// Classify coverage by execution count after seed replay. The verdict
// estimates whether growth has stalled. The log records separately
// whether libFuzzer actually stopped early.

/** Zero disables early stopping. The report still uses two doublings. */
const QUIET_DOUBLINGS = Number(process.env["FUZZ_PLATEAU_DOUBLINGS"] || 2) ||
  2;
/** Minimum executions after seed replay for a plateau verdict. */
const MIN_RUNS = Number(process.env["FUZZ_PLATEAU_MIN_RUNS"] ?? 16384);
/** Flag properties below this execution rate as slow. */
const SLOW_EXEC_PER_SEC = 10;
/** Flag generators with a valid input percentage below this threshold. */
const LOW_VALID_PCT = 50;
/**
 * Flag a single late increase that accounts for most of the coverage gain.
 * Background threads can cause this pattern by updating shared counters.
 */
const LATE_JUMP_WINDOW = 0.05;
const LATE_JUMP_SHARE = 0.5;

interface Progress {
  execs: number;
  event: string;
  cov: number;
  ft: number;
  corpus: number | null;
  execPerSec: number | null;
  rssMb: number | null;
}

/** A libFuzzer session starts with a new seed announcement. */
interface Session {
  seedFiles: number | null;
  progress: Progress[];
  stats: Map<string, number>;
  doneSeconds: number | null;
  stoppedOnPlateau: boolean;
}

type Verdict = "discovering" | "plateaued" | "inconclusive";

interface Row {
  binary: string;
  test: string;
  sessions: number;
  seed_files: number | null;
  execs: number;
  exec_per_sec: number | null;
  seconds: number | null;
  init_cov: number | null;
  final_cov: number | null;
  cov_gain: number | null;
  init_ft: number | null;
  final_ft: number | null;
  ft_gain: number | null;
  last_cov_exec: number | null;
  last_ft_exec: number | null;
  /** Executions after seed replay (INITED). */
  fuzz_execs: number | null;
  /** Doublings since the last new edge, or null if coverage never grew. */
  quiet_doublings: number | null;
  verdict: Verdict;
  stopped_on_plateau: boolean;
  /** Per-property time limit in seconds. */
  budget_s: number | null;
  budget_reason: string | null;
  late_jump: number;
  new_units: number | null;
  corpus: number | null;
  slowest_unit_s: number | null;
  peak_rss_mb: number | null;
  valid_pct: number | null;
  finished: boolean;
  artifacts: number;
  classes: string[];
}

// VM properties forward the guest's streams with a prefix.
const GUEST_PREFIX = /^\s*\[guest\.(?:err|out)\]\s?/;
const PROGRESS =
  /^#(\d+)\s+(INITED|NEW|REDUCE|pulse|DONE|RELOAD)\s+cov: (\d+) ft: (\d+)(.*)$/;
const STAT = /^stat::(\w+):\s+(\d+)/;
const DONE = /^Done (\d+) runs in (\d+) second/;
const SEED_FILES =
  /^INFO:\s+(?:seed corpus: files: (\d+)|(\d+) files found in)/;
const GENERATE = /#\d+\tGENERATE\tvalid: \d+ \(([\d.]+)%\)/;
const PLATEAU_STOP = /^INFO: bolero: .*stopping on a plateau/;

function parseSessions(stderr: string): Session[] {
  const sessions: Session[] = [];
  let current: Session | null = null;
  for (const raw of stderr.split("\n")) {
    const line = raw.replace(GUEST_PREFIX, "");
    if (line.startsWith("INFO: Seed:")) {
      current = {
        seedFiles: null,
        progress: [],
        stats: new Map(),
        doneSeconds: null,
        stoppedOnPlateau: false,
      };
      sessions.push(current);
      continue;
    }
    if (current === null) continue;
    const seed = SEED_FILES.exec(line);
    if (seed) {
      current.seedFiles = Number(seed[1] ?? seed[2]);
      continue;
    }
    const p = PROGRESS.exec(line);
    if (p) {
      const rest = p[5];
      const corp = /corp: (\d+)\//.exec(rest);
      const eps = /exec\/s: (\d+)/.exec(rest);
      const rss = /rss: (\d+)Mb/.exec(rest);
      current.progress.push({
        execs: Number(p[1]),
        event: p[2],
        cov: Number(p[3]),
        ft: Number(p[4]),
        corpus: corp ? Number(corp[1]) : null,
        execPerSec: eps ? Number(eps[1]) : null,
        rssMb: rss ? Number(rss[1]) : null,
      });
      continue;
    }
    const s = STAT.exec(line);
    if (s) {
      current.stats.set(s[1], Number(s[2]));
      continue;
    }
    const d = DONE.exec(line);
    if (d) current.doneSeconds = Number(d[2]);
    if (PLATEAU_STOP.test(line)) current.stoppedOnPlateau = true;
  }
  return sessions;
}

/** The largest single coverage increase in the final `window` of `execs`. */
function lateJump(progress: Progress[], execs: number, window: number): number {
  let jump = 0;
  for (let i = 1; i < progress.length; i++) {
    if (progress[i].execs >= (1 - window) * execs) {
      jump = Math.max(jump, progress[i].cov - progress[i - 1].cov);
    }
  }
  return jump;
}

/** Execution count at which `key` last increased, or null if it never did. */
function lastIncrease(progress: Progress[], key: "cov" | "ft"): number | null {
  let last: number | null = null;
  for (let i = 1; i < progress.length; i++) {
    if (progress[i][key] > progress[i - 1][key]) last = progress[i].execs;
  }
  return last;
}

/** Count both executions and the last edge gain from the end of seed replay. */
export function judge(
  fuzzExecs: number,
  lastGain: number | null,
  quietDoublings = QUIET_DOUBLINGS,
  minRuns = MIN_RUNS,
): Verdict {
  const g = lastGain ?? 0;
  if (fuzzExecs > 0 && g > fuzzExecs / 2) return "discovering";
  if (fuzzExecs >= minRuns && g <= fuzzExecs / 2 ** quietDoublings) {
    return "plateaued";
  }
  return "inconclusive";
}

function execsOf(s: Session): number {
  return s.stats.get("number_of_executed_units") ?? s.progress.at(-1)?.execs ??
    0;
}

function summarise(
  binary: string,
  test: string,
  sessions: Session[],
  validPct: number | null,
  artifacts: number,
  budget: [number, string] | null,
): Row {
  // Use the session with the most executions when a test logs several.
  const main = sessions.reduce((a, b) => (execsOf(b) > execsOf(a) ? b : a));
  const progress = main.progress;
  const init = progress.find((p) => p.event === "INITED") ?? progress[0];
  const last = progress.at(-1);
  const execs = execsOf(main);

  const covGain = init && last ? last.cov - init.cov : null;
  const lastCov = lastIncrease(progress, "cov");
  // libFuzzer reports whole seconds. A subsecond run has no reliable rate.
  const execPerSec = main.doneSeconds === null
    ? main.stats.get("average_exec_per_sec") ?? last?.execPerSec ?? null
    : main.doneSeconds === 0
    ? null
    : Math.round((execs / main.doneSeconds) * 10) / 10;
  const finished = sessions.every((s) => s.stats.size > 0);
  // Exclude seed replay from the verdict. Without INITED, the verdict
  // is inconclusive and the execution count after replay is unknown.
  const inited = progress.find((p) => p.event === "INITED");
  const fuzzExecs = inited ? Math.max(0, execs - inited.execs) : null;
  const lastGain = inited && lastCov !== null && lastCov > inited.execs
    ? lastCov - inited.execs
    : null;
  const verdict: Verdict = fuzzExecs === null
    ? "inconclusive"
    : judge(fuzzExecs, lastGain);
  const quiet = fuzzExecs !== null && fuzzExecs > 0 && lastGain !== null
    ? Math.round(Math.log2(fuzzExecs / lastGain) * 100) / 100
    : null;

  const classes: string[] = [];
  if (artifacts > 0) classes.push("finding");
  if (!finished) classes.push("unfinished");
  if (execPerSec !== null && execPerSec < SLOW_EXEC_PER_SEC) {
    classes.push("slow");
  }
  if (validPct !== null && validPct < LOW_VALID_PCT) classes.push("low-valid");
  // A restored corpus may already cover all reachable edges.
  // Flag flat coverage only when no seed files were reported.
  if (covGain === 0 && !(main.seedFiles && main.seedFiles > 0)) {
    classes.push("flat");
  }
  const jump = lateJump(progress, execs, LATE_JUMP_WINDOW);
  if (covGain !== null && covGain > 0 && jump > LATE_JUMP_SHARE * covGain) {
    classes.push("late-jump");
  }

  return {
    binary,
    test,
    sessions: sessions.length,
    seed_files: main.seedFiles,
    execs,
    exec_per_sec: execPerSec,
    seconds: main.doneSeconds,
    init_cov: init?.cov ?? null,
    final_cov: last?.cov ?? null,
    cov_gain: covGain,
    init_ft: init?.ft ?? null,
    final_ft: last?.ft ?? null,
    ft_gain: init && last ? last.ft - init.ft : null,
    last_cov_exec: lastCov,
    last_ft_exec: lastIncrease(progress, "ft"),
    fuzz_execs: fuzzExecs,
    quiet_doublings: quiet,
    verdict,
    stopped_on_plateau: main.stoppedOnPlateau,
    budget_s: budget?.[0] ?? null,
    budget_reason: budget?.[1] ?? null,
    late_jump: jump,
    new_units: main.stats.get("new_units_added") ?? null,
    corpus: last?.corpus ?? null,
    slowest_unit_s: main.stats.get("slowest_unit_time_sec") ?? null,
    peak_rss_mb: main.stats.get("peak_rss_mb") ?? last?.rssMb ?? null,
    valid_pct: validPct,
    finished,
    artifacts,
    classes,
  };
}

async function readOr(path: string, fallback: string): Promise<string> {
  try {
    return await readFile(path, "utf8");
  } catch (e) {
    if (isNotFound(e)) return fallback;
    throw e;
  }
}

async function countFiles(dir: string, skip: RegExp): Promise<number> {
  let n = 0;
  try {
    for (const e of await readdir(dir, { withFileTypes: true })) {
      if (e.isFile() && !skip.test(e.name)) n++;
    }
  } catch (e) {
    if (!(isNotFound(e))) throw e;
  }
  return n;
}

async function collect(root: string): Promise<Row[]> {
  const rows: Row[] = [];
  for (const bin of await readdir(root, { withFileTypes: true })) {
    if (!bin.isDirectory()) continue;
    for (const t of await readdir(`${root}/${bin.name}`, { withFileTypes: true })) {
      if (!t.isDirectory()) continue;
      const dir = `${root}/${bin.name}/${t.name}`;
      const sessions = parseSessions(await readOr(`${dir}/stderr.log`, ""));
      if (sessions.length === 0) continue;
      let validPct: number | null = null;
      for (const raw of (await readOr(`${dir}/stdout.log`, "")).split("\n")) {
        const g = GENERATE.exec(raw.replace(GUEST_PREFIX, ""));
        if (g) validPct = Number(g[1]);
      }
      // Exclude slow inputs from the finding count.
      const artifacts = await countFiles(`${dir}/artifacts`, /^slow-unit-/);
      // scripts/fuzz-wrapper.sh writes `<seconds>\t<reason>`.
      const [seconds, reason] = (await readOr(`${dir}/budget`, "")).trimEnd()
        .split("\t");
      const budget: [number, string] | null = seconds
        ? [Number(seconds), reason ?? ""]
        : null;
      // Prefer the original names recorded by the wrapper.
      const [binary, test] = (await readOr(`${dir}/id`, "")).trimEnd().split(
        "\t",
      );
      rows.push(
        summarise(
          binary || bin.name,
          test || t.name,
          sessions,
          validPct,
          artifacts,
          budget,
        ),
      );
    }
  }
  return rows.sort((a, b) =>
    a.binary.localeCompare(b.binary) || a.test.localeCompare(b.test)
  );
}

const COLUMNS: (keyof Row)[] = [
  "binary",
  "test",
  "verdict",
  "classes",
  "quiet_doublings",
  "fuzz_execs",
  "stopped_on_plateau",
  "budget_s",
  "budget_reason",
  "execs",
  "exec_per_sec",
  "cov_gain",
  "late_jump",
  "last_cov_exec",
  "init_cov",
  "final_cov",
  "ft_gain",
  "last_ft_exec",
  "valid_pct",
  "new_units",
  "corpus",
  "seed_files",
  "slowest_unit_s",
  "peak_rss_mb",
  "seconds",
  "sessions",
  "finished",
  "artifacts",
];

function cell(v: Row[keyof Row]): string {
  if (v === null) return "";
  if (Array.isArray(v)) return v.join(",");
  return String(v);
}

function report(rows: Row[], top: number): string {
  const out: string[] = [];
  const count = (c: string) => rows.filter((r) => r.classes.includes(c));
  const verdict = (v: Verdict) => rows.filter((r) => r.verdict === v);
  out.push(`${rows.length} properties ran under libFuzzer`);
  out.push(
    `  edge coverage (${QUIET_DOUBLINGS} quiet doublings after ${MIN_RUNS} executions):`,
  );
  for (const v of ["plateaued", "inconclusive", "discovering"] as const) {
    out.push(`    ${v.padEnd(13)} ${verdict(v).length}`);
  }
  const stopped = rows.filter((r) => r.stopped_on_plateau).length;
  out.push(`    stopped early on a plateau: ${stopped}`);
  for (
    const c of [
      "finding",
      "unfinished",
      "slow",
      "low-valid",
      "flat",
      "late-jump",
    ]
  ) {
    out.push(`  ${c.padEnd(11)} ${count(c).length}`);
  }
  const section = (title: string, list: Row[], show: (r: Row) => string) => {
    if (list.length === 0) return;
    out.push(
      "",
      `${title} (${list.length}${list.length > top ? `, top ${top}` : ""}):`,
    );
    for (const r of list.slice(0, top)) {
      out.push(`  ${show(r)}  ${r.binary} ${r.test}`);
    }
  };
  const n = (v: number | null) => (v === null ? "-" : String(v)).padStart(9);
  section(
    "discovering: edges grew within the last doubling, by executions/s",
    verdict("discovering").sort((a, b) =>
      (b.exec_per_sec ?? 0) - (a.exec_per_sec ?? 0)
    ),
    (r) => `${n(r.exec_per_sec)}/s gain ${n(r.cov_gain)}`,
  );
  section(
    "late-jump: most growth in one late step, likely another thread",
    count("late-jump").sort((a, b) => b.late_jump - a.late_jump),
    (r) => `jump ${n(r.late_jump)} of ${n(r.cov_gain)}`,
  );
  section(
    "slow: too few executions for a budget to mean much",
    count("slow").sort((a, b) => (a.exec_per_sec ?? 0) - (b.exec_per_sec ?? 0)),
    (r) => `${n(r.exec_per_sec)}/s execs ${n(r.execs)}`,
  );
  section(
    "low-valid: the generator rejects most inputs",
    count("low-valid").sort((a, b) => (a.valid_pct ?? 0) - (b.valid_pct ?? 0)),
    (r) => `${n(r.valid_pct)}% valid`,
  );
  section(
    "peak RSS",
    [...rows].sort((a, b) => (b.peak_rss_mb ?? 0) - (a.peak_rss_mb ?? 0)),
    (r) => `${n(r.peak_rss_mb)} MiB`,
  );
  return out.join("\n");
}

async function main(args: string[]) {
  const root = args.find((a) => !a.startsWith("--"));
  const topIdx = args.indexOf("--top");
  const top = topIdx >= 0 ? Number(args[topIdx + 1]) : 15;
  if (!root || !Number.isInteger(top) || top < 0) {
    console.error("usage: fuzz-stats.ts <campaign-root> [--top N]");
    process.exit(2);
  }
  const rows = await collect(root);
  if (rows.length === 0) {
    console.error(
      `no libFuzzer output under ${root}; was it written by \`just fuzz-archive\`?`,
    );
    process.exit(1);
  }
  const tsv = [
    COLUMNS.join("\t"),
    ...rows.map((r) => COLUMNS.map((c) => cell(r[c])).join("\t")),
  ];
  await writeFile(`${root}/stats.tsv`, tsv.join("\n") + "\n");
  await writeFile(
    `${root}/stats.jsonl`,
    rows.map((r) => JSON.stringify(r)).join("\n") + "\n",
  );
  console.log(report(rows, top));
  console.log(`\nwrote ${root}/stats.tsv and ${root}/stats.jsonl`);
}

if (import.meta.main) await main(process.argv.slice(2));
