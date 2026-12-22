#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import { readFile, readdir, writeFile } from "node:fs/promises";

const isNotFound = (e: unknown): boolean =>
  (e as NodeJS.ErrnoException).code === "ENOENT";

// Run `fuzz-stats.ts <campaign-root> [--top N]` to write stats.tsv and
// stats.jsonl with one row per property.
//
// Each property's directory, as bolero-campaign's wrapper leaves it, holds:
//
// - report.json: Bolero's report (`BOLERO_REPORT`). Bolero rewrites it about
//   once a second while a run goes on, and a last time, marked final, when
//   libFuzzer's loop ends normally, on its time budget or on a plateau. A final
//   report carries the coverage verdict, judged by the same rule that stops a
//   run on a plateau, so nothing here judges coverage again. A report that is
//   not final is from a run that crashed, timed out or ran out of memory: its
//   counters are used, its verdict is not.
// - stderr.log: libFuzzer's log. Read only when there is no report at all: a
//   VM guest that could not write one, or a Bolero too old to write it before
//   the end. It gives the counters at the last progress line, and no verdict.
// - id, budget, minimized and artifacts/: the wrapper's own records.

/** Flag properties below this execution rate as slow. */
const SLOW_EXEC_PER_SEC = 10;
/** Flag generators with a valid input percentage below this threshold. */
const LOW_VALID_PCT = 50;
/**
 * Flag a single late increase that accounts for most of the edge gain.
 * Background threads can cause this pattern by updating shared counters.
 */
const LATE_JUMP_WINDOW = 0.05;
const LATE_JUMP_SHARE = 0.5;

/** The part of Bolero's report (schema 2 or 3) read here. */
interface Report {
  /** Schema 3; a schema 2 report is always final. */
  final?: boolean;
  /** Schema 3: the run was still replaying its seed corpus. */
  seeding?: boolean;
  verdict: Verdict;
  plateau_doublings: number;
  plateau_min_runs: number;
  stopped_on_plateau: boolean;
  fuzz_runs: number;
  quiet_doublings: number | null;
  last_edge_gain: { runs: number } | null;
  generated: number;
  valid: number;
  slowest_input_secs: number | null;
  start: Snapshot;
  end: Snapshot;
  trajectory: { columns: string[]; rows: (number | null)[][] };
}

interface Snapshot {
  runs: number;
  elapsed_micros: number;
  edges: number | null;
  features: number | null;
  corpus_units: number | null;
  peak_rss_mb: number | null;
}

type Verdict = "discovering" | "plateaued" | "inconclusive";

interface Row {
  binary: string;
  test: string;
  /**
   * Where the counters came from: Bolero's final report, the last report of a
   * run that did not end normally, or libFuzzer's log.
   */
  source: "report" | "checkpoint" | "log";
  /** Null without a final report: a run that did not end normally is not judged. */
  verdict: Verdict | null;
  classes: string[];
  /** Doublings since the last new edge; null if no edge was gained. */
  quiet_doublings: number | null;
  stopped_on_plateau: boolean;
  /** Per-property time limit in seconds, and why it was chosen. */
  budget_s: number | null;
  budget_reason: string | null;
  /** Executions in all, and those after seed replay. */
  execs: number;
  fuzz_execs: number | null;
  exec_per_sec: number | null;
  seconds: number | null;
  edges_start: number | null;
  edges_end: number | null;
  edge_gain: number | null;
  /** Executions after seed replay at which the last edge was gained. */
  last_edge_exec: number | null;
  late_jump: number;
  features_start: number | null;
  features_end: number | null;
  valid_pct: number | null;
  corpus: number | null;
  /** The corpus merge after the run: inputs before and after, and seconds. */
  merged_from: number | null;
  merged_to: number | null;
  merge_s: number | null;
  slowest_unit_s: number | null;
  peak_rss_mb: number | null;
  artifacts: number;
}

/** The fields that come from the wrapper's files, whatever the source. */
type Records = Pick<
  Row,
  | "binary"
  | "test"
  | "budget_s"
  | "budget_reason"
  | "merged_from"
  | "merged_to"
  | "merge_s"
  | "artifacts"
>;

/** The counters a source provides. */
type Counters = Omit<Row, keyof Records | "classes">;

/** The largest single edge increase in the final `window` of `runs`. */
function lateJump(curve: [number, number][], runs: number): number {
  let jump = 0;
  for (let i = 1; i < curve.length; i++) {
    if (curve[i][0] >= (1 - LATE_JUMP_WINDOW) * runs) {
      jump = Math.max(jump, curve[i][1] - curve[i - 1][1]);
    }
  }
  return jump;
}

const round = (v: number, places = 1) =>
  Math.round(v * 10 ** places) / 10 ** places;

/** The counters from a report, and the corpus size when fuzzing started. */
function fromReport(r: Report): [Counters, number | null] {
  const runsAt = r.trajectory.columns.indexOf("runs");
  const edgesAt = r.trajectory.columns.indexOf("edges");
  const curve = r.trajectory.rows
    .filter((p) => p[edgesAt] !== null)
    .map((p) => [p[runsAt], p[edgesAt]] as [number, number]);
  const seconds = r.end.elapsed_micros / 1e6;
  const final = r.final ?? true;
  // A run killed while it replayed its seed corpus never started fuzzing:
  // its report starts where it ended.
  if (r.seeding) {
    return [{
      source: "checkpoint",
      verdict: null,
      quiet_doublings: null,
      stopped_on_plateau: false,
      execs: r.end.runs,
      fuzz_execs: 0,
      exec_per_sec: seconds > 0 ? round(r.end.runs / seconds) : null,
      seconds: round(seconds),
      edges_start: null,
      edges_end: r.end.edges,
      edge_gain: null,
      last_edge_exec: null,
      late_jump: 0,
      features_start: null,
      features_end: r.end.features,
      valid_pct: r.generated > 0 ? round((100 * r.valid) / r.generated) : null,
      corpus: r.end.corpus_units,
      slowest_unit_s: r.slowest_input_secs,
      peak_rss_mb: r.end.peak_rss_mb,
    }, null];
  }
  return [{
    source: final ? "report" : "checkpoint",
    verdict: final ? r.verdict : null,
    quiet_doublings: r.quiet_doublings === null
      ? null
      : round(r.quiet_doublings, 2),
    stopped_on_plateau: r.stopped_on_plateau,
    execs: r.end.runs,
    fuzz_execs: r.fuzz_runs,
    // libFuzzer's own rate divides by whole seconds; this does not.
    exec_per_sec: seconds > 0 ? round(r.end.runs / seconds) : null,
    seconds: round(seconds),
    edges_start: r.start.edges,
    edges_end: r.end.edges,
    edge_gain: r.start.edges !== null && r.end.edges !== null
      ? r.end.edges - r.start.edges
      : null,
    last_edge_exec: r.last_edge_gain?.runs ?? null,
    late_jump: lateJump(curve, r.end.runs),
    features_start: r.start.features,
    features_end: r.end.features,
    valid_pct: r.generated > 0 ? round((100 * r.valid) / r.generated) : null,
    corpus: r.end.corpus_units,
    slowest_unit_s: r.slowest_input_secs,
    peak_rss_mb: r.end.peak_rss_mb,
  }, r.start.corpus_units];
}

// VM properties forward the guest's streams with a prefix.
const GUEST_PREFIX = /^\s*\[guest\.(?:err|out)\]\s?/;
const PROGRESS =
  /^#(\d+)\s+(INITED|NEW|REDUCE|pulse|DONE|RELOAD)\s+cov: (\d+) ft: (\d+)(.*)$/;
const STAT = /^stat::(\w+):\s+(\d+)/;

interface Progress {
  execs: number;
  event: string;
  edges: number;
  features: number;
  corpus: number | null;
  rssMb: number | null;
}

/**
 * The counters from the last libFuzzer session in a log, and the corpus size
 * when fuzzing started; null if libFuzzer never started. libFuzzer prints its
 * final statistics on a crash too, but not when it is killed.
 */
function fromLog(log: string): [Counters, number | null] | null {
  let progress: Progress[] | null = null;
  const stats = new Map<string, number>();
  for (const raw of log.split("\n")) {
    const line = raw.replace(GUEST_PREFIX, "");
    // Each session announces its seed; keep only the last.
    if (line.startsWith("INFO: Seed:")) {
      progress = [];
      stats.clear();
      continue;
    }
    if (progress === null) continue;
    const p = PROGRESS.exec(line);
    if (p) {
      const corp = /corp: (\d+)\//.exec(p[5]);
      const rss = /rss: (\d+)Mb/.exec(p[5]);
      progress.push({
        execs: Number(p[1]),
        event: p[2],
        edges: Number(p[3]),
        features: Number(p[4]),
        corpus: corp ? Number(corp[1]) : null,
        rssMb: rss ? Number(rss[1]) : null,
      });
      continue;
    }
    const s = STAT.exec(line);
    if (s) stats.set(s[1], Number(s[2]));
  }
  if (progress === null) return null;
  const inited = progress.find((p) => p.event === "INITED");
  const last = progress.at(-1);
  const execs = stats.get("number_of_executed_units") ?? last?.execs ?? 0;
  return [{
    source: "log",
    verdict: null,
    quiet_doublings: null,
    stopped_on_plateau: false,
    execs,
    fuzz_execs: inited ? Math.max(0, execs - inited.execs) : null,
    // libFuzzer divides by whole seconds, so a subsecond run reports 0.
    exec_per_sec: stats.get("average_exec_per_sec") || null,
    seconds: null,
    edges_start: inited?.edges ?? null,
    edges_end: last?.edges ?? null,
    edge_gain: inited && last ? last.edges - inited.edges : null,
    last_edge_exec: null,
    late_jump: 0,
    features_start: inited?.features ?? null,
    features_end: last?.features ?? null,
    valid_pct: null,
    corpus: last?.corpus ?? null,
    slowest_unit_s: stats.get("slowest_unit_time_sec") ?? null,
    peak_rss_mb: stats.get("peak_rss_mb") ?? last?.rssMb ?? null,
  }, inited?.corpus ?? null];
}

/** The classes a row falls in; `seedCorpus` is the corpus size at the start. */
function classify(row: Omit<Row, "classes">, seedCorpus: number | null) {
  const classes: string[] = [];
  if (row.artifacts > 0) classes.push("finding");
  if (row.source === "log") classes.push("no-report");
  if (row.source === "checkpoint") classes.push("unfinished");
  // libFuzzer's time limit runs from the start of seed replay, so a large
  // corpus of slow inputs can leave none of the budget for fuzzing.
  if (row.fuzz_execs === 0) classes.push("replay-only");
  if (row.exec_per_sec !== null && row.exec_per_sec < SLOW_EXEC_PER_SEC) {
    classes.push("slow");
  }
  if (row.valid_pct !== null && row.valid_pct < LOW_VALID_PCT) {
    classes.push("low-valid");
  }
  // No edge gained from an empty start suggests the property ignores its
  // input. A restored corpus may already cover every reachable edge, and an
  // empty corpus still holds libFuzzer's one empty input.
  if (row.edge_gain === 0 && seedCorpus !== null && seedCorpus <= 1) {
    classes.push("flat");
  }
  if (
    row.edge_gain !== null && row.edge_gain > 0 &&
    row.late_jump > LATE_JUMP_SHARE * row.edge_gain
  ) {
    classes.push("late-jump");
  }
  return classes;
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

/** A tab-separated record the wrapper wrote; empty if it wrote none. */
async function fields(path: string): Promise<string[]> {
  const text = (await readOr(path, "")).trimEnd();
  return text ? text.split("\t") : [];
}

const numberOr = (v: string | undefined) => v ? Number(v) : null;

/** The rows, and the plateau rule the reports were judged by. */
async function collect(root: string): Promise<[Row[], string | null]> {
  const rows: Row[] = [];
  let rule: string | null = null;
  for (const bin of await readdir(root, { withFileTypes: true })) {
    if (!bin.isDirectory()) continue;
    for (const t of await readdir(`${root}/${bin.name}`, { withFileTypes: true })) {
      if (!t.isDirectory()) continue;
      const dir = `${root}/${bin.name}/${t.name}`;
      const text = await readOr(`${dir}/report.json`, "");
      const report: Report | null = text ? JSON.parse(text) : null;
      const counters = report
        ? fromReport(report)
        : fromLog(await readOr(`${dir}/stderr.log`, ""));
      if (counters === null) continue;
      rule ??= report &&
        `${report.plateau_doublings} quiet doublings after ${report.plateau_min_runs} executions`;
      // The wrapper writes `<binary>\t<test>`, `<seconds>\t<reason>` and
      // `<before>\t<after>\t<seconds>`.
      const [binary, test] = await fields(`${dir}/id`);
      const [budget, reason] = await fields(`${dir}/budget`);
      const [from, to, seconds] = await fields(`${dir}/minimized`);
      const row = {
        binary: binary || bin.name,
        test: test || t.name,
        budget_s: numberOr(budget),
        budget_reason: reason ?? null,
        merged_from: numberOr(from),
        merged_to: numberOr(to),
        merge_s: numberOr(seconds),
        // Slow inputs are not findings.
        artifacts: await countFiles(`${dir}/artifacts`, /^slow-unit-/),
        ...counters[0],
      };
      rows.push({ ...row, classes: classify(row, counters[1]) });
    }
  }
  rows.sort((a, b) =>
    a.binary.localeCompare(b.binary) || a.test.localeCompare(b.test)
  );
  return [rows, rule];
}

const COLUMNS: (keyof Row)[] = [
  "binary",
  "test",
  "source",
  "verdict",
  "classes",
  "quiet_doublings",
  "stopped_on_plateau",
  "budget_s",
  "budget_reason",
  "execs",
  "fuzz_execs",
  "exec_per_sec",
  "seconds",
  "edges_start",
  "edges_end",
  "edge_gain",
  "last_edge_exec",
  "late_jump",
  "features_start",
  "features_end",
  "valid_pct",
  "corpus",
  "merged_from",
  "merged_to",
  "merge_s",
  "slowest_unit_s",
  "peak_rss_mb",
  "artifacts",
];

function cell(v: Row[keyof Row]): string {
  if (v === null) return "";
  if (Array.isArray(v)) return v.join(",");
  return String(v);
}

function summary(rows: Row[], top: number, rule: string | null): string {
  const out: string[] = [];
  const count = (c: string) => rows.filter((r) => r.classes.includes(c));
  const verdict = (v: Verdict) => rows.filter((r) => r.verdict === v);
  out.push(`${rows.length} properties ran under libFuzzer`);
  out.push(`  edge coverage (${rule ?? "no reports"}):`);
  for (const v of ["plateaued", "inconclusive", "discovering"] as const) {
    out.push(`    ${v.padEnd(13)} ${verdict(v).length}`);
  }
  const stopped = rows.filter((r) => r.stopped_on_plateau).length;
  out.push(`    stopped early on a plateau: ${stopped}`);
  for (
    const c of [
      "finding",
      "no-report",
      "unfinished",
      "replay-only",
      "slow",
      "low-valid",
      "flat",
      "late-jump",
    ]
  ) {
    out.push(`  ${c.padEnd(11)} ${count(c).length}`);
  }
  const merged = rows.filter((r) => r.merged_from !== null);
  if (merged.length > 0) {
    const sum = (k: "merged_from" | "merged_to" | "merge_s") =>
      merged.reduce((n, r) => n + (r[k] ?? 0), 0);
    out.push(
      `  merged      ${merged.length}: ${sum("merged_from")} inputs to ${
        sum("merged_to")
      } in ${sum("merge_s")} s`,
    );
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
    (r) => `${n(r.exec_per_sec)}/s gain ${n(r.edge_gain)}`,
  );
  section(
    "unfinished: the run did not end normally; counters from its last report",
    count("unfinished"),
    (r) => `execs ${n(r.execs)} findings ${n(r.artifacts)}`,
  );
  section(
    "no-report: no report at all, so counters come from its log",
    count("no-report"),
    (r) => `execs ${n(r.execs)} findings ${n(r.artifacts)}`,
  );
  section(
    "replay-only: seed replay took the whole budget, by seconds",
    count("replay-only").sort((a, b) => (b.seconds ?? 0) - (a.seconds ?? 0)),
    (r) => `${n(r.seconds)} s corpus ${n(r.corpus)}`,
  );
  section(
    "late-jump: most growth in one late step, likely another thread",
    count("late-jump").sort((a, b) => b.late_jump - a.late_jump),
    (r) => `jump ${n(r.late_jump)} of ${n(r.edge_gain)}`,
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
  const [rows, rule] = await collect(root);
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
  console.log(summary(rows, top, rule));
  console.log(`\nwrote ${root}/stats.tsv and ${root}/stats.jsonl`);
}

if (import.meta.main) await main(process.argv.slice(2));
