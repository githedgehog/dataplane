#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";

import * as z from "zod";

import { parseJson } from "./lib/json.ts";
import {
  join,
  type Markdown,
  markup,
  mermaid,
  type MermaidBlock,
  table as markdownTable,
  text,
} from "./lib/markdown.ts";

// One metric value. Serde writes a non-finite float as null.
const Value = z
  .number()
  .nullable()
  .transform((v) => v ?? NaN);

// A metric's value in this run (`new`) and in the baseline (`old`): both when
// comparing, `new` alone when recording a baseline. Baseline-only rows
// currently appear in the "after" column.
const Values = z
  .object({ new: Value.optional(), old: Value.optional() })
  .transform(({ new: now, old }, ctx) => {
    if (now !== undefined) {
      return { now, before: old ?? null };
    }
    if (old !== undefined) {
      return { now: old, before: null };
    }
    ctx.addIssue({ code: "custom", message: "neither new nor old" });
    return z.NEVER;
  });

// Every tool gungraun can run, so that turning one on does not break the report.
export const Tool = z.enum([
  "Callgrind",
  "Cachegrind",
  "DHAT",
  "Memcheck",
  "Helgrind",
  "DRD",
  "Massif",
  "BBV",
  "Perf",
]);
export type Tool = z.infer<typeof Tool>;

// gungraun's summary schema 7 (gungraun-runner 0.20).
const Profile = z.object({
  tool: Tool,
  data: z.object({
    total: z.object({
      // metric -> values
      metrics: z.record(z.string(), z.object({ values: Values })),
    }),
  }),
});

// One line of gungraun's `--output-format=json`, as far as it is read here.
export const BenchRecord = z.object({
  // Omitted for a benchmark without one.
  id: z.string().nullish(),
  function_name: z.string(),
  profiles: z.array(Profile),
});
export type BenchRecord = z.infer<typeof BenchRecord>;

// The metrics reported for each tool.
const HEADLINE = {
  Callgrind: ["Ir", "EstimatedCycles"],
  Cachegrind: ["Ir", "EstimatedCycles"],
  DHAT: ["TotalBytes", "TotalBlocks"],
  Memcheck: ["Errors"],
  Helgrind: [],
  DRD: [],
  Massif: ["PeakBytes"],
  BBV: [],
  Perf: [],
} as const satisfies Record<Tool, readonly string[]>;

export interface Row {
  bench: string;
  tool: Tool;
  metric: string;
  now: number;
  before: number | null;
  /** The change from `before` to `now`, in percent. */
  pct: number | null;
}

/**
 * The change from `before` to `now`, in percent; null when there is no
 * baseline, or either value or the change is not a finite number (serde
 * writes a non-finite float as null), which would otherwise poison every
 * bar, chart and headline built from it.
 */
export const change = (now: number, before: number | null): number | null => {
  if (before === null || before === 0) {
    return null;
  }
  const pct = ((now - before) / before) * 100;
  return Number.isFinite(pct) ? pct : null;
};

export const benchRows = (record: BenchRecord): Row[] => {
  const bench = record.id
    ? `${record.function_name} ${record.id}`
    : record.function_name;
  const out: Row[] = [];
  for (const { tool, data } of record.profiles) {
    for (const metric of HEADLINE[tool]) {
      const entry = data.total.metrics[metric];
      if (!entry) continue;
      const { now, before } = entry.values;
      out.push({ bench, tool, metric, now, before, pct: change(now, before) });
    }
  }
  return out;
};

const fmt = (n: number) => n.toLocaleString("en-US");

type Percent = "—" | `+${bigint}.${bigint}%` | `${bigint}.${bigint}%`;

/**
 * A change in percent, signed, to two places. A missing or non-finite change
 * reads as a dash, as does one too large for `toFixed` to write in full.
 */
const pct = (p: number | null): Percent => {
  if (p === null || !Number.isFinite(p) || Math.abs(p) >= 1e21) return "—";
  const fixed = p.toFixed(2) as `${bigint}.${bigint}`;
  return p >= 0 ? `+${fixed}%` : `${fixed}%`;
};

const bar = (p: number | null, worst: number): string => {
  if (p === null || worst === 0 || Math.abs(p) < 0.005) return "";
  const width = Math.min(10, Math.round((Math.abs(p) / worst) * 10));
  return (p >= 0 ? "▰" : "▱").repeat(Math.max(1, width));
};

type Align = "left" | "right";
type Heading = "benchmark" | "tool" | "metric" | "before" | "after" | "change";

interface Column {
  head: Heading;
  align: Align;
  cell: (row: Row) => string;
}

interface BarColumn {
  head: "";
  align: "left";
  /** `worst` is the largest change in the table, which scales the bars. */
  cell: (row: Row, worst: number) => string;
}

const COLUMNS = [
  { head: "benchmark", align: "left", cell: (r) => r.bench },
  { head: "tool", align: "left", cell: (r) => r.tool },
  { head: "metric", align: "left", cell: (r) => r.metric },
  {
    head: "before",
    align: "right",
    cell: (r) => (r.before === null ? "—" : fmt(r.before)),
  },
  { head: "after", align: "right", cell: (r) => fmt(r.now) },
  { head: "change", align: "right", cell: (r) => pct(r.pct) },
  { head: "", align: "left", cell: (r, worst) => bar(r.pct, worst) },
] as const satisfies [...Column[], BarColumn];

export const table = (rows: Row[]): Markdown => {
  const worst = Math.max(0, ...rows.map((r) => Math.abs(r.pct ?? 0)));
  return markdownTable(
    COLUMNS,
    rows.map((r) => COLUMNS.map((c) => text(c.cell(r, worst)))),
  );
};

/** A bar chart of callgrind's instruction counts, or null with none compared. */
export const chart = (rows: Row[]): MermaidBlock | null => {
  const shown = rows.filter(
    (r) => r.tool === "Callgrind" && r.metric === "Ir" && r.pct !== null,
  );
  if (shown.length === 0) return null;
  const labels = shown.map((r) => `"${r.bench.replace(/"/g, "")}"`).join(", ");
  const values = shown.map((r) => (r.pct ?? 0).toFixed(2)).join(", ");
  const span = Math.max(5, ...shown.map((r) => Math.abs(r.pct ?? 0))) * 1.2;
  return mermaid(
    [
      "xychart-beta",
      '    title "Instructions retired, change vs baseline (%)"',
      `    x-axis [${labels}]`,
      `    y-axis "change (%)" ${(-span).toFixed(0)} --> ${span.toFixed(0)}`,
      `    bar [${values}]`,
    ].join("\n"),
  );
};

type Compared = Row & { pct: number };

const largest = (rows: Compared[]): Compared | null => {
  return rows.reduce<Compared | null>(
    (acc, r) => (acc === null || Math.abs(r.pct) > Math.abs(acc.pct) ? r : acc),
    null,
  );
};

/**
 * The one-line verdict, and whether the largest change reaches `threshold`
 * percent. The largest change is taken from callgrind's instruction counts
 * when there are any.
 */
export const headline = (
  rows: Row[],
  threshold: number,
): { text: Markdown; stark: boolean } => {
  const compared = rows.filter((r): r is Compared => r.pct !== null);
  const worst =
    largest(
      compared.filter((r) => r.tool === "Callgrind" && r.metric === "Ir"),
    ) ?? largest(compared);
  if (worst === null) {
    return {
      text: markup`**Benchmarks**: no baseline to compare against; recorded a new one.`,
      stark: false,
    };
  }
  const alloc = largest(
    compared.filter(
      (r) =>
        r.tool === "DHAT" && r.metric === "TotalBytes" && Math.abs(r.pct) >= 1,
    ),
  );
  const allocNote =
    alloc === null
      ? markup``
      : markup`; bytes allocated ${text(pct(alloc.pct))} (DHAT)`;
  const change = text(pct(worst.pct));
  if (Math.abs(worst.pct) < threshold) {
    return {
      text: markup`**Benchmarks**: no change beyond ${threshold}% (largest: ${text(worst.bench)} ${text(worst.metric)} ${change})${allocNote}.`,
      stark: false,
    };
  }
  const direction = text(worst.pct > 0 ? "more" : "less");
  return {
    text: markup`**Benchmarks**: ${text(worst.bench)} does ${change} ${direction} work (${text(worst.metric)})${allocNote}.`,
    stark: true,
  };
};

const NOTE = markup`> Instruction counts from callgrind, not timings: repeatable across runners, and blind to anything that changes data layout rather than instruction count. See \`development/code/benchmarking.md\`.`;

export interface Report {
  headline: Markdown;
  table: Markdown;
  /** Present only when the headline change reaches the threshold. */
  chart: MermaidBlock | null;
}

export const report = (rows: Row[], threshold: number): Report => {
  const { text, stark } = headline(rows, threshold);
  return {
    headline: text,
    table: table(rows),
    chart: stark ? chart(rows) : null,
  };
};

export const render = (
  { headline, table, chart }: Report,
  { headlineOnly = false } = {},
): Markdown => {
  if (headlineOnly) return headline;
  const sections = [headline, table, ...(chart ? [chart] : []), NOTE];
  return join(sections, "\n\n");
};

const USAGE =
  "usage: bench-report.ts <run.jsonl> [--threshold=N] [--headline-only]";

const options = (argv: string[]) => {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      threshold: { type: "string", default: "5" },
      "headline-only": { type: "boolean", default: false },
    },
  });
  if (positionals.length !== 1) throw new Error(USAGE);
  const threshold = Number(values.threshold);
  if (!Number.isFinite(threshold)) {
    throw new Error(`--threshold=${values.threshold} is not a number`);
  }
  return {
    path: positionals[0],
    threshold,
    headlineOnly: values["headline-only"],
  };
};

const readRecords = (path: string): BenchRecord[] => {
  return readFileSync(path, "utf8")
    .split("\n")
    .flatMap((line, i) =>
      line.trim() ? [parseJson(BenchRecord, line, `${path}:${i + 1}`)] : [],
    );
};

const main = (): number => {
  let opts: ReturnType<typeof options>;
  try {
    opts = options(process.argv.slice(2));
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    return 2;
  }
  let rows: Row[];
  try {
    rows = readRecords(opts.path).flatMap(benchRows);
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    return 1;
  }
  console.log(render(report(rows, opts.threshold), opts));
  return 0;
};

if (import.meta.main) process.exitCode = main();
