// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { test } from "node:test";

import {
  BenchRecord,
  benchRows,
  chart,
  headline,
  render,
  report,
  type Row,
  table,
} from "./bench-report.ts";
import { $, REPO } from "./lib/run.ts";

// A gungraun record with one callgrind profile, trimmed to what is read.
const record = (metrics: Record<string, unknown>, id: string | null = "x") => {
  return BenchRecord.parse({
    id,
    function_name: "lookup",
    profiles: [
      {
        tool: "Callgrind",
        summaries: { total: { summary: { Callgrind: metrics } } },
      },
    ],
  });
};

const row = (r: Partial<Row>): Row => ({
  bench: "lookup x",
  tool: "Callgrind",
  metric: "Ir",
  now: 100,
  before: 100,
  pct: 0,
  ...r,
});

test("a record yields one row per headline metric it has", () => {
  const rows = benchRows(
    record({
      Ir: { metrics: { Both: [{ Int: 110 }, { Int: 100 }] } },
      EstimatedCycles: { metrics: { Left: { Int: 300 } } },
      D1MissRate: { metrics: { Both: [{ Float: 0 }, { Float: 0 }] } },
    }),
  );
  assert.deepEqual(
    rows.map((r) => [r.bench, r.metric, r.now, r.before]),
    [
      ["lookup x", "Ir", 110, 100],
      ["lookup x", "EstimatedCycles", 300, null],
    ],
  );
  assert.ok(Math.abs(rows[0].pct! - 10) < 1e-9);
  assert.equal(rows[1].pct, null);
});

test("a benchmark without an id is named by its function", () => {
  const [r] = benchRows(
    record({ Ir: { metrics: { Left: { Int: 1 } } } }, null),
  );
  assert.equal(r.bench, "lookup");
});

test("a non-finite float reads as NaN instead of failing the record", () => {
  const [r] = benchRows(
    record({ Ir: { metrics: { Both: [{ Float: null }, { Int: 1 }] } } }),
  );
  assert.ok(Number.isNaN(r.now));
});

test("a tool without headline metrics parses and yields no rows", () => {
  const rec = BenchRecord.parse({
    id: null,
    function_name: "f",
    profiles: [
      {
        tool: "Helgrind",
        summaries: { total: { summary: { Helgrind: {} } } },
      },
    ],
  });
  assert.deepEqual(benchRows(rec), []);
});

test("an unknown tool is rejected", () => {
  assert.throws(() =>
    BenchRecord.parse({
      id: null,
      function_name: "f",
      profiles: [{ tool: "Lackey", summaries: { total: { summary: {} } } }],
    }),
  );
});

test("the headline says when there is nothing to compare", () => {
  const h = headline([row({ before: null, pct: null })], 5);
  assert.equal(h.stark, false);
  assert.equal(
    h.text,
    "**Benchmarks**: no baseline to compare against; recorded a new one.",
  );
});

test("the headline prefers instructions to a larger change elsewhere", () => {
  const h = headline(
    [
      row({ pct: 2 }),
      row({ tool: "Cachegrind", metric: "EstimatedCycles", pct: 40 }),
    ],
    5,
  );
  assert.equal(h.stark, false);
  assert.match(h.text, /no change beyond 5% \(largest: lookup x Ir \+2\.00%\)/);
});

test("a change at the threshold is stark, and says which way", () => {
  const h = headline([row({ pct: -5 })], 5);
  assert.equal(h.stark, true);
  assert.match(h.text, /does -5\.00% less work \(Ir\)/);
});

test("the headline notes a change in bytes allocated", () => {
  const h = headline(
    [row({ pct: 1 }), row({ tool: "DHAT", metric: "TotalBytes", pct: 3 })],
    5,
  );
  assert.match(h.text, /; bytes allocated \+3\.00% \(DHAT\)\.$/);
});

test("the table has one line per row under a header and an alignment line", () => {
  const lines = table([row({ pct: 10, now: 1100, before: 1000 })]).split("\n");
  assert.equal(lines.length, 3);
  assert.equal(lines[1], "| --- | --- | --- | ---: | ---: | ---: | --- |");
  assert.equal(
    lines[2],
    "| lookup x | Callgrind | Ir | 1,000 | 1,100 | +10.00% | ▰▰▰▰▰▰▰▰▰▰ |",
  );
});

test("a table cell escapes a benchmark name that would split it", () => {
  const [, , body] = table([row({ bench: "a|b" })]).split("\n");
  assert.ok(body.startsWith(String.raw`| a\|b | Callgrind |`), body);
});

test("there is no chart without compared instruction counts", () => {
  assert.equal(chart([row({ tool: "DHAT", metric: "TotalBytes" })]), null);
});

test("a stark change brings a chart into the report", () => {
  const calm = report([row({ pct: 1 })], 5);
  const stark = report([row({ pct: 10 })], 5);
  assert.equal(calm.chart, null);
  assert.ok(stark.chart?.startsWith("```mermaid\n"));
  assert.ok(render(stark).includes(stark.chart ?? "missing"));
});

test("a headline-only rendering is just the headline", () => {
  const r = report([row({ pct: 1 })], 5);
  assert.equal(render(r, { headlineOnly: true }), r.headline);
});

test("a rendered report starts and ends with text, not blank lines", () => {
  const out = render(report([row({ pct: 10 })], 5));
  assert.equal(out, out.trim());
  assert.ok(!out.includes("\n\n\n"));
});

test("a non-finite change reads as a dash in the table", () => {
  const [, , body] = table([row({ now: NaN, pct: NaN })]).split("\n");
  assert.ok(body.includes("| NaN | — |"), body);
});

// The whole script against a trimmed gungraun run whose numbers were edited
// to show each part of the report. UPDATE_GOLDEN=1 rewrites the expected
// output; review the change before committing it.
test("the report for a sample run matches the golden file", async () => {
  const dir = `${REPO}/scripts/ts/testdata`;
  const golden = `${dir}/bench-report.md.golden`;
  const { code, stdout, stderr } =
    await $`${process.execPath} ${`${REPO}/scripts/ts/bench-report.ts`} ${`${dir}/bench-run.jsonl`}`
      .quiet()
      .noThrow();
  assert.equal(code, 0, stderr);
  if (process.env.UPDATE_GOLDEN) await writeFile(golden, stdout);
  assert.equal(stdout, await readFile(golden, "utf8"));
});
