#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";

import * as z from "zod";

import {
  duvetReport,
  entries,
  type Report,
  requirementsDir,
  SectionId,
  SpecId,
  specSource,
  type Status,
} from "./lib/duvet.ts";
import { type Outcome, type Recorded, Results } from "./lib/interlock.ts";
import { readJson } from "./lib/json.ts";
import {
  code,
  htmlText,
  join,
  link,
  type Markdown,
  markup,
  table,
  text,
} from "./lib/markdown.ts";
import { REPO } from "./lib/run.ts";

interface Stats {
  total: number;
  complete: number;
  citations: number;
  tests: number;
  exceptions: number;
  todos: number;
}

const EMPTY = (): Stats => ({
  total: 0,
  complete: 0,
  citations: 0,
  tests: 0,
  exceptions: 0,
  todos: 0,
});

const record = (stats: Stats, status: Status) => {
  const spec = status.spec;
  const complete =
    (spec === status.citation && spec === status.test) ||
    spec === status.implication;
  stats.total += 1;
  if (!status.incomplete && (complete || spec === status.exception)) {
    stats.complete += 1;
  }
  if (status.citation) stats.citations += 1;
  if (status.test) stats.tests += 1;
  if (status.exception) stats.exceptions += 1;
  if (status.todo) stats.todos += 1;
};

// The section of each specification that restates its requirements as a
// summary. Parsed so that a mistyped URL or section fails as the script loads.
const SUMMARY_SECTIONS = z.record(SpecId, SectionId).parse({
  "https://www.rfc-editor.org/rfc/rfc4787": "section-12",
  "https://www.rfc-editor.org/rfc/rfc5382": "section-8",
  "https://www.rfc-editor.org/rfc/rfc5508": "section-9",
});

const summaryRequirements = async (id: SpecId): Promise<number> => {
  const section = SUMMARY_SECTIONS[id];
  if (!section) return 0;
  const path = `${REPO}/${requirementsDir(id)}/${section}.toml`;
  try {
    const text = await readText(path);
    return text.split("\n").filter((line) => line === "[[spec]]").length;
  } catch {
    return 0;
  }
};

const BANDS = [
  { from: 0.75, cell: "🟩" },
  { from: 0.5, cell: "🟨" },
  { from: 0.25, cell: "🟧" },
  { from: 0, cell: "🟥" },
] as const;

const bar = (part: number, whole: number): string => {
  const ratio = whole ? part / whole : 0;
  const filled = part && whole ? Math.max(1, Math.round(10 * ratio)) : 0;
  const { cell } = BANDS.find((band) => ratio >= band.from) ?? BANDS[3];
  const percent = whole ? (100 * ratio).toFixed(1) : "0.0";
  return `${cell.repeat(filled)}${"⬜".repeat(10 - filled)} ${percent}%`;
};

/**
 * A specification's name: an RFC's number, a Markdown specification's title
 * if known, or else where the specification lives.
 */
const specName = (id: SpecId, title?: string): string => {
  const source = specSource(id);
  if (source.kind === "file") return title ?? source.path;
  const rfc = /rfc(\d+)$/.exec(source.url.pathname);
  if (rfc) return `RFC ${rfc[1]}`;
  return title ?? `${source.url.host}${source.url.pathname}`;
};

/**
 * Where a GitHub Actions run's files can be read, or null outside one. A
 * relative link in a job summary leads nowhere, so a Markdown specification
 * is linked at the commit the run checked out.
 */
export const blobBase = (env: NodeJS.ProcessEnv): string | null => {
  const { GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_SHA } = env;
  return GITHUB_SERVER_URL && GITHUB_REPOSITORY && GITHUB_SHA
    ? `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/blob/${GITHUB_SHA}`
    : null;
};

/** A link to a specification, or one of its sections. */
const specHref = (
  id: SpecId,
  section: SectionId | null,
  blob: string | null,
): string => {
  const source = specSource(id);
  const where =
    source.kind === "url"
      ? id
      : blob === null
        ? source.path
        : `${blob}/${source.path}`;
  return section === null ? where : `${where}#${section}`;
};

const sectionName = (id: SectionId) =>
  id.replace(/^section-/, "").replace(/^appendix-/, "");

const VERDICT = {
  held: "✅ held",
  decorative: "❌ decorative",
  uncovered: "❌ uncovered",
  stale: "❌ stale",
  failing: "❌ failing",
  error: "⚠️ error",
  "no-mutants": "⚠️ no mutants",
  unsupported: "⚠️ unsupported",
} as const satisfies Record<Outcome, string>;

const readText = (path: string) => readFile(path, "utf8");

const options = (argv: string[]) => {
  const { values } = parseArgs({
    args: argv,
    options: {
      // Keep output in this checkout to avoid collisions between concurrent
      // CI jobs sharing the runner's /tmp.
      json: { type: "string", default: `${REPO}/target/duvet-summary.json` },
      results: { type: "string", default: "" },
      help: { type: "boolean", default: false },
    },
  });
  return values;
};

const COMPLIANCE_COLUMNS = [
  { head: "Specification" },
  { head: "Requirements", align: "right" },
  { head: "Complete", align: "right" },
  { head: "Cited", align: "right" },
  { head: "Tested", align: "right" },
  { head: "TODO", align: "right" },
  { head: "Exceptions", align: "right" },
  { head: "Coverage" },
] as const;

const statsCells = (stats: Stats, wrap: (n: number) => Markdown) => [
  wrap(stats.total),
  wrap(stats.complete),
  wrap(stats.citations),
  wrap(stats.tests),
  wrap(stats.todos),
  wrap(stats.exceptions),
  text(bar(stats.complete, stats.total)),
];

/**
 * The compliance section: per specification, how many requirements are
 * cited, tested and complete. Null when duvet matched no requirement.
 */
export const complianceSection = async (
  report: Report,
  blob: string | null = blobBase(process.env),
): Promise<Markdown | null> => {
  const total = EMPTY();
  const rows: Markdown[][] = [];
  let restated = 0;
  for (const [id, spec] of entries(report.specifications)) {
    restated += await summaryRequirements(id);
    const stats = EMPTY();
    for (const requirement of spec.requirements) {
      const status = report.statuses[requirement];
      if (status) record(stats, status);
    }
    if (!stats.total) continue;
    for (const key of Object.keys(stats) as (keyof Stats)[]) {
      total[key] += stats[key];
    }
    rows.push([
      link(text(specName(id, spec.title)), specHref(id, null, blob)),
      ...statsCells(stats, text),
    ]);
  }
  if (!total.total) return null;
  rows.push([markup`**all**`, ...statsCells(total, (n) => markup`**${n}**`)]);

  const sections = [
    markup`## Specification compliance`,
    table(COMPLIANCE_COLUMNS, rows),
  ];
  if (restated) {
    const share = text(((100 * restated) / total.total).toFixed(0));
    sections.push(
      markup`> ${restated} of the ${total.total} requirements above (${share}%) are the summary-section restatements. They are uncitable by convention -- the normative copy carries the annotation -- so they are a permanent floor under every "incomplete" count here, not work outstanding.`,
    );
  }
  return join(sections, "\n\n");
};

const NOT_RUN = markup`The interlock has not run for this summary, so no citation here is known to be more than a comment. Run \`just spec-interlock --results <path>\` and pass it with \`--results\`.`;

const INTERLOCK_COLUMNS = [
  { head: "Requirement" },
  { head: "Implementation" },
  { head: "Tests" },
  { head: "Verdict" },
] as const;

const where = (r: Recorded) =>
  markup`${text(specName(r.spec))} §${text(sectionName(r.section))}`;

/** What a list of mutants means, and the mutants, or nothing if none. */
const mutantList = (title: Markdown, mutants: readonly string[]) =>
  mutants.length
    ? [
        title,
        join(
          mutants.map((m) => markup`- ${code(m)}`),
          "\n",
        ),
      ]
    : [];

/** The details of one requirement that did not simply hold. */
const details = (r: Recorded): Markdown | null => {
  const notes = [...r.missed, ...r.accepted.map((a) => a.mutant)];
  if (r.outcome === "held" && !r.accepted.length) return null;
  if (!notes.length && !r.detail) return null;
  const summary = `${specName(r.spec)} §${sectionName(r.section)} (requirement ${r.index}) -- ${VERDICT[r.outcome]}`;
  const parts = [
    markup`<details><summary>${htmlText(summary)}</summary>`,
    ...(r.detail ? [text(r.detail)] : []),
    ...mutantList(
      markup`Survivors the tests never reach -- give them a different input:`,
      r.unreached,
    ),
    ...mutantList(
      markup`Survivors the tests run straight through -- give them a different assertion:`,
      r.tolerated,
    ),
    ...(r.accepted.length
      ? [
          markup`Accepted, with the reason recorded in \`.duvet/accepted-mutants.toml\`:`,
          join(
            r.accepted.map((a) => markup`- ${code(a.mutant)} -- ${a.reason}`),
            "\n",
          ),
        ]
      : []),
    markup`</details>`,
  ];
  return join(parts, "\n\n");
};

/** The interlock section: whether each requirement's cited tests notice a change to its cited code. */
export const interlockSection = (
  recorded: readonly Recorded[],
  blob: string | null = blobBase(process.env),
): Markdown => {
  const rank = (r: Recorded) =>
    r.outcome === "held" ? 2 : r.outcome === "decorative" ? 0 : 1;
  const sorted = [...recorded].sort(
    (a, b) => rank(a) - rank(b) || Number(a.index) - Number(b.index),
  );
  const held = sorted.filter((r) => r.outcome === "held").length;
  const rows = sorted.map((r) => [
    markup`${link(where(r), specHref(r.spec, r.section, blob))}<br>${code(`--only ${r.index}`)}`,
    join(r.implementations.map(code), "<br>"),
    join(r.tests.map(code), "<br>"),
    text(VERDICT[r.outcome]),
  ]);
  return join(
    [
      markup`${held} of ${sorted.length} requirements carrying both citations hold them: the cited tests notice a change to the cited code.`,
      table(INTERLOCK_COLUMNS, rows),
      ...sorted.flatMap((r) => details(r) ?? []),
    ],
    "\n\n",
  );
};

const main = async (): Promise<number> => {
  const args = options(process.argv.slice(2));
  if (args.help) {
    console.log("usage: duvet-summary.ts [--results <path>] [--json <path>]");
    console.log(
      "  --results takes what `spec-interlock.ts --results` wrote; without it the",
    );
    console.log("  interlock table says the run has not happened rather than");
    console.log("  reporting citations nobody has checked as though they held");
    return 0;
  }

  let report: Report;
  try {
    report = await duvetReport(args.json);
  } catch (e) {
    console.error(`error: ${(e as Error).message}\nnothing to summarise`);
    return 1;
  }
  const compliance = await complianceSection(report);
  if (compliance === null) {
    console.error(
      "error: duvet matched no requirement in this tree; there is nothing to summarise",
    );
    return 1;
  }
  const interlock = args.results
    ? interlockSection((await readJson(Results, args.results)).requirements)
    : NOT_RUN;
  console.log(
    join([compliance, markup`## Citation interlock`, interlock], "\n\n"),
  );
  return 0;
};

if (import.meta.main) process.exitCode = await main();
