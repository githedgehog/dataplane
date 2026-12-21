// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Run cargo-mutants over the cited code and read back what happened to each
// mutant.

import { readFile } from "node:fs/promises";
import { join } from "node:path";

import * as z from "zod";

import { readJson } from "../lib/json.ts";
import { $ } from "../lib/run.ts";
import { testFilterset } from "./cargo.ts";
import { inRegion, type Region } from "./source.ts";
import type { Failure } from "./verdict.ts";

const MUTANT_LINE = /^([^:]+):(\d+):(\d+): /;

/** One mutant, as cargo-mutants lists it. */
export interface Mutant {
  /** As cargo-mutants wrote it: `path:line:column: description`. */
  text: string;
  path: string;
  line: number;
  /**
   * `path: description`, without line and column, so that it names the same
   * mutant after edits elsewhere in the file.
   */
  stable: string;
}

export const parseMutant = (text: string): Mutant | null => {
  const match = MUTANT_LINE.exec(text);
  if (!match) return null;
  const [prefix, path, line] = match;
  return {
    text,
    path,
    line: Number(line),
    stable: `${path}: ${text.slice(prefix.length)}`,
  };
};

/** The mutants cargo-mutants put in each of its buckets. */
export interface Buckets {
  caught: Mutant[];
  missed: Mutant[];
  unviable: Mutant[];
  timeout: Mutant[];
}

/**
 * A regex for cargo-mutants' `--re` that matches only mutants on the lines
 * of `regions`.
 */
export const mutantFilter = (regions: Region[]): string => {
  const byFile = new Map<string, Set<number>>();
  for (const region of regions) {
    const lines = byFile.get(region.path) ?? new Set<number>();
    for (let n = region.start; n < region.end; n += 1) lines.add(n);
    byFile.set(region.path, lines);
  }
  const parts = [...byFile.entries()].sort().map(([path, lines]) => {
    const escaped = path.replaceAll(".", "\\.");
    return `${escaped}:(${[...lines].sort((a, b) => a - b).join("|")}):`;
  });
  return `^(?:${parts.join("|")})`;
};

// The outcomes of a mutant that put it in a bucket.
const TERMINAL = new Set([
  "CaughtMutant",
  "MissedMutant",
  "Timeout",
  "Unviable",
]);

// cargo-mutants' exit statuses for a run that tested every mutant: none
// missed, some missed, some timed out.
const COMPLETED = new Set([0, 2, 3]);

// The parts of cargo-mutants' mutants.out read here.
const MutantOutcomes = z.object({
  outcomes: z.array(
    z.object({
      // "Baseline", or an object describing the mutant.
      scenario: z.unknown(),
      summary: z.string(),
    }),
  ),
});
const GeneratedMutants = z.array(z.unknown());

/**
 * Why a cargo-mutants run that exited with `code` is not evidence, or null
 * if its buckets can be read as results.
 */
const auditRun = async (
  outDir: string,
  code: number,
  tests: string[],
): Promise<Failure | null> => {
  const read = <T extends z.ZodType>(schema: T, name: string) =>
    readJson(schema, join(outDir, "mutants.out", name));
  let all: z.infer<typeof MutantOutcomes>["outcomes"];
  let generated: unknown[];
  try {
    all = (await read(MutantOutcomes, "outcomes.json")).outcomes;
    generated = await read(GeneratedMutants, "mutants.json");
  } catch (e) {
    return {
      outcome: "error",
      detail: `cargo mutants exited ${code} without writing a readable mutants.out (${(e as Error).message}); nothing was measured`,
    };
  }
  const baseline = all.find((o) => o.scenario === "Baseline");
  if (!baseline) {
    return {
      outcome: "error",
      detail: `cargo mutants exited ${code} without recording a baseline; nothing was measured`,
    };
  }
  if (baseline.summary !== "Success") {
    return {
      outcome: "failing",
      detail: `${tests.join(", ")} do not pass against unmutated code (baseline ${baseline.summary}); no mutant says anything until they do`,
    };
  }
  const tested = all.filter((o) => o.scenario !== "Baseline");
  if (tested.length !== generated.length) {
    return {
      outcome: "error",
      detail: `cargo mutants exited ${code} having tested ${tested.length} of the ${generated.length} mutants it generated; the buckets are a partial run`,
    };
  }
  const unclassified = tested.filter((o) => !TERMINAL.has(o.summary));
  if (unclassified.length) {
    const kinds = [...new Set(unclassified.map((o) => o.summary))];
    return {
      outcome: "error",
      detail: `cargo mutants left ${unclassified.length} mutants in ${kinds.join(", ")}, which is not a result this tool knows how to read`,
    };
  }
  if (!COMPLETED.has(code)) {
    return {
      outcome: "error",
      detail: `cargo mutants exited ${code}, which does not mean a completed run; the buckets are not evidence`,
    };
  }
  return null;
};

/** The mutants in one bucket file that fall in `regions`. */
const readBucket = async (
  outDir: string,
  name: keyof Buckets,
  regions: Region[],
): Promise<Mutant[]> => {
  let text: string;
  try {
    text = await readFile(join(outDir, "mutants.out", `${name}.txt`), "utf8");
  } catch {
    return [];
  }
  return text
    .split("\n")
    .map(parseMutant)
    .filter((m) => m !== null)
    .filter((m) => regions.some((r) => inRegion(r, m.path, m.line)));
};

/**
 * Mutate the lines of `regions` in `pkg` and run `tests` against each
 * mutant. The buckets hold only mutants in `regions`.
 */
export const mutate = async (options: {
  pkg: string;
  regions: Region[];
  tests: string[];
  outDir: string;
  jobs: number;
}): Promise<Buckets | Failure> => {
  const { pkg, regions, tests, outDir, jobs } = options;
  const files = [...new Set(regions.map((r) => r.path))].sort();
  const fileArgs = files.flatMap((path) => ["--file", path]);
  const { code } =
    await $`cargo mutants --package ${pkg} --test-tool nextest ${fileArgs} --re ${mutantFilter(regions)} --output ${outDir} --jobs ${jobs} --no-times -- -E ${testFilterset(tests)}`
      .quiet()
      .noThrow();
  const failure = await auditRun(outDir, code, tests);
  if (failure) return failure;
  const [caught, missed, unviable, timeout] = await Promise.all(
    (["caught", "missed", "unviable", "timeout"] as const).map((name) =>
      readBucket(outDir, name, regions),
    ),
  );
  return { caught, missed, unviable, timeout };
};
