// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The cargo tools the interlock runs, apart from cargo-mutants: which
// package a file belongs to, which tests exist, and which lines they run.

import { mkdir } from "node:fs/promises";
import { dirname, join, relative } from "node:path";

import * as z from "zod";

import { cargoMetadata } from "../lib/cargo.ts";
import { flattenProfiles, llvmCovTargetDir } from "../lib/coverage.ts";
import { parseJson, readJson } from "../lib/json.ts";
import { $, REPO } from "../lib/run.ts";
import { type Region, regionLines } from "./source.ts";

interface WorkspacePackage {
  name: string;
  /** The package's directory relative to the workspace root. */
  dir: string;
}

let workspace: Promise<WorkspacePackage[]> | undefined;

/** The workspace's packages, deepest directory first; read once. */
const workspacePackages = () =>
  (workspace ??= (async () => {
    const metadata = await cargoMetadata();
    return metadata.packages
      .map(({ name, manifest_path }) => ({
        name,
        dir: relative(metadata.workspace_root, dirname(manifest_path)),
      }))
      .sort((a, b) => b.dir.length - a.dir.length);
  })());

/** The workspace package a repository path belongs to. */
export const packageOf = async (path: string): Promise<string> => {
  const found = (await workspacePackages()).find(
    ({ dir }) => dir === "" || path === dir || path.startsWith(`${dir}/`),
  );
  if (!found) throw new Error(`${path} is in no workspace package`);
  return found.name;
};

/** A nextest filterset selecting exactly the named tests. */
export const testFilterset = (tests: string[]): string =>
  tests.map((name) => `test(/(^|::)${name}$/)`).join(" + ");

// The parts of `cargo nextest list --message-format json` read here.
const TestList = z.object({
  "rust-suites": z.record(
    z.string(),
    z.object({
      testcases: z.record(
        z.string(),
        z.object({ "filter-match": z.object({ status: z.string() }) }),
      ),
    }),
  ),
});

/**
 * The named tests that `pkg` does not have, or null if nextest could not
 * list its tests.
 */
export const missingTests = async (
  pkg: string,
  tests: string[],
): Promise<string[] | null> => {
  const { code, stdout } =
    await $`cargo nextest list -p ${pkg} -E ${testFilterset(tests)} --message-format json`
      .quiet()
      .noThrow();
  if (code !== 0) return null;
  let suites: z.infer<typeof TestList>["rust-suites"];
  try {
    suites = parseJson(TestList, stdout, "cargo nextest list")["rust-suites"];
  } catch (e) {
    console.log(`    warning: ${(e as Error).message}`);
    return null;
  }
  const selected = Object.values(suites).flatMap((suite) =>
    Object.entries(suite.testcases)
      .filter(([, testcase]) => testcase["filter-match"].status === "matches")
      .map(([name]) => name),
  );
  return tests.filter(
    (name) =>
      !selected.some((full) => full === name || full.endsWith(`::${name}`)),
  );
};

// The parts of `cargo llvm-cov report --json` (llvm-cov export) read here.
const CoverageReport = z.object({
  data: z
    .array(
      z.object({
        files: z.array(
          z.object({
            filename: z.string(),
            // [line, column, count, has count, region entry, gap region]
            segments: z.array(
              z.tuple(
                [z.number().int(), z.number().int(), z.number(), z.boolean()],
                z.unknown(),
              ),
            ),
          }),
        ),
      }),
    )
    .min(1),
});

/**
 * How often each executable line ran, by path and line number. A line
 * without an entry has no code coverage can count, such as a comment.
 */
export type LineCounts = Map<string, Map<number, number>>;

/** How often `line` of `path` ran, or undefined if it is not executable. */
export const timesRun = (counts: LineCounts, path: string, line: number) =>
  counts.get(path)?.get(line);

/**
 * Run `tests` of `pkg` under coverage and count how often each line of
 * `paths` ran. Null, with a warning printed, if a step fails; the
 * interlock then goes on without coverage.
 */
export const lineCounts = async (
  pkg: string,
  tests: string[],
  paths: string[],
  outDir: string,
  sharedTarget: string,
): Promise<LineCounts | null> => {
  const env = {
    LLVM_COV: join(REPO, "devroot", "bin", "llvm-cov"),
    LLVM_PROFDATA: join(REPO, "devroot", "bin", "llvm-profdata"),
    CARGO_TARGET_DIR: sharedTarget,
  };
  await mkdir(outDir, { recursive: true });

  const step = async (args: string[]) => {
    const { code, stderr } = await $`cargo ${args}`.env(env).quiet().noThrow();
    if (code !== 0) {
      console.log(`    warning: coverage step \`${args.join(" ")}\` failed`);
      const tail = stderr.trim().split("\n").slice(-3).join("\n        ");
      if (tail) console.log(`        ${tail}`);
    }
    return code === 0;
  };

  const targetDir = await llvmCovTargetDir(env);
  const flatten = async () => {
    try {
      await flattenProfiles(targetDir);
      return true;
    } catch (e) {
      console.log(`    warning: VM tests' profiles unreadable: ${e}`);
      return false;
    }
  };

  const jsonPath = join(outDir, "coverage.json");
  const ok =
    (await flatten()) &&
    (await step(["llvm-cov", "clean", "--workspace", "--profraw-only"])) &&
    (await step([
      "llvm-cov",
      "--no-report",
      "--branch",
      "nextest",
      "-p",
      pkg,
      "-E",
      testFilterset(tests),
    ])) &&
    (await flatten()) &&
    // No `--failure-mode=all`, as `just coverage` has: without a damaged
    // profile, code only its test runs would look like code no test reaches.
    (await step(["llvm-cov", "report", "--json", "--output-path", jsonPath]));
  if (!ok) return null;

  let report: z.infer<typeof CoverageReport>;
  try {
    report = await readJson(CoverageReport, jsonPath);
  } catch (e) {
    console.log(`    warning: coverage report unreadable: ${e}`);
    return null;
  }
  const counts: LineCounts = new Map();
  for (const file of report.data[0].files) {
    // A whole path component: `src/lib.rs` is not `other_src/lib.rs`.
    const path = paths.find(
      (p) => file.filename === p || file.filename.endsWith(`/${p}`),
    );
    if (!path) continue;
    const lines = counts.get(path) ?? new Map<number, number>();
    for (const [line, _column, count, hasCount] of file.segments) {
      if (!hasCount) continue;
      lines.set(line, Math.max(lines.get(line) ?? 0, count));
    }
    counts.set(path, lines);
  }
  return counts;
};

/** The executable lines of `regions`, and how many of them ran. */
export const regionCoverage = (counts: LineCounts, regions: Region[]) => {
  const executable = regions.flatMap((r) =>
    regionLines(r)
      .map((line) => timesRun(counts, r.path, line))
      .filter((n) => n !== undefined),
  );
  return {
    executable: executable.length,
    executed: executable.filter((n) => n > 0).length,
  };
};
