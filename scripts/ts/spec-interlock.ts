#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Check that each requirement's cited tests notice a change to its cited
// code: mutate the code with cargo-mutants and see which mutants the tests
// catch. See interlock/ for the parts.

import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { parseArgs } from "node:util";

import {
  type Accepted,
  loadAccepted,
  showRequirement,
} from "./interlock/accepted.ts";
import { lineCounts, missingTests, packageOf } from "./interlock/cargo.ts";
import { mutate } from "./interlock/mutants.ts";
import {
  type CitedRequirement,
  citedRequirements,
  showRegion,
  testNames,
} from "./interlock/source.ts";
import {
  classify,
  describe,
  type Failure,
  isFailure,
  type Result,
  toRecorded,
  uncovered,
} from "./interlock/verdict.ts";
import { duvetReport } from "./lib/duvet.ts";
import type { Recorded, Results } from "./lib/interlock.ts";
import { REPO } from "./lib/run.ts";

/**
 * The package holding both the cited code and the cited tests, or why the
 * requirement cannot be checked: the interlock mutates one package at a
 * time, and the tests must exist.
 */
const checkedPackage = async (
  requirement: CitedRequirement,
): Promise<string | Failure> => {
  const pkg = await packageOf(requirement.implementations[0].path);
  const testPackages = new Set(
    await Promise.all(requirement.tests.map((t) => packageOf(t.region.path))),
  );
  if (testPackages.size !== 1 || !testPackages.has(pkg)) {
    return {
      outcome: "unsupported",
      detail: `implementation in ${pkg}, tests in ${[...testPackages].join(", ")}`,
    };
  }
  const missing = await missingTests(pkg, testNames(requirement));
  if (missing === null) {
    return {
      outcome: "error",
      detail: `cargo nextest list failed for ${pkg}; the citation was not checked`,
    };
  }
  if (missing.length) {
    return {
      outcome: "stale",
      detail: `${pkg} has no test named ${missing.join(", ")}`,
    };
  }
  return pkg;
};

/** Check one requirement: its package, coverage, then mutants. */
const check = async (
  requirement: CitedRequirement,
  options: { output: string; jobs: number; known: readonly Accepted[] },
): Promise<Result> => {
  const pkg = await checkedPackage(requirement);
  if (typeof pkg !== "string") return pkg;
  const outDir = join(options.output, `requirement-${requirement.index}`);
  const tests = testNames(requirement);
  const regions = requirement.implementations;
  const counts = await lineCounts(
    pkg,
    tests,
    [...new Set(regions.map((r) => r.path))].sort(),
    outDir,
    join(options.output, "cov-target"),
  );
  const notRun = uncovered(requirement, counts);
  if (notRun) return notRun;
  const buckets = await mutate({
    pkg,
    regions,
    tests,
    outDir,
    jobs: options.jobs,
  });
  if (isFailure(buckets)) return buckets;
  return classify(requirement, buckets, counts, options.known);
};

const heading = (r: CitedRequirement) =>
  `${r.spec}#${r.section} (requirement ${r.index})`;

const printList = (requirements: CitedRequirement[]) => {
  for (const r of requirements) {
    console.log(`${r.spec}#${r.section}  (requirement ${r.index})`);
    for (const region of r.implementations) {
      console.log(`    implementation  ${showRegion(region)}`);
    }
    for (const test of r.tests) {
      console.log(
        `    test            ${test.name}  [${showRegion(test.region)}]`,
      );
    }
    console.log();
  }
  console.log(
    `${requirements.length} requirements carry both an implementation and a test`,
  );
};

const USAGE = [
  "usage: spec-interlock.ts [--list] [--only <requirement>]... [--jobs N]",
  "  [--results <path>] records the verdicts as JSON for scripts/ts/duvet-summary.ts",
  "  results and the instrumented build are kept under target/spec-interlock; the build is",
  "  the expensive part of a run and every requirement in a package reuses it",
];

const options = (argv: string[]) => {
  const { values } = parseArgs({
    args: argv,
    options: {
      list: { type: "boolean", default: false },
      help: { type: "boolean", default: false },
      only: { type: "string", multiple: true, default: [] },
      jobs: { type: "string", default: "4" },
      output: {
        type: "string",
        default: join(REPO, "target", "spec-interlock"),
      },
      json: {
        type: "string",
        default: join(REPO, "target", "duvet-interlock.json"),
      },
      results: { type: "string", default: "" },
    },
  });
  const jobs = Number(values.jobs);
  if (!Number.isInteger(jobs) || jobs < 1) {
    throw new Error(`--jobs ${values.jobs} is not a positive integer`);
  }
  return { ...values, jobs };
};

const main = async (): Promise<number> => {
  const args = options(process.argv.slice(2));
  if (args.help) {
    USAGE.forEach((line) => console.log(line));
    return 0;
  }

  let requirements = await citedRequirements(await duvetReport(args.json));
  if (args.only.length) {
    requirements = requirements.filter((r) => args.only.includes(r.index));
    const unmatched = args.only.filter(
      (id) => !requirements.some((r) => r.index === id),
    );
    if (unmatched.length) {
      console.error(
        `error: no requirement carrying both citations is numbered ${unmatched.join(", ")}; \`--list\` prints the numbers`,
      );
      return 1;
    }
  }
  if (args.list) {
    printList(requirements);
    return 0;
  }
  if (!requirements.length) {
    console.error(
      "error: no requirement carries both an implementation and a test citation; there is nothing to check",
    );
    return 1;
  }

  await mkdir(args.output, { recursive: true });
  const known = await loadAccepted();
  const used = new Set<Accepted>();
  const recorded: Recorded[] = [];
  let failures = 0;
  for (const requirement of requirements) {
    console.log(`==> ${heading(requirement)}`);
    const result = await check(requirement, { ...args, known });
    if (result.outcome !== "held") failures += 1;
    if ("accepted" in result) result.accepted.forEach((e) => used.add(e));
    describe(requirement, result).forEach((line) => console.log(line));
    recorded.push(toRecorded(requirement, result));
  }

  // An entry no survivor matched excuses nothing; only a run over every
  // requirement can tell.
  const stale = known.filter((entry) => !used.has(entry));
  if (stale.length && !args.only.length) {
    failures += stale.length;
    console.log();
    for (const entry of stale) {
      console.log(`STALE ACCEPT: no surviving mutant matches`);
      console.log(`    requirement ${showRequirement(entry)}`);
      console.log(`    mutant      ${entry.mutant}`);
    }
  }

  if (args.results) {
    const results: Results = { requirements: recorded };
    await writeFile(args.results, `${JSON.stringify(results, null, 2)}\n`);
  }

  console.log();
  console.log(
    `${requirements.length - failures}/${requirements.length} requirements hold their citations`,
  );
  return failures ? 1 : 0;
};

process.exitCode = await main();
