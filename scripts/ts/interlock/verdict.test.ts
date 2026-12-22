// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { RequirementId, SectionId, SourcePath, SpecId } from "../lib/duvet.ts";
import { Markdown } from "../lib/markdown.ts";
import type { Accepted } from "./accepted.ts";
import type { LineCounts } from "./cargo.ts";
import { type Buckets, type Mutant, parseMutant } from "./mutants.ts";
import type { CitedRequirement } from "./source.ts";
import { classify, describe, toRecorded, uncovered } from "./verdict.ts";

const path = SourcePath.parse("a/src/lib.rs");

const requirement: CitedRequirement = {
  index: RequirementId.parse("7"),
  spec: SpecId.parse("https://example.org/spec"),
  section: SectionId.parse("section-1"),
  implementations: [{ path, start: 10, end: 13 }],
  tests: [{ name: "a_test", region: { path, start: 20, end: 25 } }],
};

const mutant = (line: number, what = "replace f -> bool with true"): Mutant =>
  parseMutant(`${path}:${line}:5: ${what}`)!;

const buckets = (b: Partial<Buckets>): Buckets => ({
  caught: [],
  missed: [],
  unviable: [],
  timeout: [],
  ...b,
});

// Line 10 ran, line 11 is executable but never ran, line 12 is not code.
const counts: LineCounts = new Map([
  [
    path,
    new Map([
      [10, 3],
      [11, 0],
    ]),
  ],
]);

const entry: Accepted = {
  spec: requirement.spec,
  section: requirement.section,
  mutant: `${path}: replace < with <= in f`,
  reason: Markdown.parse("Equivalent."),
};

test("every mutant caught holds", () => {
  const result = classify(
    requirement,
    buckets({ caught: [mutant(10)] }),
    counts,
    [],
  );
  assert.equal(result.outcome, "held");
  assert.deepEqual(describe(requirement, result), [
    "    held: 1 of 1 mutants in the cited region caught by a_test",
  ]);
});

test("survivors are split by whether the tests reach their line", () => {
  const result = classify(
    requirement,
    buckets({ caught: [mutant(10)], missed: [mutant(10), mutant(11)] }),
    counts,
    [],
  );
  assert.equal(result.outcome, "decorative");
  const recorded = toRecorded(requirement, result);
  assert.deepEqual(recorded.unreached, [mutant(11).text]);
  assert.deepEqual(recorded.tolerated, [mutant(10).text]);
});

test("without coverage the survivors are unclassified", () => {
  const result = classify(
    requirement,
    buckets({ missed: [mutant(11)] }),
    null,
    [],
  );
  assert.deepEqual(describe(requirement, result), [
    "    DECORATIVE: 1 mutants survive a_test",
    "      (unclassified -- coverage was not collected)",
    `        ${mutant(11).text}`,
  ]);
});

test("an accepted survivor does not count against the requirement", () => {
  const accepted = mutant(11, "replace < with <= in f");
  const result = classify(
    requirement,
    buckets({ caught: [mutant(10)], missed: [accepted] }),
    counts,
    [entry],
  );
  assert.equal(result.outcome, "held");
  assert.deepEqual(describe(requirement, result), [
    "    held: 1 of 2 mutants in the cited region caught by a_test, 1 accepted below",
    `    accepted: ${entry.mutant}`,
    "        Equivalent.",
  ]);
});

test("an entry for another requirement accepts nothing", () => {
  const result = classify(
    requirement,
    buckets({ missed: [mutant(11, "replace < with <= in f")] }),
    counts,
    [{ ...entry, section: SectionId.parse("section-2") }],
  );
  assert.equal(result.outcome, "decorative");
});

test("no testable mutant is its own verdict", () => {
  const result = classify(
    requirement,
    buckets({ unviable: [mutant(10)] }),
    counts,
    [],
  );
  assert.equal(result.outcome, "no-mutants");
  assert.deepEqual(describe(requirement, result), [
    "    NO-MUTANTS: the cited region a/src/lib.rs:10-12 1 unviable and 0 timed out, so none could be tested; the citation cannot be checked this way",
  ]);
});

test("code the tests never run is uncovered, but only with coverage", () => {
  const notRun: LineCounts = new Map([[path, new Map([[11, 0]])]]);
  assert.equal(uncovered(requirement, notRun)?.outcome, "uncovered");
  assert.equal(uncovered(requirement, counts), null);
  assert.equal(uncovered(requirement, null), null);
});

test("a recorded result keeps duvet-summary's field order", () => {
  const result = classify(
    requirement,
    buckets({ caught: [mutant(10)] }),
    counts,
    [],
  );
  assert.deepEqual(Object.keys(toRecorded(requirement, result)), [
    "index",
    "spec",
    "section",
    "outcome",
    "detail",
    "implementations",
    "tests",
    "caught",
    "missed",
    "unreached",
    "tolerated",
    "accepted",
    "unviable",
    "timeout",
  ]);
});
