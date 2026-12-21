// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { test } from "node:test";

import { complianceSection, interlockSection } from "./duvet-summary.ts";
import { Report } from "./lib/duvet.ts";
import { Results } from "./lib/interlock.ts";
import { readJson } from "./lib/json.ts";
import { REPO } from "./lib/run.ts";

const report = (statuses: Record<string, object>) =>
  Report.parse({
    specifications: {
      "https://example.org/spec": {
        requirements: Object.keys(statuses).map(Number),
      },
    },
    annotations: [],
    statuses,
  });

test("compliance counts a cited and tested requirement as complete", async () => {
  const section = await complianceSection(
    report({ "0": { spec: 1, citation: 1, test: 1 }, "1": { spec: 1 } }),
  );
  assert.ok(
    section?.includes(
      "| [example.org/spec](https://example.org/spec) | 2 | 1 | 1 | 1 | 0 | 0 |",
    ),
    section ?? "null",
  );
  assert.ok(section?.includes("| **all** | **2** | **1** |"));
});

test("compliance is null when duvet matched no requirement", async () => {
  assert.equal(await complianceSection(report({})), null);
});

// A synthetic results file whose mutants, detail and reason need escaping.
// UPDATE_GOLDEN=1 rewrites the expected output; review it before committing.
test("the interlock section for sample results matches the golden file", async () => {
  const dir = `${REPO}/scripts/ts/testdata`;
  const golden = `${dir}/duvet-interlock.md.golden`;
  const { requirements } = await readJson(
    Results,
    `${dir}/interlock-results.json`,
  );
  const section = `${interlockSection(requirements)}\n`;
  if (process.env.UPDATE_GOLDEN) await writeFile(golden, section);
  assert.equal(section, await readFile(golden, "utf8"));
});
