// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { test } from "node:test";

import {
  blobBase,
  complianceSection,
  interlockSection,
} from "./duvet-summary.ts";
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
    null,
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
  assert.equal(await complianceSection(report({}), null), null);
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
  const section = `${interlockSection(requirements, null)}\n`;
  if (process.env.UPDATE_GOLDEN) await writeFile(golden, section);
  assert.equal(section, await readFile(golden, "utf8"));
});

const localReport = () =>
  readJson(Report, `${REPO}/scripts/ts/testdata/duvet-local-spec.json`);

test("a Markdown specification is named by its title and linked at the run's commit", async () => {
  const blob = "https://github.com/o/r/blob/abc123";
  const section = await complianceSection(await localReport(), blob);
  assert.ok(
    section?.includes(
      "| [Widget behaviour](https://github.com/o/r/blob/abc123/specs/widget.md) |",
    ),
    section ?? "null",
  );
  assert.ok(
    section?.includes("| [RFC 6935](https://www.rfc-editor.org/rfc/rfc6935) |"),
  );
});

test("outside GitHub Actions a Markdown specification is linked by its path", async () => {
  const section = await complianceSection(await localReport(), null);
  assert.ok(section?.includes("| [Widget behaviour](specs/widget.md) |"));
});

test("an interlock row links a Markdown specification's section by its heading", () => {
  const [held] = Results.parse({
    requirements: [
      {
        index: "1",
        spec: "specs/widget.md",
        section: "barring-things",
        outcome: "held",
        implementations: ["app/src/lib.rs:3-4"],
        tests: ["bars_once"],
        caught: 1,
        missed: [],
        unreached: [],
        tolerated: [],
        accepted: [],
        unviable: 0,
        timeout: 0,
      },
    ],
  }).requirements;
  const section = interlockSection(
    [held],
    "https://github.com/o/r/blob/abc123",
  );
  assert.ok(
    section.includes(
      "[specs/widget.md §barring-things](https://github.com/o/r/blob/abc123/specs/widget.md#barring-things)",
    ),
    section,
  );
});

test("blobBase needs the server, the repository and the commit", () => {
  assert.equal(
    blobBase({
      GITHUB_SERVER_URL: "https://github.com",
      GITHUB_REPOSITORY: "o/r",
      GITHUB_SHA: "abc123",
    }),
    "https://github.com/o/r/blob/abc123",
  );
  assert.equal(
    blobBase({ GITHUB_REPOSITORY: "o/r", GITHUB_SHA: "abc123" }),
    null,
  );
});
