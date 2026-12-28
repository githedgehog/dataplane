// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as fc from "fast-check";

import {
  type Trigger,
  jobNames,
  parallelism,
  plannedJobs,
  profilesOf,
} from "./ci-plan.ts";

const trigger = (event: string, more: Partial<Trigger> = {}): Trigger => ({
  event,
  labels: [],
  skipVlab: false,
  runHlab: false,
  ...more,
});
const pullRequest = (...labels: string[]) =>
  plannedJobs(trigger("pull_request", { labels }));

const LABELS = [
  "bug",
  "ci:-upgrade",
  "ci:-vlab",
  "ci:+check-each",
  "ci:+concurrency",
  "ci:+cross",
  "ci:+cross/full",
  "ci:+fuzz/campaign",
  "ci:+hlab",
  "ci:+merge-ready",
  "ci:+miri",
  "ci:+sanitize",
  "ci:+test/all-profiles",
  "ci:+vlab",
  "ci:+wasm",
];
const someLabels = fc.subarray(LABELS);

test("a pull request without labels runs the quick jobs", () => {
  assert.deepEqual(pullRequest(), ["coverage/debug", "image/debug"]);
});

test("a label adds its job and what that job waits for", () => {
  const added = (label: string) =>
    pullRequest(label).filter((job) => !pullRequest().includes(job));
  assert.deepEqual(added("ci:+miri"), ["miri"]);
  assert.deepEqual(added("ci:+cross"), ["cross", "wasm"]);
  assert.deepEqual(added("ci:+vlab"), [
    "image/release",
    "vlab",
    "vlab/upgrade",
  ]);
  assert.deepEqual(added("ci:+hlab"), ["hlab", "image/release"]);
  // Without its prefix, a label is not ours.
  assert.deepEqual(added("miri"), []);
});

test("`ci:+merge-ready` previews the merge queue", async () => {
  const queue = plannedJobs(trigger("merge_group"));
  await fc.assert(
    fc.property(someLabels, (labels) => {
      const jobs = pullRequest("ci:+merge-ready", ...labels);
      const missing = queue.filter((job) => !jobs.includes(job));
      assert.deepEqual(
        missing,
        labels.includes("ci:-vlab") ? ["vlab", "vlab/upgrade"] : [],
      );
    }),
  );
});

test("a `ci:+` label never removes a job", async () => {
  await fc.assert(
    fc.property(someLabels, fc.constantFrom(...LABELS), (labels, label) => {
      fc.pre(label.startsWith("ci:+"));
      const more = pullRequest(...labels, label);
      for (const job of pullRequest(...labels)) {
        assert.ok(more.includes(job), `${label} removed ${job}`);
      }
    }),
  );
});

test("lab tests always get the release images they install", async () => {
  await fc.assert(
    fc.property(
      fc.record({
        event: fc.constantFrom(
          "pull_request",
          "merge_group",
          "push",
          "workflow_dispatch",
        ),
        labels: someLabels,
        skipVlab: fc.boolean(),
        runHlab: fc.boolean(),
      }),
      (run) => {
        const jobs = plannedJobs(run);
        if (jobs.some((job) => job === "hlab" || job.startsWith("vlab"))) {
          assert.ok(jobs.includes("image/release"));
        }
      },
    ),
  );
});

test("a manual run chooses its lab tests by input", () => {
  const lab = (inputs: Partial<Trigger>) =>
    plannedJobs(trigger("workflow_dispatch", inputs)).filter((job) =>
      /lab/.test(job),
    );
  assert.deepEqual(lab({}), ["vlab", "vlab/upgrade"]);
  assert.deepEqual(lab({ skipVlab: true, runHlab: true }), ["hlab"]);
});

test("matrices take their profiles from the plan", () => {
  assert.deepEqual(profilesOf("test", pullRequest()), []);
  assert.deepEqual(profilesOf("image", pullRequest()), ["debug"]);
  assert.deepEqual(profilesOf("test", plannedJobs(trigger("merge_group"))), [
    "debug",
    "release",
  ]);
});

test("only runs that hold up a merge use several runners per matrix", () => {
  assert.equal(parallelism(trigger("merge_group")), 4);
  assert.equal(parallelism(trigger("pull_request")), 1);
});

test("dev.yml asks only for jobs that the plan knows", () => {
  const workflow = readFileSync(
    new URL("../../../.github/workflows/dev.yml", import.meta.url),
    "utf8",
  );
  const asked = [
    ...workflow.matchAll(
      /contains\(\s*fromJSON\(needs\.plan\.outputs\.jobs\),([^)]*)\)/g,
    ),
  ].flatMap(([, names = ""]) =>
    [...names.matchAll(/'([^']*)'/g)].map(([, name = ""]) => name),
  );
  const matrices = jobNames.filter((job) => /^(image|test)\//.test(job));
  assert.deepEqual([...new Set([...asked, ...matrices])].sort(), jobNames);
});
