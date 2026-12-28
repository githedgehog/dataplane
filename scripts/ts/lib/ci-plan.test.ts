// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as fc from "fast-check";

import { parse } from "yaml";

import {
  SCHEDULES,
  type Trigger,
  jobNames,
  parallelism,
  phasesOf,
  plannedJobs,
  profilesOf,
} from "./ci-plan.ts";

const NIGHTLY = "22 1 * * 1-6";
const WEEKLY = "22 1 * * 0";

const trigger = (event: string, more: Partial<Trigger> = {}): Trigger => ({
  event,
  ref: "refs/heads/main",
  schedule: "",
  labels: [],
  changed: [],
  skipVlab: false,
  runHlab: false,
  ...more,
});
const pullRequest = (...labels: string[]) =>
  plannedJobs(trigger("pull_request", { labels }));
const queue = plannedJobs(trigger("merge_group"));

const WORKFLOW = readFileSync(
  new URL("../../../.github/workflows/dev.yml", import.meta.url),
  "utf8",
);

const LABELS = [
  "bug",
  "ci:-upgrade",
  "ci:-vlab",
  "ci:+check-each",
  "ci:+concurrency",
  "ci:+cross",
  "ci:+cross/full",
  "ci:+hlab",
  "ci:+merge-ready",
  "ci:+miri",
  "ci:+nightly",
  "ci:+sanitize",
  "ci:+test/all-profiles",
  "ci:+vlab",
  "ci:+wasm",
];
const someLabels = fc.subarray(LABELS);
const someChanges = fc.subarray(["nix/profiles.nix", "Cargo.lock", "a.rs"]);
const anyTrigger: fc.Arbitrary<Trigger> = fc.oneof(
  fc
    .record({ labels: someLabels, changed: someChanges })
    .map((more) => trigger("pull_request", more)),
  someChanges.map((changed) => trigger("merge_group", { changed })),
  fc
    .constantFrom("refs/heads/main", "refs/heads/release/v0.41", "refs/tags/v1")
    .map((ref) => trigger("push", { ref })),
  fc
    .constantFrom(...Object.keys(SCHEDULES))
    .map((schedule) => trigger("schedule", { schedule })),
  fc
    .record({ skipVlab: fc.boolean(), runHlab: fc.boolean() })
    .map((more) => trigger("workflow_dispatch", more)),
);

test("each phase runs its jobs", () => {
  assert.deepEqual(pullRequest(), [
    "coverage/debug",
    "fuzz",
    "image/debug",
    "wasm",
  ]);
  assert.deepEqual(queue, [
    "check-each",
    "concurrency",
    "coverage/debug",
    "image/debug",
    "image/release",
    "sanitize",
    "vlab",
    "vlab/upgrade",
    "wasm",
  ]);
  assert.deepEqual(plannedJobs(trigger("push")), [
    "coverage/debug",
    "image/debug",
    "image/release",
  ]);
  const nightly = plannedJobs(trigger("schedule", { schedule: NIGHTLY }));
  assert.deepEqual(nightly, [
    "cross",
    "cross/full",
    "miri",
    "test/debug",
    "wasm",
  ]);
  assert.deepEqual(
    plannedJobs(trigger("schedule", { schedule: WEEKLY })),
    [...nightly, "test/each", "test/release"].sort(),
  );
});

test("release branches and tags run all but fuzzing and test-each", () => {
  for (const ref of ["refs/heads/release/v0.41", "refs/tags/v0.42.0"]) {
    assert.deepEqual(
      plannedJobs(trigger("push", { ref })),
      jobNames.filter((job) => !["fuzz", "hlab", "test/each"].includes(job)),
    );
  }
});

test("a label adds its job and what that job waits for", () => {
  const added = (label: string) =>
    pullRequest(label).filter((job) => !pullRequest().includes(job));
  assert.deepEqual(added("ci:+miri"), ["miri"]);
  assert.deepEqual(added("ci:+cross"), ["cross"]);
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
  await fc.assert(
    fc.property(someLabels, someChanges, (labels, changed) => {
      const jobs = plannedJobs(
        trigger("pull_request", {
          labels: ["ci:+merge-ready", ...labels],
          changed,
        }),
      );
      const missing = plannedJobs(trigger("merge_group", { changed })).filter(
        (job) => !jobs.includes(job),
      );
      assert.deepEqual(
        missing,
        labels.includes("ci:-vlab") ? ["vlab", "vlab/upgrade"] : [],
      );
    }),
  );
});

test("`ci:+nightly` runs the nightly jobs", () => {
  const jobs = pullRequest("ci:+nightly");
  for (const job of plannedJobs(trigger("schedule", { schedule: NIGHTLY }))) {
    assert.ok(jobs.includes(job), job);
  }
});

test("changes to what everything is built from add the cross builds", () => {
  const cross = (...changed: string[]) =>
    ["pull_request", "merge_group"].map((event) =>
      plannedJobs(trigger(event, { changed })).includes("cross"),
    );
  for (const file of [
    "nix/overlays/dataplane.nix",
    "npins/sources.json",
    "scripts/ts/lib/nix.ts",
    "default.nix",
    "justfile",
    "ci.just",
    "Cargo.lock",
    ".github/workflows/dev.yml",
  ]) {
    assert.deepEqual(cross("README.md", file), [true, true], file);
  }
  for (const file of [
    "net/src/lib.rs",
    "net/Cargo.toml",
    "docs/nix/notes.md",
    ".github/workflows/fuzz.yml",
  ]) {
    assert.deepEqual(cross(file), [false, false], file);
  }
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

test("no job is planned without the jobs it waits for", async () => {
  await fc.assert(
    fc.property(anyTrigger, (run) => {
      const jobs = plannedJobs(run);
      if (jobs.some((job) => job === "hlab" || job.startsWith("vlab"))) {
        assert.ok(jobs.includes("image/release"));
      }
      // GitHub skips a job if one that it needs was skipped.
      if (jobs.some((job) => job.startsWith("cross"))) {
        assert.ok(jobs.includes("cross"));
        assert.ok(jobs.includes("wasm"));
      }
    }),
  );
});

test("an unknown event or schedule is an error, not an empty run", () => {
  assert.throws(() => phasesOf(trigger("pull_request_target")), /no phase/);
  assert.throws(
    () => phasesOf(trigger("schedule", { schedule: "0 0 * * *" })),
    /no phase/,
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
  assert.deepEqual(profilesOf("test", queue), []);
  assert.deepEqual(profilesOf("image", queue), ["debug", "release"]);
  assert.deepEqual(profilesOf("image", pullRequest()), ["debug"]);
});

test("only runs that hold up a merge use several runners per matrix", () => {
  assert.equal(parallelism(trigger("merge_group")), 4);
  assert.equal(parallelism(trigger("pull_request")), 1);
});

test("dev.yml's schedules are the ones that have phases", () => {
  const { on } = parse(WORKFLOW) as {
    on: { schedule: { cron: string }[] };
  };
  assert.deepEqual(
    on.schedule.map(({ cron }) => cron).sort(),
    Object.keys(SCHEDULES).sort(),
  );
});

test("dev.yml asks only for jobs that the plan knows", () => {
  const asked = [
    ...WORKFLOW.matchAll(
      /contains\(\s*fromJSON\(needs\.plan\.outputs\.jobs\),([^)]*)\)/g,
    ),
  ].flatMap(([, names = ""]) =>
    [...names.matchAll(/'([^']*)'/g)].map(([, name = ""]) => name),
  );
  const matrices = jobNames.filter((job) =>
    /^(image|test)\/(debug|release)$/.test(job),
  );
  assert.deepEqual([...new Set([...asked, ...matrices])].sort(), jobNames);
});
