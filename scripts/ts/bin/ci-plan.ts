#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Plan dev.yml's jobs from the environment its `plan` job sets, and write the
// result as step outputs. See lib/ci-plan.ts for why this imports so little.

import { execFileSync } from "node:child_process";

import {
  type Trigger,
  parallelism,
  phasesOf,
  plannedJobs,
  profilesOf,
} from "../lib/ci-plan.ts";
import * as ci from "../lib/ci.ts";

const {
  EVENT = "",
  REF = "",
  SCHEDULE = "",
  LABELS = "",
  BASE = "",
  SKIP_VLAB,
  RUN_HLAB,
} = process.env;

/** The files that differ between commit `base` and the checkout. */
const changedSince = (base: string): string[] =>
  execFileSync(
    "git",
    // Finding renames would fetch file contents, which the checkout leaves out.
    ["diff", "--name-only", "--no-renames", "-z", base, "HEAD", "--"],
    { encoding: "utf8", maxBuffer: 1 << 28 },
  )
    .split("\0")
    .filter((file) => file !== "");

const trigger: Trigger = {
  event: EVENT,
  ref: REF,
  schedule: SCHEDULE,
  // `null` unless a pull request started the run.
  labels: (JSON.parse(LABELS || "null") as string[] | null) ?? [],
  changed: BASE === "" ? [] : changedSince(BASE),
  skipVlab: SKIP_VLAB === "true",
  runHlab: RUN_HLAB === "true",
};
const jobs = plannedJobs(trigger);

console.log(`phases: ${phasesOf(trigger).join(", ")}`);
const outputs = {
  jobs,
  images: profilesOf("image", jobs),
  tests: profilesOf("test", jobs),
  parallel: parallelism(trigger),
};
for (const [name, value] of Object.entries(outputs)) {
  console.log(`${name}: ${JSON.stringify(value)}`);
  await ci.setOutput(name, JSON.stringify(value));
}
