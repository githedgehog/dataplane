#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Plan dev.yml's jobs from the environment its `plan` job sets, and write the
// result as step outputs. See lib/ci-plan.ts for why this imports so little.

import {
  type Trigger,
  parallelism,
  plannedJobs,
  profilesOf,
} from "../lib/ci-plan.ts";
import * as ci from "../lib/ci.ts";

const { EVENT = "", LABELS = "", SKIP_VLAB, RUN_HLAB } = process.env;

const trigger: Trigger = {
  event: EVENT,
  // `null` unless a pull request started the run.
  labels: (JSON.parse(LABELS || "null") as string[] | null) ?? [],
  skipVlab: SKIP_VLAB === "true",
  runHlab: RUN_HLAB === "true",
};
const jobs = plannedJobs(trigger);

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
