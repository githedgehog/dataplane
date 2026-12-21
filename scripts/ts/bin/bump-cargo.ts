#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just bump-cargo-deps` commits upgrades by package.

import { bumpCargoDeps } from "../lib/bump-cargo.ts";
import { runMain } from "../lib/main.ts";

await runMain("bump-cargo-deps", async () => {
  await bumpCargoDeps();
  return 0;
});
