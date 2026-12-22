#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just test`: build a test archive with Nix and run it here with nextest.
//
//   test.ts <settings flags> -- <package> [nix build arguments...]
//
// <package> is a workspace package or `tests.all`.

import { fatal, runMain } from "../lib/main.ts";
import {
  onlyArchive,
  prepareTests,
  runArchive,
  testTarget,
} from "../lib/nextest.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";

await runMain("test", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [pkg, ...nixArgs] = rest;
  if (pkg === undefined || pkg === "") {
    throw new SettingsError("no package to test");
  }
  const target = testTarget(pkg);
  const { outputs, env } = await prepareTests({ settings, target, nixArgs });
  return runArchive(
    await onlyArchive(outputs[0] ?? fatal(`${target} built nothing`)),
    settings.filter,
    env,
  );
});
