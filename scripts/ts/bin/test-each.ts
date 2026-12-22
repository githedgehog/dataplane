#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just test-each`: build every package's test archive with Nix and run each
// here with nextest, so a test cannot pass only thanks to another package's
// features. Runs them all, then fails if any failed.
//
//   test-each.ts <settings flags> -- [nix build arguments...]

import * as ci from "../lib/ci.ts";
import { fatal, runMain } from "../lib/main.ts";
import { archivesIn, prepareTests, runArchive } from "../lib/nextest.ts";
import { parseSettings } from "../lib/settings.ts";

await runMain("test-each", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const { outputs, env } = await prepareTests({
    settings,
    target: "tests.pkg",
    nixArgs: rest,
  });
  // This build's archives, not whatever links an earlier one left.
  const archives = await archivesIn(outputs);
  if (archives.length === 0) {
    fatal(`tests.pkg built no test archives (outputs: ${outputs.join(", ")})`);
  }
  const failed: string[] = [];
  for (const archive of archives) {
    if ((await runArchive(archive, settings.filter, env)) !== 0) {
      failed.push(archive);
    }
  }
  for (const archive of failed) {
    ci.error(`${archive} failed`);
  }
  console.log(
    `test-each: ${archives.length - failed.length} of ${archives.length} archives passed`,
  );
  return failed.length === 0 ? 0 : 1;
});
