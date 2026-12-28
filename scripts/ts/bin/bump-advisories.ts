#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just bump-advisories`: update the crates that security advisories name.
//
//   bump-advisories.ts <settings flags> -- <directory>
//
// Exits 1 if an advisory is left, after committing the updates that helped.

import { resolve } from "node:path";

import { bumpAdvisories } from "../lib/bump-advisories.ts";
import * as ci from "../lib/ci.ts";
import { runMain } from "../lib/main.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";

await runMain("bump-advisories", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [dir, ...extra] = rest;
  if (dir === undefined || dir === "" || extra.length > 0) {
    throw new SettingsError("bump-advisories takes a directory");
  }
  const left = await bumpAdvisories(settings, resolve(dir));
  for (const { crate, version, ids } of left) {
    ci.error(
      `no compatible update of ${crate} ${version} fixes ${ids.join(", ")}`,
    );
  }
  return left.length === 0 ? 0 : 1;
});
