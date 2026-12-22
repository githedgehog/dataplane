#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just build`: build a default.nix attribute with the justfile's settings.
//
//   build.ts <settings flags> -- <target> [nix build arguments...]

import { runMain } from "../lib/main.ts";
import { nixBuild } from "../lib/nix.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";

await runMain("build", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [target, ...extra] = rest;
  if (target === undefined || target === "") {
    throw new SettingsError("no target to build");
  }
  await nixBuild(settings, target, { extra });
  return 0;
});
