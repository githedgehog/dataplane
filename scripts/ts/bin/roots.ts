#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just setup-roots` and `just export-scratch-roots`: build the roots tests
// run against, and copy them where the Docker daemon can read them.
//
//   roots.ts <settings flags> -- setup [nix build arguments...]
//   roots.ts <settings flags> -- export [further roots...]

import { runMain } from "../lib/main.ts";
import { exportScratchRoots, setupRoots } from "../lib/roots.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";

await runMain("roots", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [command, ...args] = rest;
  switch (command) {
    case "setup":
      await setupRoots(settings, args);
      return 0;
    case "export":
      await exportScratchRoots(settings, args);
      return 0;
    default:
      throw new SettingsError(
        `unknown command ${JSON.stringify(command ?? "")}; use setup or export`,
      );
  }
});
