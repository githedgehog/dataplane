#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage-guided fuzz campaigns:
//
//   fuzz.ts <settings flags> -- archive <fuzz flags> -- <package> <time> [nextest arguments...]
//   fuzz.ts <settings flags> -- calibrate <campaign root> <calibration file>
//
// `archive` exits with nextest's status.

import { calibrateFrom, fuzzArchive, parseArchiveArgs } from "../lib/fuzz.ts";
import { runMain } from "../lib/main.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";

await runMain("fuzz", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [command, ...args] = rest;
  switch (command) {
    case "archive": {
      const { options, pkg, time, nextestArgs } = parseArchiveArgs(args);
      return fuzzArchive(settings, options, pkg, time, nextestArgs);
    }
    case "calibrate": {
      const [root, file, ...extra] = args;
      if (!root || !file || extra.length > 0) {
        throw new SettingsError(
          "calibrate takes <campaign root> <calibration file>",
        );
      }
      await calibrateFrom(root, file);
      return 0;
    }
    default:
      throw new SettingsError(
        `unknown command ${JSON.stringify(command ?? "")}: use archive or calibrate`,
      );
  }
});
