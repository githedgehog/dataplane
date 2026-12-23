#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage-guided fuzz campaigns:
//
//   fuzz.ts <settings flags> -- archive <fuzz flags> -- <package> <time> [nextest arguments...]
//
// `archive` exits with nextest's status.

import { fuzzArchive, parseArchiveArgs } from "../lib/fuzz.ts";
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
    default:
      throw new SettingsError(
        `unknown command ${JSON.stringify(command ?? "")}: use archive`,
      );
  }
});
