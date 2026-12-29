#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The repository checks:
//
//   check.ts <settings flags> -- test-targets
//   check.ts <settings flags> -- lint-wiring
//   check.ts <settings flags> -- advisories <base> <all>
//   check.ts <settings flags> -- push-filter
//   check.ts <settings flags> -- deps-reuse
//
// Each exits 1 if it reported a problem.

import {
  checkAdvisories,
  checkDepsReuse,
  checkLintWiring,
  checkPushFilter,
  checkTestTargets,
} from "../lib/checks.ts";
import { runMain } from "../lib/main.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";

await runMain("check", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [check, ...args] = rest;
  const noArgs = () => {
    if (args.length > 0) {
      throw new SettingsError(`${check} takes no arguments`);
    }
  };
  let problems: number;
  switch (check) {
    case "test-targets":
      noArgs();
      problems = await checkTestTargets();
      break;
    case "lint-wiring":
      noArgs();
      problems = await checkLintWiring();
      break;
    case "push-filter":
      noArgs();
      problems = await checkPushFilter();
      break;
    case "deps-reuse":
      noArgs();
      problems = await checkDepsReuse();
      break;
    case "advisories": {
      const [base, all] = args;
      if (
        base === undefined ||
        base === "" ||
        !["true", "false"].includes(all ?? "")
      ) {
        throw new SettingsError("advisories takes <base> <true|false>");
      }
      problems = await checkAdvisories(settings, all === "true" ? null : base);
      break;
    }
    default:
      throw new SettingsError(
        `unknown check ${JSON.stringify(check ?? "")}: use test-targets, lint-wiring, advisories, push-filter or deps-reuse`,
      );
  }
  return problems === 0 ? 0 : 1;
});
