#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just coverage`: run the workspace's tests under `cargo llvm-cov` and report
// their coverage under target/nextest/coverage. CI runs `just
// coverage-archive` instead, which covers the Nix-built test archive.
//
//   coverage.ts <settings flags> -- [nextest arguments...]

import { mkdir, readdir } from "node:fs/promises";

import { flattenProfiles, llvmCovTargetDir } from "../lib/coverage.ts";
import { runMain } from "../lib/main.ts";
import { fetchCrates, prepareGateway, testRootsEnv } from "../lib/nextest.ts";
import { $, REPO } from "../lib/run.ts";
import { parseSettings } from "../lib/settings.ts";

await runMain("coverage", async () => {
  const { settings, rest: nextestArgs } = parseSettings(process.argv.slice(2));
  const env = {
    ...testRootsEnv(settings),
    DATAPLANE_TEST_GATEWAY_ROOTFS: await prepareGateway(settings),
    // The toolchain's, which match the compiler that instruments the tests.
    LLVM_COV: `${REPO}/devroot/bin/llvm-cov`,
    LLVM_PROFDATA: `${REPO}/devroot/bin/llvm-profdata`,
  };
  await fetchCrates();

  const targetDir = await llvmCovTargetDir(env);
  // What an interrupted run's VM tests left a level down, the clean would
  // leave too, and the report would count.
  await flattenProfiles(targetDir);
  await $`cargo llvm-cov clean --workspace`.env(env);
  // Report partial coverage before passing on a test failure.
  const tested =
    await $`cargo llvm-cov --no-report --branch nextest ${nextestArgs}`
      .env(env)
      .noThrow();
  await flattenProfiles(targetDir);

  // A failure that ran no test, such as a compile error or a bad flag, left
  // nothing to report; the reports would only bury its exit status.
  const profiles = await readdir(targetDir).catch(() => []);
  if (tested.code !== 0 && !profiles.some((f) => f.endsWith(".profraw"))) {
    return tested.code;
  }

  const out = `${REPO}/target/nextest/coverage`;
  await mkdir(out, { recursive: true });
  // A test killed as it wrote its profile leaves a damaged one: skip it, with
  // a warning, rather than lose the report of all the others. Each process has
  // its own here (`%p`), so no other test is left out with it.
  const report = (args: readonly string[]) =>
    $`cargo llvm-cov report --branch --failure-mode=all ${args}`.env(env);
  await report([`--html`, `--output-dir=${out}`]);
  await report(["--lcov", `--output-path=${out}/lcov.info`]);
  await report(["--codecov", `--output-path=${out}/codecov.json`]);
  await report(["--summary-only"]);

  console.log();
  console.log(
    `html report: ${out}/html/index.html  (\`just serve-coverage\` to browse it)`,
  );
  return tested.code;
});
