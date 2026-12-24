#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just coverage-archive`: build a test archive with coverage instrumentation,
// run it here, and report its coverage under target/coverage. This, not
// `just coverage`, is what CI runs (`ci::coverage`); using the Nix-built
// archive means local and CI coverage report the same binaries.
//
//   coverage-archive.ts <settings flags> -- <package> [nextest arguments...]
//
// <package> is a workspace package or `tests.all`.

import { constants } from "node:fs";
import { access, mkdir, readFile, rm, writeFile } from "node:fs/promises";

import {
  checkSourcePrefix,
  objectArgs,
  rawProfiles,
  repoRelativeLcov,
  splitProfiles,
} from "../lib/coverage.ts";
import { readJson } from "../lib/json.ts";
import { fatal, runMain } from "../lib/main.ts";
import {
  BinariesMetadata,
  extractedBinaries,
  fetchCrates,
  onlyArchive,
  testRootsEnv,
  testTarget,
} from "../lib/nextest.ts";
import { nixBuildOutputs } from "../lib/nix.ts";
import { $, REPO } from "../lib/run.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";
import { shellWords } from "../lib/words.ts";

await runMain("coverage-archive", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [pkg, ...nextestArgs] = rest;
  if (pkg === undefined || pkg === "") {
    throw new SettingsError("no package to cover");
  }
  const target = testTarget(pkg);

  const [built] = await nixBuildOutputs(
    { ...settings, instrument: ["coverage"] },
    target,
  );
  const output = built ?? fatal(`${target} built nothing`);

  const out = `${REPO}/target/coverage`;
  const profraw = `${out}/profraw`;
  const extract = `${out}/extract`;
  await rm(out, { recursive: true, force: true });
  await mkdir(profraw, { recursive: true });
  await mkdir(extract, { recursive: true });

  const archive = await onlyArchive(output);
  const prefixFile = `${output}/source-prefix`;
  const prefix = await readFile(prefixFile, "utf8").catch(() =>
    fatal(`${prefixFile} is missing; the archive predates it, rebuild it`),
  );
  checkSourcePrefix(prefix);

  await fetchCrates();

  // Report partial coverage before passing on a test failure.
  const tested =
    await $`cargo nextest run --archive-file ${archive} --extract-to ${extract} --workspace-remap ${REPO} ${shellWords(settings.filter)} ${nextestArgs}`
      .env({
        ...testRootsEnv(settings),
        // Nextest changes cwd; `%m` also pools compatible profiles across tests.
        LLVM_PROFILE_FILE: `${profraw}/cov-%m.profraw`,
        // Has the `corpus-replay-e2e` wrapper keep the end-to-end tests' apart.
        COVERAGE_SPLIT_E2E: "1",
      })
      .noThrow();

  // The host's, and VM tests' from their container tier and guest.
  const profiles = await rawProfiles(profraw);
  if (profiles.length === 0) {
    fatal(
      `no raw profiles were written; was ${archive} built with instrument=coverage?`,
    );
  }
  // The focused tests' and the end-to-end tests' apart, then together: what
  // the broad tests reach is a different question from what the focused
  // ones do, and neither should hide the other's gaps.
  const sets = Object.entries(splitProfiles(profraw, profiles)).filter(
    ([, set]) => set.length > 0,
  );
  const setData: string[] = [];
  for (const [name, set] of sets) {
    const list = `${out}/profraw.${name}.list`;
    await writeFile(list, `${set.join("\n")}\n`);
    const data = `${out}/coverage.${name}.profdata`;
    // A test killed as it wrote its profile leaves a damaged one: skip it,
    // with a warning, rather than lose the report of all the others.
    await $`llvm-profdata merge -sparse --failure-mode=all ${`--input-files=${list}`} -o ${data}`;
    setData.push(data);
  }
  const profdata = `${out}/coverage.profdata`;
  await $`llvm-profdata merge -sparse ${setData} -o ${profdata}`;

  const binaries = extractedBinaries(
    await readJson(
      BinariesMetadata,
      `${extract}/target/nextest/binaries-metadata.json`,
    ),
    extract,
  );
  for (const binary of binaries) {
    await access(binary, constants.X_OK).catch(() =>
      fatal(`${binary} is listed in the archive metadata but is not present`),
    );
  }
  // Resolve remapped paths against this worktree and keep only its sources,
  // dropping the standard library and native dependencies. llvm-cov ignores
  // a filter path that does not exist, so it must name the real tree.
  const scope = [`--compilation-dir=${REPO}`, ...objectArgs(binaries), REPO];
  const profile = `--instr-profile=${profdata}`;

  const exportLcov = async (data: string, lcov: string) => {
    const { stdout: raw } =
      await $`llvm-cov export --format=lcov ${`--instr-profile=${data}`} ${scope}`.stdout(
        "piped",
      );
    await writeFile(lcov, repoRelativeLcov(raw, REPO));
  };
  const lcov = `${out}/lcov.info`;
  await exportLcov(profdata, lcov);
  // Together, since each takes about as long as the combined one (some 45s
  // for the workspace) and peaks at under 3 GiB.
  await Promise.all(
    sets.map(([name]) =>
      exportLcov(
        `${out}/coverage.${name}.profdata`,
        `${out}/lcov.${name}.info`,
      ),
    ),
  );

  await $`llvm-cov show --format=html ${`--output-dir=${out}/html`} --show-branches=count ${profile} ${scope}`;
  await $`llvm-cov report ${profile} ${scope}`;

  console.log(`lcov report: ${lcov}`);
  console.log(`html report: ${out}/html/index.html`);
  return tested.code;
});
