// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Upgrade Cargo dependencies and report the changes for the pull request.

import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import * as ci from "./ci.ts";
import { fatal } from "./main.ts";
import {
  type Markdown,
  join as joinMarkdown,
  markup,
  table,
  text,
} from "./markdown.ts";
import { $, REPO } from "./run.ts";

/** A requirement `cargo upgrade` would change. */
export interface Upgrade {
  readonly name: string;
  readonly oldReq: string;
  readonly compatible: string;
  readonly latest: string;
  readonly newReq: string;
}

const HEADER = /^name\s+old req\s+compatible\s+latest\s+new req\s*$/;
const RULE = /^=+(\s+=+)*\s*$/;
const COLUMNS = ["old req", "compatible", "latest", "new req"] as const;

/**
 * Use header offsets because aliases and version requirements can contain
 * spaces. Require a value in each column. Keep the first row per package
 * across manifests.
 */
export const parseUpgrades = (output: string): Upgrade[] => {
  const upgrades = new Map<string, Upgrade>();
  let starts: number[] | undefined;
  for (const line of output.split("\n")) {
    if (line.trim() === "" || RULE.test(line)) continue;
    if (HEADER.test(line)) {
      starts = COLUMNS.map((column) => line.indexOf(column));
      continue;
    }
    const cells =
      starts === undefined
        ? []
        : [0, ...starts].map((start, i, all) =>
            line.slice(start, all[i + 1] ?? line.length).trim(),
          );
    const [cell, oldReq, compatible, latest, newReq] = cells;
    const name = cell?.split(" ")[0];
    if (
      cells.some((c) => c === "") ||
      name === undefined ||
      oldReq === undefined ||
      compatible === undefined ||
      latest === undefined ||
      newReq === undefined
    ) {
      fatal(`cargo upgrade printed a row this does not understand: ${line}`);
    }
    if (!upgrades.has(name)) {
      upgrades.set(name, { name, oldReq, compatible, latest, newReq });
    }
  }
  return [...upgrades.values()];
};

/** Omit the upgrade table when only Cargo.lock changed. */
export const pullRequestBody = (upgrades: readonly Upgrade[]): Markdown =>
  upgrades.length === 0
    ? markup``
    : joinMarkdown(
        [
          markup`### :rocket: Upgrades available`,
          table(
            [
              { head: "name" },
              { head: "old req" },
              { head: "compatible" },
              { head: "latest" },
              { head: "new req" },
            ],
            upgrades.map(({ name, oldReq, compatible, latest, newReq }) =>
              [name, oldReq, compatible, latest, newReq].map((cell) =>
                text(cell),
              ),
            ),
          ),
          markup`:warning: This Pull Request was automatically generated and should be carefully reviewed before acceptance. It may introduce **breaking changes**.`,
        ],
        "\n\n",
      );

/** The message of the commit that upgrades `name`, with cargo's report. */
export const commitMessage = (name: string, report: string): string =>
  `bump(cargo)!: bump ${name} (cargo upgrade)\n\n${report}`;

// --- gungraun-runner -----------------------------------------------------------

/** The Nix package for the gungraun runner, which follows gungraun's version. */
const GUNGRAUN_NIX = "nix/pkgs/gungraun-runner/default.nix";

/** A hash no download has, so Nix fails and reports the one it got. */
const FAKE_HASH = `sha256-${"A".repeat(43)}=`;

/** The hash Nix reports a fixed-output derivation's content has. */
export const reportedHash = (buildOutput: string): string | undefined =>
  /^\s*got:\s*(\S+)\s*$/m.exec(buildOutput)?.[1];

/** `nix` with the hash after `key = ` (not `cargoHash` for `hash`) set. */
export const withHash = (nix: string, key: string, hash: string): string => {
  const pattern = new RegExp(`(?<![A-Za-z])${key} = "sha256-[^"]*"`, "g");
  const found = nix.match(pattern)?.length ?? 0;
  if (found !== 1) {
    fatal(`expected one ${key} in ${GUNGRAUN_NIX}, found ${found}`);
  }
  return nix.replace(pattern, `${key} = "${hash}"`);
};

/**
 * Use a placeholder to make Nix report each expected hash. Refresh the
 * source first because the vendored crates depend on it.
 */
export const refreshGungraunRunnerHashes = async (): Promise<void> => {
  const file = join(REPO, GUNGRAUN_NIX);
  const original = await readFile(file, "utf8");
  try {
    await refreshHashes(file);
  } catch (e) {
    // Restore the original hashes if the refresh fails.
    await writeFile(file, original);
    throw e;
  }
};

const refreshHashes = async (file: string): Promise<void> => {
  for (const [key, attr] of [
    ["hash", "src"],
    ["cargoHash", "cargoDeps"],
  ] as const) {
    await writeFile(
      file,
      withHash(await readFile(file, "utf8"), key, FAKE_HASH),
    );
    const build =
      await $`nix-build --no-out-link -A ${`pkgs.pkgsBuildBuild.gungraun-runner.${attr}`}`
        .captureCombined()
        .noThrow();
    const got =
      reportedHash(build.combined) ??
      fatal(
        `gungraun-runner: Nix reported no hash for ${attr}:\n${build.combined}`,
      );
    await writeFile(file, withHash(await readFile(file, "utf8"), key, got));
  }
};

// --- the bump --------------------------------------------------------------------

/** Check tracked files for unstaged changes, or staged ones with `cached`. */
const changed = async (cached = false): Promise<boolean> =>
  (await $`git diff --quiet ${cached ? ["--cached"] : []}`.noThrow()).code !==
  0;

/**
 * Commit the initial lockfile update separately. Each changed package gets
 * one commit across all affected manifests. Report committed upgrades to CI.
 */
export const bumpCargoDeps = async (): Promise<void> => {
  // Avoid committing pre-existing edits to tracked files.
  if ((await changed()) || (await changed(true))) {
    fatal("bump-cargo-deps needs a clean work tree and index");
  }
  const base = await $`git rev-parse HEAD`.text();

  ci.notice("Running cargo update");
  await $`cargo update`;
  if (await changed()) {
    console.log("Found changes after cargo update, creating commit");
    await $`git add Cargo.lock`;
    await $`git commit -sm ${"bump!: regular dependency update"}`;
  }

  ci.notice("Looking for dependencies to upgrade");
  const dryRun = await $`cargo upgrade --incompatible=allow --dry-run`.stdout(
    "inheritPiped",
  );
  const upgrades = parseUpgrades(dryRun.stdout);
  console.log(`Found the following ${upgrades.length} upgrade(s) available:`);
  for (const { name } of upgrades) {
    console.log(name);
  }

  ci.notice("Upgrading packages that need an upgrade (if any), one by one");
  const committed: Upgrade[] = [];
  for (const upgrade of upgrades) {
    const { name } = upgrade;
    console.log(`bump(cargo)!: bump ${name} (cargo upgrade)`);
    const report =
      await $`cargo upgrade --incompatible=allow --package ${name}`.stdout(
        "inheritPiped",
      );
    if (name === "gungraun") {
      await refreshGungraunRunnerHashes();
    }
    // Member manifests can declare their own requirements.
    await $`git add -u -- Cargo.lock ${":(glob)**/Cargo.toml"} ${GUNGRAUN_NIX}`;
    if (!(await changed(true))) {
      ci.warning(`cargo upgrade --package ${name} changed nothing; skipped`);
      continue;
    }
    await $`git commit -s -F -`.stdinText(commitMessage(name, report.stdout));
    committed.push(upgrade);
  }

  if ((await $`git rev-parse HEAD`.text()) === base) {
    return;
  }
  ci.notice("We created the following commits:");
  await $`git log --reverse -p ${`${base}..`}`;

  // Omit dry-run suggestions that produced no changes.
  const body = pullRequestBody(committed);
  await ci.summary(body);
  await ci.setOutput("upgrade", body);
};
