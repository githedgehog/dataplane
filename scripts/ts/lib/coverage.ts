// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage of a Nix-built test archive: run it on this machine, then turn
// the raw profiles into lcov, HTML and a summary. And where `just coverage`'s
// cargo llvm-cov leaves its raw profiles.

import { readdir, rename, rm, stat } from "node:fs/promises";
import { join } from "node:path";

import * as z from "zod";

import { parseJson } from "./json.ts";
import { fatal } from "./main.ts";
import { $ } from "./run.ts";

/**
 * Checks the source prefix default.nix recorded beside the archive. llvm-cov
 * resolves a relative remap against this worktree (`--compilation-dir`); an
 * absolute one would point into the vanished build sandbox.
 */
export const checkSourcePrefix = (prefix: string): void => {
  if (prefix.startsWith("/")) {
    fatal(
      `source prefix ${prefix} is absolute; coverage expects a relative remap`,
    );
  }
};

/**
 * `lcov` with the `SF:` paths under `root` made relative to it, as Codecov
 * wants. Fails if a path outside `root` survives or no source is left: a
 * filter that matches nothing reports full coverage of an empty set, which
 * reads as success everywhere downstream.
 */
export const repoRelativeLcov = (lcov: string, root: string): string => {
  const prefix = `SF:${root}/`;
  const lines = lcov
    .split("\n")
    .map((line) =>
      line.startsWith(prefix) ? `SF:${line.slice(prefix.length)}` : line,
    );
  const absolute = lines.filter((line) => line.startsWith("SF:/"));
  if (absolute.length > 0) {
    fatal(
      `absolute paths survived the ${root} rewrite:\n${absolute.slice(0, 5).join("\n")}`,
    );
  }
  if (!lines.some((line) => line.startsWith("SF:"))) {
    fatal(
      `no workspace sources in the report; the ${root} filter matched nothing`,
    );
  }
  return lines.join("\n");
};

/**
 * llvm-cov's object arguments: the first binary bare, the rest each after
 * `-object`.
 */
export const objectArgs = (binaries: readonly string[]): string[] => {
  const [first, ...others] = binaries;
  if (first === undefined) {
    return fatal("the archive lists no test binaries");
  }
  return [first, ...others.flatMap((b) => ["-object", b])];
};

/**
 * Where `cargo llvm-cov` writes the raw profiles of a run with `env`:
 * `CARGO_LLVM_COV_TARGET_DIR`, else llvm-cov-target in cargo's target
 * directory, which `CARGO_TARGET_DIR` or cargo's config may move.
 */
export const llvmCovTargetDir = async (
  env: Record<string, string | undefined> = {},
): Promise<string> => {
  // As the run sees it: this process's environment with `env` over it.
  const set = { ...process.env, ...env }["CARGO_LLVM_COV_TARGET_DIR"];
  if (set !== undefined) {
    return set;
  }
  const { target_directory } = parseJson(
    z.object({ target_directory: z.string() }),
    await $`cargo metadata --no-deps --format-version 1`.env(env).text(),
    "cargo metadata",
  );
  return join(target_directory, "llvm-cov-target");
};

/**
 * The raw profiles under `dir`, at any depth, that hold a profile. n-vm puts
 * a VM test's container-tier and guest profiles in a directory of its own,
 * `vm/<test>-<pid>`, beside the host's; and the container tier's file starts
 * empty, and stays so if that tier dies before it exits.
 */
export const rawProfiles = async (dir: string): Promise<string[]> => {
  const found = [];
  for (const file of await readdir(dir, { recursive: true }).catch(() => [])) {
    const path = join(dir, file);
    if (file.endsWith(".profraw") && (await stat(path)).size > 0) {
      found.push(path);
    }
  }
  return found.sort();
};

/**
 * The directory, beside the other raw profiles, that the end-to-end tests
 * write theirs to if `COVERAGE_SPLIT_E2E` is set: nextest's
 * `corpus-replay-e2e` wrapper sends them there.
 * Which tests those are is `.config/nextest.toml`'s to say.
 */
export const E2E_PROFILES = "e2e";

/** The directories under a profile directory that hold raw profiles. */
const PROFILE_SUBDIRS = [E2E_PROFILES, "vm"] as const;

/**
 * Moves the profiles from under `dir/e2e` and `dir/vm` into `dir` itself,
 * where cargo llvm-cov looks for them (and only there, as it does when it
 * cleans), named for where they came from; and drops what is left. Run before
 * a report, and before a clean so that it takes these too.
 *
 * Only the two directories this workspace writes, not the whole of `dir`:
 * cargo llvm-cov's is also its target directory.
 */
export const flattenProfiles = async (dir: string): Promise<void> => {
  for (const sub of PROFILE_SUBDIRS) {
    const from = join(dir, sub);
    for (const path of await rawProfiles(from)) {
      const name = path.slice(from.length + 1).replaceAll("/", "-");
      await rename(path, join(dir, `${sub}-${name}`));
    }
    await rm(from, { recursive: true, force: true });
  }
};

/**
 * `profiles`, found under `dir`, split into the end-to-end tests' and the
 * rest's, which are the focused tests'.
 */
export const splitProfiles = (
  dir: string,
  profiles: readonly string[],
): { focused: string[]; e2e: string[] } => {
  const e2e = `${join(dir, E2E_PROFILES)}/`;
  return {
    focused: profiles.filter((p) => !p.startsWith(e2e)),
    e2e: profiles.filter((p) => p.startsWith(e2e)),
  };
};
