// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage of a Nix-built test archive: run it on this machine, then turn
// the raw profiles into lcov, HTML and a summary. And where `just coverage`'s
// cargo llvm-cov leaves its raw profiles.

import {
  readdir,
  realpath,
  rename,
  rm,
  rmdir,
  stat,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join, relative, sep } from "node:path";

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
  // cargo llvm-cov takes an empty one for unset.
  if (set !== undefined && set !== "") {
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
 * empty, and stays so if that tier dies before it exits. None if there is no
 * `dir`; a directory that cannot be read is an error, not one without profiles.
 */
export const rawProfiles = async (dir: string): Promise<string[]> => {
  const found = [];
  for (const path of await profileFiles(dir)) {
    if ((await stat(path)).size > 0) {
      found.push(path);
    }
  }
  return found.sort();
};

/** What is under `dir`, at any depth; nothing if there is no `dir`. */
const entriesUnder = (dir: string) =>
  readdir(dir, { recursive: true, withFileTypes: true }).catch(
    (e: NodeJS.ErrnoException) => {
      if (e.code === "ENOENT") return [];
      throw e;
    },
  );

/** The raw profile files under `dir`, empty ones too. */
const profileFiles = async (dir: string): Promise<string[]> =>
  (await entriesUnder(dir))
    .filter((e) => e.isFile() && e.name.endsWith(".profraw"))
    .map((e) => join(e.parentPath, e.name));

/** Whether `path` is `dir` or in it, however either is spelled. */
export const holds = async (dir: string, path: string): Promise<boolean> => {
  const real = (p: string) =>
    realpath(p).catch((e: NodeJS.ErrnoException) => {
      if (e.code === "ENOENT") return undefined;
      throw e;
    });
  const [outer, inner] = [await real(dir), await real(path)];
  // What does not exist holds nothing, and nothing holds it.
  if (outer === undefined || inner === undefined) return false;
  return relative(outer, inner).split(sep)[0] !== "..";
};

/** Whether n-vm made the directory of the raw profile `path`, for one VM test. */
const isVmTests = (path: string): boolean =>
  basename(dirname(dirname(path))) === "vm";

/**
 * Merges the raw `profiles` into `to`, with the list of them beside it.
 *
 * Every process of a test binary shares the host's profile (`%m`), so a damaged
 * one would leave out all of that binary's tests: fail. A VM test has its own,
 * damaged if it was killed as it wrote it: skip that, with a warning, rather
 * than lose the report of all the others.
 */
export const mergeProfiles = async (
  profiles: readonly string[],
  to: string,
): Promise<void> => {
  const merge = async (
    from: readonly string[],
    into: string,
    flags: readonly string[],
  ) => {
    await writeFile(`${into}.list`, `${from.join("\n")}\n`);
    await $`llvm-profdata merge -sparse ${flags} ${`--input-files=${into}.list`} -o ${into}`;
  };
  const host = profiles.filter((p) => !isVmTests(p));
  const vm = profiles.filter(isVmTests);
  if (vm.length === 0) return merge(host, to, []);
  if (host.length > 0) await merge(host, `${to}.host`, []);
  const merged = host.length > 0 ? [`${to}.host`] : [];
  await merge([...merged, ...vm], to, ["--failure-mode=all"]);
};

/**
 * Moves VM tests' profiles from under `dir/vm` into `dir` itself, where cargo
 * llvm-cov looks for them (and only there, as it does when it cleans), named
 * for the test they came from; and drops the empty profiles and directories
 * left. Run before a report, and before a clean so that it takes these too.
 *
 * Only the directory n-vm writes, not the whole of `dir`: cargo llvm-cov's is
 * also its target directory.
 */
export const flattenProfiles = async (dir: string): Promise<void> => {
  const vm = join(dir, "vm");
  for (const path of await rawProfiles(vm)) {
    const name = path.slice(vm.length + 1).replaceAll("/", "-");
    await rename(path, join(dir, `vm-${name}`));
  }
  for (const empty of await profileFiles(vm)) {
    await rm(empty);
  }
  // Deepest first, so that a directory is empty once those in it are gone.
  const dirs = (await entriesUnder(vm))
    .filter((e) => e.isDirectory())
    .map((e) => join(e.parentPath, e.name));
  for (const path of [...dirs.sort().reverse(), vm]) {
    await rmdir(path).catch((e: NodeJS.ErrnoException) => {
      if (e.code !== "ENOTEMPTY" && e.code !== "ENOENT") throw e;
    });
  }
};
