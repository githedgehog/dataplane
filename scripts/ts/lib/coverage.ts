// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage of a Nix-built test archive: run it on this machine, then turn
// the raw profiles into lcov, HTML and a summary.

import { readdir } from "node:fs/promises";

import { fatal } from "./main.ts";

/** The one `.tar.zst` archive in `dir`. */
export const onlyArchive = async (dir: string): Promise<string> => {
  const archives = (await readdir(dir)).filter((f) => f.endsWith(".tar.zst"));
  if (archives.length !== 1) {
    fatal(`expected exactly one archive in ${dir}, found ${archives.length}`);
  }
  return `${dir}/${archives[0]}`;
};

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
