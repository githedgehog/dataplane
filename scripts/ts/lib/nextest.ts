// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Running the tests from a Nix-built nextest archive on this machine.

import { existsSync } from "node:fs";

import * as z from "zod";

import { REPO } from "./run.ts";
import type { Settings } from "./settings.ts";

/** The default.nix attribute holding the test archive for `pkg`. */
export const testTarget = (pkg: string): string =>
  pkg === "tests.all" ? "tests.all" : `tests.pkg.${pkg}`;

/**
 * The environment `#[n_vm::test]` tests need to find the scratch-container
 * roots `just setup-roots` built, and the host share it exported them to.
 * No roots for a tree where setup-roots was skipped: the tests then fail
 * loudly, which is clearer than skipping. The share is the settings', not
 * whatever this process inherited, so that `just n_vm_host_share=...`
 * reaches the tests as it reaches the export.
 */
export const testRootsEnv = (
  { nVmHostShare }: Pick<Settings, "nVmHostShare">,
  root = REPO,
): Record<string, string | undefined> => ({
  N_VM_HOST_SHARE_DIR: nVmHostShare === "" ? undefined : nVmHostShare,
  ...(existsSync(`${root}/testroot`) && existsSync(`${root}/vmroot`)
    ? {
        N_VM_TEST_ROOT: `${root}/testroot`,
        N_VM_VM_ROOT: `${root}/vmroot`,
      }
    : {}),
});

/** The fields of an extracted archive's `binaries-metadata.json` we read. */
export const BinariesMetadata = z.object({
  "rust-build-meta": z.object({ "target-directory": z.string() }),
  "rust-binaries": z.record(
    z.string(),
    z.object({ "binary-path": z.string() }),
  ),
});
export type BinariesMetadata = z.infer<typeof BinariesMetadata>;

/**
 * The test binaries in an archive extracted to `extract`. The metadata names
 * them where they were built; they now sit under `<extract>/target/`.
 */
export const extractedBinaries = (
  metadata: BinariesMetadata,
  extract: string,
): string[] => {
  const built = `${metadata["rust-build-meta"]["target-directory"]}/`;
  return Object.values(metadata["rust-binaries"]).map(
    ({ "binary-path": path }) =>
      `${extract}/target/${path.startsWith(built) ? path.slice(built.length) : path}`,
  );
};
