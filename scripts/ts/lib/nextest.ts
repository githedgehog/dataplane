// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Running the tests from a Nix-built nextest archive on this machine.

import { existsSync } from "node:fs";
import { readFile, readdir } from "node:fs/promises";

import * as z from "zod";

import { fatal } from "./main.ts";
import { nixBuildOutputs } from "./nix.ts";
import { exportScratchRoots } from "./roots.ts";
import { $, REPO } from "./run.ts";
import { type Settings, SettingsError } from "./settings.ts";
import { shellWords } from "./words.ts";

/** The default.nix attribute holding the test archive for `pkg`. */
export const testTarget = (pkg: string): string =>
  pkg === "tests.all" ? "tests.all" : `tests.pkg.${pkg}`;

/** The one `.tar.zst` archive in `dir`. */
export const onlyArchive = async (dir: string): Promise<string> => {
  const archives = (await readdir(dir)).filter((f) => f.endsWith(".tar.zst"));
  if (archives.length !== 1) {
    fatal(`expected exactly one archive in ${dir}, found ${archives.length}`);
  }
  return `${dir}/${archives[0]}`;
};

/**
 * What the archive in `output` was instrumented for. default.nix says so
 * beside a fuzz archive only, so this is empty for any other.
 */
const instrumentationOf = async (output: string): Promise<string[]> => {
  const file = `${output}/instrumentation`;
  const stamp = await readFile(file, "utf8").catch(
    (e: NodeJS.ErrnoException) => {
      if (e.code === "ENOENT") return "";
      throw e;
    },
  );
  return stamp.split(",");
};

/**
 * Fails unless the archive in `output` was built to fuzz. A plain one has the
 * same name but runs Bolero's random engine, and passes.
 */
export const requireFuzz = async (output: string): Promise<void> => {
  if (!(await instrumentationOf(output)).includes("fuzz")) {
    fatal(`${output} was not built with instrument=fuzz`);
  }
};

/**
 * Fails if an archive in `outputs` was built to fuzz: its tests need the
 * engine's arguments, which only a campaign gives them.
 */
export const refuseFuzz = async (outputs: readonly string[]): Promise<void> => {
  for (const output of outputs) {
    if ((await instrumentationOf(output)).includes("fuzz")) {
      throw new SettingsError(
        `${output} was built with instrument=fuzz, which only \`just fuzz-archive\` can run`,
      );
    }
  }
};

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

/** The archives holding init's VM tests, which boot the gateway image. */
const GATEWAY_ARCHIVES = new Set(["tests.all", "tests.pkg", "tests.pkg.init"]);

/**
 * The filters the justfile derives from the `loom` and `shuttle` features,
 * which select only their concurrency models and so none of init's VM tests.
 */
export const MODEL_FILTERS: ReadonlySet<string> = new Set([
  "shuttle",
  "::concurrency_model::loom",
]);

/**
 * Whether testing `target` needs the gateway image. Coverage skips init's VM
 * tests, and so do the Loom and Shuttle filters; any other filter may select
 * them.
 */
export const needsGateway = (settings: Settings, target: string): boolean =>
  !MODEL_FILTERS.has(settings.filter) &&
  !settings.instrument.includes("coverage") &&
  GATEWAY_ARCHIVES.has(target);

export interface TestRun {
  readonly settings: Settings;
  /** The default.nix attribute holding the archive(s). */
  readonly target: string;
  /** Extra arguments for `nix build`. */
  readonly nixArgs: readonly string[];
}

/**
 * Build the gateway separately to keep its commit tag out of test archives.
 * Export it when the VM uses a host share.
 */
export const prepareGateway = async (
  settings: Settings,
  nixArgs: readonly string[] = [],
): Promise<string> => {
  const [built] = await nixBuildOutputs(settings, "gateway-rootfs", {
    extra: nixArgs,
  });
  const gateway = built ?? fatal("gateway-rootfs built nothing");
  await exportScratchRoots(settings, [gateway]);
  return gateway;
};

/**
 * trybuild runs Cargo offline against the local cache. Fetch the locked
 * dependencies first because Nix builds use a separate vendor directory.
 */
export const fetchCrates = async (): Promise<void> => {
  await $`cargo fetch --locked`;
};

/** What `prepareTests` readied. */
export interface PreparedTests {
  /** The store paths the archives were built to, one per output. */
  readonly outputs: readonly string[];
  /** The environment for nextest. */
  readonly env: Record<string, string | undefined>;
}

/**
 * Builds what `run` needs and readies this machine to run it. Expects `just
 * setup-roots` to have run.
 */
export const prepareTests = async (run: TestRun): Promise<PreparedTests> => {
  const { settings, target, nixArgs } = run;
  if (settings.instrument.includes("fuzz")) {
    // As `refuseFuzz` would, but before the build.
    throw new SettingsError(
      "instrument=fuzz builds tests that only `just fuzz-archive` can run",
    );
  }
  const outputs = await nixBuildOutputs(settings, target, {
    extra: nixArgs,
  });
  // `nixArgs` can override the settings.
  await refuseFuzz(outputs);
  const gateway = needsGateway(settings, target)
    ? await prepareGateway(settings, nixArgs)
    : undefined;
  await fetchCrates();
  return {
    outputs,
    env: {
      ...testRootsEnv(settings),
      // Unset rather than left to a previous run's results/gateway-rootfs.
      DATAPLANE_TEST_GATEWAY_ROOTFS: gateway,
    },
  };
};

/** The `.tar.zst` test archives in `outputs`, in order. */
export const archivesIn = async (
  outputs: readonly string[],
): Promise<string[]> => {
  const archives: string[] = [];
  for (const output of outputs) {
    for (const file of (await readdir(output)).sort()) {
      if (file.endsWith(".tar.zst")) {
        archives.push(`${output}/${file}`);
      }
    }
  }
  return archives;
};

/**
 * Run nextest with the parsed filter and return its exit status.
 * Allow empty runs because some platforms ignore every test in an archive.
 */
export const runArchive = async (
  archive: string,
  filter: string,
  env: Record<string, string | undefined>,
): Promise<number> =>
  (
    await $`cargo nextest run --archive-file ${archive} --workspace-remap ${REPO} --no-tests pass ${shellWords(filter)}`
      .env(env)
      .noThrow()
  ).code;
