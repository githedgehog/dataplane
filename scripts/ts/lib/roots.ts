// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Build test roots and share runtime dependencies with Docker.

import { existsSync } from "node:fs";
import { mkdir, realpath, rename, rm } from "node:fs/promises";
import { basename, join, resolve } from "node:path";

import * as ci from "./ci.ts";
import { fatal } from "./main.ts";
import { nixBuildOutputs } from "./nix.ts";
import { $, REPO } from "./run.ts";
import type { Settings } from "./settings.ts";

/**
 * `devroot` provides the toolchain and `sysroot` the runtime libraries.
 * `testroot` and `vmroot` provide the guest kernel, VM tools and test runner.
 */
export const ROOTS = ["devroot", "sysroot", "testroot", "vmroot"] as const;
export type Root = (typeof ROOTS)[number];

const GUEST_ROOTS: ReadonlySet<Root> = new Set(["testroot", "vmroot"]);

/**
 * Toolchain builds need the selected features so the standard library uses
 * the right panic runtime for Loom and Shuttle. Guest crates lack those
 * features. A fixed guest tag avoids rebuilding the VM on every commit. And
 * nothing fuzzes the guest's own programs, only the tests they run.
 */
export const rootSettings = (settings: Settings, root: Root): Settings =>
  GUEST_ROOTS.has(root)
    ? {
        ...settings,
        instrument: settings.instrument.filter((i) => i !== "fuzz"),
        features: [],
        defaultFeatures: true,
        tag: "guest",
      }
    : settings;

/** The roots a test container reads (see `exportScratchRoots`). */
const SCRATCH_ROOTS: readonly Root[] = ["testroot", "vmroot", "sysroot"];

/**
 * Build all four roots. With a host share, export the three runtime roots
 * and the QEMU user binaries when available.
 */
export const setupRoots = async (
  settings: Settings,
  extra: readonly string[] = [],
): Promise<void> => {
  const built = new Map<Root, string>();
  for (const root of ROOTS) {
    const [path] = await nixBuildOutputs(rootSettings(settings, root), root, {
      extra,
      outLink: root,
    });
    built.set(root, path ?? fatal(`${root} built nothing`));
  }
  if (settings.nVmHostShare !== "") {
    // What was just built, whatever `extra` did to the links.
    await exportScratchRoots(
      settings,
      [],
      SCRATCH_ROOTS.map((root) => built.get(root)!),
    );
  }
};

/**
 * Find qemu-user on PATH. Cross-architecture tests need its absolute store
 * path inside the container, but the package comes from the dev shell.
 */
const qemuUser = async (): Promise<string | undefined> => {
  const binary =
    (await $.which("qemu-aarch64")) ?? (await $.which("qemu-x86_64"));
  return binary === undefined ? undefined : qemuPackage(await realpath(binary));
};

/** The store path of the package `binary`, a path under its `bin/`, is in. */
export const qemuPackage = (binary: string): string =>
  binary.slice(0, binary.lastIndexOf("/bin/"));

/** The total of the second column of `nix path-info -s` output, in GiB. */
export const closureGiB = (pathInfo: readonly string[]): string => {
  const bytes = pathInfo
    .map((line) => Number(line.trim().split(/\s+/)[1] ?? 0))
    .reduce((total, size) => total + size, 0);
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
};

/**
 * Copies store path `path` into `store` unless it is there already, and
 * says whether it copied.
 */
const exportPath = async (path: string, store: string): Promise<boolean> => {
  const dest = join(store, basename(path));
  // Immutable store paths can be reused across jobs.
  if (existsSync(dest)) {
    return false;
  }
  // Publish by rename so concurrent jobs never see a partial copy.
  const staging = join(store, `.staging-${process.pid}-${basename(path)}`);
  await rm(staging, { recursive: true, force: true });
  await $`cp -a --no-preserve=ownership -- ${path} ${staging}`;
  // Make read-only store directories writable so cleanup can remove them.
  await $`chmod -R u+w -- ${staging}`;
  try {
    await rename(staging, dest);
  } catch (e) {
    await rm(staging, { recursive: true, force: true });
    if (!existsSync(dest)) {
      throw e;
    }
    // Another job published the same path.
    return false;
  }
  return true;
};

/**
 * Resolve symlinks before joining paths, as n-vm does. For a symlinked
 * workspace, folding `workspace/../share` first can change the destination.
 */
export const hostShare = async (path: string): Promise<string> => {
  await mkdir(path, { recursive: true });
  return realpath(path);
};

/**
 * Copy runtime dependencies to the host share for Docker bind mounts.
 * Include sysroot for the ELF interpreter. Without it, even a present
 * binary can fail with ENOENT. Leave devroot local since tests run
 * prebuilt binaries.
 */
export const exportScratchRoots = async (
  settings: Settings,
  extra: readonly string[] = [],
  scratch: readonly string[] = SCRATCH_ROOTS,
): Promise<void> => {
  if (settings.nVmHostShare === "") {
    console.log("n_vm_host_share is unset; nothing to export");
    return;
  }
  const share = await hostShare(settings.nVmHostShare);
  const store = join(share, "nix/store");
  // Docker also mounts the directory holding the forwarded environment.
  await mkdir(store, { recursive: true });
  await mkdir(join(share, "tmp"), { recursive: true });

  const resolved: string[] = [];
  for (const root of [...scratch, ...extra]) {
    // May be absolute, such as a store path.
    const path = resolve(REPO, root);
    if (!existsSync(path)) {
      fatal(`${root} is missing; run setup-roots first`);
    }
    resolved.push(await realpath(path));
  }
  // Include all QEMU user binaries so the export works across architectures.
  const qemu = await qemuUser();
  if (qemu === undefined) {
    ci.warning(
      "qemu-user is not on PATH; a cross job's containers will exit 127",
    );
  } else {
    resolved.push(qemu);
  }

  const paths = await $`nix-store --query --requisites ${resolved}`.lines();
  let copied = 0;
  for (const path of paths) {
    if (await exportPath(path, store)) {
      copied++;
    }
  }
  // Disk usage can lag behind writes on copy-on-write filesystems.
  const size = closureGiB(
    await $`nix path-info --recursive --size ${resolved}`.lines(),
  );
  console.log(
    `exported ${copied} store paths to ${store} (${paths.length - copied} already present, ${size} closure)`,
  );
};
