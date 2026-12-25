// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  symlink,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import * as fc from "fast-check";

import { nixArgs } from "./nix.ts";
import {
  ROOTS,
  closureGiB,
  hostShare,
  qemuPackage,
  rootSettings,
} from "./roots.ts";
import { REPO } from "./run.ts";
import { arbitrarySettings } from "./settings.arbitrary.ts";

/** The `--argstr` values in `args`, by name. */
const argstrs = (args: readonly string[]): Map<string, string> => {
  const values = new Map<string, string>();
  for (let i = 0; i < args.length; i += 3) {
    values.set(args[i + 1] ?? "", args[i + 2] ?? "");
  }
  return values;
};

test("the toolchain roots take every setting", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      for (const root of ["devroot", "sysroot"] as const) {
        assert.deepEqual(rootSettings(settings, root), settings);
      }
    }),
  );
});

test("the guest roots take default.nix's features and a fixed tag", async () => {
  // default.nix's defaults, read from its argument list.
  const source = await readFile(`${REPO}/default.nix`, "utf8");
  const defaults = (name: string) =>
    source.match(new RegExp(`^  ${name} \\? "([^"]*)",$`, "m"))?.[1];
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      for (const root of ["testroot", "vmroot"] as const) {
        const guest = rootSettings(settings, root);
        const args = argstrs(nixArgs(guest));
        assert.equal(args.get("features"), defaults("features"));
        assert.equal(
          args.get("default-features"),
          defaults("default-features"),
        );
        assert.equal(args.get("tag"), "guest");
        // Everything else is the settings'.
        assert.deepEqual(
          guest.instrument,
          settings.instrument.filter((i) => i !== "fuzz"),
        );
        assert.deepEqual(
          {
            ...guest,
            instrument: settings.instrument,
            features: settings.features,
            defaultFeatures: settings.defaultFeatures,
            tag: settings.tag,
          },
          { ...settings },
        );
      }
    }),
  );
});

test("every root is built", () => {
  assert.deepEqual([...ROOTS].sort(), [
    "devroot",
    "sysroot",
    "testroot",
    "vmroot",
  ]);
});

test("qemu-user's package is the store path above its bin", () => {
  assert.equal(
    qemuPackage("/nix/store/abc-qemu-user-11.1.0/bin/qemu-aarch64"),
    "/nix/store/abc-qemu-user-11.1.0",
  );
});

test("a closure's size is the sum of its paths' sizes", () => {
  assert.equal(
    closureGiB([
      `/nix/store/a-one   \t ${2 * 1024 ** 3}`,
      `/nix/store/b-two\t${1024 ** 3 / 2}`,
    ]),
    "2.5 GiB",
  );
  assert.equal(closureGiB([]), "0.0 GiB");
});

test("a host share under a symlinked workspace resolves as n-vm's does", async () => {
  const dir = await mkdtemp(join(tmpdir(), "roots-test-"));
  try {
    await mkdir(join(dir, "actual/job"), { recursive: true });
    await symlink("actual/job", join(dir, "workspace"));
    assert.equal(
      await hostShare(join(dir, "workspace") + "/../n-vm-share"),
      join(await realpath(dir), "actual/n-vm-share"),
    );
  } finally {
    await rm(dir, { recursive: true });
  }
});
