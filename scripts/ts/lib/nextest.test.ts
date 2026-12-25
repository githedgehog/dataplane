// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { test } from "node:test";

import * as fc from "fast-check";

import { evaluate } from "./justfile.testing.ts";
import {
  BinariesMetadata,
  MODEL_FILTERS,
  extractedBinaries,
  needsGateway,
  onlyArchive,
  prepareTests,
  refuseFuzz,
  requireFuzz,
  testRootsEnv,
  testTarget,
} from "./nextest.ts";
import { Fatal } from "./main.ts";
import { arbitrarySettings } from "./settings.arbitrary.ts";
import { SettingsError } from "./settings.ts";

test("tests.all is its own target; a package's is under tests.pkg", () => {
  assert.equal(testTarget("tests.all"), "tests.all");
  assert.equal(testTarget("net"), "tests.pkg.net");
});

test("test binaries are found under the extract directory", () => {
  const metadata = BinariesMetadata.parse({
    "rust-build-meta": { "target-directory": "/build/target", other: 1 },
    "rust-binaries": {
      "net::lib": { "binary-path": "/build/target/debug/deps/net-abc" },
      "nat::lib": { "binary-path": "/build/target/x/nat-def", kind: "lib" },
    },
  });
  assert.deepEqual(extractedBinaries(metadata, "/out/extract"), [
    "/out/extract/target/debug/deps/net-abc",
    "/out/extract/target/x/nat-def",
  ]);
});

test("the n_vm roots are exported only when both exist", async () => {
  const root = await mkdtemp(`${tmpdir()}/nextest-test-`);
  const noShare = { nVmHostShare: "" };
  const unset = { N_VM_HOST_SHARE_DIR: undefined };
  assert.deepEqual(testRootsEnv(noShare, root), unset);
  await mkdir(`${root}/testroot`);
  assert.deepEqual(testRootsEnv(noShare, root), unset);
  await mkdir(`${root}/vmroot`);
  assert.deepEqual(testRootsEnv(noShare, root), {
    ...unset,
    N_VM_TEST_ROOT: `${root}/testroot`,
    N_VM_VM_ROOT: `${root}/vmroot`,
  });
});

test("the host share is the settings', unset when there is none", () => {
  assert.deepEqual(testRootsEnv({ nVmHostShare: "/share" }, "/nowhere"), {
    N_VM_HOST_SHARE_DIR: "/share",
  });
  assert.deepEqual(testRootsEnv({ nVmHostShare: "" }, "/nowhere"), {
    N_VM_HOST_SHARE_DIR: undefined,
  });
});

test("exactly one archive is required", async () => {
  const dir = await mkdtemp(`${tmpdir()}/coverage-test-`);
  await assert.rejects(onlyArchive(dir), /found 0/);
  await writeFile(`${dir}/a.tar.zst`, "");
  await writeFile(`${dir}/source-prefix`, "");
  assert.equal(await onlyArchive(dir), `${dir}/a.tar.zst`);
  await writeFile(`${dir}/b.tar.zst`, "");
  await assert.rejects(onlyArchive(dir), /found 2/);
});

test("the gateway is built only for init's VM tests, outside a model filter and uncovered", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (any) => {
      const plain = { ...any, filter: "", instrument: [] };
      for (const target of ["tests.all", "tests.pkg", "tests.pkg.init"]) {
        assert.ok(needsGateway(plain, target), target);
        for (const filter of MODEL_FILTERS) {
          assert.ok(!needsGateway({ ...plain, filter }, target), filter);
        }
        // Another filter may select a gateway test.
        const one =
          "-E 'test(supervised_frr_starts_and_stops_with_the_gateway)'";
        assert.ok(needsGateway({ ...plain, filter: one }, target));
        assert.ok(
          !needsGateway({ ...plain, instrument: ["fuzz", "coverage"] }, target),
        );
        assert.ok(needsGateway({ ...plain, instrument: ["fuzz"] }, target));
      }
      assert.ok(!needsGateway(plain, "tests.pkg.net"));
    }),
  );
});

test("the model filters are those the justfile derives from loom and shuttle", async () => {
  const derived = await Promise.all(
    ["loom", "shuttle"].map((features) => evaluate({ features }, "filter")),
  );
  assert.deepEqual(new Set(derived), MODEL_FILTERS);
});

test("only a campaign takes an archive stamped for fuzzing", async (t) => {
  const dir = await mkdtemp(`${tmpdir()}/nextest-test-`);
  t.after(() => rm(dir, { recursive: true, force: true }));
  const output = async (name: string, stamp?: string) => {
    await mkdir(`${dir}/${name}`);
    if (stamp !== undefined) {
      await writeFile(`${dir}/${name}/instrumentation`, stamp);
    }
    return `${dir}/${name}`;
  };
  const plain = await output("plain");
  const other = await output("other", "coverage");
  const fuzz = await output("fuzz", "fuzz");
  const both = await output("both", "coverage,fuzz");

  await refuseFuzz([plain, other]);
  for (const outputs of [[fuzz], [plain, both]]) {
    await assert.rejects(refuseFuzz(outputs), SettingsError);
  }
  await requireFuzz(fuzz);
  await requireFuzz(both);
  for (const output of [plain, other]) {
    await assert.rejects(requireFuzz(output), Fatal);
  }
});

test("a fuzz build is refused before anything is built", async () => {
  await fc.assert(
    fc.asyncProperty(arbitrarySettings, async (any) => {
      const settings = { ...any, instrument: ["fuzz" as const] };
      await assert.rejects(
        prepareTests({ settings, target: "tests.all", nixArgs: [] }),
        SettingsError,
      );
    }),
  );
});
