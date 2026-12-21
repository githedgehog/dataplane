// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { test } from "node:test";

import {
  BinariesMetadata,
  extractedBinaries,
  testRootsEnv,
  testTarget,
} from "./nextest.ts";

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
  assert.deepEqual(testRootsEnv(root), {});
  await mkdir(`${root}/testroot`);
  assert.deepEqual(testRootsEnv(root), {});
  await mkdir(`${root}/vmroot`);
  assert.deepEqual(testRootsEnv(root), {
    N_VM_TEST_ROOT: `${root}/testroot`,
    N_VM_VM_ROOT: `${root}/vmroot`,
  });
});
