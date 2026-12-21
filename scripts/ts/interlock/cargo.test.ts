// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { packageOf, testFilterset } from "./cargo.ts";

test("a path belongs to the workspace package whose directory holds it", async () => {
  assert.equal(await packageOf("nat/src/lib.rs"), "dataplane-nat");
  assert.equal(
    await packageOf("concurrency-macros/src/lib.rs"),
    "dataplane-concurrency-macros",
  );
});

test("a path outside every package is an error", async () => {
  await assert.rejects(packageOf("no-such-crate/src/lib.rs"));
});

test("the filterset names each test exactly", () => {
  assert.equal(
    testFilterset(["a", "b"]),
    "test(/(^|::)a$/) + test(/(^|::)b$/)",
  );
});
