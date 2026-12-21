// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { SourcePath } from "../lib/duvet.ts";
import { mutantFilter, parseMutant } from "./mutants.ts";

test("a mutant's stable name leaves out its line and column", () => {
  assert.deepEqual(parseMutant("nat/src/a.rs:12:5: replace < with <= in f"), {
    text: "nat/src/a.rs:12:5: replace < with <= in f",
    path: "nat/src/a.rs",
    line: 12,
    stable: "nat/src/a.rs: replace < with <= in f",
  });
  assert.equal(parseMutant(""), null);
});

test("the mutant filter matches only the regions' lines", () => {
  const path = SourcePath.parse("nat/src/a.rs");
  const pattern = mutantFilter([
    { path, start: 3, end: 5 },
    { path, start: 8, end: 9 },
  ]);
  assert.equal(pattern, String.raw`^(?:nat/src/a\.rs:(3|4|8):)`);
  const filter = new RegExp(pattern);
  assert.ok(filter.test("nat/src/a.rs:4:1: replace"));
  assert.ok(!filter.test("nat/src/a.rs:5:1: replace"));
  assert.ok(!filter.test("nat/src/aXrs:4:1: replace"));
});
