// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { SourcePath } from "../lib/duvet.ts";
import {
  inRegion,
  itemExtent,
  regionLines,
  showRegion,
  skipCitationBlock,
} from "./source.ts";

const lines = (text: string) => text.split("\n");

test("a citation block ends at the first line of code", () => {
  const source = lines(`//= https://example.org/spec#section-1
//# The thing MUST happen.

#[inline]
fn thing() {}`);
  assert.equal(skipCitationBlock(source, 0), 4);
});

test("an item ends where its braces balance", () => {
  const source = lines(`fn thing() {
    if x { y(); }
}
fn next() {}`);
  assert.equal(itemExtent(source, 0), 3);
});

test("braces in a line comment do not count", () => {
  const source = lines(`fn thing() { // {
}`);
  assert.equal(itemExtent(source, 0), 2);
});

test("an item without a body ends at its semicolon", () => {
  const source = lines(`const LIMIT: u32 =
    8;
fn next() {}`);
  assert.equal(itemExtent(source, 0), 2);
});

test("a region is half open and shows its last line", () => {
  const region = { path: SourcePath.parse("a/src/lib.rs"), start: 3, end: 5 };
  assert.deepEqual(regionLines(region), [3, 4]);
  assert.equal(showRegion(region), "a/src/lib.rs:3-4");
  assert.ok(inRegion(region, "a/src/lib.rs", 4));
  assert.ok(!inRegion(region, "a/src/lib.rs", 5));
});
