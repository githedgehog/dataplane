// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  byCrate,
  fixedBy,
  pullRequestBody,
  versionChanges,
} from "./bump-advisories.ts";

const finding = (id: string, crate: string, version = "1.0.0") => ({
  id,
  crate,
  version,
});

test("advisories are grouped by crate version", () => {
  assert.deepEqual(
    byCrate([
      finding("RUSTSEC-1", "a"),
      finding("RUSTSEC-2", "a"),
      finding("RUSTSEC-1", "a", "2.0.0"),
    ]),
    [
      { crate: "a", version: "1.0.0", ids: ["RUSTSEC-1", "RUSTSEC-2"] },
      { crate: "a", version: "2.0.0", ids: ["RUSTSEC-1"] },
    ],
  );
});

test("an update fixes what is gone, unless it brings in something new", () => {
  const one = finding("RUSTSEC-1", "a");
  const two = finding("RUSTSEC-2", "a");
  assert.deepEqual(fixedBy([one, two], []), [one, two]);
  // Still affected by the other at its new version.
  assert.deepEqual(fixedBy([one, two], [finding("RUSTSEC-2", "a", "1.0.1")]), [
    one,
  ]);
  // Only the version changed.
  assert.deepEqual(fixedBy([one], [finding("RUSTSEC-1", "a", "1.0.1")]), []);
  // One of two affected versions.
  const old = finding("RUSTSEC-1", "a", "0.9.0");
  assert.deepEqual(fixedBy([old, one], [old]), [one]);
  // One fixed, another introduced.
  assert.deepEqual(fixedBy([one, two], [finding("RUSTSEC-3", "b")]), []);
});

test("the description lists what is left only if there is any", () => {
  const fixed = byCrate([finding("RUSTSEC-1", "a")]);
  const left = byCrate([finding("yanked", "b")]);
  assert.doesNotMatch(pullRequestBody(fixed, []), /No compatible update/);
  const body = pullRequestBody(fixed, left);
  assert.match(body, /rustsec\.org\/advisories\/RUSTSEC-1/);
  assert.match(body, /No compatible update/);
  assert.doesNotMatch(body, /advisories\/yanked/);
});

test("a commit message keeps only the version changes cargo reports", () => {
  const report = `    Blocking waiting for file lock on package cache
    Updating crates.io index
     Locking 2 packages to highest Rust 1.100.1 compatible versions
    Updating etherparse v0.21.1 -> v0.21.2
      Adding arrayvec v0.7.6
note: pass \`--verbose\` to see 27 unchanged dependencies behind latest
`;
  assert.equal(
    versionChanges(report),
    "Updating etherparse v0.21.1 -> v0.21.2\nAdding arrayvec v0.7.6",
  );
});
