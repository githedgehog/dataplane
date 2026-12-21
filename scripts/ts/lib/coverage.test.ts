// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { test } from "node:test";

import {
  checkSourcePrefix,
  objectArgs,
  onlyArchive,
  repoRelativeLcov,
} from "./coverage.ts";
import { Fatal } from "./main.ts";

const ROOT = "/work/tree.with[odd]chars";

test("SF paths under the root become relative; other lines are left alone", () => {
  const lcov = [
    "TN:",
    `SF:${ROOT}/net/src/lib.rs`,
    `DA:1,1`,
    "end_of_record",
    `SF:${ROOT}/nat/src/a.rs`,
    "end_of_record",
    "",
  ].join("\n");
  assert.equal(
    repoRelativeLcov(lcov, ROOT),
    [
      "TN:",
      "SF:net/src/lib.rs",
      "DA:1,1",
      "end_of_record",
      "SF:nat/src/a.rs",
      "end_of_record",
      "",
    ].join("\n"),
  );
});

test("a path outside the root fails", () => {
  assert.throws(
    () => repoRelativeLcov(`SF:${ROOT}/a.rs\nSF:/elsewhere/b.rs\n`, ROOT),
    (e) => e instanceof Fatal && /\/elsewhere\/b\.rs/.test(e.message),
  );
});

test("the root itself is not a prefix of a sibling directory", () => {
  assert.throws(() => repoRelativeLcov(`SF:${ROOT}-other/a.rs\n`, ROOT), Fatal);
});

test("a report with no sources fails", () => {
  assert.throws(() => repoRelativeLcov("TN:\n", ROOT), /matched nothing/);
});

test("only a relative source prefix is accepted", () => {
  checkSourcePrefix("source");
  assert.throws(() => checkSourcePrefix("/build/source"), Fatal);
});

test("llvm-cov takes the first binary bare and the rest after -object", () => {
  assert.deepEqual(objectArgs(["a"]), ["a"]);
  assert.deepEqual(objectArgs(["a", "b", "c"]), [
    "a",
    "-object",
    "b",
    "-object",
    "c",
  ]);
  assert.throws(() => objectArgs([]), Fatal);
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
