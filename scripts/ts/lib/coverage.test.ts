// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { mkdir, mkdtemp, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  checkSourcePrefix,
  flattenProfiles,
  llvmCovTargetDir,
  objectArgs,
  rawProfiles,
  repoRelativeLcov,
  splitProfiles,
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

test("cargo llvm-cov's raw profiles follow the target directory", async () => {
  const unset = { CARGO_LLVM_COV_TARGET_DIR: undefined };
  assert.equal(
    await llvmCovTargetDir({ ...unset, CARGO_TARGET_DIR: "/elsewhere" }),
    "/elsewhere/llvm-cov-target",
  );
  assert.equal(
    await llvmCovTargetDir({ CARGO_LLVM_COV_TARGET_DIR: "/cov" }),
    "/cov",
  );
});

/** A profile directory as a coverage run with two VM tests leaves it. */
const profileDir = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), "coverage-test-"));
  await mkdir(`${dir}/vm/a-1`, { recursive: true });
  await mkdir(`${dir}/vm/b-2`, { recursive: true });
  await writeFile(`${dir}/host-1.profraw`, "x");
  await writeFile(`${dir}/vm/a-1/guest-9.profraw`, "x");
  await writeFile(`${dir}/vm/a-1/container.profraw`, "x");
  // A container tier that died before it exited.
  await writeFile(`${dir}/vm/b-2/container.profraw`, "");
  await writeFile(`${dir}/vm/b-2/notes.txt`, "x");
  // An end-to-end test that ran in a VM, and one that did not.
  await mkdir(`${dir}/e2e/vm/c-3`, { recursive: true });
  await writeFile(`${dir}/e2e/cov-7.profraw`, "x");
  await writeFile(`${dir}/e2e/vm/c-3/guest-9.profraw`, "x");
  return dir;
};

test("raw profiles include VM tests' and leave out empty ones", async () => {
  const dir = await profileDir();
  assert.deepEqual(await rawProfiles(dir), [
    `${dir}/e2e/cov-7.profraw`,
    `${dir}/e2e/vm/c-3/guest-9.profraw`,
    `${dir}/host-1.profraw`,
    `${dir}/vm/a-1/container.profraw`,
    `${dir}/vm/a-1/guest-9.profraw`,
  ]);
  assert.deepEqual(await rawProfiles(`${dir}/missing`), []);
});

test("VM and end-to-end tests' profiles move up to where cargo llvm-cov reads them", async () => {
  const dir = await profileDir();
  await flattenProfiles(dir);
  assert.deepEqual((await readdir(dir)).sort(), [
    "e2e-cov-7.profraw",
    "e2e-vm-c-3-guest-9.profraw",
    "host-1.profraw",
    "vm-a-1-container.profraw",
    "vm-a-1-guest-9.profraw",
  ]);
  // And again, with nothing left to move.
  await flattenProfiles(dir);
  assert.equal((await readdir(dir)).length, 5);
});

test("end-to-end tests' profiles, VM tiers included, are told apart from the rest", async () => {
  const dir = await profileDir();
  assert.deepEqual(splitProfiles(dir, await rawProfiles(dir)), {
    focused: [
      `${dir}/host-1.profraw`,
      `${dir}/vm/a-1/container.profraw`,
      `${dir}/vm/a-1/guest-9.profraw`,
    ],
    e2e: [`${dir}/e2e/cov-7.profraw`, `${dir}/e2e/vm/c-3/guest-9.profraw`],
  });
  // A sibling whose name merely starts the same is not end-to-end.
  assert.deepEqual(splitProfiles(dir, [`${dir}/e2e-x.profraw`]), {
    focused: [`${dir}/e2e-x.profraw`],
    e2e: [],
  });
});
