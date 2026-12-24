// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type TestContext, test } from "node:test";

import {
  checkSourcePrefix,
  flattenProfiles,
  llvmCovTargetDir,
  objectArgs,
  rawProfiles,
  repoRelativeLcov,
} from "./coverage.ts";
import { Fatal } from "./main.ts";
import { REPO } from "./run.ts";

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
  assert.equal(
    await llvmCovTargetDir({ CARGO_LLVM_COV_TARGET_DIR: "cov" }),
    `${REPO}/cov`,
  );
  // As cargo llvm-cov does, an empty one is taken for unset.
  assert.equal(
    await llvmCovTargetDir({
      CARGO_LLVM_COV_TARGET_DIR: "",
      CARGO_TARGET_DIR: "/elsewhere",
    }),
    "/elsewhere/llvm-cov-target",
  );
});

/** A profile directory as a coverage run with two VM tests leaves it. */
const profileDir = async (t: TestContext): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), "coverage-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(`${dir}/vm/a-1`, { recursive: true });
  await mkdir(`${dir}/vm/b-2`, { recursive: true });
  await writeFile(`${dir}/host-1.profraw`, "x");
  await writeFile(`${dir}/vm/a-1/guest-9.profraw`, "x");
  await writeFile(`${dir}/vm/a-1/container.profraw`, "x");
  // A container tier that died before it exited.
  await writeFile(`${dir}/vm/b-2/container.profraw`, "");
  await writeFile(`${dir}/vm/b-2/notes.txt`, "x");
  return dir;
};

test("raw profiles include VM tests', except empty ones", async (t) => {
  const dir = await profileDir(t);
  // Not something n-vm does, so not something to leave out in silence.
  await writeFile(`${dir}/host-2.profraw`, "");
  assert.deepEqual(await rawProfiles(dir), [
    `${dir}/host-1.profraw`,
    `${dir}/host-2.profraw`,
    `${dir}/vm/a-1/container.profraw`,
    `${dir}/vm/a-1/guest-9.profraw`,
  ]);
  assert.deepEqual(await rawProfiles(`${dir}/missing`), []);
});

test("only files count as raw profiles", async (t) => {
  const dir = await profileDir(t);
  await mkdir(`${dir}/dir.profraw`);
  await symlink("nowhere", `${dir}/dangling.profraw`);
  assert.equal((await rawProfiles(dir)).length, 3);
});

// Root reads any directory.
const skip = process.getuid?.() === 0;
test("a directory that cannot be read is an error", { skip }, async (t) => {
  const dir = await profileDir(t);
  await chmod(`${dir}/vm/b-2`, 0);
  try {
    await assert.rejects(rawProfiles(dir), { code: "EACCES" });
    await assert.rejects(flattenProfiles(dir), { code: "EACCES" });
  } finally {
    // So that the directory can be removed.
    await chmod(`${dir}/vm/b-2`, 0o755);
  }
  // Nothing moved.
  assert.deepEqual((await readdir(dir)).sort(), ["host-1.profraw", "vm"]);
});

test("VM tests' profiles move up to where cargo llvm-cov reads them", async (t) => {
  const dir = await profileDir(t);
  const moved = [
    "host-1.profraw",
    "vm-a-1-container.profraw",
    "vm-a-1-guest-9.profraw",
  ];
  await flattenProfiles(dir);
  // Only profiles, and the directories that held nothing else, are gone.
  assert.deepEqual(
    (await readdir(dir)).sort(),
    ["host-1.profraw", "vm", ...moved.slice(1)].sort(),
  );
  assert.deepEqual(await readdir(`${dir}/vm`, { recursive: true }), [
    "b-2",
    "b-2/notes.txt",
  ]);
  await rm(`${dir}/vm/b-2/notes.txt`);
  await flattenProfiles(dir);
  assert.deepEqual((await readdir(dir)).sort(), moved);
  // And again, with nothing left to move.
  await flattenProfiles(dir);
  assert.deepEqual((await readdir(dir)).sort(), moved);
});
