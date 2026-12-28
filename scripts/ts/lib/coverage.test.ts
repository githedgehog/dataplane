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
  holds,
  llvmCovTargetDir,
  mergeProfiles,
  objectArgs,
  rawProfiles,
  repoRelativeLcov,
} from "./coverage.ts";
import { Fatal } from "./main.ts";
import { $ } from "./run.ts";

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

test("raw profiles include VM tests' and leave out empty ones", async (t) => {
  const dir = await profileDir(t);
  assert.deepEqual(await rawProfiles(dir), [
    `${dir}/host-1.profraw`,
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

test("a damaged profile is skipped if it is a VM test's, and otherwise an error", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "coverage-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(`${dir}/e2e/vm/a-1`, { recursive: true });
  await mkdir(`${dir}/vm/b-2`, { recursive: true });
  // In llvm-profdata's text format: a name, a hash, a count of counters, and
  // the counters.
  const profile = async (path: string, name: string) => {
    await writeFile(path, `${name}\n1\n1\n7\n`);
    return path;
  };
  const damaged = async (path: string) => {
    await writeFile(path, "\xff");
    return path;
  };
  const functions = async (path: string) =>
    (await $`llvm-profdata show --all-functions ${path}`.text())
      .split("\n")
      .flatMap((line) => /^ {2}(\w+):$/.exec(line)?.[1] ?? [])
      .sort();
  const host = await profile(`${dir}/host.profraw`, "host");
  const guest = await profile(`${dir}/vm/b-2/guest.profraw`, "guest");
  const killed = await damaged(`${dir}/e2e/vm/a-1/guest.profraw`);
  const out = `${dir}/out.profdata`;

  await mergeProfiles([host, killed, guest], out);
  assert.deepEqual(await functions(out), ["guest", "host"]);
  await mergeProfiles([killed, guest], out);
  assert.deepEqual(await functions(out), ["guest"]);
  await mergeProfiles([host], out);
  assert.deepEqual(await functions(out), ["host"]);

  const pooled = await damaged(`${dir}/other.profraw`);
  await assert.rejects(mergeProfiles([host, pooled, guest], out));
  await assert.rejects(mergeProfiles([host, pooled], out));
});

test("a directory holds itself and what is in it, through links too", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "coverage-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(`${dir}/out/a`, { recursive: true });
  await mkdir(`${dir}/out2`);
  await mkdir(`${dir}/..b`);
  await symlink("out/a", `${dir}/link`);
  const out = `${dir}/out`;
  for (const path of [out, `${out}/a`, `${dir}/link`, `${dir}/link/..`]) {
    assert.ok(await holds(out, path), path);
  }
  assert.ok(await holds(dir, `${dir}/..b`));
  for (const path of [dir, `${dir}/out2`, `${out}/missing`]) {
    assert.ok(!(await holds(out, path)), path);
  }
  assert.ok(!(await holds(`${dir}/missing`, out)));
});
