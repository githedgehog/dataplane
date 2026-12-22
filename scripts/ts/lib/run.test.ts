// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";

import { $, REPO, isCommandError } from "./run.ts";

test("REPO is the repository root", () => {
  assert.ok(existsSync(`${REPO}/justfile`), REPO);
  assert.ok(!REPO.endsWith("/"));
});

test("commands run in the repository root", async () => {
  assert.equal(await $`pwd`.text(), REPO);
});

test("coreutils come from PATH, not dax", async () => {
  // dax's own cp has no --version; GNU's names itself.
  assert.match(await $`cp --version`.text(), /GNU coreutils/);
});

// `timeout` ends `sh` if stdin stays open, so a regression fails the
// assertion (status 124) instead of hanging.
test("a command reading stdin gets end of file", async () => {
  const { code, stdout } = await $`timeout 2 sh -c ${"wc -c"}`
    .stdout("piped")
    .noThrow();
  assert.equal(code, 0);
  assert.equal(stdout.trim(), "0");
});

test("arguments are passed as single words, arrays as one word each", async () => {
  const words = ["a b", "", "it's", "$HOME"];
  const { stdout } = await $`printf ${"<%s>"} ${words}`.stdout("piped");
  assert.equal(stdout, "<a b><><it's><$HOME>");
});

test("a failing command throws an error isCommandError recognises", async () => {
  await assert.rejects($`sh -c ${"exit 3"}`.spawn(), (e: unknown) => {
    assert.ok(isCommandError(e));
    assert.equal(e.exitCode, 3);
    return true;
  });
  assert.ok(!isCommandError(new Error("other")));
});

// A child that dies from a signal nobody here sent (an OOM kill, a wrapper's
// timeout) failed; dax unpatched reports it as exit 0.
for (const [signal, code] of [
  ["TERM", 143],
  ["KILL", 137],
] as const) {
  test(`a command killed by SIG${signal} fails`, async () => {
    const die = () => $`sh -c ${`kill -${signal} $$`}`;
    assert.equal((await die().noThrow()).code, code);
    await assert.rejects(
      async () => await die(),
      (e) => isCommandError(e) && e.exitCode === code,
    );
  });
}
