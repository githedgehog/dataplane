// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as fc from "fast-check";

import { words } from "./justfile.testing.ts";
import { shellWords } from "./words.ts";

test("words split on blanks, and quotes keep them together", () => {
  assert.deepEqual(shellWords(""), []);
  assert.deepEqual(shellWords("  \t\n "), []);
  assert.deepEqual(shellWords("shuttle"), ["shuttle"]);
  assert.deepEqual(shellWords("::concurrency_model::loom"), [
    "::concurrency_model::loom",
  ]);
  assert.deepEqual(shellWords("-E 'package(dataplane-nat) & test(foo)'"), [
    "-E",
    "package(dataplane-nat) & test(foo)",
  ]);
  assert.deepEqual(shellWords(`a" b "c 'd'"e" '' ""`), ["a b c", "de", "", ""]);
});

test("nothing is expanded or run", () => {
  assert.deepEqual(shellWords("-E test(uname)"), ["-E", "test(uname)"]);
  assert.deepEqual(shellWords("$(uname) `uname` a;b a|b a&b *"), [
    "$(uname)",
    "`uname`",
    "a;b",
    "a|b",
    "a&b",
    "*",
  ]);
});

test("backslashes quote as in bash", () => {
  assert.deepEqual(shellWords(String.raw`a\ b \'c`), ["a b", "'c"]);
  assert.deepEqual(shellWords(String.raw`"\" \\ \$ \x"`), [
    String.raw`" \ $ \x`,
  ]);
  assert.deepEqual(shellWords(String.raw`'\n'`), [String.raw`\n`]);
  assert.deepEqual(shellWords("a\\\nb"), ["ab"]);
});

test("an unclosed quote is an error", () => {
  assert.throws(() => shellWords("-E 'test(foo)"), /' quote is not closed/);
  assert.throws(() => shellWords('"a'), /" quote is not closed/);
  assert.throws(() => shellWords("a\\"), /trailing backslash/);
});

test("the words are bash's, for text without expansions", async () => {
  // Characters bash would expand or parse as syntax are left out; the
  // examples above cover parentheses. Text bash rejects, an unclosed quote,
  // is skipped.
  const char = fc.constantFrom(..." \t'\"\\abc-:,.=/");
  await fc.assert(
    fc.asyncProperty(fc.array(char, { maxLength: 16 }), async (chars) => {
      const t = chars.join("");
      const bash = await words(t).catch(() => null);
      if (bash !== null) {
        assert.deepEqual(shellWords(t), bash, JSON.stringify(t));
      }
    }),
    { numRuns: 500 },
  );
});
