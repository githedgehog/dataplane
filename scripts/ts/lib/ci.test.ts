// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as fc from "fast-check";

import { escapeData, format, outputLines } from "./ci.ts";

const unescape = (s: string) =>
  s.replaceAll("%0A", "\n").replaceAll("%0D", "\r").replaceAll("%25", "%");

test("an escaped message is one line that unescapes to the original", async () => {
  await fc.assert(
    fc.property(fc.string({ unit: "binary" }), (message) => {
      const escaped = escapeData(message);
      assert.ok(!/[\r\n]/.test(escaped));
      assert.equal(unescape(escaped), message);
    }),
  );
});

test("GitHub Actions gets a workflow command", async () => {
  assert.equal(
    format("error", "50% done\nnext", true),
    "::error::50%25 done%0Anext",
  );
  assert.equal(format("warning", "w", true), "::warning::w");
});

test("a terminal gets a plain diagnostic", async () => {
  assert.equal(format("error", "50% done", false), "error: 50% done");
  assert.equal(format("notice", "n", false), "notice: n");
});

test("a multi-line output is written between its delimiters", () => {
  assert.equal(outputLines("result", "a\nb", "D"), "result<<D\na\nb\nD\n");
  // As checks.ts wrote it by hand: no line at all for an empty value.
  assert.equal(outputLines("result", "", "D"), "result<<D\nD\n");
  assert.throws(() => outputLines("result", "a\nD\nb", "D"), /delimiter/);
});
