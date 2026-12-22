// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { loadAccepted, parseAccepted } from "./accepted.ts";

const ENTRY = `
[[accepted]]
requirements = [
  "https://example.org/spec#section-1",
  "specs/widget.md#barring-things",
]
mutant = "a/src/lib.rs: replace < with <= in f"
reason = """
Equivalent: \`x\` is never
128.
"""
`;

test("an entry applies to each requirement it names", () => {
  const entries = parseAccepted(ENTRY, "accepted.toml");
  assert.deepEqual(
    entries.map((e) => [e.spec, e.section]),
    [
      ["https://example.org/spec", "section-1"],
      ["specs/widget.md", "barring-things"],
    ],
  );
});

test("a wrapped reason reads as one paragraph", () => {
  const [entry] = parseAccepted(ENTRY, "accepted.toml");
  assert.equal(entry.reason, "Equivalent: `x` is never 128.");
});

test("a requirement without a section is refused, naming the file", () => {
  assert.throws(
    () => parseAccepted(ENTRY.replace("#section-1", ""), "accepted.toml"),
    /^Error: accepted\.toml: unexpected shape/,
  );
});

test("the repository's accepted mutants load", async () => {
  const entries = await loadAccepted();
  assert.ok(entries.length > 0);
});
