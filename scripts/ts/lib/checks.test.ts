// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import * as fc from "fast-check";

import { cargoFeatureFlags } from "./cargo.ts";
import {
  denyErrors,
  holdsTests,
  lintWiringProblems,
  splitKnown,
  untestedTargets,
} from "./checks.ts";
import { evaluate, words } from "./justfile.testing.ts";
import { REPO } from "./run.ts";
import { arbitrarySettings } from "./settings.arbitrary.ts";
import { parseSettings } from "./settings.ts";

test("only lib, bin and proc-macro targets with test = false are scanned", () => {
  const target = (name: string, kind: string, test: boolean) => ({
    name,
    kind: [kind],
    src_path: `/w/${name}/src/lib.rs`,
    test,
  });
  const metadata = {
    workspace_root: "/w",
    packages: [
      {
        name: "p",
        manifest_path: "/w/p/Cargo.toml",
        targets: [
          target("a", "lib", false),
          target("b", "bin", true),
          target("c", "proc-macro", false),
          target("d", "bench", false),
          target("e", "example", false),
        ],
      },
    ],
  };
  assert.deepEqual(
    untestedTargets(metadata).map(({ target }) => target),
    ["a", "c"],
  );
});

test("test attributes and bolero checks count as tests", () => {
  for (const text of [
    "#[test]\nfn t() {}",
    "#[cfg(test)]\nmod tests;",
    "#[tokio::test]",
    "#[n_vm::test]",
    "bolero::check!().for_each(|x| ())",
  ]) {
    assert.ok(holdsTests(text), text);
  }
  for (const text of [
    '#[cfg(feature = "test")]',
    "// a test",
    "fn test() {}",
  ]) {
    assert.ok(!holdsTests(text), text);
  }
});

const WORKFLOW = `
jobs:
  lint-repo:
    steps:
      - name: checkout
      - id: commitlint
        uses: ./just
        with:
          recipe: "commitlint"
      - id: check-clippy
        with:
          recipe: "ci::check-clippy"
      - name: summary
        run: |
          echo \${{ steps.commitlint.outcome }} \${{ steps.check-clippy.outcome }}
  build:
    steps:
      - id: unchecked
`;

test("lint wiring agrees when every lint runs and every outcome is read", () => {
  assert.deepEqual(lintWiringProblems(["commitlint", "clippy"], WORKFLOW), []);
});

test("a lint the workflow never runs is reported", () => {
  assert.deepEqual(lintWiringProblems(["commitlint", "fmt"], WORKFLOW), [
    "`just lint` runs fmt, but .github/workflows/dev.yml never does",
  ]);
});

test("a lint step whose outcome nothing reads is reported", () => {
  const unread = WORKFLOW.replace(" ${{ steps.check-clippy.outcome }}", "");
  assert.deepEqual(lintWiringProblems(["commitlint"], unread), [
    ".github/workflows/dev.yml runs check-clippy but never reads its outcome",
  ]);
});

test("no lint steps at all is reported", () => {
  const renamed = WORKFLOW.replace("lint-repo:", "check-repo:");
  assert.deepEqual(lintWiringProblems([], renamed), [
    "found no steps in .github/workflows/dev.yml's lint-* jobs",
  ]);
});

test("cargo-deny's errors are read from its JSON, one per advisory and crate", async () => {
  const output = await readFile(
    `${REPO}/scripts/ts/testdata/cargo-deny-advisories.jsonl`,
    "utf8",
  );
  assert.deepEqual(denyErrors(output).errors, ["RUSTSEC-2024-0436 paste"]);
});

test("errors without an advisory or crate fall back to the code and -", () => {
  const lines = [
    {
      type: "diagnostic",
      fields: {
        severity: "error",
        code: "yanked",
        graphs: [{ Krate: { name: "a" } }, { Krate: { name: "b" } }],
      },
    },
    {
      type: "diagnostic",
      fields: { severity: "error", advisory: { id: "RUSTSEC-1" } },
    },
    {
      type: "diagnostic",
      fields: { severity: "error", advisory: { id: "RUSTSEC-1" } },
    },
    { type: "diagnostic", fields: { severity: "warning", code: "ignored" } },
    { type: "summary", fields: {} },
  ];
  const output = `${lines.map((l) => JSON.stringify(l)).join("\n")}\nnot json\n`;
  const { errors, messages } = denyErrors(output);
  assert.deepEqual(errors, ["RUSTSEC-1 -", "yanked a", "yanked b"]);
  assert.deepEqual(messages, ["not json"]);
});

test("a diagnostic of an unexpected shape fails rather than drops", () => {
  // As in the reviews' reproductions: a known advisory beside one this cannot
  // read must not compare as only the known one.
  const known = {
    type: "diagnostic",
    fields: { severity: "error", advisory: { id: "RUSTSEC-1" } },
  };
  for (const unreadable of [
    { type: "diagnostic", fields: { severity: "error", graphs: null } },
    { type: "diagnostic", fields: { advisory: { id: "RUSTSEC-2" } } },
    { type: "diagnostic" },
  ]) {
    assert.throws(
      () =>
        denyErrors(
          [known, unreadable].map((l) => JSON.stringify(l)).join("\n"),
        ),
      /cargo-deny --format json: unexpected shape/,
      JSON.stringify(unreadable),
    );
  }
});

test("errors on the base are known; the rest are new", () => {
  assert.deepEqual(splitKnown(["a x", "b y", "c z"], ["b y", "d w"]), {
    known: ["b y"],
    added: ["a x", "c z"],
  });
  assert.deepEqual(splitKnown(["a x"], []), { known: [], added: ["a x"] });
});

test("cargo feature flags agree with the justfile's", async () => {
  const cases: Record<string, string>[] = [
    {},
    { features: "shuttle" },
    { features: "a,b", default_features: "false" },
    { default_features: "false" },
  ];
  for (const sets of cases) {
    const { settings } = parseSettings(
      await words(await evaluate(sets, "_ts_settings")),
    );
    assert.deepEqual(
      cargoFeatureFlags(settings),
      await words(await evaluate(sets, "_cargo_feature_flags")),
      JSON.stringify(sets),
    );
  }
});

test("feature flags name every feature, and drop the defaults only when asked", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      const flags = cargoFeatureFlags(settings);
      assert.equal(
        flags.includes("--no-default-features"),
        !settings.defaultFeatures,
      );
      assert.equal(flags.includes("--features"), settings.features.length > 0);
    }),
  );
});
