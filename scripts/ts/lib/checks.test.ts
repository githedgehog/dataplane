// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import * as fc from "fast-check";

import { cargoFeatureFlags } from "./cargo.ts";
import {
  argBatches,
  denyErrors,
  holdsTests,
  imageBase,
  isImageArtifact,
  lintWiringProblems,
  pushFilter,
  referencedDerivations,
  splitKnown,
  unfiltered,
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

const HASH = "0123456789abcdfghijklmnpqrsvwxyz";

test("the push filter is read from the nix-shell action", async () => {
  const filter = pushFilter(
    await readFile(`${REPO}/.github/actions/nix-shell/action.yml`, "utf8"),
  );
  assert.ok(filter !== null);
  const deps = `/nix/store/${HASH}-dataplane-deps-0.42.0`;
  const paths = [
    `/nix/store/${HASH}-dataplane-volatile-dataplane.tar.gz`,
    `/nix/store/${HASH}-dataplane-conf.json`,
    `/nix/store/${HASH}-stream-dataplane`,
    `/nix/store/${HASH}-debug-tools-env`,
    deps,
  ];
  assert.deepEqual(await unfiltered(filter, paths), [deps]);
});

test("the push filter is applied as grep -E applies it", async () => {
  const base = `/nix/store/${HASH}-dataplane-base.json`;
  // JavaScript reads (?:...) as a group; GNU grep -E reads (:base|conf).
  assert.deepEqual(await unfiltered("-(?:base|conf)\\.json$", [base]), [base]);
  assert.deepEqual(await unfiltered("-(base|conf)\\.json$", [base]), []);
});

test("long argument lists are split into batches under the limit", () => {
  const args = Array.from({ length: 10 }, (_, i) => `arg-${i}`);
  const batches = argBatches(args, 20);
  assert.deepEqual(batches.flat(), args);
  for (const batch of batches) {
    assert.ok(batch.join(" ").length + 1 <= 20, batch.join(" "));
  }
  assert.deepEqual(argBatches([]), []);
});

test("an action without a push filter has none", () => {
  const action =
    "runs:\n  steps:\n    - uses: x\n    - with:\n        name: y\n";
  assert.equal(pushFilter(action), null);
});

test("an image's base name drops the hash, volatile prefix and archive suffix", () => {
  assert.equal(
    imageBase(`/nix/store/${HASH}-dataplane-volatile-dataplane.tar.gz`),
    "dataplane",
  );
  assert.equal(imageBase(`/nix/store/${HASH}-frr.tar.gz`), "frr");
  assert.equal(imageBase(`/nix/store/${HASH}-debug-tools`), "debug-tools");
});

test("only an image's own dockerTools artifacts are candidates", () => {
  const path = (name: string) => `/nix/store/${HASH}-${name}`;
  for (const name of [
    "dataplane-base.json",
    "dataplane-conf.json",
    "dataplane-customisation-layer",
    "dataplane-env",
    "stream-dataplane",
  ]) {
    assert.ok(isImageArtifact(path(name), "dataplane"), name);
  }
  for (const name of [
    "dataplane-debugger-env",
    "dataplane-deps-0.42.0",
    "stream-dataplane-debugger",
    "dataplane",
  ]) {
    assert.ok(!isImageArtifact(path(name), "dataplane"), name);
  }
});

test("a derivation's references to a dependency build are found, deduplicated and sorted", () => {
  const drv = (h: string, name: string) =>
    `/nix/store/${h.repeat(32)}-${name}.drv`;
  const text = [
    drv("b", "dataplane-deps-0.42.0"),
    drv("a", "dataplane-deps-0.42.0"),
    drv("b", "dataplane-deps-0.42.0"),
    drv("c", "dataplane-tests-deps-0.42.0"),
    drv("d", "dataplane-deps.sh"),
  ]
    .map((path) => `("out","${path}")`)
    .join(",");
  assert.deepEqual(referencedDerivations(text, "dataplane-deps"), [
    drv("a", "dataplane-deps-0.42.0"),
    drv("b", "dataplane-deps-0.42.0"),
    drv("d", "dataplane-deps.sh"),
  ]);
  assert.deepEqual(referencedDerivations(text, "dataplane.deps"), []);
});
