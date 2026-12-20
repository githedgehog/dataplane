// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as fc from "fast-check";

import { evaluate, words } from "./justfile.testing.ts";
import { nixArgs, nixBuildArgs } from "./nix.ts";
import { $ } from "./run.ts";
import { arbitrarySettings } from "./settings.arbitrary.ts";
import { parseSettings } from "./settings.ts";

/** The `--argstr` names and values in `args`, in order. */
const argstrs = (args: readonly string[]): [string, string][] => {
  const pairs: [string, string][] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--argstr") {
      pairs.push([args[i + 1]!, args[i + 2]!]);
      i += 2;
    }
  }
  return pairs;
};

test("every default.nix argument is passed, once", async () => {
  const { code, stdout, stderr } =
    await $`nix-instantiate --eval --json --expr ${"builtins.attrNames (builtins.functionArgs (import ./default.nix))"}`
      .quiet()
      .noThrow();
  assert.equal(code, 0, stderr);
  const expected = (JSON.parse(stdout) as string[]).sort();
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      const names = argstrs(nixArgs(settings)).map(([name]) => name);
      assert.deepEqual([...names].sort(), expected);
    }),
  );
});

test("nix build gets the target, its out-link, and the extra arguments last", async () => {
  await fc.assert(
    fc.property(
      arbitrarySettings,
      fc.stringMatching(/^[a-z][a-z.-]*$/),
      fc.array(fc.string()),
      (settings, target, extra) => {
        const args = nixBuildArgs(settings, target, extra);
        assert.deepEqual(args.slice(0, 4), [
          "build",
          "-f",
          "default.nix",
          target,
        ]);
        assert.equal(args[args.indexOf("--out-link") + 1], `results/${target}`);
        assert.deepEqual(args.slice(args.length - extra.length), extra);
      },
    ),
  );
});

const cases: Record<string, string>[] = [
  {},
  { profile: "release", sanitize: "address,leak", features: "shuttle" },
  { profile: "checked", instrument: "coverage", default_features: "false" },
  { platform: "wasm32-wasip1", profile: "release" },
  { platform: "zen4", nightly: "true", version: "v1.2.3-it's" },
];
for (const sets of cases) {
  test(`the justfile's settings and Nix arguments agree: ${JSON.stringify(sets)}`, async () => {
    const { settings } = parseSettings(
      await words(await evaluate(sets, "_ts_settings")),
    );
    const justArgs = await words(
      [
        await evaluate(sets, "_nix_args"),
        await evaluate(sets, "_nix_feature_args"),
        await evaluate(sets, "_nix_tag_args"),
      ].join(" "),
    );
    assert.deepEqual(
      new Map(argstrs(nixArgs(settings))),
      new Map(argstrs(justArgs)),
    );
    assert.equal(nixArgs(settings).length, justArgs.length);
  });
}
