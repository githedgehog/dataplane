// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as fc from "fast-check";

import { evaluate, words } from "./justfile.testing.ts";
import {
  builtPaths,
  nixArgs,
  nixBuildArgs,
  nixBuildOutputs,
  requestedOutput,
} from "./nix.ts";
import { $ } from "./run.ts";
import { arbitrarySettings } from "./settings.arbitrary.ts";
import { SettingsError, parseSettings, platformTarget } from "./settings.ts";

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
        const args = nixBuildArgs(settings, target, { extra });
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

test("nix build leaves stdout alone unless asked", () => {
  fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      const args = nixBuildArgs(settings, "x");
      assert.ok(!args.includes("--print-out-paths"));
      assert.ok(!args.includes("--json"));
    }),
  );
});

const drv = (outputs: Record<string, string>) => ({
  drvPath: "/nix/store/d.drv",
  outputs,
});

test("builtPaths lists every output of every derivation, in order", () => {
  const stdout = `${JSON.stringify([
    drv({ out: "/nix/store/a" }),
    drv({ out: "/nix/store/b", dev: "/nix/store/b-dev" }),
  ])}\n`;
  assert.deepEqual(builtPaths(stdout), [
    "/nix/store/a",
    "/nix/store/b",
    "/nix/store/b-dev",
  ]);
});

test("builtPaths skips the lines --print-out-paths adds", () => {
  const stdout = `${JSON.stringify([drv({ out: "/nix/store/a" })])}\n/nix/store/a\n`;
  assert.deepEqual(builtPaths(stdout), ["/nix/store/a"]);
});

test("builtPaths refuses output without one result line", () => {
  assert.throws(() => builtPaths("/nix/store/a\n"), /expected one result/);
  assert.throws(() => builtPaths("[]\n[]\n"), /expected one result/);
  assert.throws(() => builtPaths('[{"outputs": 1}]'), /unexpected shape/);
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

for (const platform of ["x86-64-v3", "zen4", "aarch64", "wasm32-wasip1"]) {
  test(`platformTarget agrees with the justfile for ${platform}`, async () => {
    const { settings } = parseSettings(
      await words(await evaluate({ platform }, "_ts_settings")),
    );
    assert.deepEqual(platformTarget(platform), {
      libc: settings.libc,
      kernel: settings.kernel,
    });
  });
}

test("only the output the caller asked for is passed on", () => {
  const json = JSON.stringify([drv({ out: "/nix/store/a" })]);
  const both = `${json}\n/nix/store/a\n`;
  assert.equal(requestedOutput([], json), "");
  assert.equal(requestedOutput(["--json"], json), `${json}\n`);
  assert.equal(requestedOutput(["--print-out-paths"], both), "/nix/store/a\n");
  assert.equal(requestedOutput(["--json", "--print-out-paths"], both), both);
});

test("a build whose outputs are used refuses --dry-run", async () => {
  await fc.assert(
    fc.asyncProperty(arbitrarySettings, async (settings) => {
      await assert.rejects(
        nixBuildOutputs(settings, "pkgs.hello", {
          extra: ["--dry-run", "--no-link"],
        }),
        SettingsError,
      );
    }),
    { numRuns: 1 },
  );
});
