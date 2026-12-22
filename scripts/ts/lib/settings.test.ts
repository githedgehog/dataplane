// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as fc from "fast-check";

import { arbitrarySettings } from "./settings.arbitrary.ts";
import { SettingsError, parseSettings, settingsArgs } from "./settings.ts";

test("settings survive the trip through their flags", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, fc.array(fc.string()), (settings, rest) => {
      const parsed = parseSettings([...settingsArgs(settings), "--", ...rest]);
      assert.deepEqual(parsed, { settings: { ...settings }, rest });
    }),
  );
});

/** Checks `check` against the flags for any valid settings. */
const forAnyArgs = async (check: (args: string[]) => void) => {
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => check(settingsArgs(settings))),
  );
};

/** Replaces one flag's value. */
const withFlag = (args: string[], flag: string, value: string) =>
  args.map((arg) =>
    arg.startsWith(`--${flag}=`) ? `--${flag}=${value}` : arg,
  );

test("the arguments after -- are left alone, even ones that look like flags", async () => {
  await forAnyArgs((args) => {
    const rest = ["x", "--profile=bogus", "--"];
    assert.deepEqual(parseSettings([...args, "--", ...rest]).rest, rest);
  });
});

test("instrument=none means no instrumentation", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      const args = settingsArgs({ ...settings, instrument: [] });
      assert.ok(args.includes("--instrument=none"));
      assert.deepEqual(parseSettings(args).settings.instrument, []);
    }),
  );
});

test("lists split on runs of commas, as default.nix does", async () => {
  await forAnyArgs((args) => {
    const odd = withFlag(
      withFlag(args, "sanitize", ",address,,thread,"),
      "features",
      "a,,b",
    );
    const { settings } = parseSettings(odd);
    assert.deepEqual(settings.sanitize, ["address", "thread"]);
    assert.deepEqual(settings.features, ["a", "b"]);
  });
});

const rejected: [string, string][] = [
  ["profile", "relase"],
  ["profile", ""],
  ["sanitize", "adress"],
  ["instrument", "none,coverage"],
  ["instrument", ""],
  ["libc", "glibc"],
  ["kernel", "darwin"],
  ["platform", ""],
  ["features", "a b"],
  ["features", "--evil"],
  ["default-features", "yes"],
  ["nightly", "1"],
  ["tag", ""],
  ["jobs", "-1"],
  ["jobs", "8x"],
  ["jobs", "Auto"],
  ["jobs", "99999999999999999999"],
  ["cores", "99999999999999999999"],
  ["oci-insecure", "yes"],
  ["oci-insecure", "1"],
  ["cores", ""],
  ["n-vm-host-share", "relative/share"],
  ["docker-sock", ""],
  ["oci-repo", ""],
  ["oci", "https"],
];
for (const [flag, value] of rejected) {
  test(`rejects ${flag}=${JSON.stringify(value)}`, async () => {
    await forAnyArgs((args) =>
      assert.throws(
        () => parseSettings(withFlag(args, flag, value)),
        SettingsError,
      ),
    );
  });
}

test("rejects a missing setting", async () => {
  await forAnyArgs((args) => {
    for (const dropped of args) {
      assert.throws(
        () => parseSettings(args.filter((arg) => arg !== dropped)),
        (e) => e instanceof SettingsError && /missing/.test(e.message),
      );
    }
  });
});

test("rejects an unknown flag or a stray positional argument", async () => {
  await forAnyArgs((args) => {
    assert.throws(
      () => parseSettings([...args, "--profle=debug"]),
      SettingsError,
    );
    assert.throws(() => parseSettings([...args, "tests.all"]), SettingsError);
  });
});
