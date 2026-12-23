// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";

import { parse as parseToml } from "smol-toml";

import {
  calibrationRows,
  fuzzSeconds,
  parseArchiveArgs,
  toolConfig,
} from "./fuzz.ts";
import { Fatal } from "./main.ts";
import { SettingsError } from "./settings.ts";

test("a time budget reads as whole seconds", () => {
  assert.equal(fuzzSeconds("20"), 20);
  assert.equal(fuzzSeconds("20s"), 20);
  assert.equal(fuzzSeconds("2min"), 120);
  assert.equal(fuzzSeconds("3hrs"), 10800);
  for (const bad of ["", "1d", "1.5m", "-1s", "0s", "s"]) {
    assert.throws(() => fuzzSeconds(bad), SettingsError, bad);
  }
});

test("calibration counts a stats.jsonl's rows and refuses one it cannot read", () => {
  const jsonl = [
    { binary: "dataplane-net", test: "a::b", classes: ["plateaued"], execs: 1 },
    { binary: "dataplane-nat", test: "c::d", classes: [] },
  ]
    .map((row) => `${JSON.stringify(row)}\n`)
    .join("");
  assert.equal(calibrationRows(`${jsonl}\n`), 2);
  assert.throws(() => calibrationRows('{"binary":"x"}\n'), Fatal);
});

test("the backstop timeout is a nextest fuzz-profile setting", () => {
  assert.deepEqual(JSON.parse(JSON.stringify(parseToml(toolConfig(1234)))), {
    profile: {
      fuzz: { "slow-timeout": { period: "1234s", "terminate-after": 1 } },
    },
  });
});

const OPTIONS = [
  "--corpus-root=/c",
  "--max-len=65536",
  "--len-control=0",
  "--plateau-doublings=2",
  "--plateau-min-runs=16384",
  "--calibration=",
  "--new-factor=4",
  "--merge-seconds=600",
];

test("archive takes the fuzz options, then the package, time and nextest arguments", () => {
  const { options, pkg, time, nextestArgs } = parseArchiveArgs([
    ...OPTIONS,
    "--",
    "lpm",
    "5s",
    "-E",
    "test(x)",
  ]);
  assert.equal(options["corpus-root"], "/c");
  assert.equal(options["plateau-min-runs"], 16384);
  assert.equal(options.calibration, "");
  assert.deepEqual([pkg, time, nextestArgs], ["lpm", "5s", ["-E", "test(x)"]]);
  assert.throws(
    () => parseArchiveArgs([...OPTIONS, "lpm", "5s"]),
    SettingsError,
  );
  assert.throws(
    () => parseArchiveArgs([...OPTIONS.slice(1), "--", "lpm", "5s"]),
    SettingsError,
  );
  assert.throws(
    () => parseArchiveArgs([...OPTIONS, "--max-len=0", "--", "lpm", "5s"]),
    SettingsError,
  );
  assert.throws(
    () => parseArchiveArgs([...OPTIONS, "--", "lpm"]),
    SettingsError,
  );
});

// CI passes the calibration relative to the checkout, and nextest runs each
// test, and the campaign wrapper with it, from its crate's directory: every
// test failed to read it there.
test("archive makes the corpus root and the calibration absolute", () => {
  const relative = OPTIONS.map((o) =>
    o === "--corpus-root=/c"
      ? "--corpus-root=.fuzz-corpus"
      : o === "--calibration="
        ? "--calibration=.fuzz-corpus/calibration/tests.all.jsonl"
        : o,
  );
  const { options } = parseArchiveArgs([...relative, "--", "lpm", "5s"]);
  assert.equal(options["corpus-root"], join(process.cwd(), ".fuzz-corpus"));
  assert.equal(
    options.calibration,
    join(process.cwd(), ".fuzz-corpus/calibration/tests.all.jsonl"),
  );
});
