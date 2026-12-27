// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parse as parseToml } from "smol-toml";

import {
  calibrationRows,
  campaignSummary,
  fuzzSeconds,
  lockRoot,
  mergeFindings,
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

test("one campaign at a time has a root", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "fuzz-test-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const first = await lockRoot(root);
  await assert.rejects(
    lockRoot(root),
    (e) => e instanceof Fatal && e.message.includes(root),
  );
  await first.close();
  await (await lockRoot(root)).close();
});

test("inputs that failed in this campaign's merges are findings", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "fuzz-test-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(`${root}/.started`, "now\n");
  const property = async (
    name: string,
    campaign: string,
    outcome: string | null,
    inputs: string[],
  ) => {
    const dir = `${root}/bin/${name}`;
    await mkdir(`${dir}/merge.artifacts`, { recursive: true });
    const merge = outcome === null ? null : { outcome, reason: "" };
    await writeFile(`${dir}/record.json`, JSON.stringify({ campaign, merge }));
    for (const input of inputs) {
      await writeFile(`${dir}/merge.artifacts/${input}`, "x");
    }
  };
  await property("failed", "now", "kept", ["crash-1", "slow-unit-1", "oom-2"]);
  await property("slow", "now", "kept", ["slow-unit-1"]);
  await property("earlier", "before", "kept", ["crash-1"]);
  await property("unmerged", "now", null, ["crash-1"]);
  await mkdir(`${root}/bin/never-ran`);
  assert.deepEqual(await mergeFindings(root), [
    `${root}/bin/failed/merge.artifacts/crash-1`,
    `${root}/bin/failed/merge.artifacts/oom-2`,
  ]);
});

test("a campaign's summary counts what this campaign ran", () => {
  const row = (fuzz_execs: number | null, earlier = false) =>
    JSON.stringify({ binary: "b", test: "t", earlier, fuzz_execs });
  const jsonl = [row(7), row(1), row(0), row(null), row(9, true), ""];
  const counts = campaignSummary(jsonl.join("\n")).match(/[0-9]+/g);
  assert.deepEqual(counts, ["2", "1", "1", "4"]);
});
