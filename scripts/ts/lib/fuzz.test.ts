// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import * as fc from "fast-check";
import { parse as parseToml } from "smol-toml";

import {
  calibrateFrom,
  calibrationIndex,
  fuzzSeconds,
  parseArchiveArgs,
  pruneCampaign,
  slug,
  testList,
  toolConfig,
} from "./fuzz.ts";
import { Fatal } from "./main.ts";
import { $ } from "./run.ts";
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

test("a directory name is slugged byte by byte, as tr slugs it", async () => {
  await fc.assert(
    fc.asyncProperty(
      fc.string({
        unit: fc.constantFrom(..."ab_.-:/ ()<>#09", "ü", "\u{1F980}"),
        maxLength: 12,
      }),
      async (name) => {
        const tr = await $`tr -c ${"A-Za-z0-9_.-"} _`.stdinText(name).text();
        assert.equal(slug(name), tr);
      },
    ),
    { numRuns: 50 },
  );
});

const AWK_SLUG = String.raw`{ b = $1; t = $2; gsub(/[^A-Za-z0-9_.-]/, "_", b); gsub(/[^A-Za-z0-9_.-]/, "_", t); print b "/" t }`;

test("the test list names each test's directory, as awk did", async () => {
  const oneline = [
    "dataplane-lpm prefix::ip::tests::ipv4_prefix_contract",
    "dataplane-init::integration supervise_frr_in_vm::boots",
    "dataplane-net packet::tests::parse_back",
    "",
  ].join("\n");
  const awk = await $`awk ${AWK_SLUG}`
    .env({ LC_ALL: "C" })
    .stdinText(oneline)
    .text();
  assert.equal(testList(oneline), `${awk}\n`);
});

test("calibration marks findings and the rest as known, as jq and awk did", async () => {
  const rows = [
    { binary: "dataplane-net", test: "a::b", classes: ["plateaued"] },
    {
      binary: "dataplane-init::integration",
      test: "x",
      classes: ["finding", "slow"],
    },
    { binary: "dataplane-nat", test: "c::d", classes: [] },
  ];
  const jsonl = rows
    .map((row) => `${JSON.stringify({ ...row, execs: 1 })}\n`)
    .join("");
  const jq =
    await $`jq -r ${'[.binary, .test, (if (.classes | index("finding")) then "finding" else "known" end)] | @tsv'}`
      .stdinText(jsonl)
      .text();
  const awk =
    await $`awk -F ${"\t"} ${String.raw`{ b = $1; t = $2; gsub(/[^A-Za-z0-9_.-]/, "_", b); gsub(/[^A-Za-z0-9_.-]/, "_", t); print b "/" t "\t" $3 }`}`
      .env({ LC_ALL: "C" })
      .stdinText(`${jq}\n`)
      .text();
  assert.equal(calibrationIndex(jsonl), `${awk}\n`);
  assert.throws(() => calibrationIndex('{"binary":"x"}\n'), Fatal);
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

/** A campaign tree under a fresh directory, its `.started` an hour old. */
const campaign = async (
  properties: Record<string, { ran: boolean; inputs: number }>,
  listed: readonly string[] | null,
): Promise<string> => {
  const root = await mkdtemp(join(tmpdir(), "fuzz-test-"));
  const hourAgo = new Date(Date.now() - 3600_000);
  await writeFile(`${root}/.started`, "");
  await utimes(`${root}/.started`, hourAgo, hourAgo);
  for (const [rel, { ran, inputs }] of Object.entries(properties)) {
    await mkdir(`${root}/${rel}/corpus`, { recursive: true });
    for (let i = 0; i < inputs; i++)
      await writeFile(`${root}/${rel}/corpus/${i}`, "x");
    await writeFile(`${root}/${rel}/stderr.log`, "");
    if (!ran) await utimes(`${root}/${rel}/stderr.log`, hourAgo, hourAgo);
  }
  if (listed !== null)
    await writeFile(`${root}/.tests`, listed.map((l) => `${l}\n`).join(""));
  return root;
};

test("pruning drops only the tests the archive no longer holds", async () => {
  const root = await campaign(
    {
      "bin/ran": { ran: true, inputs: 2 },
      "bin/not_reached": { ran: false, inputs: 1 },
      "bin/renamed": { ran: true, inputs: 1 },
    },
    ["bin/ran", "bin/not_reached"],
  );
  try {
    await pruneCampaign(root);
    const left = await $`find ${root} -mindepth 2 -maxdepth 2 -type d`.lines();
    assert.deepEqual(left.map((d) => d.slice(root.length + 1)).sort(), [
      "bin/not_reached",
      "bin/ran",
    ]);
  } finally {
    await rm(root, { recursive: true });
  }
});

test("pruning refuses, deleting nothing, without a fresh list or a property that ran", async () => {
  const cases: [string, Parameters<typeof campaign>][] = [
    ["no list", [{ "bin/a": { ran: true, inputs: 1 } }, null]],
    ["empty list", [{ "bin/a": { ran: true, inputs: 1 } }, []]],
    ["nothing ran", [{ "bin/a": { ran: false, inputs: 1 } }, ["bin/b"]]],
  ];
  for (const [name, args] of cases) {
    const root = await campaign(...args);
    try {
      await assert.rejects(pruneCampaign(root), Fatal, name);
      assert.equal(await readFile(`${root}/bin/a/corpus/0`, "utf8"), "x", name);
    } finally {
      await rm(root, { recursive: true });
    }
  }
  const stale = await campaign({ "bin/a": { ran: true, inputs: 1 } }, [
    "bin/b",
  ]);
  try {
    const old = new Date(Date.now() - 7200_000);
    await utimes(`${stale}/.tests`, old, old);
    await assert.rejects(pruneCampaign(stale), Fatal, "stale list");
  } finally {
    await rm(stale, { recursive: true });
  }
});

test("calibration keeps only statistics written since the campaign started", async () => {
  const root = await campaign({}, null);
  const file = `${root}/calibration/tests.all.jsonl`;
  try {
    await assert.rejects(calibrateFrom(root, file), Fatal, "no statistics");
    await writeFile(`${root}/stats.jsonl`, '{"a":1}\n{"a":2}\n');
    await calibrateFrom(root, file);
    assert.equal(await readFile(file, "utf8"), '{"a":1}\n{"a":2}\n');
    const old = new Date(Date.now() - 7200_000);
    await utimes(`${root}/stats.jsonl`, old, old);
    await assert.rejects(calibrateFrom(root, file), Fatal, "stale statistics");
  } finally {
    await rm(root, { recursive: true });
  }
});
