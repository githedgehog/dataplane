// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage-guided fuzz campaigns over a Nix-built test archive: running one
// (`just fuzz-archive`), and the cache upkeep CI does after it. The engine
// side, one property at a time, is bolero-campaign's (`wrap`), from the bolero
// fork, as nextest's wrapper.

import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";

import * as z from "zod";

import * as ci from "./ci.ts";
import { fatal } from "./main.ts";
import { text } from "./markdown.ts";
import {
  fetchCrates,
  onlyArchive,
  testRootsEnv,
  testTarget,
} from "./nextest.ts";
import { nixBuildOutputs } from "./nix.ts";
import { $, REPO } from "./run.ts";
import { type Settings, SettingsError } from "./settings.ts";
import { shellWords } from "./words.ts";

/** The justfile's `fuzz_*` settings, which only a campaign reads. */
export const FuzzOptions = z.object({
  /** Where campaigns keep their corpora, one directory per archive. */
  "corpus-root": z.string().min(1),
  "max-len": z.coerce.number().int().positive(),
  "len-control": z.coerce.number().int().nonnegative(),
  "plateau-doublings": z.coerce.number().int().nonnegative(),
  "plateau-min-runs": z.coerce.number().int().nonnegative(),
  /** A previous campaign's stats.jsonl, or empty for none. */
  calibration: z.string(),
  "new-factor": z.coerce.number().int().positive(),
  "merge-seconds": z.coerce.number().int().nonnegative(),
});
export type FuzzOptions = z.infer<typeof FuzzOptions>;

/**
 * `archive`'s arguments: the fuzz options as `--name=value` flags, then
 * `--`, the package, the time budget, and arguments for nextest.
 */
export const parseArchiveArgs = (
  args: readonly string[],
): {
  options: FuzzOptions;
  pkg: string;
  time: string;
  nextestArgs: string[];
} => {
  const split = args.indexOf("--");
  if (split === -1)
    throw new SettingsError("archive: no `--` after the fuzz options");
  let values;
  try {
    ({ values } = parseArgs({
      args: args.slice(0, split),
      options: Object.fromEntries(
        Object.keys(FuzzOptions.shape).map((name) => [
          name,
          { type: "string" },
        ]),
      ) as Record<keyof FuzzOptions, { type: "string" }>,
      strict: true,
      allowPositionals: false,
    }));
  } catch (e) {
    throw new SettingsError((e as Error).message);
  }
  const parsed = FuzzOptions.safeParse(values);
  if (!parsed.success) throw new SettingsError(z.prettifyError(parsed.error));
  const [pkg, time, ...nextestArgs] = args.slice(split + 1);
  if (pkg === undefined || pkg === "" || time === undefined) {
    throw new SettingsError(
      "archive takes <package> <time> [nextest arguments]",
    );
  }
  return { options: parsed.data, pkg, time, nextestArgs };
};

/** `time` in whole seconds, from `<n>` with an optional s, m or h unit. */
export const fuzzSeconds = (time: string): number => {
  const match = /^([0-9]+)(s|sec|secs|m|min|mins|h|hr|hrs)?$/.exec(time);
  if (match === null)
    throw new SettingsError(`time '${time}' is not <n>[s|m|h]`);
  const unit = match[2] ?? "s";
  const seconds =
    Number(match[1]) *
    (unit.startsWith("h") ? 3600 : unit.startsWith("m") ? 60 : 1);
  if (seconds <= 0)
    throw new SettingsError(`time '${time}' resolves to ${seconds} seconds`);
  return seconds;
};

/**
 * A binary id or test name as a directory name, as bolero-campaign makes it:
 * every byte but letters, digits, `_`, `.` and `-` becomes `_`, so a character
 * of several bytes in UTF-8 becomes several.
 */
export const slug = (name: string): string =>
  name.replace(/[^A-Za-z0-9_.-]/gu, (c) => "_".repeat(Buffer.byteLength(c)));

/** The directory of a property under a campaign root: `<binary>/<test>`. */
export const propertyDir = (binary: string, test: string): string =>
  `${slug(binary)}/${slug(test)}`;

/**
 * The property directories of the tests `cargo nextest list --message-format
 * oneline` printed, one a line, for `prune` to keep.
 */
export const testList = (oneline: string): string =>
  oneline
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => {
      const [binary = "", test = ""] = line.trim().split(/\s+/);
      return `${propertyDir(binary, test)}\n`;
    })
    .join("");

/** The fields of a stats.jsonl row that calibration reads. */
const StatsRow = z.object({
  binary: z.string(),
  test: z.string(),
  classes: z.array(z.string()),
});

/**
 * The wrapper's calibration index from a previous campaign's stats.jsonl:
 * `<property dir>\t<known|finding>` a line. The wrapper gives a property not
 * listed, or listed as `finding`, the longer budget.
 */
export const calibrationIndex = (jsonl: string): string =>
  jsonl
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line, i) => {
      const parsed = StatsRow.safeParse(JSON.parse(line));
      if (!parsed.success) {
        return fatal(
          `calibration line ${i + 1}: ${z.prettifyError(parsed.error)}`,
        );
      }
      const { binary, test, classes } = parsed.data;
      return `${propertyDir(binary, test)}\t${classes.includes("finding") ? "finding" : "known"}\n`;
    })
    .join("");

/**
 * nextest's tool config for a campaign: the backstop timeout. It goes in a
 * tool config file because nextest's `--config` is Cargo's flag.
 */
export const toolConfig = (deadline: number): string =>
  `[profile.fuzz]\nslow-timeout = { period = "${deadline}s", terminate-after = 1 }\n`;

/** The property directories under a campaign root, as `<binary>/<test>`. */
const propertyDirs = async (root: string): Promise<string[]> => {
  const dirs: string[] = [];
  // Like the shell glob `*/*/`, which these replace: no dot directories.
  const subdirs = async (dir: string) =>
    (await readdir(dir, { withFileTypes: true }))
      .filter((e) => e.isDirectory() && !e.name.startsWith("."))
      .map((e) => e.name);
  for (const binary of await subdirs(root)) {
    for (const test of await subdirs(join(root, binary))) {
      dirs.push(`${binary}/${test}`);
    }
  }
  return dirs.sort();
};

/** The files anywhere under `dir`, or none if it does not exist. */
const filesUnder = async (dir: string): Promise<string[]> => {
  const entries = await readdir(dir, {
    recursive: true,
    withFileTypes: true,
  }).catch(() => []);
  return entries
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name));
};

/** `path`'s modification time in ms, or undefined if it does not exist. */
const mtime = async (path: string): Promise<number | undefined> =>
  (await stat(path).catch(() => undefined))?.mtimeMs;

/**
 * Drops the records of tests that never fuzzed (no report, no inputs), then
 * empty directories, so that only properties keep a directory. `id`,
 * `budget` and `minimized` are earlier campaigns' records.
 */
const dropIdleLogs = async (root: string): Promise<void> => {
  for (const rel of await propertyDirs(root)) {
    const dir = join(root, rel);
    const reported = (await mtime(join(dir, "report.json"))) !== undefined;
    const kept = (await readdir(dir, { withFileTypes: true })).filter((e) =>
      e.isDirectory(),
    );
    const hasFiles = (
      await Promise.all(
        kept.map(async (e) => (await filesUnder(join(dir, e.name))).length),
      )
    ).some((n) => n > 0);
    if (!reported && !hasFiles) {
      for (const name of [
        "stderr.log",
        "stdout.log",
        "record.json",
        "id",
        "budget",
        "minimized",
      ]) {
        await rm(join(dir, name), { force: true });
      }
    }
  }
  await removeEmptyDirs(root, false);
};

/** Removes the empty directories under `dir`, deepest first. */
const removeEmptyDirs = async (dir: string, self: boolean): Promise<void> => {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    if (e.isDirectory()) await removeEmptyDirs(join(dir, e.name), true);
  }
  if (self && (await readdir(dir)).length === 0)
    await rm(dir, { recursive: true });
};

/**
 * Builds `pkg`'s archive at `instrument=fuzz` and runs every test in it under
 * nextest's `fuzz` profile, each property with its own corpus and budget.
 * Returns nextest's exit status.
 */
export const fuzzArchive = async (
  settings: Settings,
  options: FuzzOptions,
  pkg: string,
  time: string,
  nextestArgs: readonly string[],
): Promise<number> => {
  const seconds = fuzzSeconds(time);
  const target = testTarget(pkg);
  const [built] = await nixBuildOutputs(
    { ...settings, instrument: ["fuzz"] },
    target,
  );
  const output = built ?? fatal(`${target} built nothing`);
  const archive = await onlyArchive(output);

  // A plain archive has the same name but runs Bolero's random engine, and
  // passes. default.nix stamps the fuzz one.
  const stampFile = `${output}/instrumentation`;
  const stamp = await readFile(stampFile, "utf8").catch(() =>
    fatal(
      `${stampFile} is missing; ${archive} was not built with instrument=fuzz`,
    ),
  );
  if (!stamp.split(/[^A-Za-z0-9_]+/).includes("fuzz")) {
    fatal(`${archive} was instrumented for '${stamp}', not fuzz`);
  }

  const root = `${options["corpus-root"]}/${target}`;
  // Bolero splits BOLERO_LIBFUZZER_ARGS on spaces without quoting; the
  // wrapper slugs the rest of each path.
  if (/\s/.test(root)) {
    fatal(`${root} contains whitespace; BOLERO_LIBFUZZER_ARGS cannot quote it`);
  }
  await mkdir(root, { recursive: true });

  // Budgets come from a previous campaign: the longer one for properties it
  // never ran or found something in. Without one, every property gets `time`.
  let longest = seconds;
  let calibrated: string | undefined;
  const calibration = options.calibration;
  if (calibration !== "") {
    const jsonl = await readFile(calibration, "utf8").catch(() => "");
    if (jsonl === "") {
      console.log(
        `calibration: ${calibration} is missing or empty; every property gets ${seconds}s`,
      );
    } else {
      calibrated = `${root}/.calibrated`;
      const index = calibrationIndex(jsonl);
      await writeFile(calibrated, index);
      longest = seconds * options["new-factor"];
      console.log(
        `calibration: ${calibration} (${index.split("\n").length - 1} properties); new ones get ${longest}s`,
      );
    }
  }

  await fetchCrates();
  console.log(`campaign:  ${root}/<binary>/<test>/{corpus,artifacts}`);

  // nextest runs the properties in parallel; libFuzzer's -jobs and -fork
  // would relaunch the test binary outside nextest's filter. The wrapper adds
  // each property's -max_total_time.
  const env = {
    ...testRootsEnv(settings),
    // The fuzz profile leaves out the only tests that boot the gateway.
    DATAPLANE_TEST_GATEWAY_ROOTFS: undefined,
    BOLERO_CAMPAIGN_ROOT: root,
    BOLERO_CAMPAIGN_LIBFUZZER_FLAGS: [
      `-max_len=${options["max-len"]}`,
      `-len_control=${options["len-control"]}`,
      `-plateau_doublings=${options["plateau-doublings"]}`,
      `-plateau_min_runs=${options["plateau-min-runs"]}`,
      "-print_final_stats=1",
    ].join(" "),
    BOLERO_CAMPAIGN_SECONDS: String(seconds),
    BOLERO_CAMPAIGN_MERGE_SECONDS: String(options["merge-seconds"]),
    BOLERO_CAMPAIGN_NEW_FACTOR:
      calibrated === undefined ? undefined : String(options["new-factor"]),
    BOLERO_CAMPAIGN_CALIBRATED: calibrated,
    // The wrapper runs each property with one test thread, to keep libtest's
    // 60-second warning out of coverage; guests need the same.
    N_VM_FORWARD_ENV: [process.env["N_VM_FORWARD_ENV"], "RUST_TEST_THREADS"]
      .filter(Boolean)
      .join(","),
  };

  // List the tests first, so that `prune` keeps the corpora of tests an
  // interrupted campaign never reached.
  const listed =
    await $`cargo nextest list --profile fuzz --archive-file ${archive} --workspace-remap ${REPO} --message-format oneline`
      .env(env)
      .text();
  await writeFile(`${root}/.tests`, testList(listed));

  // Ten minutes over the longest budget for seed replay and VM start and
  // stop, plus the corpus merge.
  const deadline = longest + 600 + options["merge-seconds"];
  const configDir = await mkdtemp(join(tmpdir(), "fuzz-archive-"));
  let status: number;
  try {
    const config = `${configDir}/nextest.toml`;
    await writeFile(config, toolConfig(deadline));
    status = (
      await $`cargo nextest run --profile fuzz ${`--tool-config-file=fuzz-archive:${config}`} --archive-file ${archive} --workspace-remap ${REPO} --no-tests pass ${shellWords(settings.filter)} ${nextestArgs}`
        .env(env)
        .noThrow()
    ).code;
  } finally {
    await rm(configDir, { recursive: true, force: true });
  }

  await dropIdleLogs(root);
  // A report that fails must not hide nextest's status.
  const stats = await $`bolero-campaign stats ${root}`.noThrow();
  if (stats.code !== 0)
    ci.warning(`bolero-campaign stats could not summarise ${root}`);

  // Slow inputs are not failures.
  const findings = (await filesUnder(root))
    .filter(
      (path) =>
        path.includes("/artifacts/") &&
        !path.split("/").at(-1)!.startsWith("slow-unit-"),
    )
    .sort();
  if (findings.length > 0) {
    console.log(
      "reproducers (BOLERO_LIBFUZZER_ARGS=<file> <test binary> --exact <test>):",
    );
    for (const finding of findings) console.log(`  ${finding}`);
  }
  return status;
};

/**
 * Drops the corpora of tests the archive no longer holds, before CI caches
 * the rest. It goes by the campaign's test list rather than by what ran, so
 * an interrupted campaign keeps the corpora of properties it never reached.
 * It refuses, deleting nothing, without a list from this campaign or if no
 * property ran.
 */
export const pruneCampaign = async (root: string): Promise<void> => {
  const started =
    (await mtime(`${root}/.started`)) ??
    fatal(`${root}/.started is missing; no campaign started here`);
  const listed = await mtime(`${root}/.tests`);
  const tests = await readFile(`${root}/.tests`, "utf8").catch(() => "");
  if (listed === undefined || listed <= started || tests === "") {
    fatal(
      `no test list from this campaign (${root}/.tests); not caching its corpus`,
    );
  }
  const known = new Set(tests.split("\n").filter((line) => line !== ""));
  let ran = 0;
  const gone: string[] = [];
  for (const rel of await propertyDirs(root)) {
    if ((await mtime(join(root, rel, "corpus"))) === undefined) continue;
    if (((await mtime(join(root, rel, "stderr.log"))) ?? 0) > started) ran++;
    if (!known.has(rel)) gone.push(rel);
  }
  if (ran === 0) fatal("no property ran this campaign; not caching its corpus");
  for (const rel of gone) await rm(join(root, rel), { recursive: true });

  let corpora = 0;
  let inputs = 0;
  let bytes = 0;
  for (const rel of await propertyDirs(root)) {
    const files = await filesUnder(join(root, rel, "corpus"));
    if ((await readdir(join(root, rel, "corpus")).catch(() => [])).length > 0)
      corpora++;
    inputs += files.length;
    for (const file of files) bytes += (await stat(file)).size;
  }
  const summary = `fuzz corpus: ${corpora} corpora, ${inputs} inputs, ${Math.floor(bytes / 1048576)} MiB; ${ran} tests ran; dropped ${gone.length} the archive no longer holds`;
  console.log(summary);
  await ci.summary(text(summary));
};

/**
 * Keeps this campaign's statistics as the calibration the next campaigns
 * budget by. Only statistics written since the campaign started count.
 */
export const calibrateFrom = async (
  root: string,
  calibration: string,
): Promise<void> => {
  const stats = `${root}/stats.jsonl`;
  const written = await mtime(stats);
  const started = await mtime(`${root}/.started`);
  const text = await readFile(stats, "utf8").catch(() => "");
  if (
    text === "" ||
    written === undefined ||
    started === undefined ||
    written <= started
  ) {
    fatal(`no statistics from this campaign (${stats}); not calibrating`);
  }
  await mkdir(dirname(calibration), { recursive: true });
  await copyFile(stats, calibration);
  console.log(
    `calibration: ${text.split("\n").length - 1} properties -> ${calibration}`,
  );
};
