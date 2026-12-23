// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage-guided fuzz campaigns over a Nix-built test archive: running one
// (`just fuzz-archive`), and keeping its statistics as the next campaign's
// calibration. The rest is bolero-campaign's, from the bolero fork: the
// engine side, one property at a time, as nextest's wrapper (`wrap`), the
// test list (`list`), the summary (`stats`) and the cache upkeep (`prune`).

import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";

import * as z from "zod";

import * as ci from "./ci.ts";
import { fatal } from "./main.ts";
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
  // nextest runs each test, and so the campaign wrapper that reads these,
  // from its crate's directory: a relative path would name nothing there.
  const options = {
    ...parsed.data,
    "corpus-root": resolve(parsed.data["corpus-root"]),
    calibration:
      parsed.data.calibration === "" ? "" : resolve(parsed.data.calibration),
  };
  return { options, pkg, time, nextestArgs };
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

/** The fields of a stats.jsonl row that calibration reads. */
const StatsRow = z.object({
  binary: z.string(),
  test: z.string(),
  classes: z.array(z.string()),
});

/**
 * The number of rows in a previous campaign's stats.jsonl, which
 * bolero-campaign budgets by. Checked here so that a bad file stops the
 * campaign once, rather than every property's wrapper.
 */
export const calibrationRows = (jsonl: string): number =>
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
      return parsed.data;
    }).length;

/**
 * nextest's tool config for a campaign: the backstop timeout. It goes in a
 * tool config file because nextest's `--config` is Cargo's flag.
 */
export const toolConfig = (deadline: number): string =>
  `[profile.fuzz]\nslow-timeout = { period = "${deadline}s", terminate-after = 1 }\n`;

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
      const rows = calibrationRows(jsonl);
      calibrated = calibration;
      longest = seconds * options["new-factor"];
      console.log(
        `calibration: ${calibration} (${rows} properties); new ones get ${longest}s`,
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

  // The ID tells this campaign's records from those that came with a restored
  // corpus. List the tests before the run, so that `prune` keeps the corpora
  // of tests an interrupted campaign never reached.
  await $`bolero-campaign start ${root}`;
  await $`bolero-campaign list ${root} --runner nextest -- cargo nextest list --profile fuzz --archive-file ${archive} --workspace-remap ${REPO} --message-format oneline`.env(
    env,
  );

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

  // A report that fails must not hide nextest's status. It also lists the
  // inputs that failed.
  const stats = await $`bolero-campaign stats ${root}`.noThrow();
  if (stats.code !== 0)
    ci.warning(`bolero-campaign stats could not summarise ${root}`);
  return status;
};

/** `path`'s modification time in ms, or undefined if it does not exist. */
const mtime = async (path: string): Promise<number | undefined> =>
  (await stat(path).catch(() => undefined))?.mtimeMs;

/**
 * Keeps this campaign's statistics as the calibration the next campaigns
 * budget by. The statistics must have been written since it started, and hold
 * a property that it ran; `stats` keeps the rest, marked `earlier`.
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
    written <= started ||
    !text.split("\n").some((row) => row !== "" && !JSON.parse(row).earlier)
  ) {
    fatal(`no statistics from this campaign (${stats}); not calibrating`);
  }
  await mkdir(dirname(calibration), { recursive: true });
  await copyFile(stats, calibration);
  console.log(
    `calibration: ${text.split("\n").length - 1} properties -> ${calibration}`,
  );
};
