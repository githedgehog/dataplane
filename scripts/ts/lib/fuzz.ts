// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Coverage-guided fuzz campaigns over a Nix-built test archive: running one
// (`just fuzz-archive`). The rest is bolero-campaign's, from the bolero fork:
// the engine side, one property at a time, as nextest's wrapper (`wrap`), the
// test list (`list`), the summary (`stats`) and the cache upkeep (`prune`,
// `calibrate`).

import { spawnSync } from "node:child_process";
import {
  type FileHandle,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";

import * as z from "zod";

import * as ci from "./ci.ts";
import { parseJson } from "./json.ts";
import { fatal } from "./main.ts";
import { type Markdown, markup } from "./markdown.ts";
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

/** The fields of a stats.jsonl row that the job summary counts. */
const CampaignRow = z.object({
  earlier: z.boolean(),
  fuzz_execs: z.number().nullable(),
});

/**
 * What a campaign tried, from its stats.jsonl. Replaying a corpus counts
 * against a property's budget, so a slow one can leave no time for new inputs.
 */
export const campaignSummary = (jsonl: string): Markdown => {
  const rows = jsonl
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line, i) => parseJson(CampaignRow, line, `stats.jsonl line ${i + 1}`))
    .filter((row) => !row.earlier);
  const count = (of: (execs: number | null) => boolean) =>
    rows.filter((row) => of(row.fuzz_execs)).length;
  return markup`| Properties | Count |
| --- | ---: |
| tried new inputs | ${count((n) => n !== null && n > 0)} |
| only replayed their corpus | ${count((n) => n === 0)} |
| left no statistics | ${count((n) => n === null)} |
| **all** | **${rows.length}** |
`;
};

/**
 * nextest's tool config for a campaign: the backstop timeout. It goes in a
 * tool config file because nextest's `--config` is Cargo's flag.
 */
export const toolConfig = (deadline: number): string =>
  `[profile.fuzz]\nslow-timeout = { period = "${deadline}s", terminate-after = 1 }\n`;

/**
 * Takes the campaign root `root` for this process, or fails if another
 * campaign has it: the two would share a campaign ID, a test list and a
 * summary. Closing the result gives it up, and so does this process's end,
 * however it ends: flock(1) locks the open file, which only this process keeps.
 */
export const lockRoot = async (root: string): Promise<FileHandle> => {
  const file = await open(join(root, ".lock"), "a");
  const { status, error } = spawnSync(
    "flock",
    ["--nonblock", "--conflict-exit-code=75", "3"],
    { stdio: ["ignore", "inherit", "inherit", file.fd] },
  );
  if (status === 0) return file;
  await file.close();
  return fatal(
    status === 75
      ? `another campaign is running in ${root}; wait for it, or set FUZZ_CORPUS_ROOT`
      : `could not lock ${root}: ${error?.message ?? `flock exited ${status}`}`,
  );
};

/** What this reads of a property's record.json. */
const PropertyRecord = z.object({
  campaign: z.string().nullish(),
  merge: z.object({ outcome: z.string() }).nullish(),
});

/**
 * The inputs that failed while the campaign under `root` merged a corpus. The
 * wrapper keeps that corpus as it was, and still passes the property.
 */
export const mergeFindings = async (root: string): Promise<string[]> => {
  const campaign = (await readFile(join(root, ".started"), "utf8")).trim();
  const absent = (e: NodeJS.ErrnoException) => {
    if (e.code === "ENOENT") return undefined;
    throw e;
  };
  const found: string[] = [];
  const dirs = async (dir: string) =>
    (await readdir(dir, { withFileTypes: true }))
      .filter((e) => e.isDirectory())
      .map((e) => join(dir, e.name));
  for (const binary of await dirs(root)) {
    for (const property of await dirs(binary)) {
      const file = join(property, "record.json");
      const json = await readFile(file, "utf8").catch(absent);
      if (json === undefined) continue;
      const record = parseJson(PropertyRecord, json, file);
      // An earlier campaign's stay there until the property's next merge.
      if (record.campaign !== campaign || record.merge?.outcome !== "kept") {
        continue;
      }
      const artifacts = join(property, "merge.artifacts");
      for (const name of (await readdir(artifacts).catch(absent)) ?? []) {
        // A slow input is not a failure.
        if (!name.startsWith("slow-unit-")) found.push(join(artifacts, name));
      }
    }
  }
  return found.sort();
};

/**
 * Builds `pkg`'s archive at `instrument=fuzz` and runs every test in it under
 * nextest's `fuzz` profile, each property with its own corpus and budget.
 * Returns nextest's exit status, or 1 if it passed and an input failed later,
 * in a merge.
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
  const lock = await lockRoot(root);
  try {
    return await campaign(
      settings,
      options,
      archive,
      root,
      seconds,
      nextestArgs,
    );
  } finally {
    await lock.close();
  }
};

/** Runs `archive`'s tests with their corpora in `root`, which is locked. */
const campaign = async (
  settings: Settings,
  options: FuzzOptions,
  archive: string,
  root: string,
  seconds: number,
  nextestArgs: readonly string[],
): Promise<number> => {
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
    // A guest must outlive libFuzzer's per-input timeout, or a hang is killed
    // with the VM and its input lost. bolero-campaign allows an input 240
    // seconds, which libFuzzer checks every 121, and n-vm by default gives a
    // guest 60 seconds over its budget. Stay within the backstop below.
    N_VM_OVERHEAD_SCALE: process.env["N_VM_OVERHEAD_SCALE"] ?? "8",
  };

  // The ID tells this campaign's records from those that came with a restored
  // corpus. List the tests before the run, so that `prune` keeps the corpora
  // of tests an interrupted campaign never reached. And of ignored ones: a
  // campaign for another platform may have run them in the same root.
  await $`bolero-campaign start ${root}`;
  await $`bolero-campaign list ${root} --runner nextest -- cargo nextest list --profile fuzz --run-ignored all --archive-file ${archive} --workspace-remap ${REPO} --message-format oneline`.env(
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
      await $`cargo nextest run --profile fuzz ${`--tool-config-file=fuzz-archive:${config}`} --archive-file ${archive} --workspace-remap ${REPO} ${shellWords(settings.filter)} ${nextestArgs}`
        .env(env)
        .noThrow()
    ).code;
  } finally {
    await rm(configDir, { recursive: true, force: true });
  }

  // A report that fails must not hide nextest's status. It also lists the
  // inputs that failed.
  const stats = await $`bolero-campaign stats ${root}`.noThrow();
  if (stats.code === 0) {
    const jsonl = await readFile(join(root, "stats.jsonl"), "utf8");
    await ci.summary(campaignSummary(jsonl));
  } else {
    ci.warning(`bolero-campaign stats could not summarise ${root}`);
  }
  const failed = await mergeFindings(root);
  for (const input of failed) {
    ci.error(`an input failed as its corpus was merged: ${input}`);
  }
  return status === 0 && failed.length > 0 ? 1 : status;
};
