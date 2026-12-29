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
import {
  fetchCrates,
  onlyArchive,
  requireFuzz,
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
  const { calibration } = parsed.data;
  const options = {
    ...parsed.data,
    "corpus-root": resolve(REPO, parsed.data["corpus-root"]),
    calibration: calibration === "" ? "" : resolve(REPO, calibration),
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
      try {
        return parseJson(StatsRow, line, `calibration line ${i + 1}`);
      } catch (e) {
        return fatal((e as Error).message);
      }
    }).length;

/** For a `catch`: undefined if there is no such file or directory. */
const absent = (e: NodeJS.ErrnoException): undefined => {
  if (e.code !== "ENOENT") throw e;
};

/**
 * The longest budget of a campaign of `seconds` a property, and the
 * calibration file it comes from. A property that `calibration` does not name,
 * or that had a finding there, gets `factor` times as long. With no such file,
 * or none of its rows, every property gets `seconds`.
 */
export const longestBudget = async (
  calibration: string,
  seconds: number,
  factor: number,
): Promise<{ longest: number; calibrated?: string }> => {
  if (calibration === "") return { longest: seconds };
  const jsonl = await readFile(calibration, "utf8")
    .catch(absent)
    .catch((e: Error) => fatal(`calibration ${calibration}: ${e.message}`));
  const rows = calibrationRows(jsonl ?? "");
  if (rows === 0) {
    console.log(
      `calibration: ${calibration} is missing or empty; every property gets ${seconds}s`,
    );
    return { longest: seconds };
  }
  const longest = seconds * factor;
  console.log(
    `calibration: ${calibration} (${rows} properties); new ones get ${longest}s`,
  );
  return { longest, calibrated: calibration };
};

/**
 * How long nextest lets a test run, in seconds: the longest budget, the corpus
 * merge, what n-vm gives a guest beyond its budget, and two minutes to replay
 * seeds. n-vm's own deadline has to come first, as it says what the guest did.
 *
 * `overheadScale` is `N_VM_OVERHEAD_SCALE`, of `VM_OVERHEAD_ALLOWANCE_KVM` in
 * n-vm/src/vm.rs.
 */
export const backstop = (
  longest: number,
  mergeSeconds: number,
  overheadScale: number,
): number => {
  // n-vm takes a scale that it cannot use for 1.
  const usable = Number.isFinite(overheadScale) && overheadScale > 0;
  const guest = Math.ceil(60 * (usable ? overheadScale : 1));
  return longest + mergeSeconds + guest + 120;
};

/**
 * nextest's tool config for a campaign: the backstop timeout. It goes in a
 * tool config file because nextest's `--config` is Cargo's flag, and in an
 * override because the default profile has some, which go before the settings
 * of a profile, and one of them stops its tests after 30 seconds.
 */
export const toolConfig = (deadline: number): string =>
  [
    "[[profile.fuzz.overrides]]",
    'filter = "all()"',
    `slow-timeout = { period = "${deadline}s", terminate-after = 1 }`,
    "",
  ].join("\n");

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
      let record;
      try {
        record = parseJson(PropertyRecord, json, file);
      } catch (e) {
        // Which must not hide the others' findings, or nextest's status.
        ci.warning((e as Error).message);
        continue;
      }
      // An earlier campaign's stay there until the property's next merge.
      if (record.campaign !== campaign || record.merge?.outcome !== "kept") {
        continue;
      }
      const artifacts = join(property, "merge.artifacts");
      const entries = await readdir(artifacts, { withFileTypes: true }).catch(
        absent,
      );
      for (const entry of entries ?? []) {
        // A slow input is not a failure.
        if (entry.isFile() && !entry.name.startsWith("slow-unit-")) {
          found.push(join(artifacts, entry.name));
        }
      }
    }
  }
  return found.sort();
};

/**
 * A campaign's exit status: nextest's, or 1 if every test passed and an input
 * failed later, in a merge.
 */
export const campaignStatus = (
  nextest: number,
  mergeFailures: readonly string[],
): number => (nextest === 0 && mergeFailures.length > 0 ? 1 : nextest);

/**
 * Builds `pkg`'s archive at `instrument=fuzz` and runs every test in it under
 * nextest's `fuzz` profile, each property with its own corpus and budget.
 * Returns its `campaignStatus`.
 */
export const fuzzArchive = async (
  settings: Settings,
  options: FuzzOptions,
  pkg: string,
  time: string,
  nextestArgs: readonly string[],
): Promise<number> => {
  const seconds = fuzzSeconds(time);
  if (settings.libc !== "gnu" || settings.kernel !== "linux") {
    throw new SettingsError(
      "fuzz-archive needs libc=gnu and kernel=linux: nixpkgs builds libFuzzer for nothing else",
    );
  }
  if (settings.profile === "debug") {
    ci.warning(
      "profile=debug fuzzes many times slower than profile=checked, which has the same assertions and overflow checks",
    );
  }
  const target = testTarget(pkg);
  const [built] = await nixBuildOutputs(
    { ...settings, instrument: ["fuzz"] },
    target,
  );
  const output = built ?? fatal(`${target} built nothing`);
  await requireFuzz(output);
  const archive = await onlyArchive(output);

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
  const { longest, calibrated } = await longestBudget(
    options.calibration,
    seconds,
    options["new-factor"],
  );
  // A guest must outlive libFuzzer's per-input timeout, or a hang is killed
  // with the VM and its input lost. bolero-campaign allows an input 240
  // seconds, which libFuzzer checks every 121, and n-vm by default gives a
  // guest 60 seconds over its budget.
  const overheadScale = process.env["N_VM_OVERHEAD_SCALE"] ?? "8";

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
    // The plateau flags are the Bolero fork's, not upstream libFuzzer's.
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
    N_VM_OVERHEAD_SCALE: overheadScale,
  };

  // The ID tells this campaign's records from those that came with a restored
  // corpus. List the tests before the run, so that `prune` keeps the corpora
  // of tests an interrupted campaign never reached. And of ignored ones: a
  // campaign for another platform may have run them in the same root.
  await $`bolero-campaign start ${root}`;
  await $`bolero-campaign list ${root} --runner nextest -- cargo nextest list --profile fuzz --run-ignored all --archive-file ${archive} --workspace-remap ${REPO} --message-format oneline`.env(
    env,
  );

  const deadline = backstop(
    longest,
    options["merge-seconds"],
    Number(overheadScale),
  );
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
  if (stats.code !== 0)
    ci.warning(`bolero-campaign stats could not summarise ${root}`);
  const failed = await mergeFindings(root);
  for (const input of failed) {
    ci.error(`an input failed as its corpus was merged: ${input}`);
  }
  return campaignStatus(status, failed);
};
