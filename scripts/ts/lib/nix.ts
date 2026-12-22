// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// How settings reach default.nix.

import { mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";

import * as z from "zod";

import { parseJson } from "./json.ts";
import { $, REPO } from "./run.ts";
import { type Settings, SettingsError } from "./settings.ts";

/**
 * The `--argstr` arguments default.nix takes for `settings`, one per argument
 * of its function. The justfile's `_nix_args`, `_nix_feature_args` and
 * `_nix_tag_args` must say the same (nix.test.ts checks).
 */
export const nixArgs = (settings: Settings): string[] => {
  const args: Record<string, string> = {
    instrumentation: settings.instrument.join(",") || "none",
    kernel: settings.kernel,
    libc: settings.libc,
    nightly: String(settings.nightly),
    platform: settings.platform,
    profile: settings.profile,
    sanitize: settings.sanitize.join(","),
    "default-features": String(settings.defaultFeatures),
    features: settings.features.join(","),
    tag: settings.tag,
  };
  return Object.entries(args).flatMap(([name, value]) => [
    "--argstr",
    name,
    value,
  ]);
};

/** How a `nix build` is run, beyond the settings. */
export interface BuildOptions {
  /** Arguments to `nix build`, last, so they can override the defaults. */
  readonly extra?: readonly string[];
  /** Where to link the result, from the repository root; `results/<target>`
   * unless given. */
  readonly outLink?: string;
}

/** The arguments to `nix build` for `target`. */
export const nixBuildArgs = (
  settings: Settings,
  target: string,
  { extra = [], outLink = `results/${target}` }: BuildOptions = {},
): string[] => [
  "build",
  "-f",
  "default.nix",
  target,
  ...nixArgs(settings),
  "--print-build-logs",
  "--show-trace",
  "--out-link",
  outLink,
  "--max-jobs",
  String(settings.jobs),
  "--cores",
  String(settings.cores),
  "--keep-failed",
  ...extra,
];

/** Run `nix build` with the caller's stdin and stdout. */
export const nixBuild = async (
  settings: Settings,
  target: string,
  options: BuildOptions = {},
): Promise<void> => {
  // `--stdin` and `--arg-from-stdin` read the caller's input.
  await $`nix ${await prepareBuild(settings, target, options)}`.stdin(
    "inherit",
  );
};

/**
 * Return the store paths from this build. Result links may be stale after
 * `--no-link` or a build with fewer outputs. Reject dry runs because callers
 * need the artifacts.
 */
export const nixBuildOutputs = async (
  settings: Settings,
  target: string,
  options: BuildOptions = {},
): Promise<string[]> => {
  const args = await prepareBuild(settings, target, options);
  if (args.includes("--dry-run")) {
    throw new SettingsError(
      `--dry-run: building ${target} only to use what it builds`,
    );
  }
  const stdout = await $`nix ${args} --json`.text();
  process.stdout.write(requestedOutput(args, stdout));
  return builtPaths(stdout);
};

/** Forward the JSON or paths the caller requested. */
export const requestedOutput = (
  args: readonly string[],
  stdout: string,
): string =>
  stdout
    .split("\n")
    .filter(
      (line) =>
        line !== "" && (!line.startsWith("[") || args.includes("--json")),
    )
    .map((line) => `${line}\n`)
    .join("");

/** What `nix build --json` reports. */
const BuildResults = z.array(
  z.object({ outputs: z.record(z.string(), z.string()) }),
);

/** Read the output paths from JSON, skipping any plain-text paths. */
export const builtPaths = (stdout: string): string[] => {
  const json = stdout.split("\n").filter((line) => line.startsWith("["));
  if (json.length !== 1) {
    throw new Error(
      `nix build --json: expected one result line, got ${json.length}`,
    );
  }
  return parseJson(BuildResults, json[0]!, "nix build --json").flatMap(
    ({ outputs }) => Object.values(outputs),
  );
};

/** `nixBuildArgs`, after making the out-link's directory. */
const prepareBuild = async (
  settings: Settings,
  target: string,
  options: BuildOptions,
): Promise<string[]> => {
  const args = nixBuildArgs(settings, target, options);
  // The last `--out-link` wins, so one in `extra` overrides the default.
  const outLink = args[args.lastIndexOf("--out-link") + 1] ?? "";
  await mkdir(dirname(resolve(REPO, outLink)), { recursive: true });
  return args;
};
