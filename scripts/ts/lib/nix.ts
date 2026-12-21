// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// How settings reach default.nix.

import { mkdir } from "node:fs/promises";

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

/**
 * The arguments to `nix build` for `target`, linked at `results/<target>`.
 * `extra` goes last, so it can override the defaults.
 */
export const nixBuildArgs = (
  settings: Settings,
  target: string,
  extra: readonly string[] = [],
): string[] => [
  "build",
  "-f",
  "default.nix",
  target,
  ...nixArgs(settings),
  "--print-build-logs",
  "--show-trace",
  "--out-link",
  `results/${target}`,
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
  extra: readonly string[] = [],
): Promise<void> => {
  // `--stdin` and `--arg-from-stdin` read the caller's input.
  await $`nix ${await prepareBuild(settings, target, extra)}`.stdin("inherit");
};

/**
 * Return the store paths from this build. Result links may be stale after
 * `--no-link` or a build with fewer outputs. Reject dry runs because callers
 * need the artifacts.
 */
export const nixBuildOutputs = async (
  settings: Settings,
  target: string,
  extra: readonly string[] = [],
): Promise<string[]> => {
  const args = await prepareBuild(settings, target, extra);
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
  extra: readonly string[],
): Promise<string[]> => {
  await mkdir(`${REPO}/results`, { recursive: true });
  return nixBuildArgs(settings, target, extra);
};
