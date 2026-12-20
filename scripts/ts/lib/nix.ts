// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// How settings reach default.nix.

import type { Settings } from "./settings.ts";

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
