// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// What scripts read from cargo about the workspace.

import * as z from "zod";

import { parseJson } from "./json.ts";
import { $ } from "./run.ts";
import type { Settings } from "./settings.ts";

/** The parts of `cargo metadata --no-deps` the scripts read. */
export const CargoMetadata = z.object({
  workspace_root: z.string(),
  packages: z.array(
    z.object({
      name: z.string(),
      manifest_path: z.string(),
      targets: z.array(
        z.object({
          name: z.string(),
          kind: z.array(z.string()),
          src_path: z.string(),
          /** False for a target with `test = false`. */
          test: z.boolean(),
        }),
      ),
    }),
  ),
});
export type CargoMetadata = z.infer<typeof CargoMetadata>;

/** The workspace's own packages, from `cargo metadata --no-deps`. */
export const cargoMetadata = async (): Promise<CargoMetadata> => {
  return parseJson(
    CargoMetadata,
    await $`cargo metadata --no-deps --format-version 1`.text(),
    "cargo metadata",
  );
};

/** The cargo arguments that select the features in `settings`. */
export const cargoFeatureFlags = (settings: Settings): string[] => [
  ...(settings.defaultFeatures ? [] : ["--no-default-features"]),
  ...(settings.features.length === 0
    ? []
    : ["--features", settings.features.join(",")]),
];
