// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Where npins keeps the pins.

import { join, resolve } from "node:path";

import { REPO } from "./run.ts";

/**
 * The npins directory: `NPINS_DIRECTORY`, as npins reads it, or `npins`.
 * Relative to the repository root, where commands run, and empty counts as
 * unset.
 */
export const npinsDirectory = (
  env: Readonly<Record<string, string | undefined>> = process.env,
): string => resolve(REPO, env["NPINS_DIRECTORY"] || "npins");

/** The pins file in `npinsDirectory()`. */
export const sourcesJson = (directory = npinsDirectory()): string =>
  join(directory, "sources.json");
