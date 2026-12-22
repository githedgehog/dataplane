// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Running other programs, through dax (https://jsr.io/@david/dax).

import { fileURLToPath } from "node:url";

import { CommandBuilder, build$ } from "@david/dax";

/** The repository root, without a trailing slash. */
export const REPO = fileURLToPath(new URL("../../..", import.meta.url)).replace(
  /\/$/,
  "",
);

// Use system utilities for options Dax lacks, including `cp -a`.
const SYSTEM_COMMANDS = [
  "cat",
  "cp",
  "echo",
  "mkdir",
  "mv",
  "printenv",
  "pwd",
  "rm",
  "sleep",
  "test",
  "touch",
  "which",
] as const;

/**
 * Run in the repository root with stdin at EOF. A nonzero exit throws
 * unless the caller uses `.noThrow()`.
 */
export const $ = build$({
  commandBuilder: SYSTEM_COMMANDS.reduce(
    (builder, name) => builder.unregisterCommand(name),
    new CommandBuilder().cwd(REPO).stdin("null"),
  ),
});

/** Whether `e` is dax's error for a command that failed. */
export const isCommandError = (e: unknown): e is Error & { exitCode: number } =>
  e instanceof Error && e.name === "ShellError";
