// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Messages that GitHub Actions turns into annotations, and that read as plain
// diagnostics everywhere else, and a step's outputs and summary.

import { randomUUID } from "node:crypto";
import { appendFile } from "node:fs/promises";

import type { Markdown } from "./markdown.ts";

export type Level = "error" | "warning" | "notice";

/** Escapes `message` as GitHub's workflow commands require. */
export const escapeData = (message: string): string =>
  message
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A");

/** The line to print for `message`, for GitHub Actions or a terminal. */
export const format = (
  level: Level,
  message: string,
  actions = process.env.GITHUB_ACTIONS === "true",
): string =>
  actions ? `::${level}::${escapeData(message)}` : `${level}: ${message}`;

export const error = (message: string) =>
  console.error(format("error", message));
export const warning = (message: string) =>
  console.error(format("warning", message));
export const notice = (message: string) =>
  console.error(format("notice", message));

/**
 * The lines GitHub reads from `$GITHUB_OUTPUT` to set step output `name` to
 * `value`, which may span lines. `delimiter` must not be a line of `value`.
 */
export const outputLines = (
  name: string,
  value: string,
  delimiter: string,
): string => {
  if (value.split("\n").includes(delimiter)) {
    throw new Error(`output ${name} contains its delimiter ${delimiter}`);
  }
  return `${name}<<${delimiter}\n${value === "" ? "" : `${value}\n`}${delimiter}\n`;
};

/** Sets step output `name` to `value` under GitHub Actions; else nothing. */
export const setOutput = async (name: string, value: string): Promise<void> => {
  const file = process.env.GITHUB_OUTPUT;
  if (file) {
    await appendFile(file, outputLines(name, value, `EOF_${randomUUID()}`));
  }
};

/** Adds `markdown` to the step summary under GitHub Actions; else nothing. */
export const summary = async (markdown: Markdown): Promise<void> => {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) {
    await appendFile(file, `${markdown}\n`);
  }
};
