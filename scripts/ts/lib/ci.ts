// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Messages that GitHub Actions turns into annotations, and that read as plain
// diagnostics everywhere else.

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
