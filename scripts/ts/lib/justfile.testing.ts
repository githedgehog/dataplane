// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Reading the justfile's variables, for tests that hold TypeScript to it.

import { $ } from "./run.ts";

/** The words bash makes of `text`. */
export const words = async (text: string): Promise<string[]> => {
  // A loop, because printf repeats its format once even with no words.
  const script = `for word in ${text}; do printf '%s\\0' "$word"; done`;
  const { stdout } = await $`bash -c ${script}`.stdout("piped");
  return stdout.split("\0").slice(0, -1);
};

/** Evaluates a justfile variable with the given settings. */
export const evaluate = async (
  sets: Record<string, string>,
  variable: string,
): Promise<string> => {
  const args = Object.entries(sets).flatMap(([k, v]) => ["--set", k, v]);
  const { stdout } = await $`just ${args} --evaluate ${variable}`.stdout(
    "piped",
  );
  return stdout;
};
