// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The shared shape of an entry point under bin/.

import * as ci from "./ci.ts";
import { isCommandError } from "./run.ts";

/**
 * A failure to report as one message, without a stack trace: bad input or a
 * step that did not produce what the next one needs. Anything else is a bug
 * and keeps its stack trace.
 */
export class Fatal extends Error {
  override name = "Fatal";
  /** The exit status to end with. */
  readonly status: number = 1;
}

/** Throws a `Fatal` error with `message`. */
export const fatal = (message: string): never => {
  throw new Fatal(message);
};

/**
 * Runs `main` and exits with the status it returns. A `Fatal` error is
 * printed as `name: message`, as a GitHub annotation under Actions; a
 * command that failed ends the run with its exit status.
 */
export const runMain = async (
  name: string,
  main: () => Promise<number>,
): Promise<void> => {
  try {
    process.exitCode = await main();
  } catch (e) {
    if (isCommandError(e)) {
      // The command has said what went wrong; say which step it was.
      ci.error(`${name}: a command failed (${e.message})`);
      process.exitCode = e.exitCode || 1;
      return;
    }
    if (!(e instanceof Fatal)) {
      throw e;
    }
    ci.error(`${name}: ${e.message}`);
    process.exitCode = e.status;
  }
};
