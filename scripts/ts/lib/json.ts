// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import { readFile } from "node:fs/promises";

import * as z from "zod";

/**
 * Parse `text` as JSON and validate it against `schema`.
 * `source` names the input in error messages, such as a path or a command.
 */
export const parseJson = <const T extends z.ZodType>(
  schema: T,
  text: string,
  source: string,
): z.output<T> => {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (e) {
    throw new Error(`${source}: not JSON: ${(e as Error).message}`);
  }
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new Error(
      `${source}: unexpected shape:\n${z.prettifyError(parsed.error)}`,
    );
  }
  return parsed.data;
};

/** Read the file at `path` as JSON and validate it against `schema`. */
export const readJson = async <T extends z.ZodType>(
  schema: T,
  path: string,
): Promise<z.output<T>> => {
  return parseJson(schema, await readFile(path, "utf8"), path);
};
