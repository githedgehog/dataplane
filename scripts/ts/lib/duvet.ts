// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The parts of `duvet report --json` that the scripts read.

import * as z from "zod";

import { readJson } from "./json.ts";
import { $ } from "./run.ts";

const Index = z.number().int().nonnegative();

export const Annotation = z.object({
  source: z.string(),
  target_path: z.string(),
  target_section: z.string(),
  line: z.number().int().positive(),
  // Duvet leaves out the type of a plain implementation citation.
  type: z
    .enum(["CITATION", "TEST", "SPEC", "EXCEPTION", "TODO", "IMPLICATION"])
    .default("CITATION"),
});
export type Annotation = z.infer<typeof Annotation>;

/** Coverage of the requirement's text by annotation kind. */
export const Status = z.object({
  spec: Index.optional(),
  citation: Index.optional(),
  test: Index.optional(),
  exception: Index.optional(),
  implication: Index.optional(),
  todo: Index.optional(),
  incomplete: Index.optional(),
  /** Indexes into `annotations`. */
  related: z.array(Index).default([]),
});
export type Status = z.infer<typeof Status>;

export const Report = z.object({
  specifications: z.record(
    z.string(),
    z.object({ requirements: z.array(Index) }),
  ),
  annotations: z.array(Annotation),
  /** Keyed by requirement number. */
  statuses: z.record(z.string(), Status),
});
export type Report = z.infer<typeof Report>;

/** Run `duvet report`, writing its JSON to `path`, and read it back. */
export const duvetReport = async (path: string): Promise<Report> => {
  const { code, stderr } = await $`duvet report --json ${path}`
    .quiet()
    .noThrow();
  if (code !== 0) throw new Error(`duvet report failed:\n${stderr.trim()}`);
  return readJson(Report, path);
};
