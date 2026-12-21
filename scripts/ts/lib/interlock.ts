// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The results `spec-interlock.ts --results` writes and `duvet-summary.ts` reads.

import * as z from "zod";

import { RequirementId, SectionId, SpecId } from "./duvet.ts";
import { Markdown } from "./markdown.ts";

export const Outcome = z.enum([
  "held",
  "decorative",
  "uncovered",
  "stale",
  "unsupported",
  "no-mutants",
  "failing",
  "error",
]);
export type Outcome = z.infer<typeof Outcome>;

export const Recorded = z.object({
  /** The requirement's number in the duvet report. */
  index: RequirementId,
  spec: SpecId,
  section: SectionId,
  outcome: Outcome,
  detail: z.string().optional(),
  implementations: z.array(z.string()),
  tests: z.array(z.string()),
  caught: z.number().int().nonnegative(),
  missed: z.array(z.string()),
  unreached: z.array(z.string()),
  tolerated: z.array(z.string()),
  accepted: z.array(
    // The reason is Markdown, from .duvet/accepted-mutants.toml.
    z.object({ mutant: z.string(), reason: Markdown }),
  ),
  unviable: z.number().int().nonnegative(),
  timeout: z.number().int().nonnegative(),
});
export type Recorded = z.infer<typeof Recorded>;

export const Results = z.object({ requirements: z.array(Recorded) });
export type Results = z.infer<typeof Results>;
