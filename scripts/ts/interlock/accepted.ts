// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Surviving mutants accepted as equivalent or unreachable, read from
// .duvet/accepted-mutants.toml.

import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { parse as parseToml } from "smol-toml";
import * as z from "zod";

import { SectionId, SpecId } from "../lib/duvet.ts";
import { validate } from "../lib/json.ts";
import { Markdown } from "../lib/markdown.ts";
import { REPO } from "../lib/run.ts";
import type { Mutant } from "./mutants.ts";
import type { CitedRequirement } from "./source.ts";

export const ACCEPTED_FILE = join(REPO, ".duvet", "accepted-mutants.toml");

export interface Accepted {
  spec: SpecId;
  section: SectionId;
  /** The mutant's stable name: its description without line and column. */
  mutant: string;
  /** Why the surviving mutant is acceptable. */
  reason: Markdown;
}

// `<specification>#<section>`, as in a duvet citation.
const Requirement = z
  .string()
  .regex(/^[^#]+#[^#]+$/, "expected <specification>#<section>")
  .transform((requirement) => {
    const [spec, section] = requirement.split("#");
    return { spec, section };
  })
  .pipe(z.object({ spec: SpecId, section: SectionId }));

const AcceptedFile = z.object({
  accepted: z.array(
    z.object({
      requirements: z.array(Requirement).min(1),
      mutant: z.string(),
      // One paragraph, wrapped in the file; line breaks read as spaces.
      reason: z
        .string()
        .transform((reason) => reason.replace(/\s+/g, " ").trim())
        .pipe(Markdown),
    }),
  ),
});

/** Parse the file's text into one entry per requirement an entry names. */
export const parseAccepted = (text: string, source: string): Accepted[] => {
  let document: unknown;
  try {
    document = parseToml(text);
  } catch (e) {
    throw new Error(`${source}: not TOML: ${(e as Error).message}`);
  }
  return validate(AcceptedFile, document, source).accepted.flatMap(
    ({ requirements, mutant, reason }) =>
      requirements.map(({ spec, section }) => ({
        spec,
        section,
        mutant,
        reason,
      })),
  );
};

export const loadAccepted = async (
  path: string = ACCEPTED_FILE,
): Promise<Accepted[]> => parseAccepted(await readFile(path, "utf8"), path);

/** Whether `entry` accepts `mutant` surviving the tests of `requirement`. */
export const accepts = (
  entry: Accepted,
  requirement: CitedRequirement,
  mutant: Mutant,
) =>
  entry.spec === requirement.spec &&
  entry.section === requirement.section &&
  entry.mutant === mutant.stable;

/** The requirement an entry excuses a mutant for, as written in the file. */
export const showRequirement = (entry: Accepted) =>
  `${entry.spec}#${entry.section}`;
