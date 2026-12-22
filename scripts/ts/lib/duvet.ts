// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The parts of `duvet report --json` that the scripts read.

import * as z from "zod";

import { readJson } from "./json.ts";
import { $ } from "./run.ts";

const Index = z.number().int().nonnegative();

/** A path relative to the repository root. */
export const SourcePath = z
  .string()
  .refine(
    (path) =>
      path !== "" && !path.startsWith("/") && !path.split("/").includes(".."),
    "expected a path inside the repository",
  )
  .brand("SourcePath");
export type SourcePath = z.infer<typeof SourcePath>;

/**
 * A specification: the URL of a published one, such as an RFC, or the
 * repository path of a Markdown one, such as `specs/widget.md`.
 */
export const SpecId = z.union([z.url(), SourcePath]).brand("SpecId");
export type SpecId = z.infer<typeof SpecId>;

/** Where a specification lives, for the few places the difference matters. */
export type SpecSource =
  { kind: "url"; url: URL } | { kind: "file"; path: SourcePath };

export const specSource = (id: SpecId): SpecSource =>
  URL.canParse(id)
    ? { kind: "url", url: new URL(id) }
    : { kind: "file", path: SourcePath.parse(id) };

/**
 * The directory, relative to the repository root, where duvet extracts a
 * specification's requirements: the URL's host and path, or the file's path
 * without its extension.
 */
export const requirementsDir = (id: SpecId): string => {
  const source = specSource(id);
  const where =
    source.kind === "url"
      ? `${source.url.host}${source.url.pathname}`
      : source.path.replace(/\.[^/.]+$/, "");
  return `.duvet/requirements/${where}`;
};

/**
 * A section's anchor in a specification: `section-4.1` in an RFC, or a
 * heading's slug, such as `barring-things`, in a Markdown specification.
 */
export const SectionId = z
  .string()
  .regex(/^[\p{L}\p{N}_.-]+$/u)
  .brand("SectionId");
export type SectionId = z.infer<typeof SectionId>;

/** A requirement's number in the report, which keys `statuses`. */
export const RequirementId = z.string().regex(/^\d+$/).brand("RequirementId");
export type RequirementId = z.infer<typeof RequirementId>;

const AnnotationType = z.enum([
  "CITATION",
  "TEST",
  "SPEC",
  "EXCEPTION",
  "TODO",
  "IMPLICATION",
]);

export const Annotation = z.object({
  source: SourcePath,
  target_path: SpecId,
  target_section: SectionId,
  line: z.number().int().positive(),
  // Duvet leaves out the type of a plain implementation citation.
  type: AnnotationType.default("CITATION"),
});
export type Annotation = z.infer<typeof Annotation>;

/** Coverage of the requirement's text by annotation kind. */
export const Status = z.object({
  // Two missing counts would compare equal and imply full coverage.
  spec: Index,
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

export const Report = z
  .object({
    specifications: z.record(
      SpecId,
      z.object({
        /** The first heading of a Markdown specification. */
        title: z.string().optional(),
        // Numbers here, but keys of `statuses`, so read as keys.
        requirements: z.array(Index.transform(String).pipe(RequirementId)),
      }),
    ),
    annotations: z.array(Annotation),
    statuses: z.record(RequirementId, Status),
  })
  .superRefine((report, ctx) => {
    // A requirement with no status would drop out of the totals.
    for (const [id, spec] of Object.entries(report.specifications)) {
      for (const requirement of spec.requirements) {
        if (!(requirement in report.statuses)) {
          ctx.addIssue({
            code: "custom",
            message: `requirement ${requirement} of ${id} has no status`,
            path: ["statuses", requirement],
          });
        }
      }
    }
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

/** `Object.entries`, keeping the key type of a record with branded keys. */
export const entries = <K extends string, V>(record: Record<K, V>) =>
  Object.entries(record) as [K, V][];
