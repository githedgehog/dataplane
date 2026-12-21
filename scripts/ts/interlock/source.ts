// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Find the code and the tests that duvet citations point at, by reading the
// Rust source after each citation.

import { readFile } from "node:fs/promises";
import { join } from "node:path";

import {
  entries,
  type Report,
  type RequirementId,
  type SectionId,
  type SourcePath,
  type SpecId,
} from "../lib/duvet.ts";
import { REPO } from "../lib/run.ts";

const CITATION_LINE = /^\s*\/\/[=#]/;
const ATTRIBUTE_LINE = /^\s*#\[/;
const FN_LINE = /\bfn\s+([A-Za-z_][A-Za-z0-9_]*)/;

/** Lines `start` up to but not including `end` of a file, counting from 1. */
export interface Region {
  path: SourcePath;
  start: number;
  end: number;
}

/** A region as `path:first-last`, with both lines included. */
export const showRegion = (r: Region) => `${r.path}:${r.start}-${r.end - 1}`;

/** The line numbers in a region. */
export const regionLines = (r: Region): number[] =>
  Array.from({ length: r.end - r.start }, (_, i) => r.start + i);

export const inRegion = (r: Region, path: string, line: number) =>
  r.path === path && r.start <= line && line < r.end;

/** A test function a `type=test` citation precedes. */
export interface CitedTest {
  name: string;
  region: Region;
}

/** A requirement cited by both the code that implements it and a test. */
export interface CitedRequirement {
  index: RequirementId;
  spec: SpecId;
  section: SectionId;
  implementations: Region[];
  tests: CitedTest[];
}

/**
 * The index of the first line, from `start`, past a citation block: its
 * comments, attributes and blank lines.
 */
export const skipCitationBlock = (lines: string[], start: number): number => {
  let i = start;
  while (i < lines.length) {
    const line = lines[i];
    const stripped = line.trim();
    if (
      stripped === "" ||
      CITATION_LINE.test(line) ||
      stripped.startsWith("//") ||
      ATTRIBUTE_LINE.test(line)
    ) {
      i += 1;
      continue;
    }
    break;
  }
  return i;
};

/**
 * The index of the line after the item starting at `start`: where its braces
 * balance, or, for an item without a body, after its semicolon. Braces in
 * strings are counted too; the cited code has not needed better.
 */
export const itemExtent = (lines: string[], start: number): number => {
  let depth = 0;
  let opened = false;
  let i = start;
  while (i < lines.length) {
    const code = lines[i].split("//")[0];
    const opens = (code.match(/\{/g) ?? []).length;
    depth += opens - (code.match(/\}/g) ?? []).length;
    if (opens > 0) opened = true;
    i += 1;
    if (opened && depth <= 0) return i;
    if (!opened && code.trimEnd().endsWith(";")) return i;
  }
  return i;
};

const readLines = async (path: SourcePath): Promise<string[]> =>
  (await readFile(join(REPO, path), "utf8")).split("\n");

/** The item an implementation citation at `line` of `source` precedes. */
const implementationRegion = async (
  source: SourcePath,
  line: number,
): Promise<Region> => {
  const lines = await readLines(source);
  const start = skipCitationBlock(lines, line - 1);
  return { path: source, start: start + 1, end: itemExtent(lines, start) + 1 };
};

/** The test function a test citation at `line` of `source` precedes. */
const citedTest = async (
  source: SourcePath,
  line: number,
): Promise<CitedTest> => {
  const lines = await readLines(source);
  const start = skipCitationBlock(lines, line - 1);
  for (let i = start; i < Math.min(start + 5, lines.length); i += 1) {
    const match = FN_LINE.exec(lines[i]);
    if (match) {
      return {
        name: match[1],
        region: { path: source, start: i + 1, end: itemExtent(lines, i) + 1 },
      };
    }
  }
  throw new Error(
    `${source}:${line}: a type=test citation does not precede a function`,
  );
};

/** Every requirement in the report cited by both code and a test. */
export const citedRequirements = async (
  report: Report,
): Promise<CitedRequirement[]> => {
  const cited: CitedRequirement[] = [];
  for (const [index, status] of entries(report.statuses)) {
    if (status.citation === undefined || status.test === undefined) continue;
    let requirement: CitedRequirement | undefined;
    for (const j of status.related) {
      const annotation = report.annotations[j];
      requirement ??= {
        index,
        spec: annotation.target_path,
        section: annotation.target_section,
        implementations: [],
        tests: [],
      };
      if (annotation.type === "CITATION") {
        requirement.implementations.push(
          await implementationRegion(annotation.source, annotation.line),
        );
      } else if (annotation.type === "TEST") {
        requirement.tests.push(
          await citedTest(annotation.source, annotation.line),
        );
      }
    }
    if (requirement?.implementations.length && requirement.tests.length) {
      cited.push(requirement);
    }
  }
  return cited;
};

/** The names of a requirement's cited tests. */
export const testNames = (requirement: CitedRequirement): string[] =>
  requirement.tests.map((t) => t.name);
