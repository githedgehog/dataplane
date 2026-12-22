// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// What the mutants say about a requirement's citations, and how to report it.
// Nothing here runs a tool, so all of it can be tested directly.

import type { Recorded } from "../lib/interlock.ts";
import { type Accepted, accepts } from "./accepted.ts";
import { type LineCounts, regionCoverage, timesRun } from "./cargo.ts";
import type { Buckets, Mutant } from "./mutants.ts";
import { type CitedRequirement, showRegion, testNames } from "./source.ts";

/** A requirement the interlock could not check, or found broken. */
export interface Failure {
  outcome: "uncovered" | "unsupported" | "stale" | "failing" | "error";
  detail: string;
}

export const isFailure = (value: object): value is Failure =>
  "outcome" in value;

interface Mutated {
  caught: Mutant[];
  /** Survivors that an entry in the accepted file excuses. */
  accepted: Accepted[];
  unviable: Mutant[];
  timeout: Mutant[];
}

/**
 * At least one mutant was caught or accepted. All survivors are accepted.
 */
export interface Held extends Mutated {
  outcome: "held";
}

/** At least one survivor has no matching exemption. */
export interface Decorative extends Mutated {
  outcome: "decorative";
  missed: Mutant[];
  /**
   * The survivors split by whether the tests run their line, or null when
   * coverage could not be collected.
   */
  split: { unreached: Mutant[]; tolerated: Mutant[] } | null;
}

/** No mutant in the cited code could be tested. */
export interface NoMutants {
  outcome: "no-mutants";
  detail: string;
  unviable: Mutant[];
  timeout: Mutant[];
}

export type Result = Held | Decorative | NoMutants | Failure;

/**
 * Uncovered when the tests run none of the cited code's executable lines.
 * Without coverage the question cannot be asked, so it is not a failure.
 */
export const uncovered = (
  requirement: CitedRequirement,
  counts: LineCounts | null,
): Failure | null => {
  if (counts === null) return null;
  const { executable, executed } = regionCoverage(
    counts,
    requirement.implementations,
  );
  if (!executable || executed) return null;
  return {
    outcome: "uncovered",
    detail: `${testNames(requirement).join(", ")} never executes ${requirement.implementations
      .map(showRegion)
      .join(", ")}; the citation cannot be testing this requirement`,
  };
};

/** Read a requirement's buckets as a verdict. */
export const classify = (
  requirement: CitedRequirement,
  buckets: Buckets,
  counts: LineCounts | null,
  known: readonly Accepted[],
): Result => {
  const { caught, unviable, timeout } = buckets;
  const accepted: Accepted[] = [];
  const missed = buckets.missed.filter((mutant) => {
    const entry = known.find((e) => accepts(e, requirement, mutant));
    if (entry) accepted.push(entry);
    return !entry;
  });
  if (!caught.length && !missed.length && !accepted.length) {
    const why =
      unviable.length || timeout.length
        ? `${unviable.length} unviable and ${timeout.length} timed out, so none could be tested`
        : "generated no mutants";
    return {
      outcome: "no-mutants",
      detail: `the cited region ${requirement.implementations
        .map(showRegion)
        .join(", ")} ${why}; the citation cannot be checked this way`,
      unviable,
      timeout,
    };
  }
  if (!missed.length) {
    return { outcome: "held", caught, accepted, unviable, timeout };
  }
  const reached = (m: Mutant) => (timesRun(counts!, m.path, m.line) ?? 0) > 0;
  return {
    outcome: "decorative",
    caught,
    accepted,
    unviable,
    timeout,
    missed,
    split: counts && {
      unreached: missed.filter((m) => !reached(m)),
      tolerated: missed.filter(reached),
    },
  };
};

const indent = (prefix: string, mutants: Mutant[]) =>
  mutants.map((m) => `${prefix}${m.text}`);

/** The console report of a requirement's result, one string per line. */
export const describe = (
  requirement: CitedRequirement,
  result: Result,
): string[] => {
  const tests = testNames(requirement).join(", ");
  const lines: string[] = [];
  switch (result.outcome) {
    case "held": {
      const { caught, accepted } = result;
      const note = accepted.length ? `, ${accepted.length} accepted below` : "";
      lines.push(
        `    held: ${caught.length} of ${caught.length + accepted.length} mutants in the cited region caught by ${tests}${note}`,
      );
      break;
    }
    case "decorative": {
      lines.push(
        `    DECORATIVE: ${result.missed.length} mutants survive ${tests}`,
      );
      const { unreached = [], tolerated = [] } = result.split ?? {};
      if (unreached.length) {
        lines.push(
          `      unreached (${unreached.length}) -- the test never runs these lines, so`,
          `      closing them means changing what it feeds, not what it asserts:`,
          ...indent("        ", unreached),
        );
      }
      if (tolerated.length) {
        lines.push(
          `      tolerated (${tolerated.length}) -- the test runs these lines and passes`,
          `      anyway, so either an assertion is missing or the mutant is equivalent:`,
          ...indent("        ", tolerated),
        );
      }
      if (!unreached.length && !tolerated.length) {
        lines.push(
          `      (unclassified -- coverage was not collected)`,
          ...indent("        ", result.missed),
        );
      }
      break;
    }
    default:
      lines.push(`    ${result.outcome.toUpperCase()}: ${result.detail}`);
  }
  if ("unviable" in result && result.outcome !== "no-mutants") {
    const skipped = result.unviable.length + result.timeout.length;
    if (skipped) {
      lines.push(
        `    (${skipped} unviable or timed out, not counted either way)`,
      );
    }
  }
  if ("accepted" in result) {
    for (const entry of result.accepted) {
      lines.push(`    accepted: ${entry.mutant}`, `        ${entry.reason}`);
    }
  }
  return lines;
};

const texts = (mutants: Mutant[]) => mutants.map((m) => m.text);

/** A requirement's result as `--results` records it for duvet-summary. */
export const toRecorded = (
  requirement: CitedRequirement,
  result: Result,
): Recorded => {
  const mutated = result.outcome === "held" || result.outcome === "decorative";
  const decorative = result.outcome === "decorative" ? result : null;
  return {
    index: requirement.index,
    spec: requirement.spec,
    section: requirement.section,
    outcome: result.outcome,
    detail: "detail" in result ? result.detail : undefined,
    implementations: requirement.implementations.map(showRegion),
    tests: testNames(requirement),
    caught: mutated ? result.caught.length : 0,
    missed: decorative ? texts(decorative.missed) : [],
    unreached: texts(decorative?.split?.unreached ?? []),
    tolerated: texts(decorative?.split?.tolerated ?? []),
    accepted: mutated
      ? result.accepted.map(({ mutant, reason }) => ({ mutant, reason }))
      : [],
    unviable: "unviable" in result ? result.unviable.length : 0,
    timeout: "timeout" in result ? result.timeout.length : 0,
  };
};
