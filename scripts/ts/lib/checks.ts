// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Repository checks that `just lint` runs: each returns the number of
// problems it reported.

import { appendFile, mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { parse as parseYaml } from "yaml";
import * as z from "zod";

import {
  type CargoMetadata,
  cargoFeatureFlags,
  cargoMetadata,
} from "./cargo.ts";
import * as ci from "./ci.ts";
import { parseJson, validate } from "./json.ts";
import { fatal } from "./main.ts";
import { $, REPO } from "./run.ts";
import type { Settings } from "./settings.ts";

// --- check-test-targets ---------------------------------------------------

/** The library, binary and proc-macro targets with `test = false`. */
export const untestedTargets = (metadata: CargoMetadata) =>
  metadata.packages.flatMap((pkg) =>
    pkg.targets
      .filter(
        (target) =>
          !target.test &&
          target.kind.some((k) => ["lib", "bin", "proc-macro"].includes(k)),
      )
      .map((target) => ({
        pkg: pkg.name,
        target: target.name,
        src: target.src_path,
      })),
  );

// Common test attributes and Bolero checks.
const TEST_MARKER = /#\[(cfg\(test\)|test|[A-Za-z_]+::test)\]|bolero::check!/;

/** Whether Rust source `text` holds a test. */
export const holdsTests = (text: string): boolean => TEST_MARKER.test(text);

/**
 * Cargo skips unit tests in targets with `test = false`. Scans their source
 * directories for tests that would never run.
 */
export const checkTestTargets = async (): Promise<number> => {
  let failures = 0;
  for (const { pkg, target, src } of untestedTargets(await cargoMetadata())) {
    const dir = dirname(src);
    const found: string[] = [];
    for (const file of await readdir(dir, { recursive: true })) {
      if (
        file.endsWith(".rs") &&
        holdsTests(await readFile(join(dir, file), "utf8"))
      ) {
        found.push(join(dir, file));
      }
    }
    if (found.length > 0) {
      ci.error(
        `${pkg}'s ${target} has \`test = false\` but holds tests: ${found.sort().join(" ")}`,
      );
      console.error(
        "  drop `test = false` from its Cargo.toml so they build and run",
      );
      failures++;
    }
  }
  if (failures === 0) {
    console.log("no test hides behind test = false");
  }
  return failures;
};

// --- check-lint-wiring ----------------------------------------------------

const WORKFLOW = ".github/workflows/dev.yml";

// The parts of `just --dump --dump-format json` read here.
const JustDump = z.object({
  recipes: z.object({
    lint: z.object({
      dependencies: z.array(z.object({ recipe: z.string() })),
    }),
  }),
});

// The parts of the workflow read here.
const Workflow = z.object({
  jobs: z.record(
    z.string(),
    z.object({
      steps: z.array(z.object({ id: z.string().optional() })).default([]),
    }),
  ),
});

/**
 * Read step IDs from YAML and search the workflow text for lint recipes
 * and references to step outcomes.
 */
export const lintWiringProblems = (
  lints: readonly string[],
  workflowText: string,
): string[] => {
  const problems: string[] = [];
  // Nix-backed checks run under a `ci::check-` prefix; either spelling
  // counts, so a recipe stays covered when it moves between jobs.
  for (const recipe of lints) {
    if (
      !workflowText.includes(`recipe: "${recipe}"`) &&
      !workflowText.includes(`recipe: "ci::check-${recipe}"`)
    ) {
      problems.push(`\`just lint\` runs ${recipe}, but ${WORKFLOW} never does`);
    }
  }
  // With continue-on-error, the job must check each lint step's outcome.
  const workflow = validate(Workflow, parseYaml(workflowText), WORKFLOW);
  const ids = Object.entries(workflow.jobs)
    .filter(([name]) => name.startsWith("lint-"))
    .flatMap(([, job]) => job.steps.flatMap((s) => (s.id ? [s.id] : [])));
  for (const id of ids) {
    if (!workflowText.includes(`steps.${id}.outcome`)) {
      problems.push(`${WORKFLOW} runs ${id} but never reads its outcome`);
    }
  }
  // Require a step so that a renamed job prefix cannot bypass this check.
  if (ids.length === 0) {
    problems.push(`found no steps in ${WORKFLOW}'s lint-* jobs`);
  }
  return problems;
};

/** Check that CI mentions each lint and collects lint step outcomes. */
export const checkLintWiring = async (): Promise<number> => {
  const lints = parseJson(
    JustDump,
    await $`just --dump --dump-format json`.text(),
    "just --dump",
  ).recipes.lint.dependencies.map(({ recipe }) => recipe);
  const problems = lintWiringProblems(
    lints,
    await readFile(join(REPO, WORKFLOW), "utf8"),
  );
  for (const problem of problems) {
    ci.error(problem);
  }
  if (problems.length === 0) {
    console.log("lint wiring agrees");
  }
  return problems.length;
};

// --- check-advisories -----------------------------------------------------

// A line of cargo-deny's JSON output, as far as it is read here.
const DenyLine = z.object({
  type: z.string(),
  fields: z.object({ message: z.string().optional() }).optional(),
});

// A diagnostic, which must say its severity: one that does not could be an
// error.
const Diagnostic = z.object({
  type: z.literal("diagnostic"),
  fields: z.object({
    severity: z.string(),
    code: z.string().optional(),
    advisory: z.object({ id: z.string() }).nullish(),
    graphs: z
      .array(z.object({ Krate: z.object({ name: z.string() }).optional() }))
      .optional(),
  }),
});

/**
 * Group cargo-deny errors by advisory or code and crate. Ignore versions
 * so a bump that leaves a crate vulnerable counts as the same failure.
 * Keep non-JSON lines for diagnostics.
 */
export const denyErrors = (
  output: string,
): { errors: string[]; messages: string[] } => {
  const errors = new Set<string>();
  const messages: string[] = [];
  for (const line of output.split("\n")) {
    if (line.trim() === "") {
      continue;
    }
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      messages.push(line);
      continue;
    }
    // Require a severity so a schema change cannot hide a parsed error.
    const source = "cargo-deny --format json";
    const { type, fields: common } = validate(DenyLine, value, source);
    if (common?.message !== undefined) {
      messages.push(common.message);
    }
    if (type !== "diagnostic") {
      continue;
    }
    const { fields } = validate(Diagnostic, value, source);
    if (fields.severity !== "error") {
      continue;
    }
    const id = fields.advisory?.id ?? fields.code ?? "null";
    const crates = (fields.graphs ?? []).map((g) => g.Krate?.name ?? "-");
    for (const crate of crates.length === 0 ? ["-"] : crates) {
      errors.add(`${id} ${crate}`);
    }
  }
  return { errors: [...errors].sort(), messages };
};

/** The errors in both lists and those only in `head`. */
export const splitKnown = (
  head: readonly string[],
  base: readonly string[],
): { known: string[]; added: string[] } => {
  const onBase = new Set(base);
  return {
    known: head.filter((e) => onBase.has(e)),
    added: head.filter((e) => !onBase.has(e)),
  };
};

/** Runs cargo-deny's advisories check in `dir`, offline. */
const advisoryErrors = async (
  settings: Settings,
  dir: string,
): Promise<string[] | null> => {
  const fetched = await $`cargo fetch --locked`
    .cwd(dir)
    .stdout("null")
    .noThrow();
  if (fetched.code !== 0) {
    return null;
  }
  const { code, stderr } =
    await $`cargo deny --offline --format json ${cargoFeatureFlags(settings)} check advisories`
      .cwd(dir)
      .stderr("piped")
      .noThrow();
  const { errors, messages } = denyErrors(stderr);
  if (code !== 0 && errors.length === 0) {
    console.error(messages.join("\n"));
    return null;
  }
  return errors;
};

/**
 * Checks security advisories, failing only on those not already reported on
 * `base`'s fork point (or on all of them, without `base`), so that a new
 * RUSTSEC entry for a crate main already uses does not fail every PR.
 * Advisories already on the base are warnings, and go to the GitHub output
 * `result`.
 */
export const checkAdvisories = async (
  settings: Settings,
  base: string | null,
): Promise<number> => {
  // Compare with the fork point, so that changes on the base since then are
  // not ours.
  let fork: string | null = null;
  if (base !== null) {
    fork = (await $`git merge-base ${base} HEAD`.text()).trim();
  }

  // Fetch the database once, then run offline, so that both sides see the
  // same advisories.
  await $`cargo deny fetch db`;

  const head =
    (await advisoryErrors(settings, REPO)) ??
    fatal("cargo-deny failed to check advisories");

  let onBase: string[] = [];
  if (fork !== null) {
    const unchanged =
      (
        await $`git diff --quiet ${fork} -- Cargo.lock deny.toml ${":(glob)**/Cargo.toml"}`.noThrow()
      ).code === 0;
    if (head.length === 0 || unchanged) {
      // No change to the dependency graph or its configuration: nothing can
      // be new.
      onBase = head;
    } else {
      const tmp = await mkdtemp(join(tmpdir(), "check-advisories-"));
      try {
        await $`git worktree add --quiet --detach ${`${tmp}/base-tree`} ${fork}`;
        const errors = await advisoryErrors(settings, `${tmp}/base-tree`);
        if (errors === null) {
          // Fail closed: count everything as new.
          ci.warning(
            `cargo-deny failed on ${base}, cannot tell which advisories are new`,
          );
        }
        onBase = errors ?? [];
      } finally {
        await rm(tmp, { recursive: true, force: true });
        await $`git worktree prune`.noThrow();
      }
    }
  }

  const { known, added } = splitKnown(head, onBase);
  for (const line of known) {
    ci.warning(`${advisory(line)} is already reported on ${base}`);
  }
  if (process.env.GITHUB_OUTPUT) {
    await appendFile(
      process.env.GITHUB_OUTPUT,
      `result<<EOF\n${known.map((l) => `${l}\n`).join("")}EOF\n`,
    );
  }
  for (const line of added) {
    ci.error(
      fork === null
        ? advisory(line)
        : `${advisory(line)} is not reported on ${base}`,
    );
  }
  if (added.length > 0) {
    // Show the full diagnostics, in human-readable form.
    await $`cargo deny --offline ${cargoFeatureFlags(settings)} check advisories`.noThrow();
  }
  return added.length;
};

/** `<id> <crate>` as `<id> (<crate>)`. */
const advisory = (line: string): string => {
  const [id, crate] = line.split(" ");
  return `${id} (${crate})`;
};
