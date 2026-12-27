// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Repository checks that `just lint` runs: each returns the number of
// problems it reported.

import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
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
      .array(
        z.object({
          Krate: z
            .object({ name: z.string(), version: z.string().optional() })
            .optional(),
        }),
      )
      .optional(),
  }),
});

/** An error from cargo-deny: an advisory's ID or an error code, and a crate. */
export interface Finding {
  readonly id: string;
  readonly crate: string;
  readonly version: string;
}

/** The errors in cargo-deny's output. Keep non-JSON lines for diagnostics. */
export const denyFindings = (
  output: string,
): { findings: Finding[]; messages: string[] } => {
  const findings = new Map<string, Finding>();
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
    const crates = (fields.graphs ?? []).map((g) => g.Krate);
    for (const crate of crates.length === 0 ? [undefined] : crates) {
      const finding = {
        id,
        crate: crate?.name ?? "-",
        version: crate?.version ?? "-",
      };
      findings.set(Object.values(finding).join(" "), finding);
    }
  }
  return { findings: [...findings.values()], messages };
};

/**
 * Group cargo-deny errors by advisory or code and crate. Ignore versions
 * so a bump that leaves a crate vulnerable counts as the same failure.
 */
export const denyErrors = (
  output: string,
): { errors: string[]; messages: string[] } => {
  const { findings, messages } = denyFindings(output);
  return { errors: errorLines(findings), messages };
};

const errorLines = (findings: readonly Finding[]): string[] =>
  [...new Set(findings.map(({ id, crate }) => `${id} ${crate}`))].sort();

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

/**
 * Runs cargo-deny's advisories check in `dir`, offline. Null if it failed
 * without reporting an error of its own.
 */
export const reportedAdvisories = async (
  settings: Settings,
  dir: string,
): Promise<Finding[] | null> => {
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
  const { findings, messages } = denyFindings(stderr);
  if (code !== 0 && findings.length === 0) {
    console.error(messages.join("\n"));
    return null;
  }
  return findings;
};

const advisoryErrors = async (
  settings: Settings,
  dir: string,
): Promise<string[] | null> => {
  const findings = await reportedAdvisories(settings, dir);
  return findings === null ? null : errorLines(findings);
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
  await ci.setOutput("result", known.join("\n"));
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

// --- check-push-filter ----------------------------------------------------

const NIX_SHELL_ACTION = ".github/actions/nix-shell/action.yml";

// The parts of the nix-shell action read here.
const NixShellAction = z.object({
  runs: z.object({
    steps: z.array(
      z.object({
        with: z.object({ pushFilter: z.string().optional() }).optional(),
      }),
    ),
  }),
});

/** The Cachix push filter in the nix-shell action, or null if it has none. */
export const pushFilter = (actionText: string): string | null =>
  validate(NixShellAction, parseYaml(actionText), NIX_SHELL_ACTION)
    .runs.steps.map((step) => step.with?.pushFilter)
    .find((filter) => filter !== undefined && filter !== "") ?? null;

// How `source-volatile` renames an image's output.
const VOLATILE = "dataplane-volatile-";

/**
 * The name an image's dockerTools artifacts are built under: its output's
 * name without the store hash, the `source-volatile` renaming or `.tar.gz`.
 */
export const imageBase = (outPath: string): string => {
  const file = outPath.slice(outPath.lastIndexOf("/") + 1);
  const name = file.slice(file.indexOf("-") + 1);
  const base = name.startsWith(VOLATILE) ? name.slice(VOLATILE.length) : name;
  return base.endsWith(".tar.gz") ? base.slice(0, -".tar.gz".length) : base;
};

/** Whether store path `path` is one of `base`'s dockerTools artifacts. */
export const isImageArtifact = (path: string, base: string): boolean => {
  const name = path.slice(path.lastIndexOf("/") + 1);
  const stem = name.slice(name.indexOf("-") + 1);
  return [
    `${base}-base.json`,
    `${base}-conf.json`,
    `${base}-customisation-layer`,
    `${base}-env`,
    `stream-${base}`,
  ].includes(stem);
};

/**
 * `args` in runs short enough for one command line each: an image's closure
 * can name thousands of derivations, more than the kernel takes at once.
 */
export const argBatches = (
  args: readonly string[],
  maxBytes = 64 * 1024,
): string[][] => {
  const batches: string[][] = [];
  let batch: string[] = [];
  let bytes = 0;
  for (const arg of args) {
    if (batch.length > 0 && bytes + arg.length + 1 > maxBytes) {
      batches.push(batch);
      batch = [];
      bytes = 0;
    }
    batch.push(arg);
    bytes += arg.length + 1;
  }
  if (batch.length > 0) batches.push(batch);
  return batches;
};

/**
 * Which of `paths` the push filter lets through to Cachix. The filter is an
 * extended regular expression Cachix applies with `grep -E`, so apply it the
 * same way: JavaScript's syntax differs.
 */
export const unfiltered = async (
  filter: string,
  paths: readonly string[],
): Promise<string[]> => {
  const { code, stdout, stderr } = await $`grep -Ev -e ${filter}`
    .stdinText(paths.map((path) => `${path}\n`).join(""))
    .stdout("piped")
    .stderr("piped")
    .noThrow();
  // grep exits 1 when it prints nothing: every path is filtered.
  if (code > 1) fatal(`grep -E cannot use the pushFilter: ${stderr.trim()}`);
  return stdout.split("\n").filter((line) => line !== "");
};

// Every container image default.nix builds, `containers` being nested, as
// "attr outPath drvPath" lines.
const IMAGES_EXPR = `
  let
    d = import ./default.nix { };
    lib = d.pkgs.lib;
    flatten = prefix: set:
      lib.concatLists (lib.mapAttrsToList (n: v:
        let nm = if prefix == "" then n else "\${prefix}.\${n}"; in
        if lib.isDerivation v then [ "\${nm} \${v.outPath} \${v.drvPath}" ]
        else if builtins.isAttrs v then flatten nm v
        else [ ]
      ) set);
  in lib.concatStringsSep "\\n" (flatten "" { inherit (d) containers; }) + "\\n"
`;

/**
 * Images are per-revision, so checks that each image, and the dockerTools
 * paths that assemble it, are kept out of Cachix by the push filter.
 */
export const checkPushFilter = async (): Promise<number> => {
  const filter =
    pushFilter(await readFile(join(REPO, NIX_SHELL_ACTION), "utf8")) ??
    fatal(
      `no pushFilter found in ${NIX_SHELL_ACTION}; nothing is keeping images out of the cache`,
    );
  const images = (await $`nix eval --impure --raw --expr ${IMAGES_EXPR}`.text())
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => {
      const [name = "", out = "", drv = ""] = line.split(" ");
      return { name, out, drv };
    });
  if (images.length === 0) {
    fatal("found no container images to check; did the attribute move?");
  }

  let failures = 0;
  let checked = 0;
  for (const { name, out, drv } of images) {
    const base = imageBase(out);
    // The image's dockerTools artifacts; ordinary closure dependencies stay
    // cached.
    const derivations = (
      await $`nix-store -q --requisites ${drv}`.stderr("null").lines()
    ).filter((path) => path.endsWith(".drv"));
    const outputs: string[] = [];
    for (const batch of argBatches(derivations)) {
      outputs.push(
        ...(await $`nix-store -q --outputs ${batch}`.stderr("null").lines()),
      );
    }
    const candidates = [
      out,
      ...new Set(outputs.filter((path) => isImageArtifact(path, base))),
    ];
    checked += candidates.length;
    for (const path of await unfiltered(filter, candidates)) {
      ci.error(
        `${name} would push ${path.slice(path.lastIndexOf("/") + 1)} to Cachix`,
      );
      failures++;
    }
  }
  if (failures > 0) {
    ci.error(
      `extend the pushFilter in ${NIX_SHELL_ACTION}, or mark the image with \`source-volatile\``,
    );
  } else {
    console.log(
      `no cache leak: ${checked} paths across ${images.length} artifacts`,
    );
  }
  return failures;
};

// --- check-deps-reuse -----------------------------------------------------

// A tag shaped like a release's, against the "dev" baseline.
const RELEASE_TAG = "v0.25.2-15-gdeadbee-dirty";

/** The derivation default.nix instantiates for `attr` at `tag`. */
const instantiate = async (attr: string, tag: string): Promise<string> =>
  (
    await $`nix-instantiate default.nix -A ${attr} --argstr tag ${tag}`.lines()
  ).at(-1) ?? "";

/** The store paths of `name`'s derivations that `drvText` refers to. */
export const referencedDerivations = (
  drvText: string,
  name: string,
): string[] => {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(
    `/nix/store/[a-z0-9]{32}-${escaped}[^"]*\\.drv`,
    "g",
  );
  return [...new Set(drvText.match(pattern) ?? [])].sort();
};

/** `name`'s derivations as `attr` at `tag` refers to them. */
const depsDerivations = async (attr: string, name: string, tag: string) =>
  referencedDerivations(
    await readFile(await instantiate(attr, tag), "utf8"),
    name,
  );

/**
 * Checks that `name`, the dependency build `attr` uses, depends on neither
 * the workspace source nor the git version, reporting what it found.
 */
const checkReuse = async (
  attr: string,
  name: string,
  src: string,
): Promise<boolean> => {
  const baseline = await depsDerivations(attr, name, "dev");
  if (baseline.length === 0) {
    ci.error(`could not resolve ${name} from ${attr}`);
    return false;
  }
  // The source question, put to the graph.
  for (const drv of baseline) {
    if ((await $`nix-store -q --requisites ${drv}`.lines()).includes(src)) {
      ci.error(`${name} depends on the workspace source`);
      console.error(`  ${src}`);
      console.error(`  is a build input of ${drv}`);
      return false;
    }
  }
  // The version question, put to two instantiations.
  const tagged = await depsDerivations(attr, name, RELEASE_TAG);
  if (tagged.join("\n") !== baseline.join("\n")) {
    ci.error(`${name} depends on the git version`);
    console.error(`  tag=dev  -> ${baseline.join("\n")}`);
    console.error(`  tag=v0.. -> ${tagged.join("\n")}`);
    return false;
  }
  console.log(`${name} is reusable: ${baseline.join("\n")}`);
  return true;
};

/**
 * Check the derivation graph for workspace inputs. Compare two tags to
 * catch version-dependent rebuilds, since the tag enters as a string.
 */
export const checkDepsReuse = async (): Promise<number> => {
  // Nix's stderr is the only diagnostic when instantiation fails; keep it.
  const src =
    await $`nix eval --raw --impure --expr ${"(import ./default.nix { }).src.outPath"}`.text();
  if (src === "") {
    fatal("could not resolve the workspace source path");
  }
  let failures = 0;
  // Production and test builds use different flags.
  for (const [attr, name] of [
    ["tests.all", "dataplane-tests-deps"],
    ["workspace.dataplane", "dataplane-deps"],
  ] as const) {
    if (!(await checkReuse(attr, name, src))) {
      failures++;
    }
  }
  // Changing only the tag must leave the test archive derivation unchanged.
  const archiveDev = await instantiate("tests.all", "dev");
  const archiveTagged = await instantiate("tests.all", RELEASE_TAG);
  if (archiveDev === "" || archiveDev !== archiveTagged) {
    ci.error("tests.all depends on the git version");
    console.error(`  tag=dev  -> ${archiveDev || "<none>"}`);
    console.error(`  tag=v0.. -> ${archiveTagged || "<none>"}`);
    failures++;
  } else {
    console.log(`tests.all is reusable across versions: ${archiveDev}`);
  }
  return failures;
};
