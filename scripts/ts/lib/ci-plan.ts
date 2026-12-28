// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Decide which of dev.yml's phased jobs run.
//
// dev.yml plans on a GitHub runner without the npm packages, so this module and
// bin/ci-plan.ts may import only Node's own modules and lib/ci.ts.

/** What started the workflow run. */
export interface Trigger {
  /** `github.event_name`. */
  readonly event: string;
  /** The pull request's labels; empty for other events. */
  readonly labels: readonly string[];
  /** The manual run's inputs; false for other events. */
  readonly skipVlab: boolean;
  readonly runHlab: boolean;
}

/** `pull-request` runs are quick. `deep` runs decide what may merge or ship. */
export type Phase = "pull-request" | "deep";

interface Rule {
  readonly phases: readonly Phase[];
  /** Labels that add the job to a pull request, without their `ci:+`. */
  readonly labels: readonly string[];
}

/** Every phased job. dev.yml's other jobs always run. */
const RULES = {
  "check-each": { phases: ["deep"], labels: ["check-each"] },
  concurrency: { phases: ["deep"], labels: ["concurrency"] },
  "coverage/debug": { phases: ["pull-request", "deep"], labels: [] },
  cross: { phases: ["deep"], labels: ["cross", "cross/full"] },
  // The tests under qemu-user, within the cross job.
  "cross/full": { phases: ["deep"], labels: ["cross/full"] },
  // Only the label runs a campaign. A new finding in the merge queue would
  // block an unrelated change.
  fuzz: { phases: [], labels: ["fuzz/campaign"] },
  "image/debug": { phases: ["pull-request", "deep"], labels: [] },
  "image/release": {
    phases: ["deep"],
    labels: ["test/all-profiles", "vlab", "hlab"],
  },
  miri: { phases: ["deep"], labels: ["miri"] },
  sanitize: { phases: ["deep"], labels: ["sanitize"] },
  "test/debug": { phases: ["deep"], labels: ["test/all-profiles"] },
  "test/release": { phases: ["deep"], labels: ["test/all-profiles"] },
  // Cross waits for WASM to limit runner load.
  wasm: { phases: ["deep"], labels: ["wasm", "cross", "cross/full"] },
} as const satisfies Record<string, Rule>;

/** The lab tests, whose rules depend on more than a phase. */
const LAB_JOBS = ["hlab", "vlab", "vlab/upgrade"] as const;
type LabJob = (typeof LAB_JOBS)[number];

export type Job = keyof typeof RULES | LabJob;

/** The name of every phased job, sorted. */
export const jobNames: readonly Job[] = [
  ...(Object.keys(RULES) as (keyof typeof RULES)[]),
  ...LAB_JOBS,
].sort();

/** Runs what the merge queue runs, so that a failure shows before queueing. */
const MERGE_READY = "merge-ready";

const labJobs = (
  { event, labels, skipVlab, runHlab }: Trigger,
  added: (label: string) => boolean,
): LabJob[] => {
  switch (event) {
    case "pull_request": {
      if (labels.includes("ci:-vlab")) {
        return [];
      }
      // The merge queue ignores `ci:-upgrade`, so its preview does too.
      const upgrade = added(MERGE_READY) || !labels.includes("ci:-upgrade");
      const vlab = added("vlab") || added(MERGE_READY);
      return [
        ...(added("hlab") ? ["hlab" as const] : []),
        ...(vlab ? ["vlab" as const] : []),
        ...(vlab && upgrade ? ["vlab/upgrade" as const] : []),
      ];
    }
    case "workflow_dispatch":
      return [
        ...(runHlab ? ["hlab" as const] : []),
        ...(skipVlab ? [] : (["vlab", "vlab/upgrade"] as const)),
      ];
    default:
      return ["vlab", "vlab/upgrade"];
  }
};

/** The jobs that `trigger` runs, sorted. */
export const plannedJobs = (trigger: Trigger): Job[] => {
  const added = (label: string) => trigger.labels.includes(`ci:+${label}`);
  const phases: Phase[] =
    trigger.event !== "pull_request"
      ? ["deep"]
      : added(MERGE_READY)
        ? ["pull-request", "deep"]
        : ["pull-request"];
  const phased = Object.entries<Rule>(RULES)
    .filter(
      ([, rule]) =>
        rule.phases.some((phase) => phases.includes(phase)) ||
        rule.labels.some(added),
    )
    .map(([job]) => job as Job);
  return [...phased, ...labJobs(trigger, added)].sort();
};

/** The profiles for which `jobs` has a `<kind>/<profile>` job. */
export const profilesOf = (
  kind: "image" | "test",
  jobs: readonly Job[],
): string[] =>
  ["debug", "release"].filter((profile) =>
    (jobs as readonly string[]).includes(`${kind}/${profile}`),
  );

/**
 * How many legs of a matrix may run at once. Runs that hold up a merge finish
 * quickly; pull requests must not crowd them out.
 */
export const parallelism = ({ event }: Trigger): number =>
  event === "merge_group" || event === "push" ? 4 : 1;
