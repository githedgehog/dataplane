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
  /** `github.ref`. */
  readonly ref: string;
  /** The cron expression that started a scheduled run; else empty. */
  readonly schedule: string;
  /** The pull request's labels; empty for other events. */
  readonly labels: readonly string[];
  /** The files changed by the pull request or merge group; else empty. */
  readonly changed: readonly string[];
  /** The manual run's inputs; false for other events. */
  readonly skipVlab: boolean;
  readonly runHlab: boolean;
}

/**
 * When a job runs without being asked for:
 *
 * - `draft`: on every pull request. Quick feedback.
 * - `gate`: in the merge queue. What must not reach `main`.
 * - `main`: after a merge. The queue has tested the same commit, so only what
 *   `main` needs a run of its own for.
 * - `nightly`, `weekly`: on `main`. What rarely fails for the time it takes.
 * - `release`: on release branches and tags, which no queue has tested.
 */
const PHASES = [
  "draft",
  "gate",
  "main",
  "nightly",
  "weekly",
  "release",
] as const;
export type Phase = (typeof PHASES)[number];

/** dev.yml's schedules. The weekly run includes the nightly jobs. */
export const SCHEDULES: Readonly<Record<string, readonly Phase[]>> = {
  "22 1 * * 1-6": ["nightly"],
  "22 1 * * 0": ["nightly", "weekly"],
};

interface Rule {
  readonly phases: readonly Phase[];
  /** Labels that add the job to a pull request, without their `ci:+`. */
  readonly labels: readonly string[];
  /** Changes that add the job to a pull request and its merge group. */
  readonly paths?: RegExp;
}

/** What the toolchain, the C dependencies and the images are built from. */
const BUILD_INPUTS =
  /^(nix|npins|scripts|dpdk-sys|\.cargo|\.github\/actions)\/|^(default|shell)\.nix$|(^|\/)justfile$|\.just$|^Cargo\.(toml|lock)$|^\.github\/workflows\/dev\.yml$/;

/** Every phased job. dev.yml's other jobs always run. */
const RULES = {
  "check-each": { phases: ["gate", "release"], labels: ["check-each"] },
  concurrency: { phases: ["gate", "release"], labels: ["concurrency"] },
  // Also the debug test run, without the gateway VM tests. Codecov compares
  // pull requests with the report from main.
  "coverage/debug": {
    phases: ["draft", "gate", "main", "release"],
    labels: [],
  },
  cross: {
    phases: ["nightly", "release"],
    labels: ["cross", "cross/full"],
    paths: BUILD_INPUTS,
  },
  // The tests under qemu-user, within the cross job.
  "cross/full": { phases: ["nightly", "release"], labels: ["cross/full"] },
  // A finding blocks a pull request even if an earlier change is at fault. Not
  // in the queue, where it would eject one; the sanitizer and coverage jobs
  // replay the saved corpus there.
  fuzz: { phases: ["draft"], labels: [] },
  "image/debug": { phases: ["draft", "gate", "main", "release"], labels: [] },
  "image/release": {
    phases: ["gate", "main", "release"],
    labels: ["vlab", "hlab"],
  },
  miri: { phases: ["nightly", "release"], labels: ["miri"] },
  // The queue's only run of the gateway VM tests.
  sanitize: { phases: ["gate", "release"], labels: ["sanitize"] },
  "test/debug": {
    phases: ["nightly", "release"],
    labels: ["test/all-profiles"],
  },
  // Each package's tests, built on its own. Slow, as little is shared.
  "test/each": { phases: ["weekly"], labels: ["test/each"] },
  // vlab tests the release image itself.
  "test/release": {
    phases: ["weekly", "release"],
    labels: ["test/all-profiles"],
  },
  // Cross waits for WASM to limit runner load, so it runs wherever cross does.
  wasm: {
    phases: ["draft", "gate", "nightly", "release"],
    labels: ["wasm", "cross", "cross/full"],
  },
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

/** Labels that add a phase to a pull request, without their `ci:+`. */
const PHASE_LABELS: Readonly<Record<string, Phase>> = {
  // So that a failure shows before queueing.
  "merge-ready": "gate",
  nightly: "nightly",
};

const has = ({ labels }: Trigger, label: string): boolean =>
  labels.includes(`ci:+${label}`);

/** The phases that `trigger` runs. */
export const phasesOf = (trigger: Trigger): readonly Phase[] => {
  const { event, ref, schedule } = trigger;
  switch (event) {
    case "pull_request":
      return [
        "draft",
        ...Object.entries(PHASE_LABELS)
          .filter(([label]) => has(trigger, label))
          .map(([, phase]) => phase),
      ];
    case "merge_group":
      return ["gate"];
    case "push":
      return [ref === "refs/heads/main" ? "main" : "release"];
    case "schedule": {
      const phases = SCHEDULES[schedule];
      if (phases === undefined) {
        throw new Error(`no phase for the schedule "${schedule}"`);
      }
      return phases;
    }
    case "workflow_dispatch":
      return PHASES;
    default:
      throw new Error(`no phase for the event "${event}"`);
  }
};

const labJobs = (trigger: Trigger, phases: readonly Phase[]): LabJob[] => {
  const { event, labels, skipVlab, runHlab } = trigger;
  if (event === "workflow_dispatch") {
    return [
      ...(runHlab ? ["hlab" as const] : []),
      ...(skipVlab ? [] : (["vlab", "vlab/upgrade"] as const)),
    ];
  }
  if (labels.includes("ci:-vlab")) {
    return [];
  }
  const gate = phases.includes("gate") || phases.includes("release");
  const vlab = gate || has(trigger, "vlab");
  // The merge queue ignores `ci:-upgrade`, so its preview does too.
  const upgrade = gate || !labels.includes("ci:-upgrade");
  return [
    ...(has(trigger, "hlab") ? ["hlab" as const] : []),
    ...(vlab ? ["vlab" as const] : []),
    ...(vlab && upgrade ? ["vlab/upgrade" as const] : []),
  ];
};

/** The jobs that `trigger` runs, sorted. */
export const plannedJobs = (trigger: Trigger): Job[] => {
  const phases = phasesOf(trigger);
  const phased = Object.entries<Rule>(RULES)
    .filter(
      ([, rule]) =>
        rule.phases.some((phase) => phases.includes(phase)) ||
        rule.labels.some((label) => has(trigger, label)) ||
        trigger.changed.some((file) => rule.paths?.test(file)),
    )
    .map(([job]) => job as Job);
  return [...phased, ...labJobs(trigger, phases)].sort();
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
 * quickly; pull requests and scheduled runs must not crowd them out.
 */
export const parallelism = ({ event }: Trigger): number =>
  event === "merge_group" || event === "push" ? 4 : 1;
