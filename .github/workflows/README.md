# GitHub Workflows

This document provides an overview of the CI/CD workflows used in this
repository. These workflows help maintain code quality, automate dependency
management, and validate changes before they are merged.

## Table of Contents

- [Main Development Workflow](#main-development-workflow-devyml)
- [Linting and Validation Workflows](#linting-and-validation-workflows-for-pull-requests)
- [Dependency Management](#dependency-management)
- [Version Management](#version-management)
- [Fuzzing](#fuzzing)
- [License and Security Scanning](#license-and-security-scanning)
- [Merge Control](#merge-control)

---

## Main Development Workflow (`dev.yml`)

### Purpose

Primary CI workflow that builds and tests the codebase using the nix-based
build system. All build steps run inside `nix-shell` to ensure a reproducible
toolchain matching what developers use locally.

Production artifacts are produced via nix builds in a separate CI workflow.

### Phases

What a run does depends on what started it. `scripts/ts/lib/ci-plan.ts` holds the
rules, and its tests spell out the jobs of each phase.

| Phase   | Runs on                                       | Jobs                                                                                             |
| ------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| draft   | Every Pull Request, draft or not              | `coverage/debug`, `fuzz`, `wasm32-wasip1`, debug image                                           |
| gate    | Merge queue                                   | `coverage/debug`, `wasm32-wasip1`, `sanitize`, `concurrency`, `check/each`, release images, VLAB |
| main    | Pushes to `main`                              | `coverage/debug`, debug and release images                                                       |
| nightly | `main`, Monday to Saturday at 01:22 UTC       | `test/debug`, `test/miri`, `cross`                                                               |
| weekly  | `main`, Sunday at 01:22 UTC                   | The nightly jobs, `test/release` and `test/each`                                                 |
| release | Pushes to `release/v*` branches and `v*` tags | All of these except `fuzz` and `test/each`                                                       |

`lint/repo` and `lint/rust` always run. A manual run (`workflow_dispatch`) runs
everything, except HLAB unless asked for.

- Put a job in the gate if what it finds must not reach `main`, and later if it rarely
  fails for the time it takes. A nightly failure has already been merged.
- Pull Requests and merge groups that change what everything is built from, such as
  `nix/`, the justfile or `Cargo.lock`, also run the `cross` builds.
- `fuzz` may find what an earlier change broke, and still blocks the Pull Request. The
  nightly campaigns on `main` should keep that rare. The merge queue only replays the
  [saved corpus](#fuzzing).
- `main` repeats little, because the merge queue has tested the same commit.
- `scheduled-failures.yml` opens an issue when a scheduled run fails, of this workflow or
  of the fuzz, advisory or bump workflows. It closes the issue once one succeeds.

### Order

Solid arrows carry something the next job uses. Dotted ones only hold the slow jobs back
until `lint/rust` passes, to save runners.

```mermaid
flowchart LR
  plan --> fuzz & coverage & wasm
  plan --> images --> vlab --> Summary --> publish
  plan --> slow["sanitize, concurrency, check/each,<br/>test, test/each, miri, cross"]
  lint-rust["lint/rust"] -.-> slow
  lint-repo["lint/repo"]
```

`Summary` waits for every job, which the diagram leaves out.

- Before adding an arrow, weigh the runner time it saves against the delay. `lint/rust`
  takes about five minutes and rarely fails.
- `fuzz` waits for nothing but the plan, so that a finding shows early.
- VLAB takes the longest, so nothing should delay the images it tests. It waits for every
  image of the run, so the merge queue builds no debug image.

### Main steps

1. Plan jobs from the event, the `ci:+` labels and the changed files
2. Run `lint/repo` and `lint/rust`
3. Run the planned jobs
4. Build and push containers required by VLAB/HLAB
5. Aggregate required results in the `Summary` job
6. Publish release artifacts and bump fabricator on tag pushes

### Manual dispatch options

- `debug_enabled` - Enable tmate session for debugging on failure
- `debug_justfile` - Show debug statements from just recipes
- `skip_vlab_tests` - Skip VLAB (virtual lab) tests
- `run_hlab_tests` - Run HLAB (hybrid lab) tests
- `enable_release_tests` - Enable release tests for VLAB/HLAB

### Pull Request label options

- `ci:+merge-ready` - Run everything the merge queue will run, so a failure
  is found before queueing; HLAB remains excluded, because the merge queue does
  not run it either.  It tests this branch's head while the queue tests the
  result of merging it, so a green run here can still fail in the queue if
  `main` moved underneath it
- `ci:+nightly` - Run the nightly jobs. Use it for changes to the toolchain or the
  dependencies, which are what those jobs mostly catch
- `ci:+test/all-profiles` - Add `test/debug` and `test/release`
- `ci:+sanitize` - Run address and thread sanitizer tests
- `ci:+check-each` - Check each workspace package independently (all targets)
- `ci:+test/each` - Run each package's tests, built on their own
- `ci:+miri` - Run Miri checks
- `ci:+concurrency` - Run Shuttle and Loom tests
- `ci:+cross` - Build all cross-platform containers
- `ci:+cross/full` - Also run the workspace test suite under qemu-user, on the
  BlueField-3 musl leg
- `ci:+vlab` - Run VLAB tests on this PR
- `ci:+hlab` - Run HLAB tests on this PR
- `ci:+release` - Enable release tests for VLAB/HLAB on this PR
- `ci:-upgrade` - Disable upgrade tests on this PR. `ci:+merge-ready`
  overrides it, because the merge queue has no labels to read and would
  run the upgrade legs anyway; a `merge-ready` run that skipped them would
  not be the preview it claims to be
- `ci:-vlab` - Skip VLAB and HLAB tests on this PR, even with `ci:+merge-ready`

Labels are additive, and optional: a pull request needs none of them.
`ci:-vlab` and `ci:-upgrade` are the exceptions, subtracting jobs that would
otherwise run.

Adding a label starts a **new** workflow run, and that run repeats the default
jobs as well as the ones the label enabled.  This applies to _every_ label, not
only the `ci:` ones: the trigger cannot filter by name and the run in flight is
cancelled, so adding `bug` or `documentation` mid-run discards whatever it had
finished.  Label first, or wait for the run to end.
GitHub cannot add a job to a run that already exists, so this is unavoidable
without teaching jobs to skip work an earlier run finished for the same commit.
Set the labels you expect to need when opening the pull request and the repeat
does not arise.

Not labelling is also a reasonable choice.
The gated jobs are the ones judged unlikely to fail, and the merge queue runs
the whole gate regardless, so a bad assumption costs a re-queue rather than a
bad merge.
The nightly and weekly jobs are the exception: add `ci:+nightly` if your change could
break them.
When the merge queue does catch one of these, add the matching label and push
the fix, which keeps the check on the pull request from then on.
If those queue failures stop being rare, the phasing is worth revisiting.

### Job matrix

- `lint/repo` checks repository policy and workflows on every run.
- `lint/rust` runs formatting, Clippy, doctests and API docs on every run.
- `coverage/debug` skips the gateway VM tests. In the merge queue, the sanitizer jobs run
  them.
- `test/miri` gives each property three times as long in scheduled runs.
- Containers: debug/release for dataplane (FRR included); release for validator
- VLAB configurations: spine-leaf fabric mode, L2VNI/L3VNI VPC modes,
  with gateway enabled

### Artifacts

- Container images pushed to GitHub Container Registry (GHCR)
- Release containers published on tag pushes via `just push`
- Coverage reports from each `coverage/<profile>` job, kept for 7 days:
  - `coverage-html-<profile>.tar.gz` - `llvm-cov` HTML report, including the
    per-branch counts that Codecov does not render. Unpack and open
    `html/index.html`
  - `lcov-<profile>.info` - LCOV report with repository-relative paths, for
    feeding to other coverage tooling

  Both upload unarchived, so they download as the named file rather than
  wrapped in a zip.

---

## Linting and Validation Workflows for Pull Requests

### Rust Code Formatting (`lint-cargo-fmt.yml`)

Ensure Rust code is consistently formatted using `rustfmt`. Runs inside
`nix-shell` to use the same toolchain version that developers use locally.

### License Headers Check (`lint-license-headers.yml`)

Verify that all source files have SPDX license headers and copyright notices.

### Commit Message Validation (`lint-commitlint.yml`)

Ensure commit messages follow the [Conventional Commits] specification.

[Conventional Commits]: https://www.conventionalcommits.org/

Accepted commit title prefixes:

- `build`, `bump`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`,
  `revert`, `style`, `test`

### Dependabot Configuration Validation (`lint-validate-dependabot.yml`)

Validate the Dependabot configuration file for correctness.

Triggers for Pull Requests that modify `.github/dependabot.yml` or the
associated workflow file.

---

## Dependency Management

### Automated Dependency Updates (`bump.yml`)

#### Purpose

Automatically check for and update Cargo dependencies, creating a Pull Request
with the changes. Each package is upgraded in a separate commit to ease review.
Runs inside `nix-shell` for access to the nix-managed toolchain.

#### Triggers

- Weekly schedule: Mondays at 3:18 AM UTC
- Manual dispatch (workflow_dispatch)

#### Manual dispatch options

- `debug_enabled` - Enable tmate session for debugging on failure

#### Main steps

1. Set up nix environment with cachix binary cache
2. Run `cargo deny check` (pre-upgrade, continue on error)
3. Run `cargo update` to update within version constraints
4. Run `cargo upgrade` to find and apply upgrades (including incompatible
   versions)
5. Create individual commits for each package upgrade
6. Run `cargo deny check` again (post-upgrade, must pass)
7. Create a Pull Request with all upgrade commits

### Security Advisories (`advisories.yml`)

#### Purpose

Find crates on `main` with a [RustSec](https://rustsec.org) advisory, and open a draft
Pull Request that updates only those. The steps are in `bump-advisories.yml`, which takes
the branch to check as its input.

Pull Requests run the same check in `dev.yml`, but fail only for advisories that their
target branch does not have.

#### Triggers

- Nightly schedule: 3:48 AM UTC
- Manual dispatch (workflow_dispatch)

#### Main steps

1. Run `just bump-advisories`, which runs `cargo update` on each affected crate and
   commits the updates that fix something
2. Create or replace the Pull Request from `bump/advisories/main`, labeled to run the
   merge queue's and the nightly jobs too. Close it if nothing is left to fix
3. Fail if an advisory has no compatible update. It then needs a new requirement in
   `Cargo.toml`, a patch, or an entry in `deny.toml`

---

## Version Management

### Version Bump (`version-bump.yml`)

#### Purpose

Bump the dataplane version in `Cargo.toml` and create a Pull Request with the
change. Runs inside `nix-shell` for access to the nix-managed toolchain.

#### Triggers

- Manual dispatch only (workflow_dispatch)

#### Manual dispatch options

- `new_version` - Explicit version string (e.g. `0.15.0`). If not provided,
  the minor version is bumped automatically.

---

## Fuzzing

### Fuzz Campaign (`fuzz.yml`)

#### Purpose

Fuzz every property in the workspace and keep the inputs that reach new code. See
[Running tests](../../development/code/running-tests.md#fuzz-a-nix-test-archive) for
how a campaign works.

The steps are in `fuzz-campaign.yml`, a reusable workflow. `fuzz.yml` calls it on a
schedule, and `dev.yml` calls it on every PR, with 60 seconds per property. Each
campaign:

1. Restores the corpus and the calibration, which holds earlier campaigns' statistics.
   New properties and those with earlier findings get four times the budget.
2. Runs `just ci::fuzz`. A property stops early once its coverage plateaus. On PRs,
   which save nothing, it skips merging the corpora.
3. Runs `just ci::fuzz-prune` to drop the corpora of tests that no longer exist, and
   `just ci::fuzz-calibrate` to update the calibration.
4. Saves the corpus and the calibration, but only in `fuzz.yml` on `main`.
5. Uploads crash inputs, statistics and the JUnit report as the `fuzz-findings`
   artifact. Artifacts are public.

The `test`, `sanitize` and `coverage` jobs in `dev.yml` restore the corpus and
[replay it](../../development/code/running-tests.md#replay-corpora-in-ordinary-test-runs).

#### Triggers

- Sunday through Friday at 05:00 UTC, 120 seconds per property
- Saturday at 09:00 UTC, 240 seconds per property
- Manual dispatch (`workflow_dispatch`) on any branch

#### Manual dispatch options

- `time` - Budget for each property (default `120s`)

---

## License and Security Scanning

### FOSSA Scan (`fossa.yml`)

Perform license compliance and security vulnerability scanning using FOSSA.
Reports are available on the [FOSSA Dashboard].

[FOSSA Dashboard]: https://app.fossa.com/projects/custom%252B43661%252Fgithub.com%252Fgithedgehog%252Fdataplane/

---

## Merge Control

### Mergeability Check (`mergeability.yml`)

Block Pull Request merges if the `dont-merge` label is set.

Runs and checks for the presence of the label on various Pull Request events:
`synchronize`, `opened`, `reopened`, `labeled`, `unlabeled`.
