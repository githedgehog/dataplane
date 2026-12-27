// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Update the crates that security advisories name, and nothing else.

import { reportedAdvisories } from "./checks.ts";
import * as ci from "./ci.ts";
import type { Finding } from "./checks.ts";
import { fatal } from "./main.ts";
import {
  type Markdown,
  code,
  join as joinMarkdown,
  link,
  markup,
  table,
  text,
} from "./markdown.ts";
import { $ } from "./run.ts";
import type { Settings } from "./settings.ts";

/** A crate version, and the advisories against it. */
export interface Affected {
  readonly crate: string;
  readonly version: string;
  readonly ids: readonly string[];
}

/** Groups `findings` by crate version. */
export const byCrate = (findings: readonly Finding[]): Affected[] => {
  const crates = new Map<
    string,
    { crate: string; version: string; ids: string[] }
  >();
  for (const { id, crate, version } of findings) {
    const key = `${crate}@${version}`;
    const entry = crates.get(key) ?? { crate, version, ids: [] };
    entry.ids.push(id);
    crates.set(key, entry);
  }
  return [...crates.values()];
};

const same = (a: Finding) => (b: Finding) =>
  a.id === b.id && a.crate === b.crate;

/**
 * What an update fixed: the findings in `before` that `after` has fewer of, or
 * none if it also brought in a new one. A crate that is still affected at its
 * new version is not fixed, and one of two affected versions can be.
 */
export const fixedBy = (
  before: readonly Finding[],
  after: readonly Finding[],
): Finding[] =>
  after.some((a) => !before.some(same(a)))
    ? []
    : before.filter(
        (b) =>
          !after.some((a) => same(a)(b) && a.version === b.version) &&
          after.filter(same(b)).length < before.filter(same(b)).length,
      );

const list = (ids: readonly string[]): Markdown =>
  joinMarkdown(
    ids.map((id) =>
      id.startsWith("RUSTSEC-")
        ? link(text(id), `https://rustsec.org/advisories/${id}`)
        : text(id),
    ),
    ", ",
  );

const crates = (affected: readonly Affected[]): Markdown =>
  table(
    [{ head: "crate" }, { head: "version" }, { head: "advisories" }],
    affected.map(({ crate, version, ids }) => [
      code(crate),
      text(version),
      list(ids),
    ]),
  );

/** The pull request's description. */
export const pullRequestBody = (
  fixed: readonly Affected[],
  left: readonly Affected[],
): Markdown =>
  joinMarkdown(
    [
      markup`These crates have security advisories, and a compatible update fixes them:`,
      crates(fixed),
      ...(left.length === 0
        ? []
        : [
            markup`No compatible update fixes these. They need a new requirement in ${code("Cargo.toml")}, a patch, or an entry in ${code("deny.toml")}:`,
            crates(left),
          ]),
      markup`This pull request was generated. The next run replaces its branch, so push follow-up changes to another one.`,
    ],
    "\n\n",
  );

/** The version changes in what `cargo update` printed. */
export const versionChanges = (report: string): string =>
  report
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => /^[A-Z][a-z]+ \S+ v\d/.test(line))
    .join("\n");

/** The message of the commit that updates `affected`. */
export const commitMessage = (
  { crate, ids }: Affected,
  report: string,
): string =>
  `bump(cargo): update ${crate} for security advisories\n\n${ids.join("\n")}\n\n${versionChanges(report)}`;

/**
 * Updates each crate with an advisory in the workspace at `dir`, as far as its
 * requirements allow, and commits what helped, one commit per crate. Returns
 * what is left.
 *
 * `dir` can be a checkout of another branch, so that a release branch does not
 * need these scripts.
 */
export const bumpAdvisories = async (
  settings: Settings,
  dir: string,
): Promise<readonly Affected[]> => {
  const git = (args: readonly string[]) => $`git ${args}`.cwd(dir);
  if ((await git(["status", "--porcelain", "-uno"]).text()) !== "") {
    fatal("bump-advisories needs a clean work tree and index");
  }
  await $`cargo deny fetch db`.cwd(dir);
  const check = async () =>
    (await reportedAdvisories(settings, dir)) ??
    fatal("cargo-deny failed to check advisories");

  let current = await check();
  const fixed: Affected[] = [];
  for (const affected of byCrate(current)) {
    const { crate, version } = affected;
    // An earlier update can have taken this one along.
    if (!current.some((f) => f.crate === crate && f.version === version)) {
      continue;
    }
    ci.notice(`Updating ${crate} ${version}: ${affected.ids.join(", ")}`);
    const update = await $`cargo update --package ${`${crate}@${version}`}`
      .cwd(dir)
      .stderr("inheritPiped")
      .noThrow();
    const after = update.code === 0 ? await check() : current;
    const gone = fixedBy(current, after);
    if (gone.length === 0) {
      await git(["checkout", "--quiet", "--", "Cargo.lock"]);
      continue;
    }
    await git(["add", "Cargo.lock"]);
    await git(["commit", "--quiet", "-s", "-F", "-"]).stdinText(
      commitMessage(
        { ...affected, ids: [...new Set(gone.map(({ id }) => id))] },
        update.stderr,
      ),
    );
    fixed.push(...byCrate(gone));
    current = after;
  }

  const left = byCrate(current);
  if (fixed.length > 0) {
    const body = pullRequestBody(fixed, left);
    await ci.summary(body);
    await ci.setOutput("body", body);
  }
  return left;
};
