// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import {
  commitMessage,
  parseUpgrades,
  pullRequestBody,
  reportedHash,
  withHash,
} from "./bump-cargo.ts";
import { Fatal } from "./main.ts";
import { REPO } from "./run.ts";

const dryRun = () =>
  readFile(
    new URL("../testdata/bump-cargo/upgrade-dry-run.txt", import.meta.url),
    "utf8",
  );

test("upgrades are read from cargo upgrade's dry-run table", async () => {
  const upgrades = parseUpgrades(await dryRun());
  assert.equal(upgrades.length, 8);
  assert.deepEqual(upgrades[3], {
    name: "reedline",
    oldReq: "0.53.0",
    compatible: "0.53.0",
    latest: "0.54.0",
    newReq: "0.54.0",
  });
  assert.deepEqual(
    upgrades.map(({ name }) => name),
    [
      "libc",
      "linkme",
      "pyroscope",
      "reedline",
      "smallvec",
      "tokio",
      "tracing",
      "tracing-subscriber",
    ],
  );
});

test("a second table's header is no package, and a package is listed once", async () => {
  const output = await dryRun();
  const twice = parseUpgrades(`${output}\n${output}`);
  assert.deepEqual(twice, parseUpgrades(output));
  assert.deepEqual(parseUpgrades(""), []);
});

test("a renamed dependency is upgraded by its package's name", () => {
  const output = [
    "name        old req  compatible latest  new req",
    "====        =======  ========== ======  =======",
    "serde (foo) 1.0.100  1.0.230    1.0.230 1.0.230",
    "thiserror   ^ 1.0.69 1.0.69     2.0.21  2.0.21",
  ].join("\n");
  assert.deepEqual(parseUpgrades(output), [
    {
      name: "serde",
      oldReq: "1.0.100",
      compatible: "1.0.230",
      latest: "1.0.230",
      newReq: "1.0.230",
    },
    {
      name: "thiserror",
      oldReq: "^ 1.0.69",
      compatible: "1.0.69",
      latest: "2.0.21",
      newReq: "2.0.21",
    },
  ]);
});

test("a row this cannot read is an error, not a guessed package", () => {
  assert.throws(
    () =>
      parseUpgrades(
        "name old req compatible latest new req\nlibc 0.2.1 (pinned)\n",
      ),
    (e: unknown) =>
      e instanceof Fatal && /libc 0\.2\.1 \(pinned\)/.test(e.message),
  );
});

test("the pull request table labels each of cargo's five columns", async () => {
  const body = pullRequestBody(parseUpgrades(await dryRun()));
  const lines = body.split("\n");
  assert.equal(lines[0], "### :rocket: Upgrades available");
  assert.equal(lines[2], "| name | old req | compatible | latest | new req |");
  assert.ok(lines.includes("| reedline | 0.53.0 | 0.53.0 | 0.54.0 | 0.54.0 |"));
  assert.match(body, /\*\*breaking changes\*\*\.$/);
  assert.equal(pullRequestBody([]), "");
});

test("an upgrade's commit carries cargo's report under its subject", () => {
  assert.equal(
    commitMessage("tokio", "report\n"),
    "bump(cargo)!: bump tokio (cargo upgrade)\n\nreport\n",
  );
});

test("the hash Nix got is read from its mismatch error", () => {
  const error = [
    "error: hash mismatch in fixed-output derivation '/nix/store/x-source.drv':",
    "         specified: sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "            got:    sha256-TIvwWtNDwSwbYeAl+1ODaX19WhLSlxNGny0eODFHMJ0=",
  ].join("\n");
  assert.equal(
    reportedHash(error),
    "sha256-TIvwWtNDwSwbYeAl+1ODaX19WhLSlxNGny0eODFHMJ0=",
  );
  assert.equal(reportedHash("error: something else"), undefined);
});

test("hash and cargoHash are set separately in the gungraun runner's package", async () => {
  const nix = await readFile(
    `${REPO}/nix/pkgs/gungraun-runner/default.nix`,
    "utf8",
  );
  const src = withHash(nix, "hash", "sha256-new");
  assert.match(src, /^\s*hash = "sha256-new";$/m);
  assert.match(src, /^\s*cargoHash = "sha256-(?!new)[^"]+";$/m);
  const deps = withHash(nix, "cargoHash", "sha256-new");
  assert.match(deps, /^\s*cargoHash = "sha256-new";$/m);
  assert.match(deps, /^\s*hash = "sha256-(?!new)[^"]+";$/m);
  assert.throws(() => withHash(nix, "vendorHash", "sha256-new"), Fatal);
});
