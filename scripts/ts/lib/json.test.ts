// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as z from "zod";

import {
  Annotation,
  entries,
  Report,
  requirementsDir,
  SectionId,
  SourcePath,
  SpecId,
  Status,
} from "./duvet.ts";
import { parseJson, readJson } from "./json.ts";
import { REPO } from "./run.ts";

const Point = z.object({ x: z.number(), y: z.number() });

test("parseJson returns the validated value", () => {
  assert.deepEqual(parseJson(Point, '{"x":1,"y":2,"z":3}', "p"), {
    x: 1,
    y: 2,
  });
});

test("parseJson names the source and the field that is wrong", () => {
  assert.throws(
    () => parseJson(Point, '{"x":1,"y":"2"}', "point.json"),
    (e: Error) =>
      e.message.startsWith("point.json: unexpected shape") &&
      e.message.includes("at y"),
  );
});

test("parseJson names the source of text that is not JSON", () => {
  assert.throws(
    () => parseJson(Point, "{", "point.json"),
    /^Error: point\.json: not JSON/,
  );
});

test("a duvet annotation without a type is an implementation citation", () => {
  const annotation = Annotation.parse({
    source: "nat/src/lib.rs",
    target_path: "https://www.rfc-editor.org/rfc/rfc4787",
    target_section: "section-4.1",
    line: 12,
  });
  assert.equal(annotation.type, "CITATION");
});

test("a duvet status without related annotations has none", () => {
  assert.deepEqual(Status.parse({ spec: 1 }).related, []);
});

test("a duvet source is a path inside the repository", () => {
  assert.equal(SourcePath.parse("nat/src/lib.rs"), "nat/src/lib.rs");
  assert.throws(() => SourcePath.parse("/etc/passwd"));
  assert.throws(() => SourcePath.parse("nat/../../x"));
});

test("a duvet section is an RFC section anchor or a heading slug", () => {
  assert.equal(SectionId.parse("section-4.2.1"), "section-4.2.1");
  assert.equal(SectionId.parse("appendix-A"), "appendix-A");
  assert.equal(SectionId.parse("barring-things"), "barring-things");
  assert.throws(() => SectionId.parse("two words"));
  assert.throws(() => SectionId.parse(""));
});

test("a duvet report's requirement numbers read as keys of its statuses", () => {
  const report = Report.parse({
    specifications: { "https://example.org/spec": { requirements: [3] } },
    annotations: [],
    statuses: { "3": { spec: 1 } },
  });
  const [[, spec]] = entries(report.specifications);
  const [requirement] = spec.requirements;
  assert.equal(report.statuses[requirement].spec, 1);
});

test("a duvet report must account for each requirement", () => {
  const spec = { "https://example.org/spec": { requirements: [3] } };
  // Without its spec count, a status's missing counts would all agree.
  assert.throws(() =>
    Report.parse({
      specifications: spec,
      annotations: [],
      statuses: { "3": {} },
    }),
  );
  assert.throws(
    () => Report.parse({ specifications: spec, annotations: [], statuses: {} }),
    /requirement 3 of https:\/\/example.org\/spec has no status/,
  );
});

test("a duvet specification is a URL or a path inside the repository", () => {
  assert.equal(
    requirementsDir(SpecId.parse("https://www.rfc-editor.org/rfc/rfc4787")),
    ".duvet/requirements/www.rfc-editor.org/rfc/rfc4787",
  );
  assert.equal(
    requirementsDir(SpecId.parse("specs/widget.md")),
    ".duvet/requirements/specs/widget",
  );
  assert.throws(() => SpecId.parse("/etc/widget.md"));
});

test("duvet's report for a Markdown specification parses", async () => {
  const report = await readJson(
    Report,
    `${REPO}/scripts/ts/testdata/duvet-local-spec.json`,
  );
  const spec = report.specifications[SpecId.parse("specs/widget.md")];
  assert.equal(spec.title, "Widget behaviour");
  assert.deepEqual(
    report.annotations
      .filter((a) => a.source === "app/src/lib.rs")
      .map((a) => [a.target_section, a.type]),
    [
      ["frobbing", "CITATION"],
      ["barring-things", "TEST"],
    ],
  );
});
