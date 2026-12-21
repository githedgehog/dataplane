// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as z from "zod";

import { Annotation, Status } from "./duvet.ts";
import { parseJson } from "./json.ts";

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
