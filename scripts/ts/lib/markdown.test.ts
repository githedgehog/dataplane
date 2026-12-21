// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import { join, markup, mermaid, text } from "./markdown.ts";

test("text escapes what would format, link or split a table cell", () => {
  assert.equal(
    text("a|b *c* `d` [e](f) <g> ~h~ \\"),
    String.raw`a\|b \*c\* \`d\` \[e\](f) \<g\> \~h\~ \\`,
  );
});

test("text leaves underscores inside words alone", () => {
  assert.equal(text("enter_only guard_only"), "enter_only guard_only");
  assert.equal(text("_lead trail_"), String.raw`\_lead trail\_`);
});

test("text turns line breaks into spaces", () => {
  assert.equal(text("a\nb\r\nc"), "a b c");
});

test("markup interpolates Markdown and numbers", () => {
  assert.equal(markup`**${text("a|b")}** ${3}%`, String.raw`**a\|b** 3%`);
});

test("markup refuses a plain string", () => {
  const plain: string = "a|b";
  // @ts-expect-error a plain string must go through text() first
  void markup`${plain}`;
});

test("join keeps the separator as given", () => {
  assert.equal(join([text("a"), text("b")], " | "), "a | b");
});

test("mermaid fences the diagram and refuses a fence inside it", () => {
  assert.equal(mermaid("pie"), "```mermaid\npie\n```");
  assert.throws(() => mermaid("pie\n```\nx"));
});
