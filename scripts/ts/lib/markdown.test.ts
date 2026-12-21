// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  authored,
  code,
  htmlText,
  join,
  link,
  Markdown,
  markup,
  mermaid,
  table,
  text,
} from "./markdown.ts";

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

test("code fences past the longest run of backticks inside", () => {
  assert.equal(code("a_b"), "`a_b`");
  assert.equal(code("replace `x` with `y`"), "`` replace `x` with `y` ``");
  assert.equal(code("``"), "``` `` ```");
});

test("link percent-encodes what would end the destination", () => {
  assert.equal(
    link(text("x"), "https://e.org/a b(c)"),
    "[x](https://e.org/a%20b%28c%29)",
  );
});

test("link percent-encodes non-ASCII whitespace as UTF-8", () => {
  assert.equal(
    link(text("x"), "https://e.org/a\u00a0b\u2003c"),
    "[x](https://e.org/a%C2%A0b%E2%80%83c)",
  );
  assert.equal(decodeURI("a%C2%A0b%E2%80%83c"), "a\u00a0b\u2003c");
});

test("htmlText escapes for an HTML block, not with backslashes", () => {
  assert.equal(
    htmlText("IpAllocator<I> & co"),
    "IpAllocator&lt;I&gt; &amp; co",
  );
});

test("a table escapes a pipe inside a code span in a cell", () => {
  const t = table(
    [{ head: "mutant" }, { head: "n", align: "right" }],
    [[code("a || b"), text(1)]],
  );
  assert.equal(t, "| mutant | n |\n| --- | ---: |\n| `a \\|\\| b` | 1 |");
});

test("a table refuses a row with the wrong number of cells", () => {
  assert.throws(() => table([{ head: "a" }], [[text(1), text(2)]]));
});

test("authored Markdown and the Markdown schema keep text as written", () => {
  assert.equal(authored("`x` *y*"), "`x` *y*");
  assert.equal(Markdown.parse("`x` *y*"), "`x` *y*");
});
