// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The Markdown brand distinguishes escaped or trusted content from plain text.

import * as z from "zod";

/** Treat this string as author-supplied Markdown. */
export const Markdown = z.string().brand<"Markdown">();
export type Markdown = z.infer<typeof Markdown>;

/** A fenced Mermaid diagram. */
export type MermaidBlock = Markdown & z.$brand<"MermaidBlock">;

// The characters that can start inline formatting, a link, HTML or a table
// cell boundary. An underscore inside a word cannot start emphasis, so it is
// left alone, which keeps identifiers such as `enter_only` readable.
const SPECIAL = /[\\`*~[\]<>|]|(?<![\p{L}\p{N}])_|_(?![\p{L}\p{N}])/gu;

/**
 * Escape plain text for use inline: in a paragraph, a heading or a table cell.
 * Line breaks become spaces, since a table row cannot span lines.
 */
export const text = (plain: string | number): Markdown => {
  return String(plain)
    .replace(/\r?\n/g, " ")
    .replace(SPECIAL, (c) => `\\${c}`) as Markdown;
};

/**
 * Interpolate Markdown and numbers. Escape plain strings with `text`.
 * Prettier rewrites templates tagged `md` or `markdown`, changing the output.
 */
export const markup = (
  parts: TemplateStringsArray,
  ...values: (Markdown | number)[]
): Markdown => {
  return parts.reduce(
    (out, part, i) => out + (i ? String(values[i - 1]) : "") + part,
    "",
  ) as Markdown;
};

/** Join Markdown pieces; `separator` is taken as Markdown. */
export const join = (
  pieces: readonly Markdown[],
  separator: string,
): Markdown => {
  return pieces.join(separator) as Markdown;
};

/**
 * Fence a Mermaid diagram. The source is Mermaid, not Markdown, and is not
 * escaped; it must not contain a line of three backticks.
 */
export const mermaid = (source: string): MermaidBlock => {
  if (/^```/m.test(source)) {
    throw new Error("a Mermaid diagram cannot contain a code fence");
  }
  return `\`\`\`mermaid\n${source}\n\`\`\`` as MermaidBlock;
};

/**
 * Markdown written in this repository, such as a long constant built by
 * concatenation, which `markup` cannot take. Never use it on input.
 */
export const authored = (markdown: string): Markdown => markdown as Markdown;

/**
 * An inline code span. The fence is one backtick longer than any run of
 * backticks in `source`, so the span cannot end early.
 */
export const code = (source: string | number): Markdown => {
  const content = String(source).replace(/\r?\n/g, " ");
  const longest = Math.max(
    0,
    ...(content.match(/`+/g) ?? []).map((r) => r.length),
  );
  const fence = "`".repeat(longest + 1);
  // A space keeps a backtick at either end from joining the fence.
  const pad = /^`|`$/.test(content) ? " " : "";
  return `${fence}${pad}${content}${pad}${fence}` as Markdown;
};

/** A link. Characters that would end the destination are percent-encoded. */
export const link = (label: Markdown, url: string): Markdown => {
  // As UTF-8 bytes, which is what a percent-escape stands for: U+00A0 is
  // %C2%A0, not %A0.
  const destination = url.replace(/[\s()<>]/gu, (c) =>
    [...Buffer.from(c, "utf8")]
      .map((byte) => `%${byte.toString(16).toUpperCase().padStart(2, "0")}`)
      .join(""),
  );
  return `[${label}](${destination})` as Markdown;
};

/**
 * Escape plain text for an HTML block, such as a `<summary>` line, where
 * Markdown is not interpreted and a backslash escape would show.
 */
export const htmlText = (plain: string | number): Markdown =>
  String(plain)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;") as Markdown;

export interface Column {
  head: string;
  align?: "left" | "right";
}

// GFM splits a table row at every unescaped pipe, even inside a code span,
// and drops the backslash of an escaped one before reading the cell.
const cell = (markdown: Markdown) => markdown.replace(/(?<!\\)\|/g, "\\|");

/** A GFM table with one cell per column in every row. */
export const table = (
  columns: readonly Column[],
  rows: readonly (readonly Markdown[])[],
): Markdown => {
  const line = (cells: readonly Markdown[]) =>
    `| ${cells.map(cell).join(" | ")} |`;
  for (const row of rows) {
    if (row.length !== columns.length) {
      throw new Error(
        `a table row has ${row.length} cells for ${columns.length} columns`,
      );
    }
  }
  return [
    line(columns.map((c) => text(c.head))),
    `| ${columns.map((c) => (c.align === "right" ? "---:" : "---")).join(" | ")} |`,
    ...rows.map(line),
  ].join("\n") as Markdown;
};
