// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The Markdown brand distinguishes escaped or trusted content from plain text.

import type * as z from "zod";

/** Escaped or trusted Markdown. */
export type Markdown = string & z.$brand<"Markdown">;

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
