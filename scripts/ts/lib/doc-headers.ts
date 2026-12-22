// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// The HTML header rustdoc includes in every page (`--html-in-header` in
// default.nix), which loads KaTeX and mermaid from a CDN to render ```math
// and ```mermaid blocks. Each script and stylesheet is pinned to the version
// npins tracks and carries a subresource integrity hash, so a browser refuses
// a CDN file that has changed.

import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import * as z from "zod";

import { readJson } from "./json.ts";
import { sourcesJson } from "./npins.ts";
import { fatal } from "./main.ts";
import { REPO } from "./run.ts";

const TEMPLATE = "scripts/templates/custom-header.template.html";
const HEADER = "scripts/doc/custom-header.html";

/** The parts of npins' `sources.json` read here. */
const Sources = z.object({
  pins: z.object({
    mermaid: z.object({ version: z.string().startsWith("mermaid@") }),
    KaTeX: z.object({ version: z.string() }),
  }),
});

/** The CDN files the header loads, by the placeholder naming their URL. */
export const cdnFiles = (sources: z.infer<typeof Sources>) => {
  const mermaid = sources.pins.mermaid.version.slice("mermaid@".length);
  const katex = sources.pins.KaTeX.version.replace(/^v/, "");
  const cdn = "https://cdn.jsdelivr.net/npm";
  return {
    MERMAID_JS_URL: `${cdn}/mermaid@${mermaid}/dist/mermaid.min.js`,
    KATEX_JS_URL: `${cdn}/katex@${katex}/dist/katex.min.js`,
    KATEX_CSS_URL: `${cdn}/katex@${katex}/dist/katex.min.css`,
    KATEX_AUTO_RENDER_URL: `${cdn}/katex@${katex}/dist/contrib/auto-render.min.js`,
  } as const;
};

/** The placeholder holding the integrity hash of each URL's file. */
export const INTEGRITY = {
  MERMAID_JS_URL: "MERMAID_INTEGRITY",
  KATEX_JS_URL: "KATEX_JS_INTEGRITY",
  KATEX_CSS_URL: "KATEX_CSS_INTEGRITY",
  KATEX_AUTO_RENDER_URL: "KATEX_AUTO_RENDER_INTEGRITY",
} as const;

/** The subresource integrity value for `content`. */
export const integrity = (content: Uint8Array): string =>
  `sha384-${createHash("sha384").update(content).digest("base64")}`;

/**
 * `template` with each `${NAME}` (upper case, digits and underscores)
 * replaced by `values[NAME]`. Other `${...}`, such as a JavaScript template
 * literal, are left alone. Unlike `envsubst`, a placeholder without a value
 * is an error rather than an empty string.
 */
export const fillTemplate = (
  template: string,
  values: Readonly<Record<string, string>>,
): string => {
  const missing = new Set<string>();
  const filled = template.replace(
    /\$\{([A-Z][A-Z0-9_]*)\}/g,
    (_, name: string) => {
      const value = values[name];
      if (value === undefined) {
        missing.add(name);
        return "";
      }
      return value;
    },
  );
  if (missing.size > 0) {
    fatal(`no value for ${[...missing].sort().join(", ")} in ${TEMPLATE}`);
  }
  return filled;
};

const download = async (url: string): Promise<Uint8Array> => {
  const response = await fetch(url);
  if (!response.ok) {
    fatal(`${url}: ${response.status} ${response.statusText}`);
  }
  return new Uint8Array(await response.arrayBuffer());
};

/**
 * Regenerates the rustdoc header for the KaTeX and mermaid versions npins
 * pins, hashing each CDN file for its integrity attribute.
 */
export const updateDocHeaders = async (): Promise<void> => {
  const urls = cdnFiles(await readJson(Sources, sourcesJson()));
  const values: Record<string, string> = {
    ...urls,
    EDIT_WARNING: "automatically generated file, do not edit!",
  };
  for (const [placeholder, url] of Object.entries(urls)) {
    values[INTEGRITY[placeholder as keyof typeof INTEGRITY]] = integrity(
      await download(url),
    );
  }
  const template = await readFile(join(REPO, TEMPLATE), "utf8");
  await writeFile(join(REPO, HEADER), fillTemplate(template, values));
  console.log(`${HEADER}: ${urls.MERMAID_JS_URL}, ${urls.KATEX_JS_URL}`);
};
