// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import { INTEGRITY, cdnFiles, fillTemplate, integrity } from "./doc-headers.ts";
import { Fatal } from "./main.ts";
import { REPO } from "./run.ts";

test("CDN URLs follow the pinned versions, without their tag prefixes", () => {
  assert.deepEqual(
    cdnFiles({
      pins: {
        mermaid: { version: "mermaid@12.4.1" },
        KaTeX: { version: "v0.19.1" },
      },
    }),
    {
      MERMAID_JS_URL:
        "https://cdn.jsdelivr.net/npm/mermaid@12.4.1/dist/mermaid.min.js",
      KATEX_JS_URL:
        "https://cdn.jsdelivr.net/npm/katex@0.19.1/dist/katex.min.js",
      KATEX_CSS_URL:
        "https://cdn.jsdelivr.net/npm/katex@0.19.1/dist/katex.min.css",
      KATEX_AUTO_RENDER_URL:
        "https://cdn.jsdelivr.net/npm/katex@0.19.1/dist/contrib/auto-render.min.js",
    },
  );
});

test("integrity is the base64 SHA384 that `openssl dgst -sha384` gives", () => {
  // printf 'abc' | openssl dgst -sha384 -binary | openssl base64 -A
  assert.equal(
    integrity(new TextEncoder().encode("abc")),
    "sha384-ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP/W+2AhgcroefMI1i67KE0yCWn",
  );
});

test("placeholders are filled; template literals are not placeholders", () => {
  assert.equal(
    fillTemplate('<a href="${URL}">${URL}</a> `${x}` ${notAPlaceholder}', {
      URL: "u",
    }),
    '<a href="u">u</a> `${x}` ${notAPlaceholder}',
  );
});

test("a placeholder without a value is an error, not an empty string", () => {
  assert.throws(
    () => fillTemplate("${A} ${B} ${C}", { B: "b" }),
    (e: unknown) => e instanceof Fatal && /no value for A, C/.test(e.message),
  );
});

test("the template's placeholders are the ones the header fills", async () => {
  const template = await readFile(
    `${REPO}/scripts/templates/custom-header.template.html`,
    "utf8",
  );
  const placeholders = new Set(
    [...template.matchAll(/\$\{([A-Z][A-Z0-9_]*)\}/g)].map(([, name]) => name),
  );
  const urls = Object.keys(
    cdnFiles({
      pins: { mermaid: { version: "mermaid@1" }, KaTeX: { version: "v1" } },
    }),
  );
  assert.deepEqual(
    [...placeholders].sort(),
    [...urls, ...Object.values(INTEGRITY), "EDIT_WARNING"].sort(),
  );
});
