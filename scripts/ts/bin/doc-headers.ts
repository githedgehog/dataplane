#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just update-doc-headers`: regenerate the rustdoc header that loads KaTeX
// and mermaid, for the versions npins pins.

import { updateDocHeaders } from "../lib/doc-headers.ts";
import { runMain } from "../lib/main.ts";

await runMain("doc-headers", async () => {
  await updateDocHeaders();
  return 0;
});
