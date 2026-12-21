#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// `just pin-kernels`: pin the newest release of each guest kernel.
//
//   pins.ts [linux|flatcar|ubuntu]...
//
// With no kernel named, pins all three.

import { fatal, runMain } from "../lib/main.ts";
import { KERNELS } from "../lib/pins.ts";

await runMain("pins", async () => {
  const named = process.argv.slice(2);
  const kernels = named.length === 0 ? Object.keys(KERNELS) : named;
  for (const kernel of kernels) {
    const pin =
      KERNELS[kernel as keyof typeof KERNELS] ??
      fatal(
        `unknown kernel ${JSON.stringify(kernel)}; use ${Object.keys(KERNELS).join(", ")}`,
      );
    await pin();
  }
  return 0;
});
