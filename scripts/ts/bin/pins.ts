#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// pins.ts kernels [linux|flatcar|ubuntu]...   Update selected kernels or all.
// pins.ts bump                               Update pins and rustdoc header.

import { fatal, runMain } from "../lib/main.ts";
import { KERNELS, bumpPins } from "../lib/pins.ts";

await runMain("pins", async () => {
  const [command, ...args] = process.argv.slice(2);
  switch (command) {
    case "kernels": {
      const kernels = args.length === 0 ? Object.keys(KERNELS) : args;
      for (const kernel of kernels) {
        const pin =
          KERNELS[kernel as keyof typeof KERNELS] ??
          fatal(
            `unknown kernel ${JSON.stringify(kernel)}; use ${Object.keys(KERNELS).join(", ")}`,
          );
        await pin();
      }
      return 0;
    }
    case "bump":
      if (args.length > 0) {
        fatal(`bump takes no arguments, got ${args.join(" ")}`);
      }
      await bumpPins();
      return 0;
    default:
      return fatal(
        `unknown command ${JSON.stringify(command ?? "")}; use kernels or bump`,
      );
  }
});
