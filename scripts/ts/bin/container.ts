#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// container.ts <settings flags> -- build|push <target> [Nix arguments...]
// container.ts <settings flags> -- release|tags
//
// `build` loads an image into Docker or builds the WASM validator.
// `push` also publishes the target. `release` publishes both release targets.
// `tags` prints the tagged dataplane image reference.

import {
  Container,
  buildContainer,
  imageRef,
  pushContainer,
  pushRelease,
} from "../lib/container.ts";
import { runMain } from "../lib/main.ts";
import { SettingsError, parseSettings } from "../lib/settings.ts";

const container = (name: string | undefined): Container => {
  const parsed = Container.safeParse(name);
  if (!parsed.success) {
    throw new SettingsError(
      `${JSON.stringify(name ?? "")} is not a container: use one of ${Container.options.join(", ")}`,
    );
  }
  return parsed.data;
};

await runMain("container", async () => {
  const { settings, rest } = parseSettings(process.argv.slice(2));
  const [command, name, ...nixArgs] = rest;
  switch (command) {
    case "build":
      await buildContainer(settings, container(name), nixArgs);
      break;
    case "push":
      await pushContainer(settings, container(name), nixArgs);
      console.log(`Using version: ${settings.tag}`);
      break;
    case "release":
      if (name !== undefined) {
        throw new SettingsError("release takes no arguments");
      }
      await pushRelease(settings);
      break;
    case "tags":
      console.log(imageRef(settings, "dataplane"));
      break;
    default:
      throw new SettingsError(
        `unknown command ${JSON.stringify(command ?? "")}: use build, push, release or tags`,
      );
  }
  return 0;
});
