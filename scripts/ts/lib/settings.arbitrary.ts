// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Test data for settings, shared by the tests that need it.

import * as fc from "fast-check";

import {
  INSTRUMENTATIONS,
  KERNELS,
  LIBCS,
  PROFILES,
  SANITIZERS,
  type Settings,
} from "./settings.ts";

const word = fc.stringMatching(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,15}$/);

/** Any settings `parseSettings` accepts. */
export const arbitrarySettings: fc.Arbitrary<Settings> = fc.record({
  profile: fc.constantFrom(...PROFILES),
  sanitize: fc.uniqueArray(fc.constantFrom(...SANITIZERS)),
  instrument: fc.uniqueArray(fc.constantFrom(...INSTRUMENTATIONS)),
  libc: fc.constantFrom(...LIBCS),
  kernel: fc.constantFrom(...KERNELS),
  platform: word,
  features: fc.array(word, { maxLength: 4 }),
  defaultFeatures: fc.boolean(),
  nightly: fc.boolean(),
  tag: word,
  jobs: fc.oneof(fc.constant("auto" as const), fc.nat()),
  cores: fc.nat(),
  filter: fc.constantFrom("", "shuttle", "::concurrency_model::loom"),
  nVmHostShare: fc.constantFrom("", "/tmp/n-vm-share", "/a dir/with spaces"),
  dockerSock: fc.constantFrom(
    "/var/run/docker.sock",
    "/run/docker/docker.sock",
  ),
  ociRepo: fc.constantFrom("127.0.0.1:30000", "ghcr.io"),
  oci: fc.constantFrom("" as const, "http" as const),
  ociInsecure: fc.boolean(),
});
