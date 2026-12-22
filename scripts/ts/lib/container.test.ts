// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { test } from "node:test";

import * as fc from "fast-check";

import {
  CONTAINERS,
  imageRef,
  orasArgs,
  refuseInstrumented,
  releaseSettings,
  retryable,
  skopeoArgs,
  withRetries,
} from "./container.ts";
import { evaluate, words } from "./justfile.testing.ts";
import { Fatal } from "./main.ts";
import { nixArgs } from "./nix.ts";
import { arbitrarySettings } from "./settings.arbitrary.ts";
import { parseSettings } from "./settings.ts";

test("images are named as the registry knows them", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (any) => {
      const settings = { ...any, ociRepo: "ghcr.io", tag: "v1.2.3" };
      assert.deepEqual(
        Object.fromEntries(CONTAINERS.map((c) => [c, imageRef(settings, c)])),
        {
          dataplane: "ghcr.io/githedgehog/dataplane:v1.2.3",
          "dataplane-debugger": "ghcr.io/githedgehog/dataplane/debugger:v1.2.3",
          "debug-tools": null,
          "frr.host": "ghcr.io/githedgehog/dataplane/frr-host:v1.2.3",
          validator: "ghcr.io/githedgehog/dataplane/validator:v1.2.3",
        },
      );
    }),
  );
});

test("an instrumented build is refused", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      if (settings.instrument.length === 0) {
        refuseInstrumented(settings);
      } else {
        assert.throws(() => refuseInstrumented(settings), Fatal);
      }
    }),
  );
});

test("registry and transport errors are retried; others are not", () => {
  for (const output of [
    "blob upload unknown to registry",
    "received unexpected HTTP status: 503 Service Unavailable",
    "denied: permission_denied",
    "toomanyrequests: too many requests",
    "read: connection reset by peer",
    "net/http: TLS handshake timeout",
    "unexpected EOF",
  ]) {
    assert.ok(retryable(output), output);
  }
  for (const output of [
    "manifest unknown",
    "name invalid: invalid repository name",
    // A digest that happens to contain 403 is not a 403.
    "sha256:ab403cd: no such file",
    "",
  ]) {
    assert.ok(!retryable(output), output);
  }
});

const attempts = (results: { code: number; output: string }[]) => {
  let calls = 0;
  return {
    attempt: async () => results[calls++] ?? { code: 0, output: "" },
    calls: () => calls,
  };
};

test("a retryable failure is retried after a growing delay", async () => {
  const waits: number[] = [];
  const run = attempts([
    { code: 1, output: "503" },
    { code: 1, output: "503" },
    { code: 0, output: "" },
  ]);
  await withRetries("push", run.attempt, {
    wait: async (ms) => waits.push(ms),
    random: () => 0.99,
  });
  assert.equal(run.calls(), 3);
  assert.deepEqual(waits, [9000, 14000]);
});

test("a non-retryable failure fails at once", async () => {
  const run = attempts([{ code: 1, output: "manifest unknown" }]);
  await assert.rejects(
    withRetries("push", run.attempt, { wait: async () => {} }),
    /non-retryable/,
  );
  assert.equal(run.calls(), 1);
});

test("retries stop after the last attempt", async () => {
  const run = attempts(Array(9).fill({ code: 1, output: "503" }));
  await assert.rejects(
    withRetries("push", run.attempt, { attempts: 4, wait: async () => {} }),
    /after 4 attempts/,
  );
  assert.equal(run.calls(), 4);
});

test("plain HTTP and insecure registries get the right flags", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      const skopeo = skopeoArgs(settings, "r/x:v");
      assert.equal(
        skopeo.includes("--dest-tls-verify=false"),
        settings.oci === "http" || settings.ociInsecure,
      );
      const oras = orasArgs(settings, "r/x:v");
      assert.equal(oras.includes("--plain-http"), settings.oci === "http");
      assert.equal(
        oras.includes("--insecure"),
        settings.oci !== "http" && settings.ociInsecure,
      );
    }),
  );
});

test("release images ignore the build settings but keep the tag and registry", async () => {
  await fc.assert(
    fc.property(arbitrarySettings, (settings) => {
      for (const platform of ["x86-64-v3", "wasm32-wasip1"]) {
        const release = releaseSettings(settings, platform);
        assert.equal(release.profile, "release");
        assert.equal(release.platform, platform);
        assert.deepEqual(
          [release.sanitize, release.instrument, release.features],
          [[], [], []],
        );
        assert.equal(release.defaultFeatures, true);
        assert.equal(release.tag, settings.tag);
        assert.equal(release.ociRepo, settings.ociRepo);
        assert.equal(release.jobs, settings.jobs);
      }
    }),
  );
});

// `push` used to run `just profile=release platform=<platform> sanitize=
// instrument=none push-container`, forwarding the tag and leaving the other
// build settings at their defaults. The release settings must give the
// default.nix arguments that call did.
for (const platform of ["x86-64-v3", "wasm32-wasip1"]) {
  test(`release settings match the justfile's for ${platform}`, async () => {
    const outer = {
      version: "v9.9.9",
      profile: "checked",
      sanitize: "address",
      features: "shuttle",
      nightly: "true",
    };
    const { settings } = parseSettings(
      await words(await evaluate(outer, "_ts_settings")),
    );
    const inner = {
      version: "v9.9.9",
      profile: "release",
      platform,
      sanitize: "",
      instrument: "none",
    };
    const justArgs = await words(
      [
        await evaluate(inner, "_nix_args"),
        await evaluate(inner, "_nix_feature_args"),
        await evaluate(inner, "_nix_tag_args"),
      ].join(" "),
    );
    assert.deepEqual(nixArgs(releaseSettings(settings, platform)), justArgs);
  });
}
