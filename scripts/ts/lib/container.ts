// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Build and publish container images and the WASM validator.

import { setTimeout as sleep } from "node:timers/promises";

import type { CommandBuilder } from "@david/dax";
import * as z from "zod";

import * as ci from "./ci.ts";
import { fatal } from "./main.ts";
import { nixBuildOutputs } from "./nix.ts";
import { $ } from "./run.ts";
import { type Settings, platformTarget } from "./settings.ts";

export const CONTAINERS = [
  "dataplane",
  "dataplane-debugger",
  "debug-tools",
  "frr.host",
  "validator",
] as const;
export const Container = z.enum(CONTAINERS);
export type Container = z.infer<typeof Container>;

interface Image {
  /** The default.nix attribute that builds it. */
  readonly attr: string;
  /**
   * Its name in a registry, under which Nix also tags the image it builds
   * (as `ghcr.io/<name>:<tag>`). Null for an image that is never published.
   */
  readonly name: string | null;
}

const IMAGES: Record<Container, Image> = {
  dataplane: { attr: "containers.dataplane", name: "githedgehog/dataplane" },
  "dataplane-debugger": {
    attr: "containers.dataplane-debugger",
    name: "githedgehog/dataplane/debugger",
  },
  // A base image for `just build-container-quick`; loaded as debug-tools:dev.
  "debug-tools": { attr: "containers.debug-tools", name: null },
  "frr.host": {
    attr: "containers.frr.host",
    name: "githedgehog/dataplane/frr-host",
  },
  // Not an image: a WebAssembly module, pushed as an OCI artifact.
  validator: {
    attr: "workspace.validator",
    name: "githedgehog/dataplane/validator",
  },
};

/** The default.nix attribute that builds `container`. */
export const containerAttr = (container: Container): string =>
  IMAGES[container].attr;

/** Where `container` is pushed with `settings`, or null if it never is. */
export const imageRef = (
  settings: Settings,
  container: Container,
): string | null => {
  const { name } = IMAGES[container];
  return name === null ? null : `${settings.ociRepo}/${name}:${settings.tag}`;
};

/** The environment Docker and skopeo need to find the daemon. */
const dockerEnv = (settings: Settings) => ({
  // Empty counts as unset, as `${DOCKER_HOST:-...}` would have it.
  DOCKER_HOST: process.env.DOCKER_HOST || `unix://${settings.dockerSock}`,
});

/** Instrumentation leaves the tag unchanged and risks overwriting an image. */
export const refuseInstrumented = (settings: Settings): void => {
  if (settings.instrument.length > 0) {
    fatal(
      `refusing to build a container at instrument=${settings.instrument.join(",")}: ` +
        "an instrumented build is a diagnostic, not an artifact, and " +
        "instrumentation is not part of the version -- so this image would " +
        "take a clean image tag and replace it.",
    );
  }
};

/**
 * Return the Nix output path. Load images into Docker and leave the WASM
 * validator in the store for direct publication.
 */
export const buildContainer = async (
  settings: Settings,
  container: Container,
  nixArgs: readonly string[] = [],
): Promise<string> => {
  refuseInstrumented(settings);
  const attr = containerAttr(container);
  const [built] = await nixBuildOutputs(settings, attr, { extra: nixArgs });
  const output = built ?? fatal(`${attr} built nothing`);
  if (container === "validator") {
    console.log("NOTE: validator image is wasm and not containerized");
    return output;
  }
  const env = dockerEnv(settings);
  await $`docker load`.env(env).stdin($.path(output));
  const { name } = IMAGES[container];
  const ref = imageRef(settings, container);
  if (name === null || ref === null) {
    console.log(`imported ${container}:dev`);
    return output;
  }
  await $`docker tag ${`ghcr.io/${name}:${settings.tag}`} ${ref}`.env(env);
  console.log(`imported ${ref}`);
  return output;
};

// Registry status and transport errors that skopeo and oras report for a
// failure worth retrying. 403 is bounded so it cannot match inside a digest.
const RETRYABLE = [
  /blob upload (unknown|invalid)|blob transfer/i,
  /\b(403|429|500|502|503|504)\b/,
  /forbidden|denied|too many requests|rate limit/i,
  /internal server error|bad gateway|service unavailable|gateway time-?out/i,
  /temporarily unavailable|try again/i,
  /unexpected EOF|connection reset|broken pipe|i\/o timeout|TLS handshake/i,
];

/** Whether a failed push's `output` says that trying again may succeed. */
export const retryable = (output: string): boolean =>
  RETRYABLE.some((pattern) => pattern.test(output));

export interface RetryOptions {
  readonly attempts?: number;
  /** Waits `ms` milliseconds; replaced in tests. */
  readonly wait?: (ms: number) => Promise<unknown>;
  /** A number in [0, 1); replaced in tests. */
  readonly random?: () => number;
}

/**
 * Runs `attempt` until it succeeds, retrying a retryable failure after a
 * growing delay, with each retry announced so that registry trouble stays
 * visible. Skopeo retries blobs itself; this retries whole, idempotent pushes
 * so that a transient failure does not waste a finished build.
 */
export const withRetries = async (
  what: string,
  attempt: () => Promise<{ code: number; output: string }>,
  { attempts = 4, wait = sleep, random = Math.random }: RetryOptions = {},
): Promise<void> => {
  for (let n = 1; ; n++) {
    const { code, output } = await attempt();
    if (code === 0) {
      return;
    }
    if (n >= attempts) {
      fatal(`${what} failed after ${attempts} attempts`);
    }
    if (!retryable(output)) {
      fatal(`${what} failed with a non-retryable error`);
    }
    const delay = 5 * 2 ** (n - 1) + Math.floor(random() * 5);
    ci.warning(
      `${what} failed (attempt ${n}/${attempts}), retrying in ${delay}s`,
    );
    await wait(delay * 1000);
  }
};

/** skopeo's arguments to copy `ref` from the Docker daemon to its registry. */
export const skopeoArgs = (settings: Settings, ref: string): string[] => [
  "copy",
  "--retry-times=3",
  `--src-daemon-host=${dockerEnv(settings).DOCKER_HOST}`,
  ...(settings.ociInsecure || settings.oci === "http"
    ? ["--dest-tls-verify=false"]
    : []),
  `docker-daemon:${ref}`,
  `docker://${ref}`,
];

/** oras's arguments to push the validator module to `ref`. */
export const orasArgs = (settings: Settings, ref: string): string[] => [
  "push",
  ...(settings.oci === "http"
    ? ["--plain-http"]
    : settings.ociInsecure
      ? ["--insecure"]
      : []),
  "--annotation",
  `version=${settings.tag}`,
  ref,
  "./validator.wasm",
];

/**
 * Runs `command`, showing its output as it is written and also collecting
 * it, so that a failure can be classified.
 */
const tee = async (command: CommandBuilder) => {
  const { code, combined } = await command
    .stdout("inheritPiped")
    .stderr("inheritPiped")
    .captureCombined()
    .noThrow();
  return { code, output: combined };
};

/** Builds `container` and pushes it to the registry. */
export const pushContainer = async (
  settings: Settings,
  container: Container,
  nixArgs: readonly string[] = [],
): Promise<void> => {
  const ref =
    imageRef(settings, container) ?? fatal(`do not push ${container}`);
  if (container === "validator" && settings.platform !== "wasm32-wasip1") {
    fatal(
      "pushing a validator not built for wasm32-wasip1 is not supported; set platform=wasm32-wasip1",
    );
  }
  const output = await buildContainer(settings, container, nixArgs);
  if (container === "validator") {
    const cwd = `${output}/bin`;
    await withRetries(`push of ${ref}`, () =>
      tee($`oras ${orasArgs(settings, ref)}`.cwd(cwd)),
    );
  } else {
    await withRetries(`push of ${ref}`, () =>
      tee($`skopeo ${skopeoArgs(settings, ref)}`.env(dockerEnv(settings))),
    );
  }
  console.log(`Pushed ${ref}`);
};

/** The images a release publishes, and the platform each is built for. */
const RELEASE: readonly [Container, string][] = [
  ["dataplane", "x86-64-v3"],
  ["validator", "wasm32-wasip1"],
];

/**
 * Use the release profile and platform defaults. Reset features,
 * instrumentation, sanitizers, nightly mode and the test filter.
 * Preserve the tag, destination and Docker socket.
 */
export const releaseSettings = (
  settings: Settings,
  platform: string,
): Settings => ({
  ...settings,
  ...platformTarget(platform),
  profile: "release",
  platform,
  sanitize: [],
  instrument: [],
  features: [],
  defaultFeatures: true,
  nightly: false,
  filter: "",
});

/** Builds and pushes every release image. */
export const pushRelease = async (settings: Settings): Promise<void> => {
  for (const [container, platform] of RELEASE) {
    await pushContainer(releaseSettings(settings, platform), container);
  }
};
