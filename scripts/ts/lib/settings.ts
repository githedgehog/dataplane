// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Read libc, kernel, tag and filter from `just`. If a recipe switches
// platforms, `platformTarget` supplies the new libc and kernel.

import { parseArgs } from "node:util";

import * as z from "zod";

import { Fatal } from "./main.ts";
import { shellWords } from "./words.ts";

export const PROFILES = ["debug", "release", "checked"] as const;
export type Profile = (typeof PROFILES)[number];

// The keys of `sanitize` and `instrument` in nix/profiles.nix.
export const SANITIZERS = [
  "address",
  "cfi",
  "leak",
  "safe-stack",
  "shadow-stack",
  "thread",
] as const;
export type Sanitizer = (typeof SANITIZERS)[number];

export const INSTRUMENTATIONS = ["coverage", "fuzz"] as const;
export type Instrumentation = (typeof INSTRUMENTATIONS)[number];

export const LIBCS = ["gnu", "musl", "none"] as const;
export type Libc = (typeof LIBCS)[number];

export const KERNELS = ["linux", "wasip1"] as const;
export type Kernel = (typeof KERNELS)[number];

/**
 * The libc and kernel the justfile picks for `platform` unless told
 * otherwise, for a recipe that changes the platform.
 */
export const platformTarget = (
  platform: string,
): { libc: Libc; kernel: Kernel } =>
  platform === "wasm32-wasip1"
    ? { libc: "none", kernel: "wasip1" }
    : { libc: "gnu", kernel: "linux" };

/** A setting `just` passed that the build cannot use. */
export class SettingsError extends Fatal {
  override name = "SettingsError";
  override readonly status = 2;
}

/** A comma-separated list, as default.nix splits it (on runs of commas). */
const List = z
  .string()
  .transform((value) => value.split(/,+/).filter((item) => item !== ""));

const listOf = <const T extends readonly [string, ...string[]]>(values: T) =>
  List.pipe(z.array(z.enum(values)));

const Bool = z.enum(["true", "false"]).transform((value) => value === "true");

const Count = z
  .string()
  .regex(/^[0-9]+$/, "not a whole number")
  .transform(Number)
  .refine(Number.isSafeInteger, "too large");

// Cargo feature names, optionally `package/feature`.
const Feature = z
  .string()
  .regex(
    /^[A-Za-z0-9_][A-Za-z0-9_+.-]*(\/[A-Za-z0-9_][A-Za-z0-9_+.-]*)?$/,
    "not a cargo feature name",
  );

/**
 * The settings flags, keyed as `just` passes them, so an error names the
 * flag to fix. All are required.
 */
const Flags = z
  .object({
    profile: z.enum(PROFILES),
    sanitize: listOf(SANITIZERS),
    // default.nix tells "" (no list) from "none", so only "none" means none.
    instrument: z
      .string()
      .min(1, 'empty; use "none"')
      .transform((value) => (value === "none" ? "" : value))
      .pipe(listOf(INSTRUMENTATIONS)),
    libc: z.enum(LIBCS),
    kernel: z.enum(KERNELS),
    // Validated by default.nix, which holds the list (nix/platforms.nix).
    platform: z.string().min(1),
    features: List.pipe(z.array(Feature)),
    "default-features": Bool,
    nightly: Bool,
    // The version stamped into builds that ship.
    tag: z.string().min(1),
    // Derivations Nix builds at once; `auto` for one per core.
    jobs: z.union([z.literal("auto"), Count]),
    // Threads each derivation may use; 0 means every core.
    cores: Count,
    // The nextest filter the features call for (empty for none), as shell
    // words (see `shellWords`). Derived by the justfile from `features`.
    filter: z.string().superRefine((filter, ctx) => {
      try {
        shellWords(filter);
      } catch (e) {
        ctx.addIssue({ code: "custom", message: (e as Error).message });
      }
    }),
    // Where to copy the tests' Nix closure so a Docker daemon can read it;
    // empty for nowhere. See `n_vm_host_share` in the justfile.
    "n-vm-host-share": z
      .string()
      .refine(
        (path) => path === "" || path.startsWith("/"),
        "not an absolute path",
      ),
    // The Docker daemon's socket, unless DOCKER_HOST says otherwise.
    "docker-sock": z.string().min(1),
    // The registry images are pushed to, such as ghcr.io.
    "oci-repo": z.string().min(1),
    // "http" pushes over plain HTTP, without TLS.
    oci: z.enum(["", "http"]),
    // "true" skips verifying the registry's certificate.
    "oci-insecure": z.enum(["", "true", "false"]),
  })
  .strict()
  .transform(
    ({
      "default-features": defaultFeatures,
      "n-vm-host-share": nVmHostShare,
      "docker-sock": dockerSock,
      "oci-repo": ociRepo,
      "oci-insecure": ociInsecure,
      ...rest
    }) => ({
      ...rest,
      defaultFeatures,
      nVmHostShare,
      dockerSock,
      ociRepo,
      ociInsecure: ociInsecure === "true",
    }),
  );

type Parsed = z.output<typeof Flags>;

/** The settings, which nothing changes once parsed. */
export type Settings = {
  readonly [K in keyof Parsed]: Parsed[K] extends readonly (infer E)[]
    ? readonly E[]
    : Parsed[K];
};

// Every flag is a string; the schema says which strings are settings.
const OPTIONS = Object.fromEntries(
  Object.keys(Flags.in.shape).map((flag) => [flag, { type: "string" }]),
) as Record<keyof z.input<typeof Flags>, { type: "string" }>;

/** Validate the required flags and pass through arguments after `--`. */
export const parseSettings = (
  argv: readonly string[],
): { settings: Settings; rest: string[] } => {
  const split = argv.indexOf("--");
  const flags = split === -1 ? argv : argv.slice(0, split);
  const rest = split === -1 ? [] : argv.slice(split + 1);

  let values;
  try {
    ({ values } = parseArgs({
      args: [...flags],
      options: OPTIONS,
      strict: true,
      allowPositionals: false,
    }));
  } catch (e) {
    throw new SettingsError((e as Error).message);
  }
  // parseArgs leaves out a flag it was not given.
  const parsed = Flags.safeParse(values, {
    error: (issue) => (issue.input === undefined ? "missing" : undefined),
  });
  if (!parsed.success) {
    throw new SettingsError(z.prettifyError(parsed.error));
  }
  return { settings: parsed.data, rest };
};

/** The flags `parseSettings` reads back as `settings`. */
export const settingsArgs = (settings: Settings): string[] => [
  `--profile=${settings.profile}`,
  `--sanitize=${settings.sanitize.join(",")}`,
  `--instrument=${settings.instrument.join(",") || "none"}`,
  `--libc=${settings.libc}`,
  `--kernel=${settings.kernel}`,
  `--platform=${settings.platform}`,
  `--features=${settings.features.join(",")}`,
  `--default-features=${settings.defaultFeatures}`,
  `--nightly=${settings.nightly}`,
  `--tag=${settings.tag}`,
  `--jobs=${settings.jobs}`,
  `--cores=${settings.cores}`,
  `--filter=${settings.filter}`,
  `--n-vm-host-share=${settings.nVmHostShare}`,
  `--docker-sock=${settings.dockerSock}`,
  `--oci-repo=${settings.ociRepo}`,
  `--oci=${settings.oci}`,
  `--oci-insecure=${settings.ociInsecure}`,
];
