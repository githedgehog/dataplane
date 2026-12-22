// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// npins cannot discover new guest kernel releases. Read the upstream
// indexes and freeze verified pins so `npins update` leaves them alone.

import { createHash } from "node:crypto";
import {
  copyFile,
  cp,
  mkdtemp,
  open,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";

import * as z from "zod";

import { updateDocHeaders } from "./doc-headers.ts";
import { readJson, validate } from "./json.ts";
import { fatal } from "./main.ts";
import { npinsDirectory, sourcesJson } from "./npins.ts";
import { $, REPO } from "./run.ts";

/**
 * Orders version strings with runs of digits compared as numbers, so
 * `6.18.9 < 6.18.70` and `7.0.0-9 < 7.0.0-48`. Enough of
 * `sort --version-sort` for kernel and Flatcar versions.
 */
export const compareVersions = (a: string, b: string): number => {
  const runs = (version: string) => version.match(/\d+|\D+/g) ?? [];
  const [as, bs] = [runs(a), runs(b)];
  for (let i = 0; i < Math.min(as.length, bs.length); i++) {
    const [x = "", y = ""] = [as[i], bs[i]];
    if (x === y) {
      continue;
    }
    if (/^\d/.test(x) && /^\d/.test(y) && Number(x) !== Number(y)) {
      return Number(x) - Number(y);
    }
    return x < y ? -1 : 1;
  }
  return as.length - bs.length;
};

/** The newest of `versions`, or undefined if there are none. */
export const newest = (versions: readonly string[]): string | undefined =>
  versions.toSorted(compareVersions).at(-1);

// --- downloads --------------------------------------------------------------

const get = async (url: string): Promise<Response> => {
  const response = await fetch(url);
  if (!response.ok) {
    fatal(`${url}: ${response.status} ${response.statusText}`);
  }
  return response;
};

const fetchText = async (url: string): Promise<string> =>
  (await get(url)).text();

const fetchJson = async (url: string): Promise<unknown> =>
  (await get(url)).json();

const fetchGzipText = async (url: string): Promise<string> =>
  gunzipSync(Buffer.from(await (await get(url)).arrayBuffer())).toString();

type Algorithm = "sha256" | "sha512";

/** A pin to add, and the digest upstream published for what it names. */
export interface PinRequest {
  readonly name: string;
  readonly url: string;
  /** The algorithm of `published`, which is in hex. */
  readonly algorithm: Algorithm;
  readonly published: string;
  /** Pin the unpacked tree for tarballs. */
  readonly unpack: boolean;
}

/**
 * Verify the upstream digest and return the hash npins should record
 * for the file or unpacked tree.
 */
const verifiedPinHash = async (
  pin: PinRequest,
  dir: string,
): Promise<string> => {
  const file = join(dir, "download");
  const body = (await get(pin.url)).body ?? fatal(`${pin.url}: empty response`);
  const published = createHash(pin.algorithm);
  const sha256 = createHash("sha256");
  const out = await open(file, "w");
  try {
    for await (const chunk of body) {
      published.update(chunk);
      sha256.update(chunk);
      await out.write(chunk);
    }
  } finally {
    await out.close();
  }
  const fetched = published.digest("hex");
  if (fetched !== pin.published.toLowerCase()) {
    fatal(
      `${pin.url} does not match its published ${pin.algorithm.toUpperCase()} (got ${fetched}, published ${pin.published})`,
    );
  }
  if (!pin.unpack) {
    return `sha256-${sha256.digest("base64")}`;
  }
  const tree =
    await $`nix-prefetch-url --unpack --type sha256 ${`file://${file}`}`.text();
  return $`nix hash convert --hash-algo sha256 --to sri ${tree}`.text();
};

const Recorded = z.object({
  pins: z.record(z.string(), z.object({ hash: z.string() })),
});

/**
 * npins fetches each URL independently. Compare its hash with the hash of
 * the verified file or tree in case the server returned different content.
 * Stage the pins so a kernel and its modules move together.
 */
export const addVerifiedPins = async (
  pins: readonly PinRequest[],
  npins = npinsDirectory(),
): Promise<void> => {
  const work = await mkdtemp(join(tmpdir(), "pins-"));
  try {
    const staged = join(work, "npins");
    // Its contents: a copied symlink would let npins write the real pins.
    await cp(npins, staged, { recursive: true, dereference: true });
    for (const pin of pins) {
      const expected = await verifiedPinHash(pin, work);
      await $`npins add ${pin.unpack ? "tarball" : "url"} --name ${pin.name} ${pin.url} --frozen`.env(
        { NPINS_DIRECTORY: staged },
      );
      const recorded = (await readJson(Recorded, sourcesJson(staged))).pins[
        pin.name
      ]?.hash;
      if (recorded !== expected) {
        fatal(
          `npins recorded ${recorded} for ${pin.url}, not the ${expected} of the download that matched its published digest; nothing pinned`,
        );
      }
    }
    // Through a rename, so an evaluation never reads half a file.
    const next = `${sourcesJson(npins)}.${process.pid}.tmp`;
    await copyFile(sourcesJson(staged), next);
    await rename(next, sourcesJson(npins));
  } finally {
    await rm(work, { recursive: true, force: true });
  }
};

// --- linux-fancy, from kernel.org --------------------------------------------

const KernelReleases = z.object({
  releases: z.array(z.object({ moniker: z.string(), version: z.string() })),
});

/** The newest longterm release in `series` (`6.18`) of kernel.org's index. */
export const newestLongterm = (
  index: unknown,
  series: string,
): string | undefined =>
  newest(
    validate(KernelReleases, index, "kernel.org's releases.json")
      .releases.filter(
        ({ moniker, version }) =>
          moniker === "longterm" && version.startsWith(`${series}.`),
      )
      .map(({ version }) => version),
  );

/**
 * The SHA256 a `sha256sum`-style listing (kernel.org's `sha256sums.asc`)
 * gives for `file`, if any. The PGP armour around it is no listing line, so it
 * never matches.
 */
export const listedSha256 = (
  listing: string,
  file: string,
): string | undefined =>
  listing
    .split("\n")
    .map((line) => /^([0-9a-f]{64})\s+(\S+)$/.exec(line))
    .find((match) => match?.[2] === file)?.[1];

/**
 * Keep the series fixed until the config fragments are reviewed.
 * A renamed kernel option can silently disable a feature.
 */
const LINUX_SERIES = "6.18";

/**
 * Pins the kernel.org source tarball `linux-fancy` builds, at the newest
 * release of `LINUX_SERIES`. The tarball is checked against the SHA256 in
 * kernel.org's `sha256sums.asc`; the pin itself records the hash of the
 * unpacked tree, which fetchTarball wants.
 */
export const pinLinux = async (): Promise<void> => {
  const version =
    newestLongterm(
      await fetchJson("https://www.kernel.org/releases.json"),
      LINUX_SERIES,
    ) ?? fatal(`kernel.org lists no longterm ${LINUX_SERIES} release`);
  const major = version.split(".")[0] ?? "";
  const dir = `https://cdn.kernel.org/pub/linux/kernel/v${major}.x`;
  const tarball = `linux-${version}.tar.xz`;
  const published =
    listedSha256(await fetchText(`${dir}/sha256sums.asc`), tarball) ??
    fatal(`no SHA256 for ${tarball} in ${dir}/sha256sums.asc`);
  await addVerifiedPins([
    {
      name: "linux-fancy",
      url: `${dir}/${tarball}`,
      algorithm: "sha256",
      published,
      unpack: true,
    },
  ]);
};

// --- Flatcar ------------------------------------------------------------------

const FlatcarReleases = z.record(z.string(), z.unknown());

/**
 * The newest release in Flatcar's release index, which is keyed by version
 * (and by `current`, which is not one).
 */
export const newestFlatcar = (index: unknown): string | undefined =>
  newest(
    Object.keys(validate(FlatcarReleases, index, "Flatcar's releases")).filter(
      (key) => /^\d+\.\d+\.\d+$/.test(key),
    ),
  );

/**
 * The SHA512 a Flatcar `.DIGESTS` file gives for `artifact`, if any. The file
 * has a section per algorithm, each headed `# <ALGORITHM> HASH`.
 */
export const digestsSha512 = (
  digests: string,
  artifact: string,
): string | undefined => {
  let section = "";
  for (const line of digests.split("\n")) {
    if (line.startsWith("#")) {
      section = line;
      continue;
    }
    const [hash, file] = line.trim().split(/\s+/);
    if (section === "# SHA512 HASH" && file === artifact) {
      return hash;
    }
  }
  return undefined;
};

const FLATCAR_CHANNEL = "stable";

/**
 * Pin the kernel and PXE image from the same versioned Flatcar release.
 * The modules must match the kernel build, and the `current/` URL moves.
 */
export const pinFlatcar = async (): Promise<void> => {
  const releases = `https://www.flatcar.org/releases-json/releases-${FLATCAR_CHANNEL}.json`;
  const version =
    newestFlatcar(await fetchJson(releases)) ??
    fatal(`no Flatcar release in ${releases}`);
  const base = `https://flatcar.cdn.cncf.io/${FLATCAR_CHANNEL}/amd64-usr/${version}`;
  const pins: PinRequest[] = [];
  for (const [name, artifact] of [
    ["flatcar-vmlinuz", "flatcar_production_pxe.vmlinuz"],
    ["flatcar-pxe-image", "flatcar_production_pxe_image.cpio.gz"],
  ] as const) {
    const url = `${base}/${artifact}`;
    const published =
      digestsSha512(await fetchText(`${url}.DIGESTS`), artifact) ??
      fatal(`no SHA512 for ${artifact} in ${url}.DIGESTS`);
    pins.push({ name, url, algorithm: "sha512", published, unpack: false });
  }
  await addVerifiedPins(pins);
};

// --- Ubuntu ---------------------------------------------------------------------

/** What a Debian `Packages` index says about one package. */
export interface DebPackage {
  readonly version: string;
  readonly filename: string;
  readonly sha256: string;
}

/**
 * The packages in a Debian `Packages` index, by name. A package listed more
 * than once keeps its newest version.
 */
export const parsePackages = (index: string): Map<string, DebPackage> => {
  const packages = new Map<string, DebPackage>();
  for (const stanza of index.split(/\n\s*\n/)) {
    const fields = new Map<string, string>();
    for (const line of stanza.split("\n")) {
      // Continuation lines start with whitespace; none of ours continue.
      const field = /^([A-Za-z0-9-]+): (.*)$/.exec(line);
      if (field?.[1] !== undefined && field[2] !== undefined) {
        fields.set(field[1], field[2]);
      }
    }
    const name = fields.get("Package");
    const deb = {
      version: fields.get("Version") ?? "",
      filename: fields.get("Filename") ?? "",
      sha256: fields.get("SHA256") ?? "",
    };
    const known = name === undefined ? undefined : packages.get(name);
    if (
      name !== undefined &&
      (known === undefined || compareVersions(deb.version, known.version) > 0)
    ) {
      packages.set(name, deb);
    }
  }
  return packages;
};

/**
 * The newest kernel release (`7.0.0-48-generic`) of `flavour` that has an
 * unsigned image among `packages`.
 */
export const newestUbuntuKernel = (
  packages: ReadonlyMap<string, DebPackage>,
  flavour: string,
): string | undefined =>
  newest(
    [...packages.keys()]
      .map((name) => /^linux-image-unsigned-(.*)$/.exec(name)?.[1])
      .filter(
        (release): release is string =>
          release !== undefined && release.endsWith(`-${flavour}`),
      ),
  );

const UBUNTU_ARCHIVE = "https://archive.ubuntu.com/ubuntu";
const UBUNTU_SUITE = "resolute-updates";
const UBUNTU_FLAVOUR = "generic";

/**
 * Pin the Ubuntu image, modules and buildinfo from one build so the
 * modules and recorded configuration match the running kernel.
 */
export const pinUbuntu = async (): Promise<void> => {
  const packages = parsePackages(
    await fetchGzipText(
      `${UBUNTU_ARCHIVE}/dists/${UBUNTU_SUITE}/main/binary-amd64/Packages.gz`,
    ),
  );
  const release =
    newestUbuntuKernel(packages, UBUNTU_FLAVOUR) ??
    fatal(`no linux-image-unsigned-*-${UBUNTU_FLAVOUR} in ${UBUNTU_SUITE}`);
  const pins: PinRequest[] = [];
  const versions = new Set<string>();
  for (const [name, packageName] of [
    ["ubuntu-kernel-image", `linux-image-unsigned-${release}`],
    ["ubuntu-kernel-modules", `linux-modules-${release}`],
    ["ubuntu-kernel-buildinfo", `linux-buildinfo-${release}`],
  ] as const) {
    const deb =
      packages.get(packageName) ??
      fatal(`${packageName} is missing from ${UBUNTU_SUITE}`);
    if (deb.filename === "" || deb.sha256 === "") {
      fatal(`${packageName} has no Filename or SHA256 in ${UBUNTU_SUITE}`);
    }
    versions.add(deb.version);
    pins.push({
      name,
      url: `${UBUNTU_ARCHIVE}/${deb.filename}`,
      algorithm: "sha256",
      published: deb.sha256,
      unpack: false,
    });
  }
  // One build's, which a mirror caught mid-sync might not offer.
  if (versions.size !== 1) {
    fatal(
      `${release}'s packages differ in version in ${UBUNTU_SUITE}: ${[...versions].join(", ")}`,
    );
  }
  await addVerifiedPins(pins);
};

/** Each kernel `just pin-kernels` can pin, in the order it pins them. */
export const KERNELS = {
  linux: pinLinux,
  flatcar: pinFlatcar,
  ubuntu: pinUbuntu,
} as const;

// --- opengrep ----------------------------------------------------------------------

const OpengrepSources = z.object({
  pins: z.object({ opengrep: z.object({ version: z.string() }) }),
});

/** Where the opengrep binary's content hash is kept, from the repository root. */
const OPENGREP_HASH = "nix/pkgs/opengrep/binary.sri";

/** The opengrep release binary for release tag `version`. */
export const opengrepUrl = (version: string): string =>
  `https://github.com/opengrep/opengrep/releases/download/${version}/opengrep_manylinux_x86`;

/**
 * The npins tag identifies the Opengrep release. Hash the binary separately
 * because npins expects a tarball.
 */
export const updateOpengrepHash = async (): Promise<void> => {
  const { version } = (await readJson(OpengrepSources, sourcesJson())).pins
    .opengrep;
  const hash =
    await $`nix-prefetch-url --type sha256 ${opengrepUrl(version)}`.text();
  const sri =
    await $`nix hash convert --hash-algo sha256 --to sri ${hash}`.text();
  await writeFile(join(REPO, OPENGREP_HASH), `${sri}\n`);
};

// --- everything ----------------------------------------------------------------------

/** Refresh pins before regenerating the header that embeds their versions. */
export const bumpPins = async (): Promise<void> => {
  const steps: readonly (readonly [string, () => PromiseLike<unknown>])[] = [
    ["npins update", () => $`npins update`],
    ["opengrep binary hash", updateOpengrepHash],
    ...Object.entries(KERNELS).map(
      ([name, pin]) => [`${name} kernel`, pin] as const,
    ),
    ["rustdoc header", updateDocHeaders],
  ];
  for (const [what, step] of steps) {
    console.log(`bump-pins: ${what}`);
    await step();
  }
};
