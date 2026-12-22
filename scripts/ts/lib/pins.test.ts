// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import * as fc from "fast-check";

import { Fatal } from "./main.ts";
import { $ } from "./run.ts";
import {
  addVerifiedPins,
  compareVersions,
  digestsSha512,
  listedSha256,
  newest,
  newestFlatcar,
  newestLongterm,
  newestUbuntuKernel,
  opengrepUrl,
  parsePackages,
} from "./pins.ts";

const testdata = (file: string) =>
  readFile(new URL(`../testdata/pins/${file}`, import.meta.url), "utf8");

test("versions compare their numbers as numbers", () => {
  const ordered = [
    "6.1.196",
    "6.18.7",
    "6.18.9",
    "6.18.70",
    "7.0.0-9-generic",
    "7.0.0-48-generic",
    "4757.2.4",
    "4757.2.10",
  ];
  for (const [a, b] of [
    ["6.18.9", "6.18.70"],
    ["6.18.7", "6.18.70"],
    ["6.1.196", "6.18.7"],
    ["7.0.0-9-generic", "7.0.0-48-generic"],
    ["4757.2.4", "4757.2.10"],
    ["6.18", "6.18.1"],
  ] as const) {
    assert.ok(compareVersions(a, b) < 0, `${a} < ${b}`);
    assert.ok(compareVersions(b, a) > 0, `${b} > ${a}`);
  }
  assert.equal(newest(ordered.toReversed()), "4757.2.10");
  assert.equal(newest([]), undefined);
});

test("version order is a total order on dotted versions", async () => {
  const version = fc
    .array(fc.nat({ max: 200 }), { minLength: 1, maxLength: 4 })
    .map((parts) => parts.join("."));
  await fc.assert(
    fc.property(version, version, version, (a, b, c) => {
      assert.equal(
        Math.sign(compareVersions(a, b)) + Math.sign(compareVersions(b, a)),
        0,
      );
      if (compareVersions(a, b) <= 0 && compareVersions(b, c) <= 0) {
        assert.ok(compareVersions(a, c) <= 0);
      }
    }),
  );
});

test("linux-fancy follows the newest longterm release of its series", async () => {
  const index: unknown = JSON.parse(await testdata("kernel-releases.json"));
  assert.equal(newestLongterm(index, "6.18"), "6.18.70");
  assert.equal(newestLongterm(index, "6.1"), "6.1.196");
  // Not the stable or mainline series, and not a series kernel.org dropped.
  assert.equal(newestLongterm(index, "7.3"), undefined);
  assert.equal(newestLongterm(index, "4.19"), undefined);
  assert.throws(() => newestLongterm({ releases: [{}] }, "6.18"));
});

test("a tarball's SHA256 is read from its line of sha256sums.asc", async () => {
  const listing = await testdata("kernel-sha256sums.asc");
  assert.equal(
    listedSha256(listing, "linux-6.18.70.tar.xz"),
    listing.match(/^([0-9a-f]{64}) {2}linux-6\.18\.70\.tar\.xz$/m)?.[1],
  );
  // 6.18.7 is a prefix of 6.18.70, and a different release.
  assert.notEqual(
    listedSha256(listing, "linux-6.18.7.tar.xz"),
    listedSha256(listing, "linux-6.18.70.tar.xz"),
  );
  assert.equal(listedSha256(listing, "linux-6.18.71.tar.xz"), undefined);
  assert.equal(listedSha256(listing, "SHA256"), undefined);
});

test("Flatcar's newest release is its highest version, not `current`", async () => {
  const index: unknown = JSON.parse(
    await testdata("flatcar-releases-stable.json"),
  );
  assert.equal(newestFlatcar(index), "4757.2.6");
  assert.equal(
    newestFlatcar({ current: {}, "4757.2.9": {}, "4757.2.10": {} }),
    "4757.2.10",
  );
  assert.equal(newestFlatcar({ current: {} }), undefined);
});

test("a Flatcar digest is read from the SHA512 section only", async () => {
  const digests = await testdata("flatcar_production_pxe.vmlinuz.DIGESTS");
  const sha512 = digestsSha512(digests, "flatcar_production_pxe.vmlinuz");
  assert.match(sha512 ?? "", /^[0-9a-f]{128}$/);
  assert.equal(
    digestsSha512(digests, "flatcar_production_pxe_image.cpio.gz"),
    undefined,
  );
  const md5Only = "# MD5 HASH\nab7ae5a9d9c4f54145835060bdc55a63  vmlinuz\n";
  assert.equal(digestsSha512(md5Only, "vmlinuz"), undefined);
});

test("Ubuntu's Packages index is read one stanza per package", async () => {
  const packages = parsePackages(await testdata("ubuntu-Packages"));
  assert.deepEqual(packages.get("linux-image-unsigned-7.0.0-48-generic"), {
    version: "7.0.0-48.48",
    filename:
      "pool/main/l/linux/linux-image-unsigned-7.0.0-48-generic_7.0.0-48.48_amd64.deb",
    sha256: "c995ae110306d1f771496210556af90885080bb851d1b9943d5cead7390eb4cd",
  });
  assert.equal(newestUbuntuKernel(packages, "generic"), "7.0.0-48-generic");
  assert.equal(newestUbuntuKernel(packages, "no-such-flavour"), undefined);
  for (const kind of ["modules", "buildinfo"]) {
    assert.ok(packages.has(`linux-${kind}-7.0.0-48-generic`), kind);
  }
});

test("a package listed twice keeps its newest version", () => {
  const stanza = (version: string) =>
    `Package: p\nVersion: ${version}\nFilename: p_${version}.deb\nSHA256: ${"0".repeat(64)}\n`;
  const packages = parsePackages(
    [stanza("1.10"), stanza("1.9"), stanza("1.2")].join("\n"),
  );
  assert.equal(packages.get("p")?.version, "1.10");
});

/**
 * Serves `bodies` in turn, one per request (the last one thereafter), and
 * runs `use` with the URL, in a fresh npins directory.
 */
const withServer = async (
  bodies: readonly string[],
  use: (url: string, npins: string) => Promise<void>,
) => {
  let served = 0;
  const server = createServer((_, response) => {
    response.end(bodies[Math.min(served++, bodies.length - 1)]);
  });
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  const { port } = server.address() as AddressInfo;
  const npins = await mkdtemp(join(tmpdir(), "pins-test-"));
  try {
    await $`npins init --bare`.env({ NPINS_DIRECTORY: npins }).quiet();
    await use(`http://127.0.0.1:${port}/artifact`, npins);
  } finally {
    server.close();
    await rm(npins, { recursive: true, force: true });
  }
};

const sha = (
  algorithm: "sha256" | "sha512",
  body: string,
  encoding: "hex" | "base64",
) => createHash(algorithm).update(body).digest(encoding);

test("a pin is added when npins records the download that was checked", async () => {
  await withServer(["kernel"], async (url, npins) => {
    await addVerifiedPins(
      [
        {
          name: "k",
          url,
          algorithm: "sha512",
          published: sha("sha512", "kernel", "hex"),
          unpack: false,
        },
      ],
      npins,
    );
    const sources = JSON.parse(
      await readFile(join(npins, "sources.json"), "utf8"),
    );
    assert.equal(
      sources.pins.k.hash,
      `sha256-${sha("sha256", "kernel", "base64")}`,
    );
    assert.equal(sources.pins.k.frozen, true);
  });
});

test("a download that does not match its published digest pins nothing", async () => {
  await withServer(["tampered"], async (url, npins) => {
    const before = await readFile(join(npins, "sources.json"), "utf8");
    await assert.rejects(
      addVerifiedPins(
        [
          {
            name: "k",
            url,
            algorithm: "sha256",
            published: sha("sha256", "kernel", "hex"),
            unpack: false,
          },
        ],
        npins,
      ),
      (e: unknown) =>
        e instanceof Fatal &&
        /does not match its published SHA256/.test(e.message),
    );
    assert.equal(await readFile(join(npins, "sources.json"), "utf8"), before);
  });
});

// The server answers the checked download and npins' own differently.
test("npins recording a different download from the checked one pins nothing", async () => {
  await withServer(["kernel", "tampered"], async (url, npins) => {
    const before = await readFile(join(npins, "sources.json"), "utf8");
    await assert.rejects(
      addVerifiedPins(
        [
          {
            name: "k",
            url,
            algorithm: "sha256",
            published: sha("sha256", "kernel", "hex"),
            unpack: false,
          },
        ],
        npins,
      ),
      (e: unknown) => e instanceof Fatal && /nothing pinned/.test(e.message),
    );
    assert.equal(await readFile(join(npins, "sources.json"), "utf8"), before);
  });
});

test("opengrep's binary is its release's manylinux asset", () => {
  assert.equal(
    opengrepUrl("v1.33.1"),
    "https://github.com/opengrep/opengrep/releases/download/v1.33.1/opengrep_manylinux_x86",
  );
});
