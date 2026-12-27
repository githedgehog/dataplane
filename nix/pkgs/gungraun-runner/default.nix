# SPDX-License-Identifier: Apache-2.0
# Copyright Open Network Fabric Authors
{
  fetchCrate,
  rustPlatform,
  version,
  ...
}:
rustPlatform.buildRustPackage (final: {
  pname = "gungraun-runner";
  inherit version;
  src = fetchCrate {
    inherit (final) pname version;
    hash = "sha256-NJD0Ip2p/LK8IRelE/4/MM3fQWaRPi5rSpy8qC6cUo8=";
  };
  cargoHash = "sha256-4Rk+fGC751WHAwDeTl7rp7cnHOhjX7o5Q+G3C0JqAXo=";
  doCheck = false;
})
