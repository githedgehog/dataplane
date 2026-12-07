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
    hash = "sha256-TIvwWtNDwSwbYeAl+1ODaX19WhLSlxNGny0eODFHMJ0=";
  };
  cargoHash = "sha256-mIQjRNBRddKMwPMpFZyIWX+wYDWxQK0eHnXoFaHG/H0=";
  doCheck = false;
})
