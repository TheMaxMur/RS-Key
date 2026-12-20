# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{ pkgs }:
pkgs.python3Packages.buildPythonPackage {
  pname = "rs-key-lab";
  version = "3.0.0rc2";
  pyproject = true;
  dependencies = [ (import ./emu-sdk.nix { inherit pkgs; }) ];
  src = ../tools/lab-sdk;
  build-system = [ pkgs.python3Packages.setuptools ];
  pythonImportsCheck = [ "rs_key_lab" ];
  optional-dependencies.pytest = [ pkgs.python3Packages.pytest ];
}
