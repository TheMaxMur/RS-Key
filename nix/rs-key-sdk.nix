# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{ pkgs }:
pkgs.python3Packages.buildPythonPackage {
  pname = "rs-key-sdk";
  version = "3.0.0rc2";
  pyproject = true;
  src = ../tools/rs-key-sdk/python;
  build-system = [ pkgs.python3Packages.setuptools ];
  pythonImportsCheck = [
    "rs_key"
    "rs_key.async_api"
  ];
  optional-dependencies.pytest = [ pkgs.python3Packages.pytest ];
}
