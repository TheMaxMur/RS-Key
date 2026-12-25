# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

{ pkgs }:
pkgs.python3Packages.buildPythonPackage {
  pname = "cfb-key-sdk";
  version = "3.0.0rc2";
  pyproject = true;
  src = ../tools/cfb-key-sdk/python;
  build-system = [ pkgs.python3Packages.setuptools ];
  pythonImportsCheck = [
    "cfb_key"
    "cfb_key.async_api"
  ];
  optional-dependencies.pytest = [ pkgs.python3Packages.pytest ];
}
