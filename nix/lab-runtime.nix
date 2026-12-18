# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{ lib }:
lib.fileset.toSource {
  root = ../tools/lab;
  fileset = lib.fileset.difference (lib.fileset.fileFilter (f: f.hasExt "py") ../tools/lab) (
    lib.fileset.unions [
      ../tools/lab/tests
      ../tools/lab/examples
    ]
  );
}
