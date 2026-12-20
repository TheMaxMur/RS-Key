# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{ lib }:
lib.fileset.toSource {
  root = ../tests/compat/guest;
  fileset = lib.fileset.difference (lib.fileset.fileFilter (f: f.hasExt "py") ../tests/compat/guest) (
    lib.fileset.unions [
      ../tests/compat/guest/tests
      ../tests/compat/guest/examples
    ]
  );
}
