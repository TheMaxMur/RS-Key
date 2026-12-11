#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
set -euo pipefail

# Cache restores merge SQLite dumps, so both stores must have the same schema.
schema=$(sudo -n sqlite3 -batch -bail -readonly /nix/var/nix/db/db.sqlite "
  SELECT sql FROM sqlite_schema
  WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*'
  ORDER BY type, name;
")
if [[ -z "$schema" ]]; then
    echo "Nix store database has an empty schema" >&2
    exit 1
fi

fingerprint=$(printf '%s\n' "$schema" | sha256sum)
printf 'fingerprint=%s\n' "${fingerprint%% *}" >> "$GITHUB_OUTPUT"
