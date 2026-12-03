#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

set -euo pipefail
cd "$(dirname "$0")/.."
split_out="${RSK_SPLIT_OUT:-target/piantor-right}"
mkdir -p "$split_out"
split_out="$(cd "$split_out" && pwd)"
cargo build --locked --release --target thumbv8m.main-none-eabihf \
  --target-dir "$split_out/cargo" -p firmware-split
split_elf="$split_out/cargo/thumbv8m.main-none-eabihf/release/firmware-split"
cp "$split_elf" "$split_out/peripheral.elf"
picotool uf2 convert -t elf "$split_out/peripheral.elf" "$split_out/peripheral.uf2"
printf 'Piantor right-half image: %s\n' "$split_out/peripheral.uf2"
