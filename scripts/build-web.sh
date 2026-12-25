#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

# Build the browser emulator, a directory of static files, inside
# `nix develop .#web`. Output: target/web, or the directory given.

set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/target/web}
crate=$root/tools/emu/web
target=${CARGO_TARGET_DIR:-$root/target/web-build}

# The vendored curves take 32-bit limbs on every 32-bit target. The paths that a
# panic names are the crate's, not the builder's.
export RUSTFLAGS="--cfg cpubits=\"32\" --remap-path-prefix=$root=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
CARGO_TARGET_DIR=$target cargo build --manifest-path "$crate/Cargo.toml" \
    --locked --release --target wasm32-unknown-unknown

# The boot ROM is a file of the pinned picoem, next to its checksum and licence.
picoem=$(cargo metadata --manifest-path "$crate/Cargo.toml" --locked --format-version 1 \
    --filter-platform wasm32-unknown-unknown |
    node -e 'const m = JSON.parse(require("fs").readFileSync(0));
        const p = m.packages.find((p) => p.name === "rp2350-emu");
        console.log(require("path").resolve(p.manifest_path, "../../../roms/rp2350"))')
echo "$(cat "$picoem/bootrom-combined.bin.sha256")  $picoem/bootrom-combined.bin" |
    sha256sum --check --quiet

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
wasm-bindgen --target web --no-typescript --out-dir "$stage" --out-name rsk_emu \
    "$target/wasm32-unknown-unknown/release/rsk_emu_web.wasm"
wasm-opt -O3 "$stage/rsk_emu_bg.wasm" -o "$stage/rsk_emu_bg.wasm"
cp -r "$crate/static/." "$stage/"
cp "$root/tools/emu/packaging/rsk-emu.svg" "$stage/icon.svg"
cp "$picoem/bootrom-combined.bin" "$stage/bootrom.bin"
cp "$picoem/LICENSE.TXT" "$stage/bootrom-LICENSE.txt"
cp "$root/LICENSE" "$stage/LICENSE.txt"
chmod -R u=rwX,go=rX "$stage"

# Replace an earlier build only; a directory of anything else stays as it is.
if [[ -e $out/rsk_emu_bg.wasm ]]; then
    rm -rf "$out"
elif [[ -n $(ls -A "$out" 2>/dev/null) ]]; then
    echo "$out holds something other than a web build" >&2
    exit 1
fi
mkdir -p "$out"
cp -r "$stage/." "$out/"
echo "built $out"
