#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
invocation=$PWD
out="${CFBK_TZ_OUT:-${CARGO_TARGET_DIR:-$root/target}/trustzone}"
cargo_args=()
resolve_args=()
secure_features="${FEATURES:-}"
defaults=1
partition_table=1

usage() {
    cat <<'EOF'
Usage: scripts/build.sh [--features LIST] [--no-partition-table] [Cargo options]

Build the partitioned Secure + Non-secure release ELF and UF2 for RP2350.
All exported environment variables are inherited by Cargo. FEATURES composes
with repeated --features/-F; --no-default-features applies to both worlds.

Cargo options: --config KEY=VALUE|PATH, --jobs/-j N, --offline, --frozen,
--locked, --verbose/-v/-vv, --quiet/-q, --color WHEN, --message-format FMT,
--timings, --keep-going, --future-incompat-report, --release/-r.
Target, release profile and packages are fixed by the TrustZone link sequence.
--no-partition-table skips the BOOTSEL storage fence in both outputs.

Output: --target-dir DIR puts artifacts in DIR/trustzone. Otherwise use
CFBK_TZ_OUT, then CARGO_TARGET_DIR/trustzone, then <repo>/target/trustzone.
Relative paths are resolved from the calling directory. S and NS use separate
Cargo directories under that output; combined.elf and combined.uf2 are final.

Examples (inside nix develop):
  BOARD=waveshare-one scripts/build.sh --features strong-pin,strict-config
  FEATURES=strong-pin scripts/build.sh -F advertise-pqc --offline --jobs 4
  scripts/build.sh --config 'build.jobs=4' --target-dir /tmp/cfb-key-build
EOF
}

require_value() {
    if [[ $# -lt 2 || -z "$2" ]]; then
        echo "TrustZone build: $1 requires a value" >&2; exit 2
    fi
}

add_config() {
    local value=$1
    if [[ "$value" != *=* && "$value" != /* ]]; then value="$invocation/$value"; fi
    cargo_args+=(--config "$value")
    resolve_args+=(--config "$value")
}

if [[ -n "${CFBK_TZ_CARGO_CONFIG:-}" ]]; then add_config "$CFBK_TZ_CARGO_CONFIG"; fi
while [[ $# -gt 0 ]]; do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --features|-F)
            require_value "$@"
            if [[ "$2" == -* ]]; then
                echo 'TrustZone build: --features requires a feature list' >&2; exit 2
            fi
            secure_features+=,"$2"; shift 2 ;;
        --features=)
            echo 'TrustZone build: --features requires a feature list' >&2; exit 2 ;;
        --features=*) secure_features+=,"${1#*=}"; shift ;;
        -F?*) secure_features+=,"${1#-F}"; shift ;;
        --no-default-features) defaults=0; shift ;;
        --no-partition-table) partition_table=0; shift ;;
        --target-dir)
            require_value "$@"; out="$2/trustzone"; shift 2 ;;
        --target-dir=)
            echo 'TrustZone build: --target-dir requires a directory' >&2; exit 2 ;;
        --target-dir=*) out="${1#*=}/trustzone"; shift ;;
        --config) require_value "$@"; add_config "$2"; shift 2 ;;
        --config=) echo 'TrustZone build: --config requires a value' >&2; exit 2 ;;
        --config=*) add_config "${1#*=}"; shift ;;
        --jobs|-j|--color|--message-format)
            require_value "$@"; cargo_args+=("$1" "$2"); shift 2 ;;
        --locked|--offline|--frozen)
            cargo_args+=("$1"); resolve_args+=("$1"); shift ;;
        --jobs=*|-j?*|--color=*|--message-format=*|\
        --verbose|-v|-vv|--quiet|-q|--timings|--keep-going|--future-incompat-report)
            cargo_args+=("$1"); shift ;;
        --release|-r) shift ;;
        *) echo "TrustZone build: unsupported argument: $1 (see --help)" >&2; exit 2 ;;
    esac
done
if [[ "$out" != /* ]]; then out="$invocation/$out"; fi
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"
if [[ "${CFBK_TZ_NO_TOUCH:-0}" == 1 ]]; then secure_features+=,no-touch; fi
if [[ "${CFBK_TZ_DISPLAY:-0}" == 1 ]]; then secure_features+=,display; fi
image_tmp=$(mktemp -d "$out/.image.XXXXXX")
trap 'rm -rf "$image_tmp"' EXIT
rustc --edition=2024 scripts/build/host.rs -o "$image_tmp/compose"
"$image_tmp/compose" "$out" "$image_tmp" "$secure_features" "$partition_table" "$defaults" \
    "${#cargo_args[@]}" "${cargo_args[@]}" "${resolve_args[@]}"
picotool uf2 convert -t elf "$image_tmp/combined.elf" "$image_tmp/combined.uf2"
mv "$image_tmp/combined.elf" "$image_tmp/combined.uf2" "$out/"
printf 'TrustZone image (features=%s): %s\n' "$secure_features" "$out/combined.elf"
