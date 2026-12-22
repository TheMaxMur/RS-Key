# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

# Run on the oldest supported glibc distribution with its own Rust toolchain.
set -euo pipefail

cd "$(dirname "$0")/../../.."
target=$(rustc -vV | sed -n 's/^host: //p')
case "$target" in
  aarch64-unknown-linux-gnu|x86_64-unknown-linux-gnu) ;;
  *) echo "Use a native Linux glibc toolchain" >&2; exit 1 ;;
esac
for file in "${RSK_EMU_ELF:?set the combined button ELF}" \
            "${RSK_EMU_DISPLAY_ELF:?set the combined display ELF}" \
            "${RSK_EMU_ROM:?set the matching boot ROM}"; do
  [[ "$file" = /* && -s "$file" ]] || { echo "Use absolute paths to non-empty inputs" >&2; exit 1; }
done
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/linux-package}"
profile=${PROFILE:-release}
case "$profile" in
  release) flags=(--release) ;;
  debug) flags=() ;;
  *) echo "Expected PROFILE=debug or release" >&2; exit 1 ;;
esac
cargo build --manifest-path tools/emu/Cargo.toml --locked --target "$target" "${flags[@]}"
binary="$CARGO_TARGET_DIR/$target/$profile/rsk-emu"
linkage=$(readelf -l -d "$binary" && ldd "$binary")
if grep -Eq '/nix/store|not found' <<< "$linkage"; then
  echo "$linkage" >&2
  exit 1
fi
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
install -m 755 "$binary" "$stage/rsk-emu"
install -m 644 LICENSE "$stage/LICENSE"
"$stage/rsk-emu" --version
archive="$CARGO_TARGET_DIR/rsk-emu-$target.tar.gz"
tar -C "$stage" -czf "$archive" rsk-emu LICENSE
sha256sum "$archive"
