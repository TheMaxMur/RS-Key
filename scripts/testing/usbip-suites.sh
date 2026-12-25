#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

# The other half of `emu-suites.sh`: the suites that need a real USB stack.
# PICOBOOT and MSC also run the firmware image inside the isolated guest.
#
# `emu-suites.sh` runs everything the emulator can serve over a socket. These
# five (`02`, `61`, `65`, `73`, `77`), the pico-fido conformance suite and OpenSC's
# p11test cannot be served that way — they read USB descriptors, or go through
# python-fido2's, pyscard's and pcsc-lite's own transports, which want a device
# the kernel enumerated. So the emulator serves USB/IP here, and a Linux guest
# with `vhci_hcd` attaches it:
#
#   [ this host ]  cfbk-emu raw --usbip  <--- TCP 3240 --->  [ VM ]  vhci_hcd -> /dev/hidraw*
#
# The emulator stays on THIS side. It is a TCP peer, not a device, so the guest
# needs nothing but a kernel — which keeps it a fixed appliance and keeps the
# emulator's build the same `cargo` one as everywhere else.
#
# Linux only: the guest is a QEMU VM built by `nix build .#usbip-vm`, and there is
# no `vhci_hcd` to attach to on macOS. Run it on Linux, or in a Linux VM — QEMU
# needs no KVM here (a GitHub-hosted runner has none), only patience.
set -euo pipefail
cd "$(dirname "$0")/../.."

HOST_TARGET="${HOST_TARGET:-x86_64-unknown-linux-gnu}"
EMU="tools/emu/target/$HOST_TARGET/release/cfbk-emu"
WORK="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT

if [ "$(uname)" != "Linux" ]; then
  echo "usbip-suites: Linux only — the guest is a QEMU VM and macOS has no vhci_hcd" >&2
  exit 77
fi

OUT="${1:-target/usbip-assurance-$(date +%Y%m%d-%H%M%S)-$$}"
mkdir -p "$(dirname "$OUT")"
mkdir "$OUT"
OUT="$(cd "$OUT" && pwd)"

echo "== building the emulator"
# Assertions and overflow checks on, as `emu-suites.sh` builds it: the suites are the oracle.
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
  cargo build --locked --release --manifest-path tools/emu/Cargo.toml --target "$HOST_TARGET"

echo "== building the partitioned no-touch image"
bash scripts/build.sh --features no-touch
cp "${CFBK_TZ_OUT:-${CARGO_TARGET_DIR:-target}/trustzone}/combined.elf" "$WORK/firmware-pt.elf"

echo "== building the guest"
nix build .#usbip-vm --no-link --print-out-paths >"$WORK/vm-path"
VM="$(cat "$WORK/vm-path")"

echo "== starting the emulators (USB/IP + the card socket the reset window needs)"
# Bound to every interface, not loopback: the guest reaches this host as a peer
# on QEMU's user network, so a 127.0.0.1 bind would be invisible to it.
#
# Two of them, on separate ports, because three suites need the Yubico identity and
# the rest must NOT have it (the default identity is the one whose CCID interface
# a stock driver skips — see `scripts/testing/usbip-guest.sh`). Both at once rather than
# in sequence so the guest boots once: under TCG a boot costs more than a process.
start_emu() { # <tag> <fido port> <ccid port> <usbip port> [extra…]
  # stdin is a fifo this script holds open and never writes to, NOT /dev/null.
  # `--touch` reads confirmations from stdin, and on EOF the emulator correctly
  # stops pretending anyone could answer and times out at once — so a closed
  # stdin makes a `--touch` device behave exactly like a no-touch one. What `77`
  # needs is the opposite: a device that really waits, for a press that never
  # comes, so the host can watch the transport stay live through the wait.
  mkfifo "$WORK/$1.stdin"
  exec {fd}<>"$WORK/$1.stdin" # keep a writer alive for the emulator's lifetime
  "$EMU" raw --host 0.0.0.0 --fido-port "$2" --ccid-port "$3" --usbip "0.0.0.0:$4" \
    --store "$WORK/$1.store" "${@:5}" <"$WORK/$1.stdin" >"$WORK/$1.log" 2>&1 &
  for _ in $(seq 50); do
    grep -q "device ready" "$WORK/$1.log" && return 0
    sleep 0.2
  done
  echo "FAIL: the $1 emulator did not come up" >&2
  cat "$WORK/$1.log" >&2
  exit 1
}
start_emu default 7799 7800 3240
start_emu yubico 7801 7802 3241 --yubico --touch

echo "== booting the guest (no KVM: this is software emulation, give it a minute)"
mkdir -p "$WORK/out"
cp "$EMU" "$WORK/out/cfbk-emu"
cp "$WORK/firmware-pt.elf" "$WORK/out/firmware-pt.elf"
# The default ROM path is compiled from Cargo's checkout, absent in the guest.
cargo metadata --locked --manifest-path tools/emu/Cargo.toml --filter-platform "$HOST_TARGET" --format-version 1 | python -c '
import hashlib, json, shutil, sys
from pathlib import Path
package = next(p for p in json.load(sys.stdin)["packages"] if p["name"] == "rp2350-emu")
rom = Path(package["manifest_path"]).parents[2] / "roms/rp2350/bootrom-combined.bin"
expected = Path(str(rom) + ".sha256").read_text().strip()
assert hashlib.sha256(rom.read_bytes()).hexdigest() == expected, "picoem bootrom pin differs"
shutil.copyfile(rom, sys.argv[1])
' "$WORK/out/bootrom.bin"
# `$CFBK_REPO` / `$CFBK_OUT` are read by the VM's own run script when it expands the
# 9p shares — that indirection is what lets one built guest serve any checkout.
CFBK_REPO="$PWD" CFBK_OUT="$WORK/out" \
  "$VM"/bin/run-*-vm </dev/null 2>&1 | tee "$OUT/guest.log" || true

cp "$WORK/default.log" "$WORK/yubico.log" "$OUT/"
if [ -d "$WORK/out/image" ]; then
  mkdir "$OUT/image"
  # Retain evidence, never the emulated flash, OTP or executable fixtures.
  (cd "$WORK/out/image" && find . -type f \( -name '*.log' -o -name report.json \) \
    -exec cp --parents '{}' "$OUT/image/" \;)
fi

status="$(cat "$WORK/out/status" 2>/dev/null || echo "")"
# p11test's JSONs outlive `$WORK`: they are what a reference update copies in.
rm -rf target/p11test
if [ -d "$WORK/out/p11test" ]; then
  mkdir -p target/p11test && cp "$WORK/out/p11test"/*.json target/p11test/ 2>/dev/null || true
fi
if [ -z "$status" ]; then
  echo
  echo "FAIL: the guest never wrote a status — it did not reach the suites" >&2
  echo "--- the emulators' side" >&2
  tail -n 20 "$WORK/default.log" "$WORK/yubico.log" >&2
  exit 1
fi

echo
echo "guest exit: $status"
[ "$status" -eq 0 ] || {
  echo "--- the emulators' side"
  tail -n 20 "$WORK/default.log" "$WORK/yubico.log"
  exit 1
}
echo "USBIP SUITES PASSED"
