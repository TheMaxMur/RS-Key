#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

set -euo pipefail

check_limits() {
  local memory swap memory_limit=4294967296
  if [ "$(uname -s)" != Linux ] ||
     ! read -r memory < /sys/fs/cgroup/memory.max ||
     ! read -r swap < /sys/fs/cgroup/memory.swap.max; then
    echo "FAIL: mutations require a Linux cgroup with at most 4 GiB and no swap" >&2
    exit 1
  fi
  case "$memory" in
    ''|*[!0-9]*) echo "FAIL: mutation memory is unbounded" >&2; exit 1 ;;
  esac
  if [ "${#memory}" -gt "${#memory_limit}" ] ||
     [ "$memory" -le 0 ] || [ "$memory" -gt "$memory_limit" ] || [ "$swap" != 0 ]; then
    echo "FAIL: mutation cgroup must enforce at most 4 GiB and zero swap" >&2
    exit 1
  fi
}

if [ "${1:-}" = --check-limits ]; then
  check_limits
  exit 0
fi

if [ "${1:-}" != nextest ] || [ "${2:-}" != run ]; then
  exec "${MUTANTS_NEXTEST_BIN:?}" "$@"
fi
shift 2
check_limits
build_only=false
fido=""
usb=""
profile_args=()
for arg in "$@"; do
  case "$arg" in
    --no-run) build_only=true ;;
    --package=cfbk-fido|--package=cfbk-fido@*) fido="$arg"; continue ;;
    --package=cfbk-usb|--package=cfbk-usb@*) usb="$arg"; continue ;;
    --package=*) continue ;;
  esac
  profile_args+=("$arg")
done

run_profile() (
  if "$build_only"; then
    exec "${MUTANTS_NEXTEST_BIN:?}" nextest run --profile mutants "$@"
  fi
  # Linux enforces this inherited address-space bound before allocation can grow.
  ulimit -v 1048576
  exec "${MUTANTS_NEXTEST_BIN:?}" nextest run --profile mutants --test-threads=1 "$@"
)

run_profile --no-tests=pass "$@"
if [ -n "$fido" ]; then
  # cargo-mutants discovers cfg-gated code even when the default binary omits it.
  composite=cfbk-fido/composite-pqc,cfbk-fido/advertise-pqc,cfbk-fido/preview-sign
  echo "mutants: cfbk-fido with composite-pqc, advertise-pqc and preview-sign"
  run_profile "$fido" "${profile_args[@]}" --features "$composite"
  echo "mutants: cfbk-fido with PQ attestation"
  run_profile "$fido" "${profile_args[@]}" --features "$composite,cfbk-fido/pqc-self-attestation,cfbk-fido/pqc-long-attestation"
fi
if [ -n "$usb" ]; then
  echo "mutants: cfbk-usb with long responses"
  run_profile "$usb" "${profile_args[@]}" --features cfbk-usb/pqc-long-attestation
fi
"$build_only" && exit 0

# Nextest runs the library binaries; the Cargo runner also exercised doctests.
exec timeout --signal=KILL 60s cargo test --doc "$@"
