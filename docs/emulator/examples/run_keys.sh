# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

# Run from the project root in a fresh, private CI workspace.
set -eu
umask 077
case "${1:-}" in
  export) test_id=test_marker; mode=--rskey-export-only ;;
  usb)    test_id=test_login;  mode=--rskey-auto ;;
  *) echo "Usage: bash run_keys.sh export|usb" >&2; exit 2 ;;
esac
mkdir -p runs
work=$(mktemp -d "$PWD/runs/key.XXXXXX")
export RSK_EMU_HOME="$work/keys"
echo "Private output: runs/${work##*/}"
rc=0
python -m pytest -q "key_checks.py::$test_id" "$mode" \
  --rskey-backend both --rskey-trace on --rskey-artifacts "$work/artifacts" \
  --junitxml="$work/result.xml" >"$work/pytest.log" 2>&1 || rc=$?

summary() {
  python key_report.py counts "$work/result.xml" >"$work/counts.tmp" &&
    mv "$work/counts.tmp" "$work/counts.json" &&
    cat "$work/counts.json"
}
if ! summary 2>"$work/summary.log" && [ "$rc" = 0 ]; then exit 1; fi
if [ "$rc" != 0 ]; then exit "$rc"; fi
python key_report.py pair "$work/result.xml" >/dev/null 2>"$work/pair.log"
