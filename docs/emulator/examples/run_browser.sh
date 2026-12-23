# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

set -eu
umask 077
mkdir -p runs
mkdir runs/browser
export RSK_EMU_HOME="$PWD/runs/browser/keys"
rc=0
RSK_UV=1 npx playwright test --config=key.config.mjs \
  >runs/browser/playwright.log 2>&1 || rc=$?
python key_report.py playwright runs/display/results.json \
  >runs/browser/attempts.log 2>&1 || {
    if [ "$rc" = 0 ]; then exit 1; fi
  }
exit "$rc"
