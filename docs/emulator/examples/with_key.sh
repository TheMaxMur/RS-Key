# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

# Wrap one application command on a dedicated USB runner.
set -eu
umask 077
test "$#" -gt 0
mkdir -p runs
work=$(mktemp -d "$PWD/runs/client.XXXXXX")
export RSK_EMU_HOME="$work/keys"
echo "Private output: runs/${work##*/}"
cleanup() {
  result=$?
  trap - EXIT INT TERM
  if ! rsk-emu stop trial >"$work/stop.json"; then
    echo "Check key cleanup before reusing this host" >&2
    if [ "$result" = 0 ]; then result=1; fi
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
rsk-emu start --name trial --auto --record "$work/record" >"$work/start.json"
"$@"
