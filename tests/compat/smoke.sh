# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

set -euo pipefail

tests=$(realpath "${1:?expected an OCI archive}")
for transport in usbip usbredir; do
  python -I "$(dirname "${BASH_SOURCE[0]}")/usb_check.py" "$transport" "$tests"
done
