# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

set -eu
test -c "${RSK_LAB_HID:?No virtual HID}"
echo "$RSK_LAB_HID" | tee /artifacts/device
