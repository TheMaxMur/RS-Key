# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

set -eu
test -c "${RSK_TEST_HID:?No virtual HID}"
echo "$RSK_TEST_HID" | tee /artifacts/device
