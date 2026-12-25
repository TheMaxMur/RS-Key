# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

set -eu
test -c "${CFBK_TEST_HID:?No virtual HID}"
echo "$CFBK_TEST_HID" | tee /artifacts/device
