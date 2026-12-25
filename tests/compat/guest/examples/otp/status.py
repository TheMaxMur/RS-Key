# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

import fcntl
import os

# Linux HIDIOCGFEATURE, one report ID byte followed by eight status bytes.
report = bytearray(9)
path = os.environ["CFBK_TEST_OTP_HID"]
if path == os.environ["CFBK_TEST_HID"]:
    raise SystemExit("Expected a second interface")
with open(path, "rb+", buffering=0) as keyboard:
    count = fcntl.ioctl(keyboard, 0xC0094807, report)
if count != len(report) or not any(report[2:5]):
    raise SystemExit("Missing OTP status")
print("OTP status", count - 1, "bytes", "firmware", ".".join(map(str, report[2:5])))
