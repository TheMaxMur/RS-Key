# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Read the OTP firmware version through Linux hidraw."""

import fcntl
import json
import subprocess
import sys

HIDIOCGFEATURE_9 = 0xC0094807
name = sys.argv[1] if len(sys.argv) > 1 else "alice"
status = json.loads(subprocess.check_output(["rsk-emu", "status", name]))
path = status["otp_hid"]
if not status["ready"] or not path or path == status["hid"]:
    sys.exit(f"{name} needs a separate local OTP interface")

report = bytearray(9)
with open(path, "rb+", buffering=0) as keyboard:
    count = fcntl.ioctl(keyboard, HIDIOCGFEATURE_9, report)
version = report[2:5]
if count != len(report) or not any(version):
    sys.exit("Missing OTP firmware version")
print("Firmware:", ".".join(map(str, version)))
