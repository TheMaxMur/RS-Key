# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""A user test running inside the disposable VM."""

import os
import subprocess

subprocess.run(["fido2-token", "-I", os.environ["RSK_LAB_HID"]], check=True)
