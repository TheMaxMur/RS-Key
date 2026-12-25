# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""A user test running inside a project image with libfido2 installed."""

import os
import subprocess

subprocess.run(["fido2-token", "-I", os.environ["CFBK_TEST_HID"]], check=True)
