# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Read GetInfo from one locally attached RS-Key instance."""

import json
import os
import subprocess
import sys

from fido2.ctap2 import Ctap2
from fido2.hid import open_device

name = sys.argv[1] if len(sys.argv) > 1 else "alice"
status = json.loads(subprocess.check_output(["rsk-emu", "status", name]))
path = status["hid"]
if not status["ready"] or not path:
    sys.exit(f"{name} has no ready local FIDO interface")

with open_device(path.encode() if os.name == "nt" else path) as key:
    info = Ctap2(key).info
    print("Versions:", ", ".join(info.versions))
    print("Client PIN:", info.options.get("clientPin", "unsupported"))
