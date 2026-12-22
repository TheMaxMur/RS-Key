# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

import os
import runpy
from pathlib import Path
import time
from fido2.ctap2 import Ctap2
from fido2.hid import open_device

path = os.environ["RSK_TEST_LIVE_HID"]
try:
    with open_device(path) as old:
        Ctap2(old).make_credential(os.urandom(32), {"id": "lab.example"}, {"id": b"1"},
                                  [{"type": "public-key", "alg": -7}])
except OSError:
    print("Device disconnected", flush=True)
else:
    raise SystemExit("Expected disconnection during registration")
deadline = time.monotonic() + 90
while not Path(path).exists():
    if time.monotonic() >= deadline:
        raise SystemExit("Device did not return")
    time.sleep(0.1)
runpy.run_path(str(Path(__file__).with_name("verify.py")), run_name="__main__")
