# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

import os
import runpy
from pathlib import Path
import time
from fido2.ctap2 import Ctap2
from fido2.hid import open_device

path = Path(os.environ["CFBK_TEST_LIVE_HID"])
previous = path.stat()
try:
    with open_device(str(path)) as old:
        Ctap2(old).make_credential(os.urandom(32), {"id": "lab.example"}, {"id": b"1"},
                                  [{"type": "public-key", "alg": -7}])
except OSError:
    print("Device disconnected", flush=True)
else:
    raise SystemExit("Expected disconnection during registration")
# The disconnected node can outlive the failing read until the guest unlinks it.
deadline = time.monotonic() + 90
while time.monotonic() < deadline:
    try:
        if not os.path.samestat(previous, path.stat()):
            break
    except FileNotFoundError:
        pass
    time.sleep(0.1)
else:
    raise SystemExit("Device did not return")
runpy.run_path(str(Path(__file__).with_name("verify.py")), run_name="__main__")
