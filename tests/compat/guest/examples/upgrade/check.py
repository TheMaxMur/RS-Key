# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Create a disposable registration or verify an assertion from a previous run."""

import os
from pathlib import Path
import sys
import time

from fido2.ctap2 import Ctap2
from fido2.hid import open_device
from fido2.webauthn import AttestedCredentialData

rp = "lab.example"
mode = sys.argv[1] if len(sys.argv) > 1 else "roundtrip"


def open_key():
    path = os.environ.get("CFBK_TEST_LIVE_HID") or os.environ.get("CFBK_TEST_HID")
    if not path or not Path(path).exists():
        sys.exit("No virtual HID")
    return open_device(path)


with open_key() as device:
    client = Ctap2(device)
    print("Available algorithms", [a["alg"] for a in client.get_info().algorithms], flush=True)
    if mode == "verify":
        key = AttestedCredentialData(Path("/input/registration").read_bytes())
    else:
        response = client.make_credential(os.urandom(32), {"id": rp}, {"id": os.urandom(16)},
                                          [{"type": "public-key", "alg": -7}])
        key = response.auth_data.credential_data
        if key is None:
            sys.exit("Missing registration")
        if mode == "enroll":
            Path("/artifacts/registration").write_bytes(bytes(key))
            sys.exit(0)

if mode == "reset":
    print("Registration complete", flush=True)
    time.sleep(10)
with open_key() as device:
    challenge = os.urandom(32)
    result = Ctap2(device).get_assertion(rp, challenge, [{"type": "public-key", "id": key.credential_id}])
    key.public_key.verify(bytes(result.auth_data) + challenge, result.signature)
    print("Verified assertion")
