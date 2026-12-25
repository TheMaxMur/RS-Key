# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Create a disposable registration or verify an assertion from a previous run."""

import os
from hashlib import sha256
from pathlib import Path
import sys
import time

from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import open_device
from fido2.webauthn import AttestedCredentialData

rp = "lab.example"
mode = sys.argv[1] if len(sys.argv) > 1 else "roundtrip"


def open_key():
    path = os.environ.get("CFBK_TEST_LIVE_HID") or os.environ.get("CFBK_TEST_HID")
    if not path or (sys.platform.startswith("linux") and not Path(path).exists()):
        sys.exit("No virtual HID")
    return open_device(path.encode() if os.name == "nt" else path)


def authorization(client, permission, challenge):
    if mode != "uv":
        return {}
    if not client.info.options.get("uv"):
        sys.exit("This test needs a display key with a FIDO PIN")
    auth = ClientPin(client)
    token = auth.get_uv_token(permission, rp)
    return dict(pin_uv_protocol=auth.protocol.VERSION,
                pin_uv_param=auth.protocol.authenticate(token, challenge))


def check_flags(data):
    if data.rp_id_hash != sha256(rp.encode()).digest() or not data.is_user_present():
        sys.exit("Wrong RP or missing user presence")
    if mode == "uv" and not data.is_user_verified():
        sys.exit("Missing user verification")


with open_key() as device:
    client = Ctap2(device)
    print("Available algorithms", [a["alg"] for a in client.get_info().algorithms], flush=True)
    if mode == "verify":
        key = AttestedCredentialData(Path("/input/registration").read_bytes())
    else:
        challenge = os.urandom(32)
        params = authorization(client, ClientPin.PERMISSION.MAKE_CREDENTIAL, challenge)
        response = client.make_credential(challenge, {"id": rp}, {"id": os.urandom(16)},
                                          [{"type": "public-key", "alg": -7}], **params)
        check_flags(response.auth_data)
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
    client = Ctap2(device)
    params = authorization(client, ClientPin.PERMISSION.GET_ASSERTION, challenge)
    result = client.get_assertion(rp, challenge, [{"type": "public-key", "id": key.credential_id}], **params)
    key.public_key.verify(bytes(result.auth_data) + challenge, result.signature)
    check_flags(result.auth_data)
    if mode == "uv":
        print("Verified on-device UV")
    print("Verified assertion")
