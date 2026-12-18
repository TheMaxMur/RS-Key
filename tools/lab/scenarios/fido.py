# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""End-to-end CTAP operations through the Linux guest's HID device."""

import os
from hashlib import sha256

from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

RP = "rs-key.example"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def open_token(path):
    devices = [d for d in CtapHidDevice.list_devices()
               if os.fsdecode(d.descriptor.path) == path]
    require(len(devices) == 1, "expected one attached FIDO authenticator")
    return devices[0]


def sign(ctap, alg):
    rp = {"id": RP, "name": "RS-Key Lab"}
    user = {"id": os.urandom(16), "name": "lab"}
    result = ctap.make_credential(os.urandom(32), rp, user, [{"alg": alg, "type": "public-key"}])
    data = result.auth_data
    credential = data.credential_data
    require(credential and credential.public_key[3] == alg, "unexpected registered algorithm")
    require(data.rp_id_hash == sha256(RP.encode()).digest() and data.is_user_present(),
            "registration RP or presence mismatch")
    challenge = os.urandom(32)
    assertion = ctap.get_assertion(
        RP, challenge, [{"type": "public-key", "id": credential.credential_id}])
    require(assertion.auth_data.rp_id_hash == data.rp_id_hash and assertion.auth_data.is_user_present(),
            "assertion RP or presence mismatch")
    signed = bytes(assertion.auth_data) + challenge
    credential.public_key.verify(signed, assertion.signature)
    return {"algorithm": alg, "verified": True}


def run(path):
    with open_token(path) as device:
        client = Ctap2(device)
        algorithms = [entry["alg"] for entry in client.get_info().algorithms]
        require(-7 in algorithms, "ES256 not advertised")
        return {"algorithms": algorithms, "assertions": [sign(client, -7)]}
