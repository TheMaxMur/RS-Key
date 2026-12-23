# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Store the public registration once and check a signed counter per sign-in."""

import argparse
from hashlib import sha256
import os
from pathlib import Path

from fido2.cose import ES256
from fido2.ctap2 import Ctap2
from fido2.hid import open_device
from fido2.webauthn import AttestedCredentialData, PublicKeyCredentialType

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("hid")
parser.add_argument("registration", type=Path)
action = parser.add_mutually_exclusive_group(required=True)
action.add_argument("--register", action="store_true")
action.add_argument("--expect", type=int, help="expected signature counter")
args = parser.parse_args()

rp = "example.test"
kind = PublicKeyCredentialType.PUBLIC_KEY
challenge = os.urandom(32)


def check(data):
    if data.rp_id_hash != sha256(rp.encode()).digest() or not data.is_user_present():
        raise SystemExit("Unexpected relying party or missing user presence")


with open_device(args.hid.encode() if os.name == "nt" else args.hid) as device:
    client = Ctap2(device)
    if args.register:
        result = client.make_credential(
            challenge, {"id": rp}, {"id": os.urandom(16), "name": "alice"},
            [{"type": kind, "alg": ES256.ALGORITHM}], options={"rk": True},
        )
        check(result.auth_data)
        credential = result.auth_data.credential_data
        if credential is None:
            raise SystemExit("Missing credential")
        with args.registration.open("xb") as file:
            file.write(credential)
        print("Registered one discoverable credential")
    else:
        credential = AttestedCredentialData(args.registration.read_bytes())
        reply = client.get_assertion(
            rp, challenge, [{"type": kind, "id": credential.credential_id}]
        )
        check(reply.auth_data)
        credential.public_key.verify(reply.auth_data + challenge, reply.signature)
        count = reply.auth_data.counter
        if count != args.expect:
            raise SystemExit(f"Expected counter {args.expect}, got {count}")
        print("Signature verified, counter", count)
