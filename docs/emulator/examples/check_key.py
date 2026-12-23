# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Register and verify a credential on a disposable FIDO2 button key."""

import argparse
import os
from hashlib import sha256

from fido2.cose import ES256
from fido2.ctap2 import Ctap2
from fido2.hid import open_device
from fido2.webauthn import PublicKeyCredentialType

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("hid", help="HID path of the test key")
path = parser.parse_args().hid
rp = "example.test"
key_type = PublicKeyCredentialType.PUBLIC_KEY

with open_device(path.encode() if os.name == "nt" else path) as key:
    client = Ctap2(key)
    print("Register: confirm on the key", flush=True)
    registration = client.make_credential(
        os.urandom(32), {"id": rp}, {"id": os.urandom(16)},
        [{"type": key_type, "alg": ES256.ALGORITHM}],
    )
    credential = registration.auth_data.credential_data
    if credential is None:
        raise SystemExit("Missing credential")

    print("Sign in: confirm on the key", flush=True)
    client_data_hash = os.urandom(32)
    assertion = client.get_assertion(
        rp, client_data_hash, [{"type": key_type, "id": credential.credential_id}]
    )
    for data in (registration.auth_data, assertion.auth_data):
        if data.rp_id_hash != sha256(rp.encode()).digest() or not data.is_user_present():
            raise SystemExit("Unexpected relying party or missing user presence")
    credential.public_key.verify(assertion.auth_data + client_data_hash, assertion.signature)
    print("Signature verified")
