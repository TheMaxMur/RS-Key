# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Host USB acceptance. Point python-fido2 at this owner's HID interface only."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os

from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import open_device

RP = "virtual.example"


def transaction(path, pin=None):
    """Use one ordinary client through the exact OS path advertised by the key."""
    with open_device(path.encode() if os.name == "nt" else path) as hid:
        ctap = Ctap2(hid)

        def authorize(permission, challenge):
            if pin is None:
                return {}
            client = ClientPin(ctap)
            token = client.get_pin_token(pin, permission, RP)
            return dict(pin_uv_protocol=client.protocol.VERSION,
                        pin_uv_param=client.protocol.authenticate(token, challenge))

        nonce = os.urandom(32)
        result = ctap.make_credential(nonce, {"id": RP}, {"id": os.urandom(16)},
                                      [{"type": "public-key", "alg": -7}],
                                      **authorize(ClientPin.PERMISSION.MAKE_CREDENTIAL, nonce))
        cred = result.auth_data.credential_data
        assert cred is not None
        challenge = os.urandom(32)
        assertion = ctap.get_assertion(RP, challenge, [{"type": "public-key", "id": cred.credential_id}],
                                       **authorize(ClientPin.PERMISSION.GET_ASSERTION, challenge))
        for auth_data in (result.auth_data, assertion.auth_data):
            assert auth_data.rp_id_hash == sha256(RP.encode()).digest()
            assert auth_data.is_user_present()
            if pin is not None:
                assert auth_data.is_user_verified()
        cred.public_key.verify(assertion.auth_data + challenge, assertion.signature)


def manual(key):
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(transaction, key.wait().hid)
        for _ in range(2):
            key.touch(key.wait_for_touch(timeout=90))
        future.result(timeout=90)
