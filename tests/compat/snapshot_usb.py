# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Exercise the installed SDK against only the virtual key's own host interface."""

import os
import sys
import secrets
from hashlib import sha256

from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2
from cfb_key import Library
from standalone import RP, client


def verify_snapshot(backend):
    with Library.temporary() as lib:
        profile = lib.home / "initial.toml"
        profile.write_text("version = 1\n[presence]\ntimeout = 30\n")
        lib.import_profile(profile, "initial")
        saved = lib.create("original", backend=backend, profile="@initial")
        profile.unlink()
        pin = secrets.token_hex(6)
        with saved.start(auto=True) as key, client(key.wait().hid) as hid:
            response = Ctap2(hid).make_credential(
                os.urandom(32), {"id": RP}, {"id": os.urandom(16)},
                [{"type": "public-key", "alg": -7}],
            )
            credential = response.auth_data.credential_data
            assert credential is not None
            ClientPin(Ctap2(hid)).set_pin(pin)
        snapshot = saved.snapshot("registered")
        saved.rename("renamed")
        saved.delete(confirm=True)
        lib.delete_profile("initial", confirm=True)
        for attempt in range(2):
            snapshot = lib.snapshot("registered" if not attempt else snapshot.id)
            with snapshot.fork(auto=True) as key, client(key.wait().hid) as hid:
                ctap = Ctap2(hid)
                auth = ClientPin(ctap)
                retries, _ = auth.get_pin_retries()
                if not attempt:
                    initial_retries = retries
                assert retries == initial_retries
                challenge = os.urandom(32)
                token = auth.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
                result = ctap.get_assertion(
                    RP, challenge, [{"type": "public-key", "id": credential.credential_id}],
                    pin_uv_protocol=auth.protocol.VERSION,
                    pin_uv_param=auth.protocol.authenticate(token, challenge),
                )
                assert result.auth_data.rp_id_hash == sha256(RP.encode()).digest()
                assert result.auth_data.is_user_present()
                assert result.auth_data.is_user_verified()
                credential.public_key.verify(result.auth_data + challenge, result.signature)
                if not attempt:
                    auth.change_pin(pin, secrets.token_hex(8))
                    try:
                        auth.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
                    except CtapError as error:
                        assert error.code == CtapError.ERR.PIN_INVALID
                    else:
                        raise AssertionError("previous PIN still accepted")
                    assert auth.get_pin_retries()[0] == initial_retries - 1
        assert lib.snapshot(snapshot.id).info["hashes"] == snapshot.info["hashes"]
        print(backend, "verified two assertions, independent PIN and retry counter after deleting source and profile", flush=True)


if __name__ == "__main__":
    for selected in sys.argv[1:] or ("native", "picoem"):
        verify_snapshot(selected)
