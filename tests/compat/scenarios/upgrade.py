# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Check resident credentials across a draft / classic / draft transition."""

from base64 import b64decode, b64encode
import os

from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.webauthn import AttestedCredentialData

from .fido import open_token, require, RP
from .signatures import checked


def create(ctap):
    keys = []
    for alg in (-7, -54):
        user = {"id": os.urandom(16), "name": str(alg)}
        attested = ctap.make_credential(os.urandom(32), {"id": RP}, user,
                                        [{"type": "public-key", "alg": alg}], options={"rk": True})
        key = attested.auth_data.credential_data
        require(key is not None and key.public_key[3] == alg, "wrong resident credential")
        keys.append(b64encode(bytes(key)).decode("ascii"))
    return keys


def run(path, request, report):
    phase = request["phase"]
    with open_token(path) as device:
        client = Ctap2(device)
        if phase == "create":
            encoded = report["handoff"] = create(client)
        else:
            encoded = request["handoff"]
        keys = [AttestedCredentialData(b64decode(value, validate=True)) for value in encoded]
        visible = []
        for key in keys:
            alg = key.public_key[3]
            hidden = phase == "classic" and alg == -54
            allow = [{"id": key.credential_id, "type": "public-key"}]
            challenge = os.urandom(32)
            try:
                assertion = client.get_assertion(RP, challenge, allow)
            except CtapError as error:
                if hidden and error.code == CtapError.ERR.NO_CREDENTIALS:
                    continue
                raise
            require(not hidden, "classic build used a draft credential")
            checked(key.public_key, bytes(assertion.auth_data) + challenge, assertion.signature)
            visible.append(alg)
        first = client.get_assertion(RP, os.urandom(32))
        require((first.number_of_credentials or 1) == len(visible), "wrong discovery count")
        if phase == "classic":
            require(first.credential["id"] == keys[0].credential_id, "wrong classic credential")
        require(visible == ([-7] if phase == "classic" else [-7, -54]), "credential lost")
        return {"visible": visible}
