# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""End-to-end CTAP operations through the Linux guest's HID device."""

import os
from hashlib import sha256

from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

from . import signatures

RP = "rs-key.example.com"
SUITES = {"fido2": (-7, -35, -36, -8), "pqc": tuple(signatures.MLDSA),
          "composite": tuple(signatures.COMPOSITE)}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def open_token(path):
    devices = [d for d in CtapHidDevice.list_devices()
               if os.fsdecode(d.descriptor.path) == path]
    require(len(devices) == 1, "expected one attached FIDO authenticator")
    return devices[0]


def sign(ctap, alg, vectors):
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
    result = signatures.checked(credential.public_key, signed, assertion.signature)
    if vectors is not None:
        vectors.append(signatures.vector(credential.public_key, signed, assertion.signature))
    return result


def run(path, suite, vectors=None):
    with open_token(path) as device:
        client = Ctap2(device)
        algorithms = [entry["alg"] for entry in client.get_info().algorithms]
        required = SUITES[suite]
        require(set(required) <= set(algorithms), f"{suite} not advertised: {algorithms}")
        return {"algorithms": algorithms,
                "assertions": [sign(client, alg, vectors) for alg in required]}


def webauthn(path, policy="discouraged"):
    from fido2.client import DefaultClientDataCollector, Fido2Client
    from fido2.server import Fido2Server
    from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity

    with open_token(path) as device:
        client = Fido2Client(device, DefaultClientDataCollector("https://" + RP))
        server = Fido2Server(PublicKeyCredentialRpEntity(id=RP, name="RS-Key Lab"))
        user = PublicKeyCredentialUserEntity(id=os.urandom(16), name="lab")
        options, state = server.register_begin(user, user_verification=policy)
        registration = client.make_credential(options.public_key)
        auth = server.register_complete(state, registration)
        creds = [auth.credential_data]
        options, state = server.authenticate_begin(creds, user_verification=policy)
        assertion = client.get_assertion(options.public_key).get_response(0)
        verified = server.authenticate_complete(state, creds, assertion)
        require(verified.credential_id == creds[0].credential_id, "wrong WebAuthn credential")
        return dict(registered=True, authenticated=True, policy=policy,
                    registration_flags=int(auth.flags), assertion_flags=int(assertion.response.authenticator_data.flags))
