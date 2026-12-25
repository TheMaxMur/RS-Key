# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Independent consumer of the virtual guest's HID and PC/SC interfaces."""

import json
import os
import secrets
import sys
from hashlib import sha256

from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import open_device

RP = "verification.example.org"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def flags(auth):
    require(auth.rp_id_hash == sha256(RP.encode()).digest(), "unexpected RP")
    require(auth.is_user_present() and auth.is_user_verified(), "missing UP/UV")
    return int(auth.flags)


def verified(client, pin=None):
    permissions = ClientPin.PERMISSION
    auth = ClientPin(client)
    allowed = permissions.MAKE_CREDENTIAL | permissions.GET_ASSERTION

    def params(permission):
        if pin is None:
            token = auth.get_uv_token(permission, RP)
        else:
            token = auth.get_pin_token(pin, permission, RP)
        challenge = os.urandom(32)
        return challenge, dict(pin_uv_protocol=auth.protocol.VERSION,
                               pin_uv_param=auth.protocol.authenticate(token, challenge))

    challenge, options = params(allowed)
    created = client.make_credential(challenge, {"id": RP}, {"id": os.urandom(16), "name": "lab"},
                                     [{"type": "public-key", "alg": -7}], **options)
    registration = flags(created.auth_data)
    key = created.auth_data.credential_data
    challenge, options = params(permissions.GET_ASSERTION)
    signed = client.get_assertion(RP, challenge, [{"type": "public-key", "id": key.credential_id}], **options)
    assertion = flags(signed.auth_data)
    key.public_key.verify(bytes(signed.auth_data) + challenge, signed.signature)
    return dict(method="client" if pin else "internal", registration=registration,
                assertion=assertion, verified=True)


def client_pin(client):
    from fido2.ctap import CtapError

    def fresh():
        return "".join(secrets.SystemRandom().sample("0123456789", 10))

    pin = fresh()
    ClientPin(client).set_pin(pin)
    client = Ctap2(client.device)
    try:
        ClientPin(client).get_pin_token(pin[:-1] + str((int(pin[-1]) + 1) % 10),
                                        ClientPin.PERMISSION.GET_ASSERTION, RP)
    except CtapError as error:
        require(error.code == CtapError.ERR.PIN_INVALID, "unexpected PIN response")
    else:
        raise RuntimeError("invalid test input accepted")
    new = fresh()
    ClientPin(client).change_pin(pin, new)
    return dict(incorrect="PIN_INVALID", changed=True, **verified(client, new))


def pin_policy(client, policy):
    from fido2.ctap import CtapError

    floor = 4 if policy == "default" else 6
    require(client.info.min_pin_length == floor, "unexpected PIN floor")
    require(client.info.options["clientPin"] is False, "need a fresh key")
    candidate = "".join(secrets.SystemRandom().sample("abcdefghjkmnpqrstuvwxyz", 8))
    if policy != "default":
        refused = candidate if policy == "pinplus" else candidate[:4]
        try:
            ClientPin(client).set_pin(refused)
        except CtapError as error:
            require(error.code == CtapError.ERR.PIN_POLICY_VIOLATION, "unexpected policy response")
        else:
            raise RuntimeError("PIN policy was not enforced")
        require(not client.get_info().options["clientPin"], "rejected PIN installed")
    pin = candidate[:4] if policy == "default" else candidate + "7K"
    ClientPin(client).set_pin(pin)
    require(client.get_info().options["clientPin"], "accepted PIN missing")
    return dict(policy=policy, minimum=floor, rejected=policy != "default", configured=True)


def secure(applet):
    from smartcard.System import readers
    from smartcard.pcsc.PCSCPart10 import getFeatureRequest, hasFeature, FEATURE_VERIFY_PIN_DIRECT

    reader, = [r for r in readers() if str(r) == os.environ["CFBK_TEST_READER"]]
    connection = reader.createConnection()
    connection.connect()
    try:
        code = hasFeature(getFeatureRequest(connection), FEATURE_VERIFY_PIN_DIRECT)
        if applet == "button":
            require(not code, "unexpected pinpad")
            return dict(pinpad=False)
        require(code, "driver has no FEATURE_VERIFY_PIN_DIRECT")
        aid, ref = {"piv": ("a000000308000010000100", 0x80), "openpgp": ("d27600012401", 0x82)}[applet]
        select = bytes.fromhex(aid)
        _, sw1, sw2 = connection.transmit([0, 0xA4, 4, 0, len(select), *select, 0])
        require((sw1, sw2) == (0x90, 0), "SELECT failed")
        header = [0, 0, 0x82, 0, 0, 6, 0x7f, 2, 1, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]
        result = connection.control(code, [*header, 0, 0x20, 0, ref])
        require(bytes(result) == bytes.fromhex("9000"), "on-device VERIFY failed")
        return dict(applet=applet, verify="direct", sw="9000")
    finally:
        connection.disconnect()


def main(scenario):
    from fido2.ctap import CtapError

    if scenario in ("piv", "openpgp", "button"):
        return secure(scenario)
    with open_device(os.environ["CFBK_TEST_HID"]) as device:
        client = Ctap2(device)
        if scenario == "client":
            return client_pin(client)
        if scenario in ("default", "strong-pin", "pinplus"):
            return pin_policy(client, scenario)
        require(scenario in ("internal", "deny") and client.info.options.get("uv"), "built-in UV unavailable")
        if scenario == "deny":
            try:
                ClientPin(client).get_uv_token(ClientPin.PERMISSION.GET_ASSERTION, RP)
            except CtapError as error:
                require(error.code == CtapError.ERR.OPERATION_DENIED, "expected an explicit refusal")
                return dict(method="internal", outcome="OPERATION_DENIED")
            raise RuntimeError("unexpected UV authorization after refusal")
        return verified(client)


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1])))
