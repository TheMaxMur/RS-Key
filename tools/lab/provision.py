# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Client for one new virtual key in an isolated Lab guest."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import sys


def fido(hid, config, check):
    from fido2.ctap2 import Ctap2, ClientPin, Config
    from fido2.hid import open_device

    with open_device(hid) as device:
        client = Ctap2(device)
        if not check:
            if client.info.options.get("clientPin") is not False:
                raise RuntimeError("expected an unconfigured FIDO PIN")
            pin = ClientPin(client)
            pin.set_pin(config["pin"])
            if "always_uv" in config or "min_pin_length" in config:
                # The set-PIN operation changed authenticatorGetInfo.
                client = Ctap2(device)
                pin = ClientPin(client)
                token = pin.get_pin_token(config["pin"], ClientPin.PERMISSION.AUTHENTICATOR_CFG)
                policy = Config(client, pin.protocol, token)
                if "always_uv" in config and client.info.options.get("alwaysUv") != config["always_uv"]:
                    policy.toggle_always_uv()
                if "min_pin_length" in config:
                    policy.set_min_pin_length(min_pin_length=config["min_pin_length"])
        info = client.get_info()
        if (not info.options.get("clientPin") or
                ("always_uv" in config and info.options.get("alwaysUv") != config["always_uv"]) or
                ("min_pin_length" in config and info.min_pin_length != config["min_pin_length"])):
            raise RuntimeError("FIDO settings mismatch")


def tlv(tag, data):
    return bytes([tag, len(data)]) + data


def fields(data):
    while data:
        if len(data) < 2 or data[1] > len(data) - 2:
            raise ValueError("invalid OATH response")
        size = data[1] + 2
        yield data[0], data[2:size]
        data = data[size:]


def oath(send, data, password, check):
    info = dict(fields(data))
    key = hashlib.pbkdf2_hmac("sha1", password.encode(), info[0x71], 1000, 16)
    challenge = os.urandom(8)
    proof = hmac.digest(key, challenge, "sha1")
    if check:
        response = hmac.digest(key, info[0x74], "sha1")
        reply = send(0xA3, 0, 0, tlv(0x75, response) + tlv(0x74, challenge))
        if not hmac.compare_digest(dict(fields(reply))[0x75], proof):
            raise RuntimeError("OATH verification failed")
    else:
        send(0x03, 0, 0, tlv(0x73, b"\x01" + key) + tlv(0x74, challenge) + tlv(0x75, proof))


def cards(settings, check):
    from smartcard.System import readers

    reader, = [r for r in readers() if str(r) == os.environ["RSK_LAB_READER"]]
    connection = reader.createConnection()
    connection.connect()

    def send(ins, p1, p2, data):
        body, sw1, sw2 = connection.transmit([0, ins, p1, p2, len(data), *data])
        if (sw1, sw2) != (0x90, 0):
            raise RuntimeError(f"card status {sw1:02x}{sw2:02x}")
        return bytes(body)

    try:
        # Only the factory state of a fresh, disposable emulator is supported.
        for app, aid, refs in (
            ("piv", "a000000308000010000100", {"pin": 0x80, "puk": 0x81}),
            ("openpgp", "d27600012401", {"user_pin": 0x81, "admin_pin": 0x83}),
        ):
            if app not in settings:
                continue
            send(0xA4, 4, 0, bytes.fromhex(aid))
            for field, value in settings[app].items():
                new = value.encode()
                old = b"12345678" if field in ("puk", "admin_pin") else b"123456"
                if app == "piv":
                    if len(new) > 8:
                        raise ValueError("invalid PIV length")
                    old, new = old.ljust(8, b"\xff"), new.ljust(8, b"\xff")
                if not check:
                    send(0x24, 0, refs[field], old + new)
                elif field != "puk":
                    send(0x20, 0, refs[field], new)
        if "oath" in settings:
            data = send(0xA4, 4, 0, bytes.fromhex("a0000005272101"))
            oath(send, data, settings["oath"]["password"], check)
    finally:
        connection.disconnect()


def prepare(hid, settings, check):
    if "fido" in settings:
        fido(hid, settings["fido"], check)
    if settings.keys() & {"piv", "openpgp", "oath"}:
        cards(settings, check)


if __name__ == "__main__":
    try:
        prepare(os.environ["RSK_LAB_HID"], json.loads(Path("/lab/setup.json").read_bytes()),
                sys.argv[1] == "verify")
    except Exception as error:
        # A client library exception may contain a request or credential.
        print("Device preparation failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
