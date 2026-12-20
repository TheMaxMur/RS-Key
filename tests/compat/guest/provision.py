# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Client for one new virtual key in an isolated Lab guest."""

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import struct


def fido(hid, config, check):
    from fido2.ctap2 import Ctap2, ClientPin, Config
    from fido2.hid import open_device

    with open_device(hid.encode() if os.name == "nt" else hid) as device:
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


class CardError(RuntimeError):
    pass


def exchange(outgoing, incoming, seq, kind, payload=b""):
    packet = struct.pack("<BIBB3x", kind, len(payload), 0, seq) + payload
    if outgoing.write(packet, timeout=10000) != len(packet):
        raise CardError("short CCID write")
    for _ in range(60):
        reply = bytes(incoming.read(3072, timeout=10000))
        if (len(reply) < 10 or reply[0] != 0x80 or reply[5:7] != bytes([0, seq])
                or int.from_bytes(reply[1:5], "little") != len(reply) - 10):
            raise CardError("invalid CCID response")
        status = reply[7] & 0xC0
        if status == 0x80:
            continue
        if status or reply[9]:
            raise CardError("failed or chained CCID response")
        return reply[10:]
    raise CardError("CCID transaction did not finish")


@contextmanager
def channel():
    import usb.core
    import usb.util

    bus, address = map(int, Path(os.environ["RSK_LAB_USB"]).parts[-2:])
    key = usb.core.find(idVendor=0x1209, idProduct=0xF1D2, bus=bus, address=address)
    if key is None:
        raise CardError("missing virtual USB device")
    try:
        interface, = [i for i in key.get_active_configuration() if i.bInterfaceClass == 0x0B]
        bulk = {usb.util.endpoint_direction(e.bEndpointAddress): e for e in interface
                if usb.util.endpoint_type(e.bmAttributes) == usb.util.ENDPOINT_TYPE_BULK}
        endpoints = bulk[usb.util.ENDPOINT_OUT], bulk[usb.util.ENDPOINT_IN]
        exchange(*endpoints, 0, 0x62)
        yield endpoints
    finally:
        usb.util.dispose_resources(key)


def cards(settings, check, endpoints):
    seq = 0

    def send(ins, p1, p2, data):
        nonlocal seq
        seq += 1
        response = b"\x00" if ins in (0xA4, 0xA3) else b""
        apdu = bytes([0, ins, p1, p2, len(data)]) + data + response
        reply = exchange(*endpoints, seq, 0x6F, apdu)
        if reply[-2:] != b"\x90\x00":
            raise CardError(f"card refused INS {ins:02x}")
        return reply[:-2]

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


def prepare(hid, settings, check):
    if "fido" in settings:
        fido(hid, settings["fido"], check)
    if settings.keys() & {"piv", "openpgp", "oath"}:
        with channel() as endpoints:
            cards(settings, check, endpoints)


if __name__ == "__main__":
    try:
        prepare(os.environ["RSK_LAB_HID"], json.loads(Path("/lab/setup.json").read_bytes()),
                sys.argv[1] == "verify")
    except Exception as error:
        # A client library exception may contain a request or credential.
        detail = str(error) if isinstance(error, CardError) else type(error).__name__
        print("Device preparation failed:", detail, file=sys.stderr)
        sys.exit(1)
