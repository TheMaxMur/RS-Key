# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Reopen the exact FIDO path and PC/SC reader after a local reconnect."""

import argparse
import os
import time

from fido2.ctap2 import Ctap2
from fido2.hid import list_descriptors, open_device
from rs_key import Emulator
from smartcard.System import readers


def hid_path(status):
    if not status.hid:
        raise RuntimeError("Missing FIDO path")
    return status.hid.encode() if os.name == "nt" else status.hid


def probe(status):
    with open_device(hid_path(status)) as device:
        if not Ctap2(device).info.versions:
            raise RuntimeError("Empty GetInfo response")

    matches = [reader for reader in readers() if str(reader) == status.reader]
    if len(matches) != 1:
        raise RuntimeError("Expected one matching PC/SC reader")
    card = matches[0].createConnection()
    card.connect()
    try:
        aid = bytes.fromhex("A000000308000010000100")
        _, sw1, sw2 = card.transmit([0, 0xA4, 4, 0, len(aid), *aid])
        if (sw1, sw2) != (0x90, 0):
            raise RuntimeError(f"PIV SELECT failed: {sw1:02X}{sw2:02X}")
    finally:
        card.disconnect()
    print("Attachment", status.attachment, "GetInfo OK, PIV SELECT 9000")


def wait_removed(old):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        paths = {device.path for device in list_descriptors()}
        if hid_path(old) not in paths and old.reader not in map(str, readers()):
            print("Old HID path and reader gone")
            return
        time.sleep(0.1)
    raise TimeoutError("Host still lists an old interface")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    with Emulator(parser.parse_args().backend, pcsc=True) as key:
        first = key.wait("reader", timeout=30)
        probe(first)
        with key.expect_event("disconnected", timeout=30):
            key.disconnect()
        wait_removed(first)
        key.connect()
        next_status = key.wait("reader", timeout=30)
        if next_status.session != first.session or next_status.attachment <= first.attachment:
            raise RuntimeError("Expected a new connection to the same key")
        probe(next_status)
