# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""PC/SC clients run exclusively inside the disposable USB/IP guest."""

from pathlib import Path
import subprocess
import sys
import time

from smartcard.System import readers

from .clients import checked
from .fido import require

PIV_AID = "a000000308000010000100"
TESTS = {"oath": "71_oath.py", "otp": "72_yubico_otp.py"}
SUITES = ("piv", "openpgp", *TESTS)


def wait_reader():
    # USB HID can already be live while pcscd is still enumerating the CCID slot.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        devices = [reader for reader in readers() if "cfb-Key" in str(reader)]
        if devices:
            require(len(devices) == 1, "expected one cfb-Key PC/SC reader")
            return devices[0]
        time.sleep(0.2)
    raise RuntimeError("cfb-Key PC/SC reader did not appear")


def select(reader, aid):
    connection = reader.createConnection()
    connection.connect()
    try:
        name = bytes.fromhex(aid)
        _, sw1, sw2 = connection.transmit([0, 0xA4, 4, 0, len(name), *name])
        require((sw1, sw2) == (0x90, 0), f"SELECT failed: {sw1:02x}{sw2:02x}")
    finally:
        connection.disconnect()


def run(suite):
    reader = wait_reader()
    if suite == "piv":
        select(reader, PIV_AID)
        slots = checked("pkcs11-tool", "--module", "/etc/cfb-key-tests/opensc-pkcs11.so", "--list-slots")
        require(b"cfb-Key" in slots, "OpenSC found no cfb-Key slot")
        return {"selected": True, "pkcs11": True}
    if suite == "openpgp":
        select(reader, "d27600012401")
        home = Path("/root/.gnupg")
        home.mkdir(mode=0o700, exist_ok=True)
        (home / "scdaemon.conf").write_text("disable-ccid\npcsc-driver /etc/cfb-key-tests/libpcsclite.so\n")
        try:
            status = checked("gpg", "--card-status")
            require(b"OpenPGP" in status, "GnuPG did not identify an OpenPGP card")
        finally:
            checked("gpgconf", "--kill", "all")
        return {"selected": True, "gnupg": True}
    subprocess.run([sys.executable, "/tests/" + TESTS[suite]], check=True, timeout=300)
    return {"pcsc": True, "suite": TESTS[suite]}
