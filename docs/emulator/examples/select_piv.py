# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Select PIV on the PC/SC reader of one locally attached RS-Key instance."""

import json
import subprocess
import sys

from smartcard.System import readers

name = sys.argv[1] if len(sys.argv) > 1 else "alice"
status = json.loads(subprocess.check_output(["rsk-emu", "status", name]))
if not status["ready"] or not status["reader"]:
    sys.exit(f"{name} needs a local reader. Start with --wait-pcsc")

matches = [reader for reader in readers() if str(reader) == status["reader"]]
if len(matches) != 1:
    sys.exit("Expected one matching PC/SC reader. Check the current connection")

card = matches[0].createConnection()
card.connect()
try:
    aid = bytes.fromhex("A000000308000010000100")
    _, sw1, sw2 = card.transmit([0, 0xA4, 4, 0, len(aid), *aid])
    print(f"PIV SELECT: {sw1:02X}{sw2:02X}")
    if (sw1, sw2) != (0x90, 0):
        sys.exit("PIV selection failed")
finally:
    card.disconnect()
