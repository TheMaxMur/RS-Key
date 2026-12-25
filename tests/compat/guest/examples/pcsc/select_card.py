# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

import os
from smartcard.System import readers

name = os.environ["CFBK_TEST_READER"]
reader, = [r for r in readers() if str(r) == name]
connection = reader.createConnection()
connection.connect()
try:
    aid = bytes.fromhex("a000000308000010000100")
    _, first, second = connection.transmit([0, 0xA4, 4, 0, len(aid), *aid])
    if (first, second) != (0x90, 0):
        raise SystemExit(f"SELECT failed {first:02x}{second:02x}")
    print(name, "9000")
finally:
    connection.disconnect()
