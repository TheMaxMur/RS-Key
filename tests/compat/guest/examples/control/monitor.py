# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

import json
import socket
import sys


def call(number, action, **fields):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(sys.argv[1])
        request = dict(v=1, id=number, action=action, **fields)
        sock.sendall(json.dumps(request).encode() + b"\n")
        with sock.makefile("rb") as stream:
            reply = json.loads(stream.readline(65536))
    if reply.get("v") != 1 or reply.get("id") != number or "error" in reply:
        raise SystemExit(reply)
    return reply["result"]


state = call(1, "capabilities")
print(state)
print(call(2, "events", session=state["session"], after=state["seq"], timeout=5))
