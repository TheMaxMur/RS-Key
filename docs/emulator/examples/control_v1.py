# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Read a running key directly. With --mark, add one step and find its event."""

import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys


LIMIT = 65536


def exchange(path, wire):
    if os.name == "nt":
        pipe = Path(path).read_text(encoding="ascii")
        if not re.fullmatch(r"\\\\\.\\pipe\\rsk-emu-[a-f0-9]{32}", pipe):
            raise ValueError("Unexpected local endpoint")
        with open(pipe, "r+b", buffering=0) as channel:
            if channel.write(wire) != len(wire):
                raise OSError("Incomplete request")
            return channel.readline(LIMIT + 1)

    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(5)
        channel.connect(path)
        channel.sendall(wire)
        with channel.makefile("rb") as stream:
            return stream.readline(LIMIT + 1)


def call(path, number, action, **fields):
    request = dict(v=1, id=number, action=action, **fields)
    wire = json.dumps(request).encode() + b"\n"
    if len(wire) > LIMIT:
        raise ValueError("Request too large")
    line = exchange(path, wire)
    if len(line) > LIMIT or not line.endswith(b"\n"):
        raise ValueError("Incomplete or oversized reply")
    reply = json.loads(line.decode("utf-8"))
    if (reply["v"], reply["id"]) != (1, number) or ("result" in reply) == ("error" in reply):
        raise ValueError("Unexpected reply")
    if "error" in reply:
        error = reply["error"]
        raise RuntimeError(f"{error['code']}: {error['message']}")
    return reply["result"]


def main(name, mark):
    initial = json.loads(subprocess.check_output(["rsk-emu", "status", name], timeout=5))
    path = initial["control"]
    state = call(path, 1, "status")
    session = state["session"]
    if session != initial["session"]:
        raise RuntimeError("Owner changed during discovery")
    print(state["backend"], state["state"], "attachment", state["attachment"])
    if not mark:
        return
    if not {"step", "events"}.issubset(state["actions"]):
        raise RuntimeError("This key cannot mark and read events")
    cursor = state["seq"]
    marker = call(path, 2, "step", session=session, attachment=state["attachment"])["step"]
    number = 3
    while cursor < marker:
        page = call(path, number, "events", session=session, after=cursor)
        number += 1
        if not page:
            raise RuntimeError("No progress towards the marker")
        for row in page:
            if row["session"] != session or row["seq"] != cursor + 1:
                raise RuntimeError("Incomplete history")
            cursor = row["seq"]
            if cursor == marker:
                if row["event"] != "step" or row["step"] != marker:
                    raise RuntimeError("Unexpected event at marker")
                print("Verified step", marker)
                return


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("--mark", action="store_true")
    args = parser.parse_args()
    try:
        main(args.name, args.mark)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"{error}. Check status before trying again.")
