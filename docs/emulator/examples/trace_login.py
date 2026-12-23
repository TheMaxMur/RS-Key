# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Match the FIDO client's requests and replies between two test markers."""

import argparse
from pathlib import Path
import subprocess
import sys

from rs_key import Emulator


def exchanges(key, start, cursor, end):
    pending = {}
    seen = []
    while cursor < end:
        page = key.request("events", session=start.session, after=cursor)
        if not page:
            raise RuntimeError("Missing end marker")
        for row in page:
            cursor += 1
            if (row["session"], row["attachment"], row["seq"]) != (
                start.session, start.attachment, cursor
            ):
                raise RuntimeError("Connection changed or events missing")
            if cursor == end:
                if row["event"] != "step" or pending:
                    raise RuntimeError("Incomplete exchange at end marker")
                return seen

            op = row.get("operation")
            if row["event"] == "usb-request" and op in (
                "GetInfo", "MakeCredential", "GetAssertion"
            ):
                pending[cursor] = op
            if row["event"] == "usb-response" and row.get("request_seq") in pending:
                request = row["request_seq"]
                if pending.pop(request) != op or row.get("status_code") != "00":
                    raise RuntimeError(f"Unexpected reply to request {request}")
                print(f"{op} {request} -> {cursor} OK")
                seen.append(op)


def trace(backend):
    client = Path(__file__).with_name("check_key.py")
    with Emulator(backend, auto=True) as key:
        start = key.wait("hid", timeout=30)
        begin = key.step()
        subprocess.run([sys.executable, client, start.hid], check=True, timeout=90)
        seen = exchanges(key, start, begin, key.step())
        if seen != ["GetInfo", "MakeCredential", "GetAssertion"]:
            raise RuntimeError(f"Unexpected FIDO sequence: {seen}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    trace(parser.parse_args().backend)
