# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional standard-library client for a running RS-Key Lab session."""

import itertools
import json
import os
from pathlib import Path
import socket
import time


LIMIT = 65536
IDS = itertools.count(1)


def default_socket():
    return Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / f"rs-key-{os.getuid()}" / "control"


class Device:
    def __init__(self, path=None):
        self.socket = path or os.environ.get("RSK_LAB_CONTROL") or default_socket()

    def request(self, action, **fields):
        identity = next(IDS)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(420)
            sock.connect(str(self.socket))
            sock.sendall(json.dumps(dict(v=1, id=identity, action=action, **fields)).encode() + b"\n")
            with sock.makefile("rb") as stream:
                reply = json.loads(stream.readline(LIMIT))
        if reply.get("id") != identity or reply.get("v") != 1:
            raise RuntimeError("invalid control reply")
        if "error" in reply:
            raise RuntimeError(reply["error"]["message"])
        return reply["result"]

    def status(self):
        return self.request("status")

    def wait_for_touch(self, timeout=30):
        deadline = time.monotonic() + timeout
        while not (status := self.status())["waiting"]:
            if time.monotonic() >= deadline:
                raise TimeoutError("no pending user presence request")
            time.sleep(0.1)
        self.pending = status["request"]
        return self.pending

    def reset(self):
        return self.request("reset")

    def wait_ready(self, timeout=90):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                status = self.status()
                if status["ready"]:
                    return status
            except (FileNotFoundError, ConnectionRefusedError):
                pass
            time.sleep(0.1)
        raise TimeoutError("device did not become ready")

    def touch(self):
        return self.request("touch", request=getattr(self, "pending", None) or self.status()["request"])

    def power_cycle(self):
        return self.request("power-cycle")

    def disconnect(self):
        return self.request("disconnect")

    def connect(self):
        return self.request("connect")
