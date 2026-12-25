# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Guest owner operations. Only the launcher has access to QMP."""

import json
import socket
import time


def read_reply(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise RuntimeError("invalid guest response")
    return json.loads(path.read_text())


def plug(work, connected):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(30)
        sock.connect(str(work / "qmp"))
        with sock.makefile("rb") as stream:
            def receive():
                return json.loads(stream.readline(65536))

            def send(command, **args):
                sock.sendall(json.dumps(dict(execute=command, arguments=args)).encode() + b"\n")
                while True:
                    message = receive()
                    if "error" in message:
                        raise RuntimeError(message["error"]["desc"])
                    if "return" in message:
                        return

            if "QMP" not in receive():
                raise RuntimeError("missing QMP greeting")
            send("qmp_capabilities")
            if connected:
                address = dict(type="unix", data=dict(path=str(work / "usb.sock")))
                send("chardev-add", id="key", backend=dict(type="socket", data=dict(addr=address, server=False)))
                send("device_add", driver="usb-redir", bus="cfbkusb.0", chardev="key", id="cfbkkey")
            else:
                send("device_del", id="cfbkkey")


class GuestUSB:
    def __init__(self, device):
        self.device = device
        self.serial = 0

    def operation(self, action):
        work = self.device.work
        self.serial += 1
        path = work / "input" / f"op-{self.serial}"
        reply = work / "output" / f"ack-{self.serial}"
        if self.device.redir and action in ("connect", "disconnect"):
            plug(work, action == "connect")
        temp = path.with_suffix(".tmp")
        temp.write_text(action)
        temp.replace(path)
        deadline = time.monotonic() + 100
        while not reply.exists():
            if time.monotonic() > deadline:
                raise TimeoutError("guest USB operation timed out")
            if self.device.finished.is_set():
                raise RuntimeError("guest session ended")
            time.sleep(0.05)
        result = read_reply(reply)
        if "error" in result:
            raise RuntimeError(result["error"])
        return result
