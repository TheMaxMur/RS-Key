# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Control API v1 over a dedicated docker exec pipe. No TCP or shared socket."""

from contextlib import contextmanager, ExitStack, suppress
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import rskey

SOCKET = "/tmp/key/control"


def serve():
    while True:
        frame = sys.stdin.buffer.readline(rskey.LIMIT + 1)
        if not frame:
            return 0
        if not frame.endswith(b"\n") or len(frame) > rskey.LIMIT:
            raise ValueError("invalid bridge frame")
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(420)
            while not Path(SOCKET).is_socket():
                time.sleep(0.1)
            try:
                sock.connect(SOCKET)
                sock.sendall(frame)
                with sock.makefile("rb") as stream:
                    reply = stream.readline(rskey.LIMIT + 1)
            except (ConnectionResetError, ConnectionRefusedError, BrokenPipeError, FileNotFoundError):
                reply = b""
        if not reply:
            request = json.loads(frame)
            reply = json.dumps(dict(v=1, id=request["id"], error=dict(
                code="lost", message="device controller disconnected"))).encode() + b"\n"
        if not reply.endswith(b"\n") or len(reply) > rskey.LIMIT:
            raise ValueError("invalid bridge response")
        sys.stdout.buffer.write(reply)
        sys.stdout.buffer.flush()


class Proxy:
    def __init__(self, path, process):
        self.address = path
        self.process = process
        self.lock = threading.Lock()

    def action(self, name, request, limited=False):
        from control import INTERRUPTS
        from state import Fault
        data = json.dumps(request).encode() + b"\n"
        # Interrupts cannot queue behind a long keypad operation on the
        # same pipe. Send them over a separate one-shot docker exec.
        if not self.lock.acquire(blocking=name not in INTERRUPTS):
            frame = subprocess.run(self.process.args, input=data, stdout=subprocess.PIPE,
                                   check=True, timeout=420).stdout
        else:
            try:
                self.process.stdin.write(data)
                self.process.stdin.flush()
                frame = self.process.stdout.readline(rskey.LIMIT + 1)
            finally:
                self.lock.release()
        if not frame or len(frame) > rskey.LIMIT:
            raise Fault("lost", "container controller stopped")
        response = json.loads(frame)
        if response.get("id") != request["id"] or response.get("v") != 1:
            raise Fault("invalid", "unexpected bridge response")
        if "error" in response:
            raise Fault(response["error"]["code"], response["error"]["message"])
        return response["result"]


@contextmanager
def child(cmd):
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        yield proc
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        # A final refresh can still be buffered when the owner has exited.
        with suppress(BrokenPipeError):
            proc.stdin.close()
        proc.stdout.close()


def run(argv, args, work):
    from control import start_server
    if args.ui:
        import window
        window.available()
    cid = Path(work) / "cid"
    with ExitStack() as stack:
        owner = stack.enter_context(subprocess.Popen([*argv[:2], "--cidfile", str(cid), *argv[2:]]))
        try:
            while owner.poll() is None and not (cid.is_file() and cid.stat().st_size >= 12):
                time.sleep(0.1)
            if owner.poll() is not None:
                return owner.returncode
            cmd = ["docker", "exec", "-i", cid.read_text().strip(), "/bin/rs-key-lab", "bridge"]
            proc = stack.enter_context(child(cmd))
            path = args.control or rskey.default_socket()
            proxy = Proxy(path, proc)
            proxy.action("status", dict(v=1, id=0, action="status"))
            if owner.poll() is not None:
                return owner.returncode
            start_server(proxy, stack)
            if args.ui:
                view = subprocess.Popen([sys.executable, "-B", str(Path(__file__).with_name("window.py")),
                                         str(path)])
                stack.callback(view.wait, timeout=10)
                stack.callback(view.terminate)
                while owner.poll() is None:
                    if view.poll() is not None:
                        raise InterruptedError("device window closed")
                    time.sleep(0.1)
            return owner.wait()
        finally:
            if owner.poll() is None:
                owner.terminate()
                try:
                    owner.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    # Stay inside the SDK's ten-second grace period. Only
                    # address the ID recorded by this run in its private dir.
                    try:
                        if cid.is_file():
                            identity = cid.read_text().strip()
                            if len(identity) == 64 and all(c in "0123456789abcdef" for c in identity):
                                subprocess.run(["docker", "stop", "--timeout", "1", identity],
                                               timeout=3, check=True, stdout=subprocess.DEVNULL)
                    finally:
                        if owner.poll() is None:
                            owner.kill()
                            owner.wait(timeout=1)
