# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""An owned guest lives across decisions made by the test."""

import json
from pathlib import Path
import tempfile
import threading
import time

from rs_key.device import DeviceError
from .results import _round


class Pending:
    def __init__(self, guest, number):
        self.guest, self.number = guest, number

    def wait(self, timeout=None):
        return self.guest._finish(self, timeout)


class Guest:
    def __init__(self, session, timeout, options):
        if session.backend == "both":
            raise ValueError("use one session per guest")
        self.session = session
        self.timeout = session.timeout if timeout is None else timeout
        self.options = options
        self.path = Path(tempfile.mkdtemp(dir=session.root, prefix="guest-"))
        self.number = 1
        self.closed = False
        self.run = self.pending = None
        self.lock = threading.Lock()
        self.stop = threading.Event()

    def __enter__(self):
        if self.run or self.closed:
            raise DeviceError("state", "guest already used")
        self.end = time.monotonic() + self.timeout
        self.run = self.session._start(["guest"], self.timeout,
                                       [*self.options, "--guest-channel", str(self.path)])
        self._await_file(self.path / "ready", self.end)
        return self

    def _await_file(self, path, end):
        try:
            while True:
                if self.stop.is_set():
                    raise DeviceError("cancelled", "guest stopped")
                if self.run.process.poll() is not None:
                    for row in self.run.wait():
                        row.check()
                    raise DeviceError("lost", "guest exited before replying")
                if time.monotonic() >= end:
                    raise TimeoutError("guest deadline expired")
                if path.is_file():
                    return
                self.stop.wait(0.05)
        except BaseException:
            self.cancel()
            raise

    def _submit(self, argv):
        if self.closed or not self.run:
            raise DeviceError("state", "guest is not running")
        if self.pending:
            raise DeviceError("busy", "guest command pending")
        data = json.dumps(argv, ensure_ascii=False).encode()
        if len(data) > 65536:
            raise ValueError("guest argument list exceeds 64 KiB")
        temp = self.path / "request.tmp"
        temp.write_bytes(data)
        temp.replace(self.path / f"request-{self.number}")

    def start(self, argv):
        if (not isinstance(argv, (list, tuple)) or not argv or
                not all(isinstance(arg, str) and "\0" not in arg for arg in argv)):
            raise ValueError("provide a guest argument list")
        with self.lock:
            self._submit(argv)
            self.pending = Pending(self, self.number)
            return self.pending

    def exec(self, argv, *, timeout=None):
        return self.start(argv).wait(timeout)

    def _finish(self, pending, timeout):
        with self.lock:
            if pending is not self.pending:
                raise DeviceError("stale", "result already consumed")
            end = self.end if timeout is None else min(self.end, time.monotonic() + timeout)
            path = self.path / str(self.number) / "result.json"
            self._await_file(path, end)
            result = _round(path, self.session.backend, self.number, self.session.transport)
            if time.monotonic() >= end:
                self.cancel()
                raise TimeoutError("reading guest result")
            self.pending = None
            self.number += 1
            if result.code or result.kind != "client":
                self.session._failed = True
            return result

    def cancel(self):
        self.stop.set()
        self.closed = True
        if self.run:
            self.run.cancel()

    def close(self):
        if self.closed:
            return
        try:
            self._submit(None)
            for row in self.run.wait(timeout=max(0, self.end - time.monotonic())):
                row.check()
            self.closed = True
        except BaseException:
            self.cancel()
            raise

    def __exit__(self, exc, value, traceback):
        if exc:
            self.cancel()
        else:
            self.close()
