# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Local command owner. The owner socket grants the launcher's OS privileges."""

from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import threading
import uuid

from device import snapshot
from state import Fault


class Owner:
    def __init__(self, path):
        self.address = path
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.child = self.job = self.results = None

    def status(self):
        return dict(actions=["status", "capabilities", "start", "wait", "cancel", "snapshot", "restore", "stop"],
                    job=self.job, results=self.results,
                    status=self.child.poll() if self.child else None)

    def action(self, name, request, limited=False):
        if limited:
            raise Fault("forbidden", "owner access required")
        if name == "wait":
            return self.wait(request)
        with self.lock:
            if self.stopped.is_set():
                raise Fault("state", "owner stopping")
            if name in ("status", "capabilities"):
                return self.status()
            if name == "cancel":
                self.current(request)
                if self.child.poll() is None:
                    self.child.terminate()
            elif name == "stop":
                self.stopped.set()
            elif self.child and self.child.poll() is None:
                raise Fault("busy", "wait for the current command to finish")
            elif name in ("snapshot", "restore"):
                snapshot(Path(request["source"]), Path(request["destination"]))
            elif name == "start":
                self.start(request["argv"])
            else:
                raise Fault("unsupported", "unknown owner operation")
            return self.status()

    def start(self, argv):
        from lab import parse
        if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
            raise Fault("invalid", "expected argv strings")
        try:
            args = parse(argv)
        except SystemExit as error:
            raise Fault("invalid", "invalid launcher arguments") from error
        if args.command not in ("run", "exec", "with-key") or not args.results:
            raise Fault("invalid", "start needs --results and a command")
        self.child = subprocess.Popen([sys.executable, "-B", str(Path(__file__).with_name("lab.py")), *argv],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        self.job = uuid.uuid4().hex
        self.results = str(args.results.absolute())

    def current(self, request):
        if not self.child or request.get("job") != self.job:
            raise Fault("stale", "expected the current job")

    def wait(self, request):
        with self.lock:
            self.current(request)
            child = self.child
        timeout = request.get("timeout", 30)
        if type(timeout) not in (int, float) or not 0 <= timeout <= 30:
            raise Fault("invalid", "timeout must be between 0 and 30")
        child.wait(timeout=timeout)
        with self.lock:
            self.current(request)
            return self.status()


def serve(path):
    from control import start_server
    if not path:
        raise ValueError("service requires --control PATH")
    owner = Owner(path)
    with ExitStack() as stack:
        try:
            start_server(owner, stack)
            owner.stopped.wait()
        finally:
            with owner.lock:
                owner.stopped.set()
                if owner.child and owner.child.poll() is None:
                    owner.child.terminate()
                    owner.child.wait()
    return 0
