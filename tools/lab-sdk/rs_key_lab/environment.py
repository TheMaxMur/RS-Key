# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""An explicitly shared host, independent of application process lifetimes."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import tempfile
import subprocess
import time
from typing import Sequence

from .device import Device, LabError, ProtocolError, bounded, remaining, require_control
from .session import Session
from .waits import Subscription


@dataclass(frozen=True)
class Lab:
    launcher: str = "rs-key-lab"

    def environment(self) -> Environment:
        return Environment(self.launcher)

    def session(self, **options) -> Session:
        return Session(launcher=self.launcher, **options)


class Environment:
    def __init__(self, launcher: str = "rs-key-lab"):
        self.launcher = launcher
        self._keys: dict[str, tuple[Session, subprocess.Popen | None]] = {}
        self._clients = ExitStack()
        self._owners = ExitStack()
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close(*exc)

    def attach_key(self, name: str, control: Path) -> Device:
        if self._closed or not name or name in self._keys:
            raise ValueError("use a unique key name in an open environment")
        session = self._owners.enter_context(Session.attach(control))
        session.device.name = name
        self._keys[name] = session, None
        return session.device

    def add_key(self, name: str, *, backend: str = "native", timeout: int = 180, cancel=None, **options) -> Device:
        if self._closed or not name or name in self._keys or backend not in ("native", "picoem"):
            raise ValueError("choose a unique name and one backend in an open environment")
        if options.pop("transport", "usbip") != "usbip" or "socket" in options:
            raise ValueError("host keys require an owned USB/IP session")
        require_control()
        with ExitStack() as stack:
            session = stack.enter_context(Session(backend, launcher=self.launcher, **options))
            key = session.device
            key.name = name
            args = [self.launcher, "--backend", backend, "--control", str(key.socket),
                    "--timeout", str(timeout), "--store", str(session.store), *session._options()]
            for action in session.require:
                args.extend(["--require-action", action])
            if session.free_button:
                args.append("--free-button")
            elif session.manual:
                args.append("--manual")
            if session.pcsc:
                args.append("--wait-pcsc")
            if session.ui:
                args.append("--ui")
            if session._seed:
                args.extend(["--restore", str(session._seed)])
            if session.trace != "off":
                session.artifacts.mkdir(mode=0o700, parents=True, exist_ok=True)
                root = Path(tempfile.mkdtemp(dir=session.artifacts, prefix="device-"))
                args.extend(["--results", str(root), "--trace", "on"])
                key.trace = root / backend / "1" / "trace.zip"
                if session.trace == "retain-on-failure":
                    stack.push(self._retain(key.trace))
            owner = subprocess.Popen([*args, "device", "serve"], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL)
            stack.callback(self._terminate, owner)

            def alive():
                if owner.poll() is not None:
                    raise LabError("lost", f"key owner exited {owner.returncode}")

            key._running = alive
            try:
                key.wait("reader" if session.pcsc else "hid", timeout, cancel=cancel)
            except (ProtocolError, ConnectionError):
                # The control socket can close just before startup errors reach stderr.
                try:
                    owner.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
                alive()
                raise
            stack.callback(self._stop, key, owner)
            self._keys[name] = session, owner
            self._owners.enter_context(stack.pop_all())
            return key

    def key(self, name: str) -> Device:
        return self._keys[name][0].device

    def start(self, argv: Sequence[str], *, key: str | None = None, **options) -> subprocess.Popen:
        if self._closed:
            raise LabError("state", "environment closed")
        if key is None:
            if len(self._keys) != 1:
                raise ValueError("select a key explicitly")
            key = next(iter(self._keys))
        device = self.key(key)
        status = device.status()
        if not status.usb or not status.hid:
            raise LabError("state", "requested key is disconnected")
        env = dict(options.pop("env", os.environ), RSK_LAB_HID=status.hid,
                   RSK_LAB_BACKEND=status.capabilities.backend, RSK_LAB_CONTROL=str(device.socket))
        for field in ("RSK_LAB_READER", "RSK_LAB_LIVE_HID", "RSK_LAB_OTP_HID", "RSK_LAB_USB"):
            env.pop(field, None)
        if status.reader:
            env["RSK_LAB_READER"] = status.reader
        child = subprocess.Popen(argv, env=env, **options)
        self._clients.callback(self._terminate, child)
        return child

    def run(self, argv: Sequence[str], *, key: str | None = None, timeout: int = 180) -> int:
        child = self.start(argv, key=key)
        try:
            return child.wait(timeout)
        finally:
            self._terminate(child)

    @staticmethod
    def _retain(trace):
        def remove_on_success(exc, value, traceback):
            if exc is None:
                trace.with_name("trace.html").unlink(missing_ok=True)
                trace.unlink(missing_ok=True)
        return remove_on_success

    @staticmethod
    def _terminate(child):
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise LabError("timeout", "forced a child to stop") from None

    @staticmethod
    def _stop(key, owner):
        key.close()
        if owner.poll() is not None:
            raise LabError("lost", f"key owner exited {owner.returncode}")
        if not key.socket.exists():
            raise LabError("lost", "key control socket disappeared")
        key.request("stop")
        if owner.wait(timeout=60):
            raise LabError("cleanup", f"detach failed with exit {owner.returncode}")

    def close(self, *exc):
        if not self._closed:
            self._closed = True
            try:
                self._clients.close()
            finally:
                try:
                    self._owners.__exit__(*(exc or (None, None, None)))
                finally:
                    self._keys.clear()


@dataclass(frozen=True)
class Transition:
    action: str
    event: str
    attachment: int
    elapsed: float
    clock: str = "host-monotonic"


def after(key: Device, event: str, action: str, *, delay: float = 0, timeout: float = 180):
    """Schedule one transport action against a specific attachment."""
    if delay < 0 or action not in {"disconnect", "connect", "power-cycle", "host-reset", "reset", "cancel"}:
        raise ValueError("expected an available transport action and nonnegative delay")
    end = time.monotonic() + timeout
    if action not in bounded(end, None, key.capabilities).actions:
        raise LabError("unsupported", "owner cannot perform this action")
    return Scheduled(key, event, action, delay, remaining(end, None))


class Scheduled(Subscription):
    def __init__(self, key, event, action, delay, timeout):
        self.action, self.delay = action, delay
        self.transition: Transition | None = None
        super().__init__(key, event, self.perform, once=True, timeout=timeout)

    def perform(self, row):
        start = time.monotonic()
        if self.stop.wait(min(self.delay, remaining(self.end, self.stop))):
            raise LabError("cancelled", "scheduled action cancelled")
        status = bounded(self.end, self.stop, self.key.status)
        if (row.session, row.attachment) != (status.session, status.attachment):
            raise LabError("stale", "scheduled action belongs to a previous attachment")
        bounded(self.end, self.stop, self.key.request, self.action, session=row.session, attachment=row.attachment)
        self.transition = Transition(self.action, row.event, row.attachment, time.monotonic() - start)
