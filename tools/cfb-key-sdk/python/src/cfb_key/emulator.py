# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Create one key or borrow a running owner from an existing application."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from .device import Device, DeviceError


def _launcher(name):
    if sys.platform == "win32" and name == "cfbk-emu":
        paths = (Path(folder) / "cfbk-emu.exe" for folder in os.get_exec_path() if Path(folder).is_absolute())
        name = next((path for path in paths if path.is_file()), None)
        if name is None:
            raise DeviceError("launcher", "put the Windows folder containing cfbk-emu.exe on PATH")
    return [name]


class Emulator:
    def __init__(self, backend="native", *, launcher="cfbk-emu", control=None, device=None, snapshot=None, home=None, profile=None, store=None,
                 restore=None, secrets=None, board=None, features=None, auto=False, auto_touch_ms=None, pcsc=False,
                 free_button=False, timeout=420, image=None, record=None, export_only=False, usbredir=None,
                 sudo_usbip=False, cache=None, offline=False, revision=None, build_id=None):
        self.launcher = launcher
        self.home = home
        self._heartbeat = threading.Event()
        self._live = None
        self._name = None
        self.control = Path(control) if control else None
        self.store = store
        self.recording = None
        self.timeout = timeout
        self.key = self._directory = self._session = None
        if features is not None and not isinstance(features, str):
            features = ",".join(features) or None
        self.options = ["--backend", backend, "--timeout", str(timeout)]
        for field, value in (("device", device), ("snapshot", snapshot), ("revision", revision), ("build-id", build_id),
                             ("profile", profile), ("store", store), ("restore", restore),
                             ("secrets", secrets), ("board", board), ("features", features),
                             ("image", image), ("auto-touch-ms", auto_touch_ms), ("cache", cache), ("record", record), ("usbredir", usbredir)):
            if value is not None:
                self.options.extend(["--" + field, str(value)])
        for flag, enabled in (("auto", auto), ("offline", offline), ("wait-pcsc", pcsc), ("free-button", free_button),
                              ("export-only", export_only), ("sudo-usbip", sudo_usbip)):
            if enabled:
                self.options.append("--" + flag)
        self.borrowed = False

    @classmethod
    def attach(cls, control=None, *, name=None, launcher="cfbk-emu", home=None):
        if bool(name) == bool(control):
            raise ValueError("choose name or control")
        owner = cls(control=control, launcher=launcher, home=home)
        owner._name = name
        owner.borrowed = True
        return owner

    def _command(self, *args):
        command = [*_launcher(self.launcher), *args]
        timeout = self.timeout + 60
        env = dict(os.environ, CFBK_EMU_HOME=str(self.home)) if self.home else None
        # A Windows owner can inherit the launcher's pipe handles. Waiting for
        # EOF would block until the very key we are starting has been stopped.
        if sys.platform == "win32" and args[0] == "start":
            with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                process = subprocess.run(command, stdout=out, stderr=err, timeout=timeout, env=env)
                out.seek(0)
                err.seek(0)
                process.stdout, process.stderr = out.read(), err.read()
        else:
            process = subprocess.run(command, capture_output=True, timeout=timeout, env=env)
        if process.returncode and args[0] == "doctor" and process.stdout:
            return json.loads(process.stdout)
        if process.returncode and args[0] == "build" and process.stdout:
            error = DeviceError("build", process.stderr.decode(errors="replace").strip())
            error.results = json.loads(process.stdout)
            raise error
        if process.returncode:
            raise DeviceError("launcher", process.stderr.decode(errors="replace").strip())
        return json.loads(process.stdout)

    def __enter__(self) -> Device:
        if self.key:
            raise DeviceError("state", "already open")
        if self._name:
            status = self._command("status", "--name", self._name)
            self.control = Path(status["control"])
            attached = status["session"]
        if not self.control:
            self._directory = tempfile.TemporaryDirectory(prefix="cfbk-")
            self.control = Path(self._directory.name) / "key.sock"
        try:
            if not self.borrowed:
                flags = []
                if self._directory:
                    self._live = self.control.with_suffix(".live")
                    self._live.touch()
                    self._heartbeat = threading.Event()
                    def beat(stop, path):
                        while not stop.wait(10):
                            try:
                                os.utime(path, None)
                            except FileNotFoundError:
                                break
                    threading.Thread(target=beat, args=(self._heartbeat, self._live), daemon=True).start()
                    flags = ["--supervised"]
                row = self._command("start", "--control", self.control, *flags, *self.options)
                self._session = row["session"]
                if "--device" in self.options and self._directory:
                    self.control = Path(row["control"])
            self.key = Device(self.control)
            self.key.launcher = self.launcher
            row = self.key.status()
            if (self._session and row.session != self._session) or (self._name and row.session != attached):
                raise DeviceError("lost", "key owner changed")
            self.key._session = row.session
            if not self.borrowed:
                self.key._record = row.record
            self.recording = Path(row.record) if row.record else None
            return self.key
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._heartbeat.set()
        key, self.key = self.key, None
        try:
            if key:
                key.close()
        finally:
            if self._session and key:
                row = key.status()
                if row.session != self._session:
                    raise DeviceError("lost", "key owner changed")
                key.request("stop", session=row.session, attachment=row.attachment)
                self._session = None
                end = time.monotonic() + 60
                while self.control.exists():
                    if time.monotonic() >= end:
                        raise DeviceError("timeout", "key did not stop")
                    time.sleep(0.05)
            if self._directory:
                self._directory.cleanup()
                self._directory = self.control = None

    def snapshot(self, destination):
        if self.borrowed or self.key or not self.store:
            raise DeviceError("state", "snapshot requires an owned, stopped store")
        self._command("snapshot", destination, "--store", self.store)

    def doctor(self, *, build=False, source=None, usb=False):
        """Inspect prerequisites. Only usb=True imports a disposable factory key."""
        flags = ["--build"] if build or source is not None else []
        if usb:
            flags.append("--usb")
        if source is not None:
            flags.extend(["--source", str(source)])
        return self._command("doctor", "--json", *flags, *self.options)

    def build(self, *, source=None):
        options = ["--source", source] if source else []
        return self._command("build", *options, *self.options)

    def prepare(self, destination):
        return self._command("prepare", destination, *self.options)
