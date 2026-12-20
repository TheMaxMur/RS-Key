# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Create one key or borrow a running owner from an existing application."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from .device import Device, LabError


def _launcher(name):
    # CreateProcess does not search for a .cmd. Run the package entry point
    # directly so profile paths remain individual arguments, even with spaces.
    if sys.platform == "win32" and name == "rsk-emu":
        paths = (Path(folder) / "rsk-emu.cmd" for folder in os.get_exec_path() if Path(folder).is_absolute())
        name = next((path for path in paths if path.is_file()), None)
        if name is None:
            raise LabError("launcher", "put the Windows folder containing rsk-emu.cmd on PATH")
    path = Path(name)
    if path.name.lower() == "rsk-emu.cmd":
        path = path.with_name("emulator.py")
    return [sys.executable, "-B", path] if path.suffix == ".py" else [name]


class Emulator:
    def __init__(self, backend="native", *, launcher="rsk-emu", control=None, profile=None, store=None,
                 restore=None, secrets=None, board=None, features=None, auto=False, pcsc=False,
                 free_button=False, timeout=420):
        self.launcher = launcher
        self.control = Path(control) if control else None
        self.store = store
        self.timeout = timeout
        self.key = self._directory = self._session = None
        if features is not None and not isinstance(features, str):
            features = ",".join(features) or None
        self.options = ["--backend", backend, "--timeout", str(timeout)]
        for field, value in (("profile", profile), ("store", store), ("restore", restore),
                             ("secrets", secrets), ("board", board), ("features", features)):
            if value is not None:
                self.options.extend(["--" + field, str(value)])
        for flag, enabled in (("auto", auto), ("wait-pcsc", pcsc), ("free-button", free_button)):
            if enabled:
                self.options.append("--" + flag)
        self.borrowed = False

    @classmethod
    def attach(cls, control):
        owner = cls(control=control)
        owner.borrowed = True
        return owner

    def _command(self, *args):
        process = subprocess.run([*_launcher(self.launcher), *args], capture_output=True, timeout=self.timeout + 60)
        if process.returncode:
            raise LabError("launcher", process.stderr.decode(errors="replace").strip())
        return json.loads(process.stdout)

    def __enter__(self) -> Device:
        if self.key:
            raise LabError("state", "already open")
        if not self.control:
            self._directory = tempfile.TemporaryDirectory(prefix="rsk-")
            self.control = Path(self._directory.name) / "key.sock"
        try:
            if not self.borrowed:
                row = self._command("start", "--control", self.control, *self.options)
                self._session = row["session"]
            self.key = Device(self.control)
            row = self.key.status()
            if self._session and row.session != self._session:
                raise LabError("lost", "key owner changed")
            return self.key
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc):
        self.close()

    def close(self):
        key, self.key = self.key, None
        try:
            if key:
                key.close()
        finally:
            if self._session:
                row = key.status()
                if row.session != self._session:
                    raise LabError("lost", "key owner changed")
                key.request("stop", session=row.session, attachment=row.attachment)
                self._session = None
                end = time.monotonic() + 60
                while self.control.exists():
                    if time.monotonic() >= end:
                        raise LabError("timeout", "key did not stop")
                    time.sleep(0.05)
            if self._directory:
                self._directory.cleanup()
                self._directory = self.control = None

    def snapshot(self, destination):
        if self.borrowed or self.key or not self.store:
            raise LabError("state", "snapshot requires an owned, stopped store")
        self._command("snapshot", destination, "--store", self.store)

    def build(self):
        return self._command("build", *self.options)

    def prepare(self, destination):
        return self._command("prepare", destination, *self.options)
