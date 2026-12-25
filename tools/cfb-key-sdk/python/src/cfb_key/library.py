# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Named state is managed by the emulator. SDK clients only retain references."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .emulator import Emulator, _launcher
from .device import DeviceError


class Library:
    def __init__(self, *, home=None, launcher="cfbk-emu"):
        self.home = Path(home).absolute() if home else None
        self.launcher = launcher
        self._temporary = None
        self._closed = False

    @classmethod
    def temporary(cls, **kwargs):
        value = cls._allocate(**kwargs)
        value._initialize()
        return value

    @classmethod
    def _allocate(cls, **kwargs):
        temp = tempfile.TemporaryDirectory(prefix="cfbkeys-")
        home = Path(temp.name)
        # Windows Temp can grant inherited access. Only the emulator sets
        # the private ACL on a new library, never on a caller's directory.
        value = cls(home=home / "keys" if sys.platform == "win32" else home, **kwargs)
        value._temporary = temp
        return value

    def _initialize(self):
        if self._temporary and sys.platform == "win32":
            try:
                self.list()
            except BaseException:
                self._temporary.cleanup()
                raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self._temporary and not self._closed:
            if any(row.get("process") for row in self.list()):
                raise DeviceError("busy", "stop all keys in this library first")
            self._temporary.cleanup()
            self._closed = True

    def _invoke(self, *args):
        if self._closed:
            raise DeviceError("state", "library closed")
        env = dict(os.environ, CFBK_EMU_HOME=str(self.home)) if self.home else None
        result = subprocess.run([*_launcher(self.launcher), *args], env=env, capture_output=True, timeout=480)
        if result.returncode:
            raise DeviceError("library", result.stderr.decode(errors="replace").strip())
        return json.loads(result.stdout)

    def list(self):
        return self._invoke("list")

    def snapshots(self):
        return self._invoke("snapshot", "list")

    def profiles(self):
        return self._invoke("profile", "list")

    def import_profile(self, path, name):
        return self._invoke("profile", "import", path, name)

    def delete_profile(self, name, *, confirm=False):
        if not confirm:
            raise ValueError("use confirm=True to delete")
        return self._invoke("profile", "delete", name, "--yes")

    def import_state(self, path, name):
        return self._invoke("import", path, name)

    def create(self, name, *, snapshot=None, **options):
        args = Emulator(snapshot=snapshot, **options).options
        return SavedDevice(self, self._invoke("create", name, *args))

    def start(self, **options):
        if self._closed:
            raise DeviceError("state", "library closed")
        return Emulator(launcher=self.launcher, home=self.home, **options)

    def get(self, name):
        for row in self.list():
            if row.get("id") and (row["id"] == name or row["name"].lower() == name.lower()):
                return SavedDevice(self, row)
        raise DeviceError("not_found", "unknown saved device")

    def snapshot(self, name):
        return Snapshot(self, self._invoke("snapshot", "show", name))


class _Reference:
    def __init__(self, library, info):
        self.library = library
        self.info = info
        self.id = info["id"]

    def _launch(self, **options):
        return self.library.start(**options)

    def export(self, destination):
        flags = ["--snapshot"] if isinstance(self, Snapshot) else []
        return self.library._invoke("export", self.id, *flags, "--output", destination)

    def rename(self, name):
        flags = ["snapshot"] if isinstance(self, Snapshot) else []
        self.info = self.library._invoke(*flags, "rename", self.id, name)

    def delete(self, *, confirm=False):
        if not confirm:
            raise ValueError("use confirm=True to delete")
        flags = ["snapshot"] if isinstance(self, Snapshot) else []
        return self.library._invoke(*flags, "delete", self.id, "--yes")


class SavedDevice(_Reference):
    def start(self, **options):
        return self._launch(device=self.id, **options)

    def snapshot(self, name):
        return Snapshot(self.library, self.library._invoke("snapshot", "create", self.id, name))

    def clone(self, name):
        return SavedDevice(self.library, self.library._invoke("clone", self.id, name))

    def restore(self, name, *, confirm=False):
        if not confirm:
            raise ValueError("use confirm=True to replace persistent state")
        return self.library._invoke("restore", self.id, "--snapshot", name, "--yes")


class Snapshot(_Reference):
    def describe(self, text):
        self.info = self.library._invoke("snapshot", "describe", self.id, text)

    def fork(self, **options):
        return self._launch(snapshot=self.id, **options)

    def create(self, name):
        return self.library.create(name, snapshot=self.id)
