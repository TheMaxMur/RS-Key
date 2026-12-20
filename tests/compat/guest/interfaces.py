# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Guest-only device nodes for an already running OCI client."""

from pathlib import Path
import os

from reader import device_path, usb_parent


class Interfaces:
    def __init__(self, request):
        self.live = request["controlled"] and request["command"] == "run"
        self.request = request
        self.nodes = {}
        self.user = None
        self.dev = Path("/dev")
        self.aliases = []

    @property
    def directory(self):
        return self.dev / "rs-key"

    @property
    def view(self):
        return self.dev / "rs-key-dev"

    def prepare_view(self):
        # A bind mount of a single device pins its inode across unplug.
        # Expose only standard container nodes and the selected interfaces.
        self.view.mkdir()
        for name in ("null", "zero", "tty", "full", "random", "urandom"):
            os.link(self.dev / name, self.view / name)
        for name in ("pts", "shm", "mqueue", self.directory.name):
            (self.view / name).mkdir()
        for name, target in (("ptmx", "pts/ptmx"), ("fd", "/proc/self/fd"),
                             ("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2")):
            (self.view / name).symlink_to(target)

    def remove(self):
        for key in self.nodes:
            os.environ.pop(key, None)
        self.nodes.clear()
        if self.live:
            for path in self.aliases:
                path.unlink()
            self.aliases.clear()
            for path in self.directory.iterdir():
                path.unlink()

    def install(self, hid, keyboards):
        parent = usb_parent(hid)
        self.nodes = {"RSK_LAB_HID": hid}
        if self.request["otp_hid"]:
            matching = [path for path in keyboards if usb_parent(path) == parent]
            if len(matching) != 1:
                raise RuntimeError("expected one OTP keyboard on the virtual device")
            self.nodes["RSK_LAB_OTP_HID"] = matching[0]
        if self.request["usb"]:
            self.nodes["RSK_LAB_USB"] = device_path(parent)
        # A waiting client can open either name the moment the link appears.
        if self.user:
            self.grant(self.user)
        if self.live:
            if not self.view.exists():
                self.prepare_view()
            self.directory.mkdir(exist_ok=True)
            for key, path in self.nodes.items():
                target = self.directory / key.removeprefix("RSK_LAB_").lower()
                alias = self.view / Path(path).relative_to(self.dev)
                alias.parent.mkdir(parents=True, exist_ok=True)
                os.link(path, alias)
                self.aliases.append(alias)
                os.link(path, target)
                self.nodes[key] = str(target)
        os.environ.update(self.nodes)
        return dict(hid=self.nodes["RSK_LAB_HID"], reader=os.environ.get("RSK_LAB_READER"))

    def grant(self, user):
        self.user = user
        for key, path in self.nodes.items():
            # The USB node's udev group lets pcscd reopen the reader.
            group = -1 if key == "RSK_LAB_USB" else user["gid"]
            os.chown(path, user["uid"], group)
