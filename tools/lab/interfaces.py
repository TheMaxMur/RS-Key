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
        self.directory = Path("/dev/rs-key")

    def remove(self):
        for key in self.nodes:
            os.environ.pop(key, None)
        self.nodes.clear()
        if self.live:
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
        self.original = self.nodes.copy()
        if self.live:
            self.directory.mkdir(exist_ok=True)
            for key, path in self.nodes.items():
                target = self.directory / key.removeprefix("RSK_LAB_").lower()
                os.link(path, target)
                self.nodes[key] = str(target)
        os.environ.update(self.nodes)
        if self.user:
            self.grant(self.user)
        return dict(hid=self.nodes["RSK_LAB_HID"], reader=os.environ.get("RSK_LAB_READER"))

    def grant(self, user):
        self.user = user
        for key, path in self.nodes.items():
            # The USB node's udev group lets pcscd reopen the reader.
            group = -1 if key == "RSK_LAB_USB" else user["gid"]
            os.chown(path, user["uid"], group)
