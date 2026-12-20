# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Import one loopback emulator with usbip-win2 and follow its Windows PnP tree."""

import json
import os
from pathlib import Path
import subprocess
import time

from state import Lost


def executable():
    path = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "USBip" / "usbip.exe"
    if not path.is_file():
        raise RuntimeError("install usbip-win2 and its signed driver or use --export-only")
    return path


def usbip(*args):
    return subprocess.check_output([executable(), *map(str, args)], text=True, timeout=35).strip()


def nodes():
    code = r"""
$ErrorActionPreference='Stop'
Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match 'VID_1209&PID_F1D2' } | ForEach-Object {
  $parent=(Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Parent).Data
  [pscustomobject]@{ id=$_.InstanceId; parent=$parent; ready=($_.Status -eq 'OK') } | ConvertTo-Json -Compress
}
"""
    raw = subprocess.check_output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", code],
                                  text=True, timeout=30)
    return {row["id"].upper(): row for row in map(json.loads, raw.splitlines())}


def interfaces(tree, root):
    def child(parent, prefix):
        matches = [name for name, row in tree.items() if row["parent"].upper() == parent and
                   name.startswith(prefix) and row["ready"]]
        if len(matches) > 1:
            raise RuntimeError("ambiguous device interface")
        return matches[0] if matches else None

    def hid(index):
        parent = child(root, "USB\\VID_1209&PID_F1D2&MI_0" + index)
        name = child(parent, "HID\\VID_1209&PID_F1D2&MI_0" + index) if parent else None
        if name:
            return ("\\\\?\\" + name.replace("\\", "#") + "#{4d1e55b2-f16f-11cf-88cb-001111000030}").lower()

    if tree.get(root, {}).get("ready"):
        result = hid("1"), hid("0"), child(root, "USB\\VID_1209&PID_F1D2&MI_02")
        if all(result):
            return result
    return None


def ready_reader(ccid):
    from ctypes import WinDLL, byref, c_size_t, c_uint32, create_unicode_buffer
    sc = WinDLL("winscard")
    ctx = c_size_t()
    if sc.SCardEstablishContext(0, None, None, byref(ctx)):
        return None
    try:
        n = c_uint32(8192)
        names = create_unicode_buffer(n.value)
        if sc.SCardListReadersW(ctx, None, names, byref(n)):
            return None
        matched = []
        for name in names[:n.value].strip("\0").split("\0"):
            size = c_uint32(1024)
            instance = create_unicode_buffer(size.value)
            if (not sc.SCardGetReaderDeviceInstanceIdW(ctx, name, instance, byref(size))
                    and instance.value.upper() == ccid):
                matched.append(name)
        if len(matched) != 1:
            return None
        card, protocol = c_size_t(), c_uint32()
        if sc.SCardConnectW(ctx, matched[0], 2, 3, byref(card), byref(protocol)):
            return None
        sc.SCardDisconnect(card, 0)
        return matched[0]
    finally:
        sc.SCardReleaseContext(ctx)


class WindowsUSB:
    def __init__(self, device):
        self.device = device
        self.port = self.hid = self.otp = self.reader = None
        self.root = "USB\\VID_1209&PID_F1D2\\" + ("RS-KEY-EMU" if device.backend == "native" else "RS-KEY-0001")
        self.next_check = 0

    def peer(self):
        from control import peer_port
        return peer_port(usbip("port"), self.device.usb)

    def connect(self):
        if self.root in nodes() or self.peer() is not None:
            raise RuntimeError("this emulator identity is already present")
        value = usbip("-t", self.device.usb, "attach", "-r", "127.0.0.1", "-b", "rsk-emu", "--once", "--terse")
        if not value.isdecimal() or not 1 <= int(value) <= 255:
            raise RuntimeError("usbip-win2 did not report a controller port")
        self.port = int(value)
        end = time.monotonic() + 100
        while time.monotonic() < end:
            found = interfaces(nodes(), self.root)
            if found and self.peer() == self.port:
                hid, otp, ccid = found
                if self.device.pcsc:
                    self.reader = ready_reader(ccid)
                if self.reader or not self.device.pcsc:
                    self.hid, self.otp = hid, otp
                    return
            time.sleep(0.5)
        raise TimeoutError("Windows did not enumerate the requested virtual interfaces")

    def check(self, force=False):
        if self.port is not None and (force or time.monotonic() >= self.next_check):
            self.next_check = time.monotonic() + 2
            if self.peer() != self.port:
                raise Lost("lost usbip-win2 import")

    def disconnect(self):
        if self.port is None:
            return
        if self.peer() == self.port:
            usbip("detach", "-p", self.port)
        self.port = self.hid = self.reader = self.otp = None
        end = time.monotonic() + 25
        while self.root in nodes():
            if time.monotonic() >= end:
                raise TimeoutError("Windows still reports the disconnected device")
            time.sleep(0.5)
