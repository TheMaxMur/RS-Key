# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""One foreground MacUSBIP client owns one macOS USB controller."""

import os
from pathlib import Path
import plistlib
import signal
import subprocess
import time

from reader import CDLL, readers, wait_for_reader, wait_removed
from state import Lost


DEFAULT_CLIENT = "/Applications/USBIP Client.app/Contents/MacOS/USBIPMac"


def executable():
    path = Path(os.environ.get("RSK_LAB_MACUSBIP", DEFAULT_CLIENT))
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise RuntimeError("install MacUSBIP or set RSK_LAB_MACUSBIP to the absolute USBIPMac executable")
    return str(path)


def registry():
    command = ["/usr/sbin/ioreg", "-a", "-l", "-r", "-c", "AppleUSBUserHCIUserClient"]
    # A child can disappear while ioreg walks the tree. Never trust a partial dump.
    for attempt in range(3):
        try:
            data = subprocess.check_output(command, timeout=20, stderr=subprocess.PIPE)
            return plistlib.loads(data) if data else []
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            time.sleep(0.1)


def descendants(node):
    for child in node.get("IORegistryEntryChildren", ()):
        yield child
        yield from descendants(child)


def card_interface(dev):
    return any(client.get("IORegistryEntryName") == "usbsmartcardreaderd"
               for interface in descendants(dev) if interface.get("bInterfaceClass") == 11
               for client in descendants(interface))


def identity(controllers, pid, *, pcsc=False, keyboard=False):
    usage = (1, 6) if keyboard else (0xF1D0, 1)
    # The firmware's USB serial may be identical to one on a physical board.
    found = []
    for owner in controllers:
        if not owner.get("IOUserClientCreator", "").startswith(f"pid {pid},"):
            continue
        for dev in descendants(owner):
            if (dev.get("IOObjectClass") != "IOUSBHostDevice" or
                    (dev.get("idVendor"), dev.get("idProduct")) != (0x1209, 0xF1D2)):
                continue
            if pcsc and not card_interface(dev):
                continue
            for hid in descendants(dev):
                if (hid.get("IOObjectClass") == "AppleUserHIDDevice" and
                        (hid.get("PrimaryUsagePage"), hid.get("PrimaryUsage")) == usage):
                    found.append((dev["IORegistryEntryID"], str(hid["IORegistryEntryID"])))
    if len(found) > 1:
        raise RuntimeError("ambiguous virtual HID on the MacUSBIP controller")
    return found[0] if found else None


class MacUSB:
    def __init__(self, device):
        self.device = device
        self.client = None
        self.hid = self.reader = self.entry = self.otp = None
        self.attached = False
        self.next_check = 0

    def connect(self):
        if self.client is not None:
            raise RuntimeError("key is already attached")
        if self.device.pcsc and readers(CDLL(self.device.pcsc)):
            raise RuntimeError("another RS-Key PC/SC reader is already present")
        command = [executable(), "--usbip-cli", "attach", f"127.0.0.1:{self.device.usb}", "rsk-emu"]
        self.client = subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            end = time.monotonic() + 45
            while self.client.poll() is None:
                devices = registry()
                found = identity(devices, self.client.pid, pcsc=bool(self.device.pcsc))
                if found:
                    self.entry, self.hid = found
                    keyboard = identity(devices, self.client.pid, keyboard=True)
                    self.otp = keyboard[1] if keyboard and keyboard[0] == self.entry else None
                    if self.device.pcsc:
                        self.reader = wait_for_reader(self.device.pcsc)
                    self.attached = True
                    self.check(force=True)
                    return
                if time.monotonic() >= end:
                    raise TimeoutError("MacUSBIP started but requested USB interfaces did not appear in IORegistry")
                time.sleep(0.1)
            raise RuntimeError(f"MacUSBIP exited before USB enumeration ({self.client.returncode})")
        except BaseException:
            self.disconnect()
            raise

    def check(self, force=False):
        client = self.client
        if not self.attached or not client:
            return
        if client.poll() is not None:
            raise Lost("lost MacUSBIP client")
        if force or time.monotonic() >= self.next_check:
            found = identity(registry(), client.pid, pcsc=bool(self.device.pcsc))
            if self.client is not client or not self.attached:
                return
            if found != (self.entry, self.hid):
                raise Lost("lost MacUSBIP device")
            if self.reader and readers(CDLL(self.device.pcsc)) != {self.reader.encode()}:
                raise Lost("lost unique RS-Key reader")
            self.next_check = time.monotonic() + 1

    def disconnect(self):
        client = self.client
        if client is None:
            return
        self.attached = False
        try:
            if client.poll() is None:
                client.send_signal(signal.SIGINT)
                try:
                    client.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=20)
                    raise TimeoutError("MacUSBIP did not exit on detach") from None
            end = time.monotonic() + 10
            while self.entry is not None and any(
                    d.get("IORegistryEntryID") == self.entry for owner in registry() for d in descendants(owner)):
                if time.monotonic() >= end:
                    raise TimeoutError("MacUSBIP controller still owns the key after detach")
                time.sleep(0.1)
            if self.reader:
                wait_removed(self.device.pcsc, self.reader)
        finally:
            self.client = self.hid = self.reader = self.entry = self.otp = None
