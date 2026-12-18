# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional PC/SC readiness on a Linux host."""

from ctypes import byref, c_long, c_ulong, CDLL, create_string_buffer
from pathlib import Path
import time


def readers(library):
    # pcsclite's Linux ABI uses C long for an application context.
    context = c_long()
    if library.SCardEstablishContext(2, None, None, byref(context)):
        raise RuntimeError("PC/SC unavailable, check pcscd")
    try:
        names = create_string_buffer(65536)
        size = c_ulong(len(names))
        result = library.SCardListReaders(context, None, names, byref(size))
        if result & 0xFFFFFFFF == 0x8010002E:  # SCARD_E_NO_READERS_AVAILABLE
            return set()
        if result:
            raise RuntimeError(f"SCardListReaders failed ({result:#x})")
        return {name for name in names.raw[:size.value].split(b"\0") if b"RS-Key" in name}
    finally:
        library.SCardReleaseContext(context)


def usb_parent(hid):
    sysfs = Path("/sys/class/hidraw", Path(hid).name).resolve(strict=True)
    for node in sysfs.parents:
        if (node / "idVendor").is_file() and (node / "idProduct").is_file():
            if ((node / "idVendor").read_text().strip().lower(),
                    (node / "idProduct").read_text().strip().lower()) == ("1209", "f1d2"):
                return node
            break
    raise FileNotFoundError("no RS-Key USB parent")


def matches_bus(node, controller):
    for parent in node.parents:
        driver = (parent / "driver").resolve().name
        if driver == controller:
            return True
    return False


def device_path(node):
    bus = int((node / "busnum").read_text())
    address = int((node / "devnum").read_text())
    return f"/dev/bus/usb/{bus:03d}/{address:03d}"


def reader_owned(node, name):
    serial = (node / "serial").read_text().strip()
    if not serial or f"({serial})" not in name:
        raise RuntimeError("reader serial does not match the attached key")
    peers = []
    for path in Path("/sys/bus/usb/devices").glob("*/serial"):
        try:
            if path.read_text().strip() == serial:
                peers.append(path.parent.resolve())
        except FileNotFoundError:
            continue
    if peers != [node]:
        raise RuntimeError("cannot identify the PC/SC reader with duplicate or missing USB serial")


def wait_removed(path, name, timeout=30):
    library = CDLL(path)
    end = time.monotonic() + timeout
    while name.encode() in readers(library):
        if time.monotonic() >= end:
            raise TimeoutError("previous PC/SC reader did not disappear")
        time.sleep(0.1)


def wait_for_reader(path, timeout=30, *, node=None):
    library = CDLL(path)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        found = readers(library)
        if len(found) > 1:
            raise RuntimeError("multiple RS-Key PC/SC readers")
        if found:
            name = found.pop().decode()
            if node is not None:
                reader_owned(node, name)
            return name
        time.sleep(0.25)
    raise TimeoutError("no RS-Key PC/SC reader, check the CCID driver for 1209:f1d2")
