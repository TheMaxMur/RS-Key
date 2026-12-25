# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Optional PC/SC readiness with the host's SCard ABI."""

from ctypes import byref, c_char_p, c_long, c_ubyte, c_ulong, c_void_p, CDLL, create_string_buffer, Structure
from pathlib import Path
import sys
import time

if sys.platform == "darwin":
    # PCSC.framework uses fixed-width 32-bit contexts and DWORDs on 64-bit Macs.
    from ctypes import c_int32 as Context, c_uint32 as Word
else:
    Context, Word = c_long, c_ulong


class ReaderState(Structure):
    _fields_ = [("reader", c_char_p), ("user", c_void_p), ("current", Word),
                ("event", Word), ("size", Word), ("atr", c_ubyte * 33)]


PRESENT = 0x0020
NOT_READY = 0x0004 | 0x0008 | 0x0010 | 0x0200  # unknown, unavailable, empty, mute
TRANSIENT = {0x80100009, 0x8010000A, 0x80100017}  # unknown reader, timeout, reader unavailable


def card_status(library, name):
    context = Context()
    if library.SCardEstablishContext(2, None, None, byref(context)):
        raise RuntimeError("PC/SC unavailable, check pcscd")
    try:
        # A zero-timeout snapshot does not take a connection or reset the card.
        state = ReaderState(reader=name.encode())
        result = library.SCardGetStatusChange(context, 0, byref(state), 1) & 0xFFFFFFFF
        if result in TRANSIENT:
            return False, f"SCardGetStatusChange {result:#x}"
        if result:
            raise RuntimeError(f"SCardGetStatusChange failed ({result:#x})")
        ready = bool(state.event & PRESENT and not state.event & NOT_READY)
        return ready, f"card state {state.event:#x}"
    finally:
        library.SCardReleaseContext(context)


def readers(library):
    context = Context()
    if library.SCardEstablishContext(2, None, None, byref(context)):
        raise RuntimeError("PC/SC unavailable, check pcscd")
    try:
        names = create_string_buffer(65536)
        size = Word(len(names))
        result = library.SCardListReaders(context, None, names, byref(size))
        if result & 0xFFFFFFFF == 0x8010002E:  # SCARD_E_NO_READERS_AVAILABLE
            return set()
        if result:
            raise RuntimeError(f"SCardListReaders failed ({result:#x})")
        return {name for name in names.raw[:size.value].split(b"\0") if b"cfb-Key" in name}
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
    raise FileNotFoundError("no cfb-Key USB parent")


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
    detail = "reader missing"
    while time.monotonic() < end:
        found = readers(library)
        if len(found) > 1:
            # Wait out re-enumeration without guessing which slot belongs to us.
            if node is None:
                raise RuntimeError("multiple cfb-Key PC/SC readers")
            detail = "multiple cfb-Key PC/SC readers"
            time.sleep(0.25)
            continue
        if found:
            name = found.pop().decode()
            if node is not None:
                reader_owned(node, name)
            ready, detail = card_status(library, name)
            if ready:
                return name
        else:
            detail = "reader missing"
        time.sleep(0.25)
    raise TimeoutError(f"cfb-Key PC/SC not ready ({detail}), check the CCID driver for 1209:f1d2")


def discover(controller, *, keyboard=False):
    for node in Path("/sys/class/hidraw").glob("hidraw*"):
        try:
            parent = usb_parent(node)
            if not matches_bus(parent, controller):
                continue
            desc = (node / "device/report_descriptor").read_bytes()
            if (b"\x05\x01\x09\x06" if keyboard else b"\x06\xd0\xf1") in desc:
                yield "/dev/" + node.name
        except FileNotFoundError:
            continue
