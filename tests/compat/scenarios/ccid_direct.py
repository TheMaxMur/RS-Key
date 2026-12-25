# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Verify the guest's pinpad through Linux usbfs without a PC/SC driver."""

import ctypes
import fcntl
import json
import os
import struct
import sys


class Bulk(ctypes.Structure):
    _fields_ = [("endpoint", ctypes.c_uint), ("size", ctypes.c_uint),
                ("timeout", ctypes.c_uint), ("buffer", ctypes.c_void_p)]


def interface(data):
    if data[8:12] != bytes.fromhex("0912d2f1"):
        raise ValueError("unexpected virtual USB identity")
    number = support = None
    endpoints = {}
    while data:
        if len(data) < 2 or not 2 <= data[0] <= len(data):
            raise ValueError("invalid USB descriptor")
        row, data = data[:data[0]], data[data[0]:]
        if row[1] == 4:
            if number is not None:
                break
            if len(row) >= 9 and row[5] == 0x0B:
                number = row[2]
        if number is not None:
            if row[1] == 0x21 and len(row) >= 54:
                support = row[52]
            if row[1] == 5 and len(row) >= 7 and row[3] & 3 == 2:
                endpoints[bool(row[2] & 0x80)] = row[2]
    if number is None or support is None or len(endpoints) != 2:
        raise ValueError("incomplete virtual CCID interface")
    return number, support, endpoints


def exchange(fd, endpoints, seq, kind, payload=b""):
    def bulk(incoming, body):
        buffer = ctypes.create_string_buffer(body, len(body))
        request = Bulk(endpoints[incoming], len(body), 10000, ctypes.addressof(buffer))
        # USBDEVFS_BULK is _IOWR('U', 2, struct usbdevfs_bulktransfer).
        count = fcntl.ioctl(fd, 0xC0005502 | (ctypes.sizeof(Bulk) << 16), request)
        return buffer.raw[:count]

    command = struct.pack("<BIBB3x", kind, len(payload), 0, seq) + payload
    if len(bulk(False, command)) != len(command):
        raise RuntimeError("short CCID write")
    for extensions in range(600):
        reply = bulk(True, bytes(3072))
        if (len(reply) < 10 or reply[0] != 0x80 or reply[5:7] != bytes([0, seq])
                or int.from_bytes(reply[1:5], "little") != len(reply) - 10):
            raise RuntimeError("invalid CCID reply")
        if reply[7] & 0xC0 != 0x80:
            return reply[7] & 0xC0, reply[8], reply[10:], extensions
    raise TimeoutError("CCID transaction did not finish")


def run(applet, deny=False):
    if os.environ.get("CFBK_TEST_BACKEND") not in ("native", "picoem"):
        raise RuntimeError("run inside a cfb-Key Lab guest")
    with open(os.environ["CFBK_TEST_USB"], "rb+", buffering=0) as fd:
        number, support, endpoints = interface(fd.read(65536))
        if applet == "button":
            if support != 0:
                raise RuntimeError("button advertises a pinpad")
            return dict(pinpad=False)
        if support != 1:
            raise RuntimeError("display did not advertise VERIFY")
        fcntl.ioctl(fd, 0x8004550F, struct.pack("I", number))  # USBDEVFS_CLAIMINTERFACE
        aid, ref = {"piv": ("a000000308000010000100", 0x80),
                    "openpgp": ("d27600012401", 0x82)}[applet]
        if exchange(fd, endpoints, 1, 0x62)[0]:
            raise RuntimeError("CCID power-on failed")
        value = bytes.fromhex(aid)
        select = bytes([0, 0xA4, 4, 0, len(value)]) + value
        status, _, body, _ = exchange(fd, endpoints, 2, 0x6F, select)
        if status or body[-2:] != b"\x90\x00":
            raise RuntimeError("CCID SELECT failed")
        payload = bytes.fromhex("000082000000000200000000000000") + bytes([0, 0x20, 0, ref])
        status, error, body, extensions = exchange(fd, endpoints, 3, 0x69, payload)
        expected = (0x40, 0xEF, b"") if deny else (0, 0, b"\x90\x00")
        if (status, error, body) != expected or (not deny and not extensions):
            raise RuntimeError("unexpected CCID Secure result")
        return dict(applet=applet, verify="usbfs", pinpad=support,
                    outcome="denied" if deny else "9000", extensions=extensions)


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1], "--deny" in sys.argv[2:])))
