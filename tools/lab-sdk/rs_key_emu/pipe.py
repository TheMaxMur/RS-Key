# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Windows Control API byte stream with the caller's monotonic budget."""

import ctypes
import msvcrt
import re
import time

from .device import LIMIT, ProtocolError, remaining


def exchange(path, message, end, cancel):
    address = path.read_text(encoding="ascii")
    if not re.fullmatch(r"\\\\\.\\pipe\\rsk-emu-[a-f0-9]{32}", address):
        raise ProtocolError("role", "invalid local pipe address")
    while True:
        try:
            stream = open(address, "r+b", buffering=0)
            break
        except OSError as error:
            if getattr(error, "winerror", None) != 231:
                raise
            time.sleep(min(0.01, remaining(end, cancel)))
    with stream:
        remaining(end, cancel)
        stream.write(message)
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
        count = ctypes.c_ulong()
        frame = bytearray()
        while len(frame) <= LIMIT:
            left = remaining(end, cancel)
            if not ctypes.windll.kernel32.PeekNamedPipe(handle, None, 0, None, ctypes.byref(count), None):
                raise ctypes.WinError()
            if not count.value:
                time.sleep(min(left, 0.01))
                continue
            frame.extend(stream.read(min(count.value, LIMIT + 1 - len(frame))))
            if frame.endswith(b"\n"):
                break
        remaining(end, cancel)
        return frame
