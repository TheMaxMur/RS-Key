# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Windows Control API byte stream with the caller's monotonic budget."""

import _winapi as win
import re
import time

from .device import LIMIT, ProtocolError, remaining


def exchange(path, message, end, cancel, sending):
    address = path.read_text(encoding="ascii")
    if not re.fullmatch(r"\\\\\.\\pipe\\cfbk-emu-[a-f0-9]{32}", address):
        raise ProtocolError("role", "invalid local pipe address")
    while True:
        remaining(end, cancel)
        try:
            # The CRT maps ERROR_PIPE_BUSY to EINVAL, losing the distinction
            # between contention and an invalid name. Retry only before write.
            handle = win.CreateFile(address, win.GENERIC_READ | win.GENERIC_WRITE, 0,
                                    win.NULL, win.OPEN_EXISTING, 0, win.NULL)
            break
        except OSError as error:
            if getattr(error, "winerror", None) != win.ERROR_PIPE_BUSY:
                raise
            time.sleep(min(0.01, remaining(end, cancel)))
    try:
        remaining(end, cancel)
        sending()
        written, _ = win.WriteFile(handle, message)
        if written != len(message):
            raise ProtocolError("role", "short control write")
        frame = bytearray()
        while len(frame) <= LIMIT:
            left = remaining(end, cancel)
            count = win.PeekNamedPipe(handle)[0]
            if not count:
                time.sleep(min(left, 0.01))
                continue
            data, _ = win.ReadFile(handle, min(count, LIMIT + 1 - len(frame)))
            frame.extend(data)
            if frame.endswith(b"\n"):
                break
        remaining(end, cancel)
        return frame
    finally:
        win.CloseHandle(handle)
