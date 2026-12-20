# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Local-only byte pipes. A marker contains the random address, never a credential."""

import ctypes as c
from ctypes import wintypes as w
import msvcrt
import os
import threading
import uuid

import rskey


class Security(c.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit", w.BOOL)]


kernel = c.WinDLL("kernel32", use_last_error=True)
kernel.CreateNamedPipeW.restype = w.HANDLE
kernel.CreateNamedPipeW.argtypes = [w.LPCWSTR] + [w.DWORD] * 6 + [c.POINTER(Security)]


def create(address, first):
    descriptor = w.LPVOID()
    # Protected DACL with only OWNER RIGHTS. Reject remote clients in the kernel.
    if not c.windll.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "D:P(A;;GA;;;OW)", 1, c.byref(descriptor), None):
        raise c.WinError()
    security = Security(c.sizeof(Security), descriptor, False)
    try:
        handle = kernel.CreateNamedPipeW(address, 3 | (0x80000 if first else 0), 8, 255,
                                         rskey.LIMIT, rskey.LIMIT, 1000, c.byref(security))
        if handle == w.HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
        return w.HANDLE(handle)
    finally:
        kernel.LocalFree(descriptor)


def serve(path, control, stack, limited, handler):
    address = "\\\\.\\pipe\\rsk-emu-" + uuid.uuid4().hex
    stopping = threading.Event()
    handle = create(address, True)
    try:
        with path.open("x", encoding="ascii") as marker:
            marker.write(address)
    except BaseException:
        kernel.CloseHandle(handle)
        raise

    def request(pipe):
        fd = msvcrt.open_osfhandle(pipe.value, os.O_RDWR | os.O_BINARY)
        with os.fdopen(fd, "r+b", buffering=0) as stream:
            try:
                handler(stream, control, limited)
                kernel.FlushFileBuffers(pipe)
            except (OSError, ValueError):
                return

    def accept(pipe):
        while not stopping.is_set():
            if not kernel.ConnectNamedPipe(pipe, None) and c.get_last_error() != 535:
                kernel.CloseHandle(pipe)
                break
            if stopping.is_set():
                kernel.CloseHandle(pipe)
                return
            following = create(address, False)
            threading.Thread(target=request, args=(pipe,), daemon=True).start()
            pipe = following
        kernel.CloseHandle(pipe)

    def expire():
        while not stopping.wait(0.1):
            control.expire()

    def shutdown():
        stopping.set()
        try:
            with rskey.open_pipe(path):
                pass
        except OSError:
            pass
        if path.exists() and path.read_text() == address:
            path.unlink()

    stack.callback(shutdown)
    threading.Thread(target=accept, args=(handle,), daemon=True).start()
    if not limited:
        threading.Thread(target=expire, daemon=True).start()
