# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional PC/SC readiness on a Linux host."""

from ctypes import byref, c_long, c_ulong, CDLL, create_string_buffer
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


def wait_for_reader(path, timeout=30):
    library = CDLL(path)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        found = readers(library)
        if len(found) > 1:
            raise RuntimeError("multiple RS-Key PC/SC readers")
        if found:
            return found.pop().decode()
        time.sleep(0.25)
    raise TimeoutError("no RS-Key PC/SC reader, check the CCID driver for 1209:f1d2")
