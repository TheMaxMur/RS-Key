# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Check usbredir against USB/IP wire messages without a guest or a USB device."""

from contextlib import ExitStack
from pathlib import Path
import socket
from struct import pack, unpack
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import redir


@pytest.fixture
def channel():
    with ExitStack() as stack:
        client, qemu = socket.socketpair()
        peer, emu = socket.socketpair()
        for endpoint in (client, qemu, peer, emu):
            stack.enter_context(endpoint)
            endpoint.settimeout(1)
        link = redir.Link(client, peer)
        link.device = 0x10001
        link.sizes = [64] * 32
        yield link, qemu, emu


def request(link, qemu, kind, ident, payload=b""):
    qemu.sendall(pack("<IIQ", kind, len(payload), ident) + payload)
    link.request()


def response(link, emu, kind, seq, payload=b""):
    emu.sendall(pack("!II16xI20x", kind, seq, len(payload)) + payload)
    link.complete()


def test_bulk_replies_follow_the_request_id_across_cancellation(channel):
    link, qemu, emu = channel
    header = pack("<BBHIH", 0x83, 0, 64, 0, 0)
    ident = 1 << 40
    for i in range(3):
        request(link, qemu, redir.BULK, ident + i, header)
        assert unpack("!II40x", redir.read(emu, 48)) == (1, i + 1)
    request(link, qemu, 21, ident + 1)
    assert unpack("!II12xI24x", redir.read(emu, 48)) == (2, 4, 2)
    # A completion can cross its unlink on the wire.
    response(link, emu, 3, 2, b"late")
    response(link, emu, 4, 4)
    for seq in (3, 1):
        response(link, emu, 3, seq, b"data")
        assert unpack("<IIQ", redir.read(qemu, 16)) == (redir.BULK, 14, ident + seq - 1)
        assert redir.read(qemu, 14) == pack("<BBHIH", 0x83, 0, 4, 0, 0) + b"data"
    assert not link.pending


def test_reset_stops_the_interrupt_stream_until_restarted(channel):
    link, qemu, emu = channel
    link.configuration = 1
    request(link, qemu, 15, 41, b"\x81")
    assert unpack("!II40x", redir.read(emu, 48)) == (1, 1)
    assert redir.read(qemu, 18) == pack("<IIQBB", 17, 2, 41, 0, 0x81)
    request(link, qemu, 3, 42)
    assert unpack("!II12xI24x", redir.read(emu, 48)) == (2, 2, 1)
    response(link, emu, 4, 2)
    assert not link.configuration and not link.streams and not link.pending
    request(link, qemu, 15, 43, b"\x81")
    assert unpack("!II40x", redir.read(emu, 48)) == (1, 3)
    assert redir.read(qemu, 18) == pack("<IIQBB", 17, 2, 43, 0, 0x81)
    response(link, emu, 3, 3, b"hid")
    assert redir.read(qemu, 23) == pack("<IIQBBH", redir.INTERRUPT, 7, 0, 0x81, 0, 3) + b"hid"
    assert link.streams == {0x81: 4}
