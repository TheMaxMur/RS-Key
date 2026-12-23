# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Continuation wrap is restricted to the explicitly selected test receiver."""

from pathlib import Path
import struct
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scenarios.emulated_hid import Key

CID = b"ABCD"


def receiver(data, extended, mutate=None):
    with patch("socket.create_connection"):
        reader = Key(1234, extended=extended)
    reader.ep_out, reader.ep_in, reader.cid = 1, 2, CID
    frames = [struct.pack(">4sBH57s", CID, 0x90, len(data), data)]
    for index, start in enumerate(range(57, len(data), 59)):
        frames.append(struct.pack(">4sB59s", CID, index % 128, data[start:start + 59]))
    if mutate:
        mutate(frames)
    incoming = iter(frames)

    def transfer(ep, **kwargs):
        if ep == reader.ep_out:
            return b""
        return next(incoming, b"")

    reader.transfer = transfer
    return reader


@pytest.mark.parametrize("size", [7608, 7609, 7610, 10240, 10241, 13725])
@pytest.mark.parametrize("extended", [False, True])
def test_response_budget_and_continuation_bytes(size, extended):
    data = bytes(i % 251 for i in range(size))
    reader = receiver(data, extended)
    if size > (10240 if extended else 7609):
        with pytest.raises(ValueError, match="reply exceeds"):
            reader.exchange(0x90, b"x")
    else:
        assert reader.exchange(0x90, b"x") == data
    with pytest.raises(ValueError, match="oversize request"):
        reader.exchange(0x90, bytes(7610))


@pytest.mark.parametrize("change,reason", [
    (lambda frames: frames.pop(128), "out-of-order"),
    (lambda frames: frames.insert(129, frames[128]), "out-of-order"),
    (lambda frames: frames.reverse(), "unexpected CTAPHID"),
    (lambda frames: frames.__setitem__(129, b"WXYZ" + frames[129][4:]), "bad report or CID"),
    (lambda frames: frames.pop(), "bad report or CID"),
])
def test_long_replies_fail_on_transport_damage(change, reason):
    with pytest.raises(ValueError, match=reason):
        receiver(bytes(9100), True, change).exchange(0x90, b"x")


def test_only_the_fido_usage_page_selects_the_endpoint_pair():
    with patch("socket.create_connection"):
        key = Key(1234)

    def interface(number, ep):
        return bytes([9, 4, number, 0, 2, 3, 0, 0, 0,
                      7, 5, ep + 128, 3, 64, 0, 1, 7, 5, ep, 3, 64, 0, 1])

    def control(ep, *, setup, length=0):
        assert ep == 0
        if setup[1] == 9:
            return b""
        if setup[1] == 8:
            return b"\x01"
        assert setup[:4] == b"\x81\x06\x00\x22"
        return b"\x06\xd0\xf1" if setup[4] == 2 else b"\x05\x01"

    key.transfer = control
    for order in [(1, 2), (2, 1)]:
        assert key._configure_fido(b"".join(interface(n, n) for n in order)) == (2, 2)
    with pytest.raises(ValueError, match="missing FIDO interface"):
        key._configure_fido(interface(1, 1))
    with pytest.raises(ValueError, match="short interface"):
        key._configure_fido(b"\x02\x04")
    key.transfer = lambda *args, **kwargs: b"\x00"
    with pytest.raises(ValueError, match="not activated"):
        key._configure_fido(interface(2, 2))


def test_initial_timeout_reimports_once_and_discards_the_old_nonce(caplog):
    with patch("socket.create_connection") as connect, patch.object(Key, "_enumerate") as enumerate_usb, \
            patch("os.urandom", side_effect=[b"a" * 8, b"b" * 8]), patch.object(Key, "exchange") as send:
        send.side_effect = [TimeoutError(), b"b" * 8 + CID + bytes(5)]
        with Key(1234) as key:
            assert key.cid == CID
            assert connect.return_value.close.call_count == 1
        assert connect.call_count == enumerate_usb.call_count == 2
        assert [c.args for c in send.call_args_list] == [(0x86, b"a" * 8), (0x86, b"b" * 8)]
        assert "CTAPHID INIT" in caplog.text


@pytest.mark.parametrize("reply, error", [
    (TimeoutError(), TimeoutError),
    (b"a" * 8 + CID + bytes(5), ValueError),
    (b"b" * 8 + bytes(9), ValueError),
])
def test_open_aborts_on_second_timeout_stale_nonce_or_reserved_channel(reply, error):
    with patch("socket.create_connection") as connect, patch.object(Key, "_enumerate"), \
            patch("os.urandom", side_effect=[b"a" * 8, b"b" * 8]), patch.object(Key, "exchange") as send:
        send.side_effect = [TimeoutError(), reply]
        with pytest.raises(error):
            with Key(1234):
                pytest.fail("unusable channel")
        assert connect.call_count == send.call_count == connect.return_value.close.call_count == 2



def test_command_timeout_never_resends_or_allocates_a_channel():
    with patch("socket.create_connection"):
        key = Key(1234)
    key.ep_out, key.ep_in, key.cid = 1, 2, CID
    key.socket.recv.side_effect = [struct.pack(">5IiI20x", 3, 1, 0, 0, 0, 0, 64), TimeoutError()]
    with pytest.raises(TimeoutError):
        key.exchange(0x90, b"\x01")
    assert key.socket.sendall.call_count == 2
