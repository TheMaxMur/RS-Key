# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Test-only USB/IP host for one locally exported RS-Key, with strict CTAPHID framing."""

import logging
import os
import socket
import struct
import time

from fido2 import cbor

ENUMERATION_SETTLE_S = 0.1
INIT_WAIT_S = 5


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


class Key:
    def __init__(self, port, *, extended=False):
        self.port = port
        self.limit = 10240 if extended else 7609
        self._connect()

    def _connect(self):
        self.socket = socket.create_connection(("127.0.0.1", self.port), timeout=30)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.seq = 0

    def _read(self, size):
        data = bytearray()
        while len(data) < size:
            block = self.socket.recv(size - len(data))
            check(block, "lost USB/IP connection")
            data.extend(block)
        return bytes(data)

    def transfer(self, ep, *, data=b"", length=0, setup=bytes(8)):
        self.seq += 1
        self.socket.sendall(struct.pack(">10I", 1, self.seq, 0, bool(length), ep, 0,
                                        length or len(data), 0, 0, 0) + setup + data)
        command, seq, _, _, _, status, size = struct.unpack_from(">5IiI", self._read(48))
        check((command, seq, status) == (3, self.seq, 0), f"USB/IP submit status {status}")
        check(size <= (length or len(data)), "unexpected USB/IP transfer length")
        if not length:
            check(size == len(data), "short OUT transfer")
        return self._read(size) if length else b""

    def _configure_fido(self, config):
        endpoints = {}
        interface = None
        while config:
            check(len(config) >= 2, "short USB descriptor")
            size, kind = config[:2]
            check(2 <= size <= len(config), "invalid USB descriptor")
            if kind == 4:
                check(size >= 9, "short interface descriptor")
                interface = config[2] if config[5:8] == b"\x03\0\0" else None
            elif kind == 5 and interface is not None:
                check(size >= 7, "short endpoint descriptor")
                address = config[2]
                endpoints.setdefault(interface, {})[bool(address & 128)] = address & 15
            config = config[size:]
        self.transfer(0, setup=struct.pack("<BBHHH", 0, 9, 1, 0, 0))
        active = self.transfer(0, length=1, setup=struct.pack("<BBHHH", 128, 8, 0, 0, 1))
        check(active == b"\x01", "FIDO configuration was not activated")
        for number, pair in endpoints.items():
            setup = struct.pack("<BBHHH", 129, 6, 0x2200, number, 64)
            if self.transfer(0, length=64, setup=setup).startswith(b"\x06\xd0\xf1"):
                check(pair.get(True) and pair.get(False), "missing FIDO endpoints")
                return pair[True], pair[False]
        raise ValueError("missing FIDO interface")

    def _enumerate(self):
        self.socket.sendall(struct.pack(">HHI32s", 0x111, 0x8003, 0, b"rsk-emu"))
        check(self._read(8) == struct.pack(">HHI", 0x111, 3, 0), "import refused")
        self._read(312)
        config = self.transfer(0, length=512, setup=struct.pack("<BBHHH", 128, 6, 512, 0, 512))
        self.ep_in, self.ep_out = self._configure_fido(config)
        time.sleep(ENUMERATION_SETTLE_S)

    def __enter__(self):
        try:
            for attempt in range(2):
                self._enumerate()
                self.cid = b"\xff" * 4
                nonce = os.urandom(8)
                self.socket.settimeout(INIT_WAIT_S)
                try:
                    init = self.exchange(0x86, nonce, timeout=INIT_WAIT_S)
                    break
                except TimeoutError:
                    if attempt:
                        raise
                    # Picoem can stop consuming HID OUT. Discard the old port and
                    # pending reads before a new INIT. Never replay a CTAP request.
                    self.socket.close()
                    logging.getLogger(__name__).warning("CTAPHID INIT timed out, reimporting USB/IP once")
                    self._connect()
            check(len(init) == 17 and init[:8] == nonce, "INIT nonce mismatch")
            self.cid = init[8:12]
            check(self.cid not in (bytes(4), b"\xff" * 4), "reserved CTAPHID INIT channel")
            self.socket.settimeout(30)
            return self
        except BaseException:
            self.socket.close()
            raise

    def __exit__(self, *_):
        self.socket.close()

    def __call__(self, command, fields):
        return self.exchange(0x90, bytes([command]) + cbor.encode(fields))

    def exchange(self, command, data, *, timeout=120):
        check(len(data) <= 7609, "oversize request")
        self.transfer(self.ep_out, data=struct.pack(">4sBH57s", self.cid, command, len(data), data))
        for seq, start in enumerate(range(57, len(data), 59)):
            self.transfer(self.ep_out, data=struct.pack(">4sB59s", self.cid, seq, data[start:start+59]))
        deadline = time.monotonic() + timeout

        def receive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("CTAPHID reply")
            self.socket.settimeout(remaining)
            frame = self.transfer(self.ep_in, length=64)
            check(len(frame) == 64 and frame[:4] == self.cid, "bad report or CID")
            return frame

        first = receive()
        while first[4] == 0xbb:
            first = receive()
        check(first[4] == command, f"unexpected CTAPHID reply {first[4]:#x}")
        size = int.from_bytes(first[5:7], "big")
        check(size <= self.limit, "reply exceeds selected transport")
        result = bytearray(first[7:])
        seq = 0
        while len(result) < size:
            report = receive()
            check(report[4] == seq % 128, "out-of-order continuation")
            seq += 1
            result.extend(report[5:])
        return bytes(result[:size])
