# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Adapt the emulator's asynchronous USB/IP export to QEMU usb-redir."""

from contextlib import contextmanager
import os
import select
import socket
import socketserver
from struct import pack, unpack, unpack_from
import threading

# usbredirproto.h: device version, endpoint packet sizes and extended transfer headers.
CAPS = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6)
CONTROL, BULK, INTERRUPT = 100, 101, 103


def read(sock, count):
    data = bytearray()
    while len(data) < count:
        block = sock.recv(count - len(data))
        if not block:
            raise EOFError
        data.extend(block)
    return bytes(data)


def endpoints(config, packet):
    interfaces = []
    kinds = bytearray([255] * 32)
    intervals, owners = bytearray(32), bytearray(32)
    sizes = [0] * 32
    for i in (0, 16):
        kinds[i] = 0
        sizes[i] = packet
    while config:
        length, kind = config[:2]
        if length < 2 or length > len(config):
            raise ValueError("invalid USB descriptor")
        if kind == 4:
            interfaces.append((config[2], *config[5:8]))
        if kind == 5:
            addr = config[2]
            i = (addr & 15) + (16 if addr & 128 else 0)
            kinds[i] = config[3] & 3
            intervals[i] = config[6]
            owners[i] = interfaces[-1][0]
            sizes[i] = unpack_from("<H", config, 4)[0]
        config = config[length:]
    attrs = b"".join(bytes(field).ljust(32, b"\0") for field in zip(*interfaces))
    return (pack("<I", len(interfaces)) + attrs,
            kinds + intervals + owners + pack("<32H", *sizes), sizes)


class Link:
    def __init__(self, client, peer):
        self.client, self.peer = client, peer
        self.sequence = 0
        self.pending = {}
        self.streams = {}
        self.configuration = 0

    def send(self, kind, ident, data):
        self.client.sendall(pack("<IIQ", kind, len(data), ident) + data)

    def submit(self, addr, size, callback, data=b"", setup=b"", ident=None):
        incoming = addr >> 7
        if len(data) != (0 if incoming else size) or addr & 0x70:
            raise ValueError("invalid transfer")
        self.sequence += 1
        self.pending[self.sequence] = (incoming, callback, ident)
        self.peer.sendall(pack("!10I8s", 1, self.sequence, self.device, incoming, addr & 15,
                               0, size, 0, 0, 0, setup) + data)
        return self.sequence

    def cancel(self, seq):
        if seq in self.pending:
            incoming, _, _ = self.pending[seq]
            self.pending[seq] = (incoming, None, None)
            self.sequence += 1
            self.pending[self.sequence] = seq
            self.peer.sendall(pack("!6I24x", 2, self.sequence, self.device, 0, 0, seq))

    def complete(self):
        head = read(self.peer, 48)
        cmd, seq, status, size = unpack_from("!II12xii", head)
        if cmd == 4:
            self.pending.pop(self.pending.pop(seq), None)
            return
        if cmd != 3 or not 0 <= size <= 65535:
            raise ValueError("invalid USB/IP response")
        incoming, callback, _ = self.pending.pop(seq)
        payload = read(self.peer, size) if incoming else b""
        if callback:
            callback(0 if not status else 4 if status == -32 else 3, size, payload)

    def descriptor(self, kind, size):
        result = []
        setup = pack("<BBHHH", 128, 6, kind << 8, 0, size)
        self.submit(128, size, lambda status, n, data: result.append(data), setup=setup)
        self.complete()
        if len(result[0]) != size:
            raise ValueError("missing USB descriptor")
        return result[0]

    def enumerate(self):
        self.client.sendall(pack("<III64sI", 0, 68, 0, b"rs-key-lab", CAPS))
        kind, length, _ = unpack("<III", read(self.client, 12))
        if kind or not 68 <= length <= 4096 or unpack_from("<I", read(self.client, length), 64)[0] & CAPS != CAPS:
            raise ValueError("expected QEMU usb-redir with 64-bit IDs and endpoint sizes")
        self.peer.sendall(pack("!HHI32s", 0x111, 0x8003, 0, b"rsk-emu"))
        if read(self.peer, 8) != pack("!HHI", 0x111, 3, 0):
            raise ValueError("USB/IP import failed")
        bus, number = unpack_from("!II", read(self.peer, 312), 288)
        self.device = bus << 16 | number
        device = self.descriptor(1, 18)
        length = unpack_from("<H", self.descriptor(2, 9), 2)[0]
        interfaces, eps, self.sizes = endpoints(self.descriptor(2, length), device[7])
        self.send(4, 0, interfaces)
        self.send(5, 0, eps)
        self.send(1, 0, b"\x01" + device[4:7] + device[8:14])

    def receive(self, addr):
        def done(status, n, data):
            self.send(INTERRUPT, 0, pack("<BBH", addr, status, n) + data)
            if status:
                self.streams.pop(addr, None)
            else:
                self.receive(addr)

        self.streams[addr] = self.submit(addr, self.sizes[16 + (addr & 15)], done)

    def request(self):
        kind, length, ident = unpack("<IIQ", read(self.client, 16))
        if length > 65535 + 10:
            raise ValueError("oversized usbredir packet")
        buf = read(self.client, length)
        if kind == 3:
            for seq in list(self.streams.values()):
                self.cancel(seq)
            self.streams.clear()
            self.configuration = 0
        elif kind == 6:
            def configured(status, n, data):
                if not status:
                    self.configuration = buf[0]
                self.send(8, ident, bytes([status, self.configuration]))
            self.submit(0, 0, configured, setup=pack("<BBHHH", 0, 9, buf[0], 0, 0))
        elif kind == 7:
            self.send(8, ident, bytes([0, self.configuration]))
        elif kind in (9, 10):
            self.send(11, ident, bytes([int(any(buf[1:])), buf[0], 0]))
        elif kind in (15, 16):
            addr = buf[0]
            self.cancel(self.streams.pop(addr, None))
            if kind == 15:
                self.receive(addr)
            self.send(17, ident, bytes([0, addr]))
        elif kind == 21:
            for seq, transfer in list(self.pending.items()):
                if isinstance(transfer, tuple) and transfer[2] == ident:
                    self.cancel(seq)
                    break
        elif kind in (CONTROL, BULK, INTERRUPT):
            self.transfer(kind, ident, buf)
        else:
            raise ValueError(f"unsupported usbredir packet {kind}")

    def transfer(self, kind, ident, buf):
        header = {CONTROL: 10, BULK: 10, INTERRUPT: 4}[kind]
        offset = 3 if kind == CONTROL else 1
        setup = bytes([buf[2], buf[1]]) + buf[4:10] if kind == CONTROL else b""
        size = unpack_from("<H", buf, 8 if setup else 2)[0]

        if kind == BULK and buf[8:10] != b"\0\0":
            # QEMU can ask for more than 64 KiB even for short CCID reads.
            if not buf[0] & 128:
                raise ValueError("oversized bulk write")
            size = 65535

        def done(status, n, data):
            reply = bytearray(buf[:header])
            reply[offset] = status
            pos = 8 if setup else 2
            reply[pos:pos + 2] = pack("<H", n)
            if kind == BULK:
                reply[8:10] = b"\0\0"
            self.send(kind, ident, reply + data)

        self.submit(buf[0], size, done, buf[header:], setup, ident)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=30) as peer:
            self.request.settimeout(30)
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            link = Link(self.request, peer)
            try:
                link.enumerate()
                if self.server.attached:
                    self.server.attached.set()
                while not self.server.stopping.is_set():
                    ready, _, _ = select.select([peer, self.request], [], [], 0.1)
                    if peer in ready:
                        link.complete()
                    if self.request in ready:
                        link.request()
            except (EOFError, ConnectionResetError, BrokenPipeError):
                return
            finally:
                if self.server.attached:
                    self.server.attached.clear()


@contextmanager
def bridge(path, port, attached=None):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.parent.stat()
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("use a private directory for the USB socket")
    with socketserver.UnixStreamServer(str(path), Handler) as server:
        server.port = port
        server.attached = attached
        server.stopping = threading.Event()
        threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
        try:
            yield
        finally:
            server.stopping.set()
            server.shutdown()
            path.unlink(missing_ok=True)
