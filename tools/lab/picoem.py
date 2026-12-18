# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Read-only panel captures and stack high-water measurements in picoem."""

from hashlib import sha256
import socket


def inspect(port, command):
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(command.encode() + b"\n")
        with sock.makefile("rb") as stream:
            reply = stream.readline(512 * 1024).decode("ascii").strip()
    if not reply.startswith("ok "):
        raise RuntimeError(f"picoem {command}: {reply[:120]}")
    return reply[3:]


def start(port, suite):
    if suite == "stack":
        inspect(port, "begin")


def finish(port, suite):
    if suite == "stack":
        fields = dict(pair.split("=", 1) for pair in inspect(port, "end").split() if "=" in pair)
        for bank in ("core0", "core1", "ns0"):
            if int(fields[bank + "_min"]) < int(fields[bank + "_low"]):
                raise RuntimeError(f"{bank} stack crossed its lower bound")
        return {"stack_bytes": {bank: int(fields[bank + "_used"])
                                for bank in ("core0", "core1", "ns0")}}
    frame = bytes.fromhex(inspect(port, "panel-read"))
    if len(frame) != 240 * 320 * 2 or frame == frame[:2] * (240 * 320):
        raise RuntimeError("empty or incomplete ST7789 frame")
    return {"panel": "240x320", "rgb565_sha256": sha256(frame).hexdigest()}
