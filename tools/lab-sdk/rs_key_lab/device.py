# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""One JSON frame per connection. Clients own their event cursor."""

from dataclasses import dataclass
import itertools
import json
from pathlib import Path
import socket
import time
from typing import Any

IDS = itertools.count(1)
LIMIT = 65536


class LabError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class ProtocolError(LabError):
    pass


class StaleRequest(LabError):
    pass


@dataclass(frozen=True)
class Capabilities:
    backend: str
    transport: str
    actions: tuple[str, ...]


@dataclass(frozen=True)
class Status:
    session: str
    seq: int
    attachment: int
    request: str | None
    process: bool
    listening: bool
    usb: bool
    hid: str | None
    reader: str | None
    capabilities: Capabilities


@dataclass(frozen=True)
class Event:
    seq: int
    attachment: int
    event: str
    request: str | None


class Device:
    def __init__(self, path: str | Path):
        self.socket = Path(path)

    def request(self, action: str, **fields: Any) -> Any:
        identity = next(IDS)
        message = json.dumps(dict(v=1, id=identity, action=action, **fields)).encode() + b"\n"
        if len(message) > LIMIT:
            raise ProtocolError("size", "frame too large")
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(420)
            sock.connect(str(self.socket))
            sock.sendall(message)
            with sock.makefile("rb") as stream:
                frame = stream.readline(LIMIT + 1)
        if len(frame) > LIMIT or not frame.endswith(b"\n"):
            raise ProtocolError("frame", "truncated or oversized reply")
        try:
            reply = json.loads(frame)
        except ValueError as exc:
            raise ProtocolError("frame", "invalid JSON") from exc
        if not isinstance(reply, dict) or reply.get("id") != identity or reply.get("v") != 1:
            raise ProtocolError("version", "expected the matching Control API v1 reply")
        if "error" in reply:
            error = reply["error"]
            cls = StaleRequest if error["code"] == "stale" else LabError
            raise cls(error["code"], error["message"])
        if "result" not in reply:
            raise ProtocolError("frame", "missing result")
        return reply["result"]

    def status(self) -> Status:
        data = self.request("status")
        if "session" not in data:
            raise ProtocolError("role", "expected a device socket")
        caps = Capabilities(data["backend"], data["transport"], tuple(data["actions"]))
        return Status(data["session"], data["seq"], data["attachment"], data["request"],
                      data["process"], data["listening"], data["usb"], data["hid"], data["reader"], caps)

    def capabilities(self) -> Capabilities:
        return self.status().capabilities

    def events(self, session: str, after: int, timeout: float = 0) -> list[Event]:
        rows = self.request("events", session=session, after=after, timeout=timeout)
        return [Event(row["seq"], row["attachment"], row["event"], row.get("request")) for row in rows]

    def wait(self, interface: str = "hid", timeout: float = 180) -> Status:
        if interface not in ("process", "listening", "usb", "hid", "reader", "request"):
            raise ValueError(f"unknown interface {interface}")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                status = self.status()
                if getattr(status, interface):
                    return status
                self.events(status.session, status.seq, min(5, max(0, deadline - time.monotonic())))
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.05)
        raise TimeoutError(f"waiting for {interface}")

    def wait_for_touch(self, timeout: float = 180) -> str:
        value = self.wait("request", timeout).request
        if not value:
            raise StaleRequest("stale", "presence request expired")
        return value

    def touch(self, request: str) -> None:
        self.request("touch", request=request)

    def deny(self, request: str) -> None:
        self.request("deny", request=request)

    def connect(self) -> None:
        self.request("connect")

    def disconnect(self) -> None:
        self.request("disconnect")

    def reset(self) -> None:
        self.request("reset")

    def host_reset(self) -> None:
        self.request("host-reset")

    def power_cycle(self) -> None:
        self.request("power-cycle")
