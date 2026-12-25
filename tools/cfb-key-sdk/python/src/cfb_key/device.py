# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""One JSON frame per connection. Clients own their event cursor."""

from __future__ import annotations

from contextvars import ContextVar
from contextlib import contextmanager
import threading
from dataclasses import dataclass
import base64
import itertools
import json
from pathlib import Path
import socket
import secrets
import os
import time
from typing import Any, Callable, TYPE_CHECKING

if TYPE_CHECKING:
    from .waits import Locator, Subscription

_CLIENT_PAUSE_BIT = 52
IDS = itertools.count(1)
LIMIT = 65536
INPUT = frozenset({"touch", "deny", "approve", "select", "enter-pin", "button", "wake", "press", "release"})
MAX_IO = 420
POLL = 0.1
_BUDGET = ContextVar("cfb_key_budget", default=(None, None))


def remaining(end, cancel):
    if cancel is not None and cancel.is_set():
        raise DeviceError("cancelled", "operation cancelled")
    seconds = end - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("operation timed out")
    return seconds


def bounded(end, cancel, operation, *args, **kwargs):
    # Carry the caller's deadline through status/prompt helpers without adding
    # private fields to the extensible Control API request.
    remaining(end, cancel)
    token = _BUDGET.set((end, cancel))
    try:
        result = operation(*args, **kwargs)
        remaining(end, cancel)
        return result
    finally:
        _BUDGET.reset(token)


class DeviceError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def supports_control() -> bool:
    return os.name == "nt" or hasattr(socket, "AF_UNIX")


def require_control() -> None:
    if not supports_control():
        raise DeviceError("unsupported", "Live key control requires Unix sockets or Windows named pipes.")


class ProtocolError(DeviceError):
    pass


class StaleRequest(DeviceError):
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
    interfaces: tuple[str, ...] | None = None
    button: bool | None = None
    keyboard: bool = False
    otp_hid: str | None = None
    build: dict | None = None
    name: str | None = None
    ready: bool = False
    record: str | None = None
    export_port: int | None = None
    panel: bool = False
    controller: str | None = None
    paused: bool = False
    fault: bool = False
    device_id: str | None = None
    interrupted: bool = False
    touch_pending: bool = False
    control_epoch: int | None = None
    pause_id: int | None = None

    def _require_interface(self, name: str) -> None:
        if self.interfaces is None:
            return
        if name == "ready":
            supported = bool(self.interfaces)
        elif name in ("hid", "reader", "otp_hid"):
            supported = name in self.interfaces or getattr(self, name) is not None
        else:
            return
        if not supported:
            raise DeviceError("unsupported", f"owner cannot observe {name}")


@dataclass(frozen=True)
class Event:
    seq: int
    attachment: int
    event: str
    request: str | None
    kind: str | None = None
    purpose: str | None = None
    session: str | None = None
    hid: str | None = None
    reader: str | None = None
    step: int | None = None
    down: bool | None = None
    attempt: int | None = None
    controller: str | None = None
    control_epoch: int | None = None
    fault: bool | None = None


@dataclass(frozen=True)
class Prompt:
    request: str
    kind: str
    purpose: str
    choices: tuple[str, ...] = ()
    session: str | None = None
    attachment: int | None = None
    actions: tuple[str, ...] = ()


class Device:
    def __init__(self, path: str | Path):
        from .button import Button
        self.button = Button(self)
        self.socket = Path(path)
        self.name: str | None = None
        self.trace: Path | None = None
        self._subscriptions: set[Subscription] = set()
        self._owned = False
        self._lease = self._session = self._record = None
        self.launcher = None
        self._running: Callable[[], None] | None = None

    def request(self, action: str, **fields: Any) -> Any:
        require_control()
        if self._session and action != "status":
            fields.setdefault("session", self._session)
        if action == "claim":
            fields.setdefault("client", "python")
        if self._lease and action not in ("status", "events", "prompt", "frame", "panel", "take-control"):
            if action == "yield":
                return None
            fields.setdefault("lease", self._lease)
        identity = next(IDS)
        message = json.dumps(dict(v=1, id=identity, action=action, **fields)).encode() + b"\n"
        if len(message) > LIMIT:
            raise ProtocolError("size", "frame too large")
        deadline, cancel = _BUDGET.get()
        end = time.monotonic() + MAX_IO
        if deadline is not None:
            end = min(end, deadline)
        sent = False

        def sending():
            nonlocal sent
            sent = True

        try:
            return self._exchange(message, identity, end, cancel, sending)
        except (OSError, DeviceError) as error:
            if not sent or action not in INPUT:
                raise
            if isinstance(error, DeviceError) and not isinstance(error, ProtocolError) and error.code != "cancelled":
                raise
            # A second read can clarify the live state, never prove delivery.
            try:
                bounded(min(end, time.monotonic() + 0.5), cancel, self.status)
            except (OSError, DeviceError, KeyError, TypeError):
                pass
            raise DeviceError("uncertain", "input may have reached the key, check status before continuing") from error

    def _exchange(self, message, identity, end, cancel, sending):
        if os.name == "nt":
            from .pipe import exchange
            frame = exchange(self.socket, message, end, cancel, sending)
        else:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(remaining(end, cancel))
                sock.connect(str(self.socket))
                sock.settimeout(remaining(end, cancel))
                sending()
                sock.sendall(message)
                frame = bytearray()
                while len(frame) <= LIMIT:
                    left = remaining(end, cancel)
                    sock.settimeout(min(left, POLL) if cancel is not None else left)
                    try:
                        chunk = sock.recv(LIMIT + 1 - len(frame))
                    except socket.timeout:
                        remaining(end, cancel)
                        continue
                    frame.extend(chunk)
                    if not chunk or b"\n" in chunk:
                        break
                remaining(end, cancel)
        if len(frame) > LIMIT or not frame.endswith(b"\n"):
            raise ProtocolError("frame", "truncated or oversized reply")
        try:
            reply = json.loads(frame)
        except ValueError as exc:
            raise ProtocolError("frame", "invalid JSON") from exc
        if (not isinstance(reply, dict) or type(reply.get("id")) is not int or reply["id"] != identity
                or type(reply.get("v")) is not int or reply["v"] != 1):
            raise ProtocolError("version", "expected the matching Control API v1 reply")
        if "error" in reply:
            error = reply["error"]
            if ("result" in reply or not isinstance(error, dict) or
                    not all(isinstance(error.get(k), str) for k in ("code", "message"))):
                raise ProtocolError("frame", "invalid error reply")
            cls = StaleRequest if error["code"] == "stale" else DeviceError
            raise cls(error["code"], error["message"])
        if "result" not in reply:
            raise ProtocolError("frame", "missing result")
        return reply["result"]

    def status(self) -> Status:
        data = self.request("status")
        if "session" not in data:
            raise ProtocolError("role", "expected a device socket")
        if self._session and data["session"] != self._session:
            raise StaleRequest("stale", "key owner changed")
        caps = Capabilities(data["backend"], data["transport"], tuple(data["actions"]))
        return Status(data["session"], data["seq"], data["attachment"], data["request"],
                      data["process"], data["listening"], data["usb"], data["hid"], data["reader"], caps,
                      tuple(data["interfaces"]) if "interfaces" in data else None,
                      data.get("button"), data.get("keyboard", False), data.get("otp_hid"), data.get("build"),
                      data.get("name"), data.get("ready", bool(data["hid"])), data.get("record"), data.get("export_port"),
                      data.get("panel", False), data.get("controller"), data.get("paused", False),
                      data.get("fault", False), data.get("device_id"),
                      data.get("interrupted", False), data.get("touch_pending", False),
                      data.get("control_epoch"), data.get("pause_id"))

    def capabilities(self) -> Capabilities:
        return self.status().capabilities

    def step(self) -> int:
        return self.request("step")["step"]

    def events(self, session: str, after: int, timeout: float = 0) -> list[Event]:
        rows = self.request("events", session=session, after=after, timeout=timeout)
        return [Event(row["seq"], row["attachment"], row["event"], row.get("request"),
                      row.get("kind"), row.get("purpose"), session,
                      row.get("hid"), row.get("reader"), row.get("step"), row.get("down"),
                      row.get("attempt"), row.get("controller"), row.get("control_epoch"),
                      row.get("fault")) for row in rows]

    def on(self, event: str, callback: Callable[[Event], None]) -> Subscription:
        from .waits import Subscription
        return Subscription(self, event, callback)

    def once(self, event: str, callback: Callable[[Event], None]) -> Subscription:
        from .waits import Subscription
        return Subscription(self, event, callback, once=True)

    def expect_event(self, event: str, *, timeout: float = 180) -> Subscription:
        from .waits import Subscription
        return Subscription(self, event, once=True, timeout=timeout)

    def expect_prompt(self, kind: str, *, purpose: str | None = None, timeout: float = 180) -> Subscription:
        from .waits import Subscription
        return Subscription(self, "waiting" if kind == "presence" else "prompt",
                            once=True, timeout=timeout, kind=kind, purpose=purpose)

    def close(self) -> None:
        self.button.close()
        for subscription in self._subscriptions.copy():
            subscription.unsubscribe()

    def pin(self, purpose: str) -> Locator:
        from .waits import Locator
        return Locator(self, "pin", purpose)

    def selection(self, purpose: str) -> Locator:
        from .waits import Locator
        return Locator(self, "selection", purpose)

    def confirmation(self, purpose: str) -> Locator:
        from .waits import Locator
        return Locator(self, "confirmation", purpose)

    def presence(self) -> Locator:
        from .waits import Locator
        return Locator(self, "presence", "button")

    @contextmanager
    def control(self):
        """Keep input exclusive until exit or explicit manual takeover."""
        if self._lease:
            raise DeviceError("busy", "already controlling the device")
        lease = self.request("claim")["lease"]
        self._lease = lease
        done = threading.Event()
        failures = []

        def renew():
            while not done.wait(5):
                try:
                    bounded(time.monotonic() + 3, done, self.request, "claim", lease=lease)
                except Exception as error:
                    if not done.is_set():
                        failures.append(error)
                    break

        worker = threading.Thread(target=renew, daemon=True)
        worker.start()
        success = False
        try:
            yield self
            success = True
        finally:
            done.set()
            worker.join(timeout=3)
            self._lease = None
            try:
                bounded(time.monotonic() + 3, None, self.request, "yield", lease=lease)
            except Exception:
                if success:
                    raise
            if success and failures:
                raise failures[0]

    def take_control(self):
        row = self.status()
        return self.request("take-control", session=row.session, attachment=row.attachment,
                            control_epoch=row.control_epoch)

    def resume(self):
        return self.request("resume")

    def pause(self, *, timeout: float = 300, cancel=None) -> None:
        """Wait for Resume in an attached Inspector or CLI."""
        if os.getenv("CI"):
            raise DeviceError("unsupported", "interactive inspection is disabled in CI")
        end = time.monotonic() + timeout
        initial = bounded(end, cancel, self.status)
        # An observer may cancel as soon as the event fires, before we see the reply.
        pause_id = (1 << _CLIENT_PAUSE_BIT) | secrets.randbits(_CLIENT_PAUSE_BIT)
        try:
            paused = bounded(end, cancel, self.request, "pause", session=initial.session,
                             attachment=initial.attachment, request=initial.request, pause_id=pause_id)
            pause_id = paused.get("pause_id") or pause_id
            while True:
                current = bounded(end, cancel, self.status)
                if (initial.session, initial.attachment, initial.request) != (
                        current.session, current.attachment, current.request):
                    raise StaleRequest("stale", "key or request changed during inspection")
                if not current.paused:
                    return
                if current.pause_id != pause_id:
                    raise StaleRequest("stale", "breakpoint changed")
                time.sleep(min(0.05, remaining(end, cancel)))
        except BaseException:
            try:
                bounded(time.monotonic() + 1, None, self.request, "resume",
                        session=initial.session, attachment=initial.attachment, pause_id=pause_id)
            except Exception:
                pass
            raise

    def wait(self, interface: str = "hid", timeout: float = 180, *, cancel=None) -> Status:
        if interface not in ("process", "listening", "usb", "hid", "reader", "request", "ready", "otp_hid"):
            raise ValueError(f"unknown interface {interface}")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cancel and cancel.is_set():
                raise DeviceError("cancelled", "operation cancelled")
            if self._running:
                self._running()
            try:
                status = bounded(deadline, cancel, self.status)
                status._require_interface(interface)
                if getattr(status, interface):
                    return status
                bounded(deadline, cancel, self.events, status.session, status.seq,
                        min(POLL if cancel else 5, remaining(deadline, cancel)))
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(min(POLL, remaining(deadline, cancel)))
        raise TimeoutError(f"waiting for {interface}")

    def wait_for_touch(self, timeout: float = 180, *, cancel=None) -> str:
        value = self.wait("request", timeout, cancel=cancel).request
        if not value:
            raise StaleRequest("stale", "presence request expired")
        return value

    def prompt(self) -> Prompt | None:
        data = self.request("prompt")
        if data is None:
            return None
        return Prompt(data["request"], data["kind"], data["purpose"], tuple(data.get("choices", ())),
                      data.get("session"), data.get("attachment"), tuple(data.get("actions", ())))

    def wait_for_prompt(self, kind: str | None = None, timeout: float = 180, *, cancel=None) -> Prompt:
        if kind not in (None, "presence", "selection", "confirmation", "pin"):
            raise ValueError("unknown device prompt")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cancel and cancel.is_set():
                raise DeviceError("cancelled", "operation cancelled")
            if self._running:
                self._running()
            try:
                prompt = bounded(deadline, cancel, self.prompt)
                if prompt and (kind is None or prompt.kind == kind):
                    return prompt
            except (FileNotFoundError, ConnectionRefusedError):
                if not self._running:
                    raise
            time.sleep(min(POLL, remaining(deadline, cancel)))
        raise TimeoutError(f"waiting for {kind or 'a prompt'}")

    def enter_pin(self, request: str, pin: str) -> None:
        self.request("enter-pin", request=request, pin=pin)

    def approve(self, request: str) -> None:
        self.request("approve", request=request)

    def select(self, request: str, choice: str) -> None:
        self.request("select", request=request, choice=choice)

    def compare_screen(self, baseline: Path, *, update: bool = False, masks=(), diff: Path | None = None):
        from .screens import compare
        compare(self.frame(safe=True), baseline, update=update, masks=masks, diff=diff)

    def frame(self, *, safe: bool = False) -> bytes:
        pixels = bytearray()
        identity = None
        while len(pixels) < 153600:
            part = self.request("frame", offset=len(pixels), frame=identity, safe=safe)
            if safe and part.get("safe") is not True:
                raise DeviceError("unsupported", "owner cannot classify frames")
            identity = identity or part["frame"]
            data = base64.b64decode(part["data"], validate=True)
            if (part["frame"] != identity or part["offset"] != len(pixels)
                    or part["size"] != 153600 or not data or len(pixels) + len(data) > part["size"]):
                raise ProtocolError("frame", "inconsistent panel frame")
            pixels.extend(data)
        return bytes(pixels)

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

    def start_recording(self, directory: str | Path) -> Path:
        """Start a new interval. The owner returns the unique report directory."""
        row = self.status()
        reply = self.request("record", directory=str(Path(directory).absolute()), session=row.session)
        self._record = reply["record"]
        return Path(self._record)

    def stop_recording(self) -> Path:
        if not self._record:
            raise DeviceError("state", "this client did not start a recording")
        reply = self.request("stop-recording", session=self.status().session, record=self._record)
        self._record = None
        return Path(reply["record"])

    def cancel_cycle(self) -> None:
        self.request("cancel-cycle", session=self.status().session)

    def cycle(self, count: int = 1, *, interval_ms: int = 0, timeout: int = 3600) -> Status:
        """Reconnect USB without rolling back device storage."""
        row = self.status()
        self.request("cycle", session=row.session, attachment=row.attachment, count=count,
                     interval=interval_ms, timeout=timeout)
        return self.status()

    def restore(self) -> Status:
        """Reboot a disposable key from its initial private state."""
        row = self.status()
        self.request("restore", session=row.session, attachment=row.attachment)
        return self.status()
