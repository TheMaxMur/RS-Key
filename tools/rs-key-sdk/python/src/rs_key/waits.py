# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Event cursors, single-use input and assertions over Control API v1."""

from __future__ import annotations

from dataclasses import dataclass
import threading
import time
from typing import Callable

from .device import POLL, Device, Event, LabError, Prompt, StaleRequest, bounded, remaining
from .results import Result, Run

CLEANUP = 1.0
RECENT = 4
SAFE_EVENTS = {
    "button", "connected", "ready", "waiting", "disconnected", "power-cycle", "reset", "host-reset",
    "prompt", "prompt-closed", "cancelled", "denied", "confirmed",
}


def _observation(key, row):
    description = (f"{row.capabilities.backend}/{row.capabilities.transport} attachment {row.attachment}, "
                   f"seq {row.seq}, USB={row.usb}, HID={bool(row.hid)}, reader={bool(row.reader)}")
    if row.seq and "events" in row.capabilities.actions:
        try:
            events = key.events(row.session, max(0, row.seq - RECENT))
        except LabError as error:
            if error.code != "gap":
                raise
            return description + ", history expired"
        recent = [item.event for item in events[-RECENT:] if item.event in SAFE_EVENTS]
        if recent:
            description += ", events " + " → ".join(recent)
    return description


class Subscription:
    def __init__(self, key: Device, event: str, callback: Callable[[Event], None] | None = None,
                 *, once: bool = False, timeout: float = 180, kind: str | None = None,
                 purpose: str | None = None):
        self.key, self.event, self.callback, self.once = key, event, callback, once
        self.kind, self.purpose = kind, purpose
        self.end = time.monotonic() + timeout if once else float("inf")
        self.value: Event | None = None
        self.error: Exception | None = None
        self.stop = threading.Event()
        self.done = threading.Event()
        self.ready = threading.Event()
        # Existing owners start at the current cursor. New owners pause before
        # attaching USB until the SDK acknowledges the initial event journal.
        self.before = None if key._owned and not key.socket.exists() else bounded(self.end, self.stop, key.status)
        if self.before and event == "prompt" and "prompt" in self.before.capabilities.actions:
            bounded(self.end, self.stop, key.prompt)
            self.before = bounded(self.end, self.stop, key.status)
        key._subscriptions.add(self)
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.thread.start()

    def _watch(self) -> None:
        try:
            status = self.before
            while not status:
                if self.stop.wait(min(0.02, remaining(self.end, self.stop))):
                    return
                try:
                    status = bounded(self.end, self.stop, self.key.status)
                except (FileNotFoundError, ConnectionRefusedError):
                    if self.key._running:
                        self.key._running()
            cursor = status.seq if self.before else 0
            actions = status.capabilities.actions
            self.ready.set()
            if "observe" in actions and self.before is None:
                bounded(self.end, self.stop, self.key.request, "observe", session=status.session)
            if self.event == "prompt" and "prompt" not in actions:
                raise LabError("unsupported", "owner cannot observe the panel")
            while not self.stop.is_set():
                if self.event in ("prompt", "*") and "frame" in actions:
                    bounded(self.end, self.stop, self.key.prompt)
                rows = bounded(self.end, self.stop, self.key.events, status.session, cursor,
                               min(POLL, remaining(self.end, self.stop)))
                for row in rows:
                    if self.stop.is_set():
                        return
                    if row.seq != cursor + 1:
                        raise LabError("gap", "non-contiguous journal")
                    cursor = row.seq
                    if self.event not in ("*", row.event):
                        continue
                    kind, purpose = ("presence", "button") if row.event == "waiting" else (row.kind, row.purpose)
                    if self.kind and self.kind != kind or self.purpose and self.purpose != purpose:
                        continue
                    remaining(self.end, self.stop)
                    self.value = row
                    if self.callback:
                        self.callback(row)
                    if self.once:
                        return
                if not rows and self.key._running:
                    self.key._running()
        except LabError as error:
            self.error = error
            if error.code == "gap":
                try:
                    bounded(self.end, self.stop, self.key.status)
                except (OSError, LabError):
                    pass
        except TimeoutError as error:
            self.error = error
        except OSError:
            self.error = LabError("lost", "owner closed the control socket")
        except Exception as error:
            self.error = error
        finally:
            self.key._subscriptions.discard(self)
            self.done.set()

    def unsubscribe(self) -> None:
        self.stop.set()
        if self.thread is not threading.current_thread():
            self.thread.join(timeout=CLEANUP)
            if self.thread.is_alive():
                raise TimeoutError("subscription callback did not stop")

    def wait(self, timeout: float | None = None) -> Event:
        try:
            end = min(self.end, time.monotonic() + timeout) if timeout is not None else self.end
            delay = None if end == float("inf") else max(0, end - time.monotonic())
            if not self.done.wait(delay) or time.monotonic() >= end:
                raise TimeoutError(f"waiting for {self.event}")
            if self.error:
                raise self.error
            if not self.value:
                raise LabError("cancelled", "subscription closed")
            return self.value
        finally:
            self.unsubscribe()

    def __enter__(self) -> Subscription:
        return self

    def __exit__(self, exc, value, traceback) -> None:
        if exc or not self.once:
            self.unsubscribe()
        else:
            self.wait()


def _poll(key: Device, end: float, cancel: threading.Event | None) -> None:
    remaining(end, cancel)
    if key._running:
        key._running()


@dataclass(frozen=True)
class Locator:
    key: Device
    kind: str
    purpose: str

    def wait(self, *, timeout: float = 180, cancel: threading.Event | None = None) -> Prompt:
        return self._find(time.monotonic() + timeout, cancel, None, None)

    def _find(self, end, cancel, action, request):
        generation = None
        while True:
            _poll(self.key, end, cancel)
            try:
                status = bounded(end, cancel, self.key.status)
                if "prompt" not in status.capabilities.actions:
                    raise LabError("unsupported", "prompt unavailable on this control channel")
                if self.kind != "presence" and "frame" not in status.capabilities.actions:
                    raise LabError("unsupported", "this key has no display")
                if status.attachment:
                    current = status.session, status.attachment
                    if not status.usb or generation and generation != current:
                        raise StaleRequest("stale", "key detached or replaced")
                    generation = current
                prompt = bounded(end, cancel, self.key.prompt)
                if request and (not prompt or prompt.request != request):
                    raise StaleRequest("stale", "the selected request ended")
                if prompt and (prompt.kind, prompt.purpose) == (self.kind, self.purpose):
                    if action and action not in prompt.actions:
                        raise LabError("unsupported", f"{action} unavailable for this request")
                    return prompt
            except (FileNotFoundError, ConnectionRefusedError):
                if generation or not self.key._owned:
                    raise LabError("lost", "lost control socket") from None
            time.sleep(min(POLL, max(0, end - time.monotonic())))

    def _act(self, action: str, fields: dict, *, timeout: float = 180, request: str | None = None,
             cancel: threading.Event | None = None) -> None:
        end = time.monotonic() + timeout
        target = self._find(end, cancel, action, request)
        if action == "select" and fields["choice"] not in target.choices:
            raise LabError("unsupported", "choice unavailable")
        while True:
            _poll(self.key, end, cancel)
            if bounded(end, cancel, self.key.prompt) != target:
                raise StaleRequest("stale", "prompt changed before input")
            try:
                lease = bounded(end, cancel, self.key.request, "claim")["lease"]
                break
            except LabError as error:
                if error.code != "busy":
                    raise
                time.sleep(min(POLL, max(0, end - time.monotonic())))
        try:
            _poll(self.key, end, cancel)
            bounded(end, cancel, self.key.request, action, lease=lease, request=target.request, **fields)
        finally:
            try:
                bounded(time.monotonic() + CLEANUP, None, self.key.request, "yield", lease=lease)
            except LabError as error:
                # A complete PIN operation can outlast the two-second claim.
                if error.code not in ("busy", "stale"):
                    raise
            except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError):
                if not self.key._owned:
                    raise
        remaining(end, cancel)

    def enter(self, pin: str, **options) -> None:
        self._act("enter-pin", {"pin": pin}, **options)

    def choose(self, choice: str, **options) -> None:
        self._act("select", {"choice": choice}, **options)

    def approve(self, **options) -> None:
        self._act("approve", {}, **options)

    def hold(self, **options) -> None:
        if (self.kind, self.purpose) != ("confirmation", "hold"):
            raise LabError("unsupported", "expected a hold confirmation")
        self.approve(**options)

    def deny(self, **options) -> None:
        self._act("deny", {}, **options)

    def touch(self, **options) -> None:
        self._act("touch", {}, **options)


class Expect:
    def __init__(self, value, timeout: float, cancel: threading.Event | None):
        self.value, self.timeout, self.cancel = value, timeout, cancel

    def _interface(self, name):
        key = self.value
        start = time.monotonic()
        last = "owner starting"
        previous = None
        while time.monotonic() - start < self.timeout:
            try:
                _poll(key, start + self.timeout, self.cancel)
                row = bounded(start + self.timeout, self.cancel, key.status)
                if row.interfaces is not None and name in ("hid", "reader") and name not in row.interfaces:
                    raise LabError("unsupported", f"owner cannot observe {name}")
                if getattr(row, name):
                    return
                if row != previous:
                    last = bounded(start + self.timeout, self.cancel, _observation, key, row)
                    previous = row
            except TimeoutError:
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if not key._owned:
                    raise LabError("lost", "lost control socket") from None
            time.sleep(min(POLL, max(0, start + self.timeout - time.monotonic())))
        raise AssertionError(f"expected {name} after {time.monotonic() - start:.2f}s, last observed {last}")

    def to_be_ready(self) -> None:
        self._interface("hid")

    def to_have_reader(self) -> None:
        self._interface("reader")

    def to_be_connected(self) -> None:
        self._interface("usb")

    def to_be_visible(self) -> None:
        self.value.wait(timeout=self.timeout, cancel=self.cancel)

    def to_succeed(self) -> list[Result]:
        if not isinstance(self.value, Run):
            raise TypeError("expected a Run")
        rows = self.value.wait(self.timeout)
        for row in rows:
            if row.kind != "client" or row.code:
                raise AssertionError(f"expected success, {row.backend}/{row.transport} "
                                     f"round {row.round} ended {row.kind} {row.code}")
        return rows

    def to_have_exit_code(self, code: int) -> None:
        if not isinstance(self.value, Result):
            raise TypeError("expected a Result")
        if self.value.kind != "client" or self.value.code != code:
            raise AssertionError(f"expected client {code}, got {self.value.kind} {self.value.code}")


def expect(value, *, timeout: float = 180, cancel: threading.Event | None = None) -> Expect:
    return Expect(value, timeout, cancel)
