# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Serialize physical input separately from request-bound confirmation."""

import threading
import time

from state import Fault


class Button:
    MAX_MS = 10000

    def __init__(self, device):
        self.device = device
        self.down = False
        self.held_since = None
        self.sequence = 0
        self.interrupted = threading.Event()
        self.uncertain = False

    def applied(self, down):
        live = self.device.live
        with live.lock:
            self.down = down
            self.held_since = time.monotonic() if down else None
            self.sequence += 1
            live.publish("button", down=down)

    def edge(self, name):
        live = self.device.live
        with live.lock:
            before = self.sequence
            stream = self.device.child.stdin
            self.uncertain = True
            stream.write(f"button {name}\n".encode())
            stream.flush()
            if not live.lock.wait_for(lambda: self.sequence > before, timeout=3) or (
                    not name.startswith("pulse ") and self.down != (name == "down")):
                raise Fault("timeout", "button edge not acknowledged")
            self.uncertain = False

    def cancel(self):
        if self.down or self.uncertain:
            self.edge("cancel")

    def expired(self):
        return self.down and time.monotonic() - self.held_since >= self.MAX_MS / 1000

    def pause(self, ms):
        if self.interrupted.wait(ms / 1000):
            raise Fault("stale", "gesture interrupted")

    def perform(self, request, leased):
        live = self.device.live
        if not live.attached:
            raise Fault("state", "device not connected")
        gesture = request.get("gesture")
        if gesture not in ("down", "up", "click", "hold"):
            raise Fault("invalid", "expected down, up, click or hold")
        if self.uncertain:
            raise Fault("state", "uncertain button state, restart the key")
        if gesture in ("down", "up") and not leased:
            raise Fault("busy", "claim input before separate down and up events")
        count = request.get("count", 1)
        duration = request.get("duration", 120 if gesture == "click" else 1000)
        interval = request.get("interval", 160)
        if (type(count) is not int or not 1 <= count <= 10 or
                type(duration) is not int or not 20 <= duration <= self.MAX_MS or
                type(interval) is not int or not 20 <= interval <= 5000 or
                gesture != "click" and count != 1 or
                count * duration + (count - 1) * interval > self.MAX_MS):
            raise Fault("invalid", "invalid button timing or count")
        if gesture in ("down", "up"):
            if self.down != (gesture == "down"):
                self.edge(gesture)
        else:
            if self.down:
                raise Fault("busy", "button already down")
            try:
                for index in range(count):
                    if index:
                        self.pause(interval)
                    self.pause(0)
                    if self.device.backend == "picoem":
                        self.edge(f"pulse {duration}")
                        end = time.monotonic() + 5 + duration / 1000
                        while self.down:
                            self.pause(10)
                            if self.down and time.monotonic() >= end:
                                raise Fault("timeout", "firmware clock did not reach release")
                    else:
                        self.edge("down")
                        self.pause(duration)
                        self.edge("up")
            finally:
                self.cancel()
        return dict(delivered=True, down=self.down)
