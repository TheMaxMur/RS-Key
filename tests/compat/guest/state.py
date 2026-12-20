# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Versioned session state shared by presence, transport and control clients."""

from collections import deque
import threading
import time
import uuid


class Lost(RuntimeError):
    pass


class Fault(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class State:
    def __init__(self):
        self.lock = threading.Condition()
        self.session = uuid.uuid4().hex
        self.sequence = self.attachment = 0
        self.pending = self.hid = self.reader = None
        self.attached = False
        self.trace = None
        self.history = deque(maxlen=128)

    def publish(self, event, **fields):
        with self.lock:
            if self.trace:
                self.trace.add(event, attachment=self.attachment, **fields)
            self.sequence += 1
            self.history.append(dict(seq=self.sequence, event=event,
                                     attachment=self.attachment, **fields))
            self.lock.notify_all()

    def cancel(self, reason="cancelled"):
        with self.lock:
            if self.pending:
                self.publish(reason, request=self.pending)
                self.pending = None

    def connection(self, attached, hid=None, reader=None):
        with self.lock:
            if self.attached != attached:
                self.cancel()
                self.attached = attached
                if attached:
                    self.attachment += 1
                self.publish("connected" if attached else "disconnected")
            self.hid, self.reader = hid, reader
            if hid:
                self.publish("ready", hid=hid, reader=reader)

    def presence(self, event):
        with self.lock:
            if event["waiting"] and self.attached:
                self.cancel()
                self.pending = f"{self.session}/{self.attachment}/{event['request']}"
                self.publish("waiting", request=self.pending)
            elif self.pending and self.pending.endswith(f"/{event['request']}"):
                self.cancel(event.get("reason", "cancelled"))

    def answer(self, request, verb, stream):
        with self.lock:
            if not self.pending or request != self.pending:
                raise Fault("stale", "no matching pending presence request")
            number = request.rsplit("/", 1)[1]
            stream.write(f"{verb} {number}\n".encode())
            stream.flush()
            self.cancel("confirmed" if verb == "touch" else "denied")

    def events(self, session, after, timeout=0):
        if type(after) is not int or after < 0 or type(timeout) not in (int, float) or not 0 <= timeout <= 30:
            raise Fault("invalid", "expected a cursor and a timeout of 0 to 30 seconds")
        with self.lock:
            if session != self.session or after > self.sequence:
                raise Fault("gap", "session changed, read status again")
            end = time.monotonic() + timeout
            while after == self.sequence:
                if not self.lock.wait(max(0, end - time.monotonic())):
                    return []
            if self.history and after < self.history[0]["seq"] - 1:
                raise Fault("gap", "events expired, read status again")
            return [item for item in self.history if item["seq"] > after][:32]
