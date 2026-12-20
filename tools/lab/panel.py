# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Read the virtual glass and operate the same touch controller as a human."""

import base64
import socket
import struct
import threading
import time
import uuid

from state import Fault
from functools import partial

SIZE = 240 * 320 * 2
CHUNK = 32768


def describe(frame):
    from pixels import BODY, HEADING, STRONG, keypad, rgb565
    layout = keypad(frame)
    if layout:
        for label, scope in (("Device PIN", "device"), ("FIDO PIN", "fido"),
                             ("PIV PIN", "piv"), ("OpenPGP PIN", "openpgp")):
            if HEADING.find(frame, label, (0, 0, 240, 42)):
                return "pin", scope, layout
        return None
    if HEADING.find(frame, "Locked", (0, 40, 240, 230)):
        return "pin", "unlock", None
    if HEADING.find(frame, "Set a PIN?", (0, 90, 240, 145)):
        return "selection", "onboarding", None
    area = (90, 245, 230, 305)
    fill = rgb565(47, 125, 240)
    if STRONG.find(frame, "Save", area, bg=fill):
        return "confirmation", "save", None
    if BODY.find(frame, "Hold to approve", area, bg=fill):
        return "confirmation", "hold", None
    return None


class Panel:
    def __init__(self, path, live, known=True, *, wait_for_host=False):
        self.path, self.live, self.known = path, live, known
        self.io = threading.Lock()
        self.wait_for_host = wait_for_host
        self.current = self.identity = self.consumed = None
        self.candidate = None
        self.frozen = self.frame_id = None
        self.frame_attachment = None
        self.interrupted = threading.Event()

    def send(self, line):
        if callable(self.path):
            with self.io:
                child = self.path()
                child.stdin.write(line.encode() + b"\n")
                child.stdin.flush()
                reply = child.stdout.readline(2 * SIZE + 5)
        else:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(4)
                sock.connect(str(self.path))
                sock.sendall(line.encode() + b"\n")
                with sock.makefile("rb") as stream:
                    reply = stream.readline(2 * SIZE + 5)
        if not reply.startswith(b"ok ") or not reply.endswith(b"\n"):
            raise Fault("panel", "panel unavailable or busy")
        return reply[3:-1].decode("ascii")

    def info(self):
        info = dict(pair.split("=", 1) for pair in self.send("panel").split())
        # Firmware can blank the backlight while the ST7789 stays awake.
        if info.get("pwm_enabled") == "true" and info.get("backlight") == "0":
            info["sleeping"] = "true"
        return info

    def ready(self, info):
        if self.wait_for_host and info.get("usb_host") != "true":
            return False
        # A supplied ELF can boot and enumerate USB without a display driver.
        return self.known or all(int(info.get(field, 0)) > 0 for field in ("writes", "touch_reports"))

    def read(self):
        raw = bytes.fromhex(self.send("panel-read"))
        if len(raw) != SIZE:
            raise Fault("panel", "incomplete frame")
        return raw

    def frame(self):
        return struct.unpack(">76800H", self.read())

    def capture(self, request):
        offset = request.get("offset", 0)
        if type(offset) is not int or offset < 0 or offset >= SIZE:
            raise Fault("invalid", "invalid frame offset")
        attachment = self.live.attachment, self.live.attached, self.info().get("power_ups")
        if not offset:
            self.frozen = self.read()
            self.safe_frame = False
            if request.get("safe"):
                pixels = struct.unpack(">76800H", self.frozen)
                if (not self.known or describe(pixels) != ("selection", "onboarding", None)
                        or self.read() != self.frozen):
                    self.frozen = self.frame_id = None
                    raise Fault("forbidden", "only a stable onboarding screen may be saved")
                self.safe_frame = True
            self.frame_id = uuid.uuid4().hex
            self.frame_attachment = attachment
        if (not self.frame_id or self.frame_attachment != attachment or
                (offset and request.get("frame") != self.frame_id)):
            raise Fault("stale", "request a new frame")
        if request.get("safe") and not self.safe_frame:
            raise Fault("forbidden", "unclassified panel")
        return dict(frame=self.frame_id, safe=self.safe_frame, width=240, height=320, format="rgb565be",
                    offset=offset, size=SIZE,
                    data=base64.b64encode(self.frozen[offset:offset + CHUNK]).decode())

    def check_input(self):
        if self.interrupted.is_set():
            raise Fault("stale", "panel input interrupted")

    def sample(self, first):
        self.check_input()
        info = self.info()
        if first.get("power_ups") != info.get("power_ups"):
            raise Fault("stale", "device restarted during input")
        return info

    def elapsed(self, ms):
        first = self.info()
        previous = int(first["emulated_ns"])
        target = previous + ms * 1_000_000
        last_progress = time.monotonic()
        while previous < target:
            current = int(self.sample(first)["emulated_ns"])
            if current < previous:
                raise Fault("stale", "panel clock restarted")
            if current > previous:
                previous = current
                last_progress = time.monotonic()
            elif time.monotonic() - last_progress >= 30:
                raise TimeoutError("panel clock stalled")
            if current < target:
                time.sleep(0.015)

    def armed(self):
        first = self.info()
        before = int(first["touch_reports"])
        deadline = time.monotonic() + 45
        while int(self.sample(first)["touch_reports"]) < before + 2:
            if time.monotonic() > deadline:
                raise TimeoutError("panel is not polling its touch controller")
            time.sleep(0.05)

    def tap(self, x, y, duration=140):
        self.check_input()
        self.send(f"panel-touch {x} {y} {duration}")
        self.elapsed(duration + 110)

    def wait(self, check, label):
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            self.check_input()
            if check(self.frame()):
                return
            time.sleep(0.1)
        raise TimeoutError(f"display did not reach {label}")

    def digits(self, pin, scope):
        if not isinstance(pin, str) or not pin.isascii() or not pin.isdecimal() or len(pin) > 63:
            raise Fault("invalid", "the panel accepts numeric test PINs")
        if scope == "unlock":
            self.tap(120, 200, 320)
            scope = "device"
            self.wait(lambda frame: (describe(frame) or ())[:2] == ("pin", scope), "unlock pad")
        self.armed()
        for char in pin + "#":
            pad = describe(self.frame())
            if not pad or pad[:2] != ("pin", scope) or not pad[2]:
                raise Fault("stale", "keypad changed during entry")
            self.tap(*(pad[2][char] if char != "#" else (191, 273)), duration=90)

    def setup(self, pin, check):
        from pixels import BODY, HEADING, MUTED, SURFACE
        if check:
            self.wait(lambda frame: HEADING.find(frame, "Locked"), "lock screen")
            self.armed()
            self.digits(pin, "unlock")
            self.wait(lambda frame: BODY.find(frame, "Device PIN set", bg=SURFACE), "unlocked home")
            return
        self.wait(lambda frame: HEADING.find(frame, "Set a PIN?"), "onboarding")
        self.armed()
        self.tap(120, 200, 320)
        for text in ("Choose a PIN", "Re-enter to confirm"):
            self.wait(lambda frame: BODY.find(frame, text, (0, 290, 240, 320), fg=MUTED), text)
            self.digits(pin, "device")
        self.wait(lambda frame: BODY.find(frame, "Device PIN set", bg=SURFACE), "configured home")

    def invalidate(self):
        if self.current:
            self.live.publish("prompt-closed", request=self.current["request"])
        self.identity = self.current = None
        self.candidate = None

    def observe(self):
        if not self.known:
            return None
        info = self.info()
        if not self.ready(info):
            self.invalidate()
            return None
        frame = self.frame()
        data = describe(frame) if info["sleeping"] == "false" else None
        if not data:
            self.invalidate()
            self.consumed = None
            return None
        kind, scope, layout = data
        # The keypad's masked entry and a hold's progress indicator animate.
        context = None
        if kind == "confirmation":
            context = frame[240 * 35:240 * 220]
        elif kind == "pin" and layout:
            context = frame[240 * 294:]
        identity = (self.live.attachment, self.live.attached, info.get("power_ups"), kind, scope, layout, context)
        if self.identity != identity:
            if self.current:
                self.invalidate()
            if identity == self.consumed:
                self.candidate = None
                return None
            # The ST7789 can already show a title while the firmware is still
            # drawing its controls. Wait for the same screen across two polls.
            if "power_ups" in info:
                polls = int(info["touch_reports"])
                if not self.candidate or self.candidate[0] != identity:
                    self.candidate = identity, polls
                if polls < self.candidate[1] + 2:
                    return None
                self.candidate = None
            self.identity = identity
            self.consumed = None
            number = f"{self.live.session}/{self.live.attachment}/{uuid.uuid4().hex}"
            self.current = dict(kind=kind, purpose=scope, request=number,
                                session=self.live.session, attachment=self.live.attachment)
            if kind == "selection":
                self.current["choices"] = ["set", "skip"]
                self.current["actions"] = ["select"]
            elif kind == "pin":
                self.current["actions"] = ["enter-pin"] if scope == "unlock" else ["enter-pin", "deny"]
            else:
                self.current["actions"] = ["approve", "deny"]
            self.live.publish("prompt", request=number, kind=kind, purpose=scope)
        return self.current

    def action(self, name, request):
        if name == "frame":
            return self.capture(request)
        if name == "panel":
            info = self.info()
            return dict(info, input_ready=self.ready(info))
        if name == "prompt":
            return self.observe()
        if name in ("press", "release", "wake"):
            if name != "release" and not self.ready(self.info()):
                raise Fault("stale", "waiting for USB, display output and touch polling")
            self.invalidate()
            if name == "press":
                x, y, duration = (request.get(k) for k in ("x", "y", "duration"))
                if not (all(type(v) is int for v in (x, y, duration)) and
                        0 <= x < 240 and 0 <= y < 320 and 1 <= duration <= 60000):
                    raise Fault("invalid", "invalid contact")
                self.send(f"panel-touch {x} {y} {duration}")
            elif name == "wake":
                self.send("panel-wake down")
                try:
                    self.elapsed(180)
                finally:
                    self.send("panel-wake up")
            else:
                self.send("panel-release")
            return {"delivered": True}
        prompt = self.observe()
        if not prompt or prompt["request"] != request.get("request"):
            raise Fault("stale", "no matching panel prompt")
        kind, purpose = prompt["kind"], prompt["purpose"]
        if name == "enter-pin" and kind == "pin":
            action = partial(self.digits, request.get("pin"), purpose)
        elif name == "select" and request.get("choice") in prompt.get("choices", []):
            action = partial(self.tap, 120, 200 if request["choice"] == "set" else 272, 320)
        elif name == "approve" and kind == "confirmation":
            action = partial(self.tap, 170, 272, 1100 if purpose == "hold" else 140)
        elif name == "deny" and kind == "confirmation":
            action = partial(self.tap, 50, 272)
        elif name == "deny" and kind == "pin" and purpose != "unlock":
            action = partial(self.tap, 28, 23)
        else:
            raise Fault("unsupported", "action does not match the panel")
        self.armed()
        if self.observe() != prompt:
            raise Fault("stale", "prompt changed before input")
        self.consumed = self.identity
        self.invalidate()
        if self.live.trace:
            self.live.trace.add("input", kind=kind, purpose=purpose, action=name,
                                choice=request.get("choice") if name == "select" else None)
        action()
        return dict(delivered=True)
