#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Drive the display firmware's physical inputs and inspect its captured pixels.

Only owned image processes and loopback sockets are used. PIN labels come from
ST7789 GRAM; neither the firmware's keypad layout nor its PIN buffer is read.
"""

import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
from pathlib import Path
import shutil
import socket
import threading
import time

from PIL import Image

import image_assurance as a
from ctaphid import Protocol2, decode, write
from pixels import (ACCENT, BODY, DANGER, HEADING, HEIGHT, MUTED, ON_ACCENT,
                    STRONG, SUCCESS, SUCCESS_BG,
                    SURFACE, WIDTH, Font, confirm, keypad, rgb565)

HOST_WATCHDOG = 600


class Panel:
    def __init__(self, dev, directory, taps_port):
        self.dev, self.directory = dev, directory
        self.taps = socket.create_connection(("127.0.0.1", taps_port), timeout=30) if taps_port else None
        self.replies = self.taps.makefile("rb") if self.taps else None
        self.frames = []

    def close(self):
        if self.taps:
            self.replies.close()
            self.taps.close()

    def frame(self):
        raw = bytes.fromhex(self.dev.inspect("panel-read"))
        assert len(raw) == WIDTH * HEIGHT * 2, "incomplete panel capture"
        return [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw), 2)]

    def save(self, label, frame):
        raw = b"".join(pixel.to_bytes(2, "big") for pixel in frame)
        (self.directory / f"{label}.rgb565").write_bytes(raw)
        rgb = bytes(channel for p in frame for channel in
                    (((p >> 11) & 31) * 255 // 31, ((p >> 5) & 63) * 255 // 63, (p & 31) * 255 // 31))
        Image.frombytes("RGB", (WIDTH, HEIGHT), rgb).save(self.directory / f"{label}.png")
        self.frames.append({"label": label, "sha256": hashlib.sha256(raw).hexdigest(),
                            "panel": a.fields(self.dev.inspect("panel")),
                            "status": a.fields(self.dev.inspect("status"))})

    def wait(self, label, predicate, future=None):
        deadline = time.monotonic() + HOST_WATCHDOG
        while time.monotonic() < deadline:
            state = a.fields(self.dev.inspect("status"))
            assert state["dead"] == "false", f"image faulted awaiting {label}"
            frame = self.frame()
            if predicate(frame):
                self.save(label, frame)
                return frame
            if future and future.done():
                future.result()  # Preserve the actual transport failure.
                raise AssertionError(f"host command completed before {label}")
            time.sleep(0.2)
        self.save(f"{label}-watchdog", frame)
        if future:
            cancel(self.dev)
        raise AssertionError(f"host watchdog awaiting {label}")

    def text(self, label, text, font=HEADING, future=None, **kwargs):
        return self.wait(label, lambda frame: font.find(frame, text, **kwargs), future)

    def settled_page(self, label, title, font=HEADING, **colors):
        def settled(frame):
            if not font.find(frame, title, **colors):
                return False
            # The title can reach the panel before the lower bands. Require
            # an unchanged frame across two touch polls after input resumes.
            self.armed()
            return frame == self.frame()

        return self.wait(label, settled)

    def tap(self, x, y, hold=0, gap=80):
        assert self.taps, "this scenario has no scripted finger"
        self.taps.sendall(f"{x},{y},{hold},{gap}\n".encode())
        assert self.replies.readline() == b"ok\n", "tap source refused a contact"

    def armed(self, future=None):
        before = int(a.fields(self.dev.inspect("panel"))["touch_reports"])
        deadline = time.monotonic() + HOST_WATCHDOG
        while int(a.fields(self.dev.inspect("panel"))["touch_reports"]) < before + 2:
            if future is not None and future.done():
                future.result()
                raise AssertionError("ceremony completed before its touch polling loop")
            assert time.monotonic() < deadline, "firmware never polled the displayed touch prompt"
            time.sleep(0.1)

    def elapsed(self, ns, future=None):
        start = int(a.fields(self.dev.inspect("status"))["emulated_ns"])
        deadline = time.monotonic() + HOST_WATCHDOG
        while int(a.fields(self.dev.inspect("status"))["emulated_ns"]) - start < ns:
            if future:
                assert not future.done(), "ceremony accepted an insufficient hold"
            assert time.monotonic() < deadline, "image stopped advancing"
            time.sleep(0.1)

    def pin(self, label, pin, future=None):
        frame = self.wait(f"{label}-keypad", keypad, future)
        layout = keypad(frame)
        for digit in pin:
            self.tap(*layout[digit])
        self.tap(191, 273)
        return layout

    def caption(self, label, text, rejected=False, future=None):
        return self.text(label, text, BODY, future, region=(0, 290, WIDTH, HEIGHT),
                         fg=DANGER if rejected else MUTED)

    def menu(self, label, text):
        return self.text(label, text, BODY, bg=SURFACE)

    def wake_button(self):
        self.dev.inspect("panel-wake down")
        self.elapsed(100_000_000)
        self.dev.inspect("panel-wake up")


class HidProgress:
    def __init__(self, hid):
        self.hid = hid
        self.upneeded = threading.Event()
        self.keepalives = []

    def read(self, *args, **kwargs):
        report = self.hid.read(*args, **kwargs)
        if len(report) >= 8 and report[4] == 0xBB:
            self.keepalives.append(report[7])
            if report[7] == 2:
                self.upneeded.set()
        return report

    def __getattr__(self, name):
        return getattr(self.hid, name)


def cancel(dev, cid=None):
    write(dev.hid, (dev.cid if cid is None else cid) + b"\x91\x00\x00")


def residue(dev, pin):
    def check():
        result = a.fields(dev.inspect(f"scan {pin.hex()}"))
        assert int(result["count"]) == 0, f"PIN residue: {result['addresses']}"
        return result
    clean = check()
    address = a.image_operations.CONTROL_ADDRESS
    previous = dev.inspect(f"read {address} {len(pin)}")
    dev.inspect(f"plant {address} {pin.hex()}")
    try:
        try:
            check()
        except AssertionError as error:
            assert str(error) == f"PIN residue: {address}", error
        else:
            raise AssertionError("planted PIN did not fail the same residue check")
    finally:
        dev.inspect(f"plant {address} {previous}")
    assert check() == clean
    return {"clean": clean, "planted_at": address, "planted_rejected_and_restored": True}


@contextlib.contextmanager
def worker():
    pool = ThreadPoolExecutor(max_workers=1)
    try:
        yield pool
    finally:
        # The owning Device closes sockets and reaps its child even on an oracle error.
        pool.shutdown(wait=False, cancel_futures=True)


def hold_prompt(frame):
    return BODY.find(frame, "Hold to approve", (90, 245, 230, 305), fg=ON_ACCENT, bg=ACCENT)


def ceremonies(dev, panel, report, cases=None):
    progress = HidProgress(dev.hid)
    dev.hid = progress
    with worker() as pool:
        cases = cases or ("deny", "cancel", "short-hold", "approve")
        registrations = [kind for kind in cases if kind != "short-hold"]
        if "short-hold" in cases and "approve" not in registrations:
            registrations.append("approve")
        for kind in registrations:
            before = a.fields(dev.inspect("status"))
            expected = 0x27 if kind == "deny" else 0x2D if kind == "cancel" else 0
            def operation():
                if expected:
                    return dev.ctap(1, {1: a.CDH, 2: {"id": a.RP}, 3: {"id": b"user", "name": "image"},
                                       4: [{"alg": -7, "type": "public-key"}], 7: {"rk": True}}, expected)
                return a.create_credential(dev)
            progress.upneeded.clear()
            future = pool.submit(dev.measured, kind, operation, report)
            assert progress.upneeded.wait(HOST_WATCHDOG), "no USB UPNEEDED keepalive"
            panel.wait(f"{kind}-prompt", confirm, future)
            if kind == "deny":
                panel.tap(50, 272)
            elif kind == "cancel":
                panel.armed(future)
                cancel(dev)
            else:
                panel.tap(170, 272)
            result = future.result(timeout=HOST_WATCHDOG)
            if expected:
                # Non-secure can answer CANCEL before the Secure worker returns.
                # Drain that worker before checking for a late credential write.
                dev.ctap(4)
                after = a.fields(dev.inspect("status"))
                assert after["programmed_bytes"] == before["programmed_bytes"], f"{kind}: refused registration wrote flash"
            print(f"PASS {kind}", flush=True)
        if registrations[-1] != "approve":
            return
        cred, public = result
        for label in (["short-hold", "get-assertion"] if "short-hold" in cases else ["get-assertion"]):
            progress.upneeded.clear()
            future = pool.submit(dev.measured, label, lambda: a.assertion(dev, cred, public), report)
            assert progress.upneeded.wait(HOST_WATCHDOG), "no assertion UPNEEDED keepalive"
            panel.wait(f"{label}-prompt", hold_prompt, future)
            if label == "short-hold":
                panel.armed(future)
                panel.tap(170, 272, 400)
                panel.elapsed(900_000_000, future)
                panel.save("short-hold-still-pending", panel.frame())
            panel.tap(170, 272, 1200)
            future.result(timeout=HOST_WATCHDOG)
            print(f"PASS {label} signature", flush=True)
    report["keepalives"] = progress.keepalives


def stale_touch(dev, panel, report):
    progress = HidProgress(dev.hid)
    dev.hid = progress
    with worker() as pool:
        future = pool.submit(a.create_credential, dev)
        assert progress.upneeded.wait(HOST_WATCHDOG)
        panel.wait("stale-registration", confirm, future)
        panel.tap(170, 272)
        cred, public = future.result(timeout=HOST_WATCHDOG)
        request = {1: a.RP, 2: a.CDH, 3: [{"id": cred, "type": "public-key"}]}
        progress.upneeded.clear()
        future = pool.submit(dev.measured, "stale-cancel", lambda: dev.ctap(2, request, 0x2D), report)
        assert progress.upneeded.wait(HOST_WATCHDOG)
        panel.wait("stale-first-prompt", hold_prompt, future)
        panel.armed(future)
        panel.tap(170, 272, 3000)
        panel.elapsed(400_000_000, future)
        cancel(dev)
        future.result(timeout=HOST_WATCHDOG)
        progress.upneeded.clear()
        future = pool.submit(dev.measured, "stale-next-command", lambda: a.assertion(dev, cred, public), report)
        assert progress.upneeded.wait(HOST_WATCHDOG)
        panel.wait("stale-next-prompt", hold_prompt, future)
        panel.elapsed(3_200_000_000, future)
        panel.save("stale-finger-did-not-approve", panel.frame())
        panel.tap(170, 272, 1200)
        future.result(timeout=HOST_WATCHDOG)
    report["keepalives"] = progress.keepalives
    print("PASS stale held finger / fresh gesture / independent signature", flush=True)


def tabs(dev, panel, report):
    panel.settled_page("tabs-onboarding", "Set a PIN?")
    panel.tap(120, 272)
    home = panel.settled_page("tabs-home", "Ready", Font("READY"), fg=SUCCESS, bg=SUCCESS_BG)

    def open_page(x, y, title, label):
        panel.tap(x, y)
        panel.settled_page(f"tabs-{label}", title, fg=ACCENT)

    def browse():
        open_page(90, 302, "Passkeys", "passkeys")
        open_page(150, 302, "Apps", "apps")
        for y, title in [(94, "OpenPGP"), (162, "PIV"), (230, "OATH")]:
            open_page(120, y, title, title.lower())
            open_page(26, 40, "Apps", f"back-{title.lower()}")
        open_page(210, 302, "Settings", "settings")
        panel.tap(30, 302)
        panel.wait("tabs-return", lambda frame: frame == home)

    dev.measured("tabs-stack", browse, report)
    print("PASS tab navigation and Home restoration", flush=True)


def theme(dev, panel, report):
    panel.settled_page("theme-onboarding", "Set a PIN?")
    panel.tap(120, 272)
    panel.elapsed(300_000_000)
    panel.tap(210, 302)
    panel.settled_page("theme-settings", "Settings", fg=ACCENT)
    panel.tap(120, 80)
    panel.settled_page("theme-display", "Display", fg=ACCENT)
    panel.tap(120, 188)
    panel.settled_page("theme-dark", "Nord", BODY, bg=SURFACE)
    panel.tap(120, 116)
    light = dict(fg=rgb565(24, 24, 27), bg=rgb565(250, 250, 250))
    panel.settled_page("theme-light", "Nord", BODY, **light)
    panel.tap(26, 40)
    panel.settled_page("theme-display-return", "Brightness", BODY, **light)
    panel.tap(26, 40)
    panel.settled_page("theme-root-return", "Security", STRONG, **light)
    panel.tap(30, 302)
    ready = dict(fg=rgb565(22, 101, 52), bg=rgb565(240, 253, 244))
    home = panel.settled_page("theme-home", "Ready", Font("READY"), **ready)
    dev.power_cycle()
    restored = panel.settled_page("theme-restored", "Ready", Font("READY"), **ready)
    assert restored == home, "the restored home screen differs from the selected theme"
    report["theme"] = "cofob Light"
    print("PASS theme switch and restore", flush=True)


def timeout(dev, panel, report):
    panel.text("timeout-onboarding", "Set a PIN?")
    panel.tap(120, 272)
    panel.elapsed(300_000_000)
    panel.tap(210, 302)
    panel.text("timeout-settings", "Settings", fg=ACCENT)
    panel.tap(120, 80)
    panel.text("timeout-display", "Display", fg=ACCENT)
    panel.tap(120, 152)
    panel.text("timeout-setting", "Touch timeout", fg=ACCENT)
    for _ in range(4):
        panel.tap(60, 190)
    panel.text("timeout-ten-seconds", "10 s")
    panel.tap(26, 40)
    panel.text("timeout-display-return", "Display", fg=ACCENT)
    panel.tap(26, 40)
    panel.text("timeout-settings-return", "Settings", fg=ACCENT)
    panel.tap(30, 302)
    panel.elapsed(300_000_000)
    request = {1: a.CDH, 2: {"id": a.RP}, 3: {"id": b"user", "name": "image"},
               4: [{"alg": -7, "type": "public-key"}], 7: {"rk": True}}
    with worker() as pool:
        future = pool.submit(dev.measured, "timeout", lambda: dev.ctap(1, request, 0x27), report)
        panel.wait("timeout-prompt", confirm, future)
        future.result(timeout=HOST_WATCHDOG)
        elapsed = report["timeout_ctap"][0]["elapsed_ns"]
        assert 9_900_000_000 <= elapsed <= 11_000_000_000, f"timeout at {elapsed} image ns"
        future = pool.submit(dev.measured, "timeout-next-registration", lambda: a.create_credential(dev), report)
        panel.wait("timeout-next-prompt", confirm, future)
        panel.tap(170, 272)
        future.result(timeout=HOST_WATCHDOG)
    print("PASS image-clock timeout / next fresh registration", flush=True)


def physical(dev, panel, report):
    other = a.emu.EmuHid()
    other.open_path()
    try:
        other_cid = a.ctaphid_init(other)
        with worker() as pool:
            future = pool.submit(a.create_credential, dev)
            panel.wait("physical-registration", confirm, future)
            panel.armed(future)
            dev.inspect("panel-touch 170 272 50")
            cred, public = future.result(timeout=HOST_WATCHDOG)
            future = pool.submit(dev.measured, "physical-sign-in", lambda: a.assertion(dev, cred, public), report)
            panel.wait("physical-sign-in", hold_prompt, future)
            panel.armed(future)
            write(other, other_cid + b"\x91\0\0")
            panel.elapsed(200_000_000, future)
            dev.inspect("panel-touch 170 272 2000")
            panel.elapsed(450_000_000, future)
            dev.inspect("panel-touch 200 200 2000")
            panel.elapsed(100_000_000, future)
            dev.inspect("panel-touch 170 272 2000")
            panel.elapsed(450_000_000, future)
            dev.inspect("panel-release")
            panel.elapsed(200_000_000, future)
            panel.save("physical-slide-and-lift-did-not-approve", panel.frame())
            dev.inspect("panel-touch 170 272 1200")
            future.result(timeout=HOST_WATCHDOG)
    finally:
        other.close()
    print("PASS foreign-channel cancel / slide / lift / fresh hold / signature", flush=True)


def device_pin(dev, panel, report):
    pin = "81726395"

    def provision():
        panel.text("onboarding", "Set a PIN?")
        panel.tap(120, 272)
        panel.elapsed(300_000_000)
        panel.tap(210, 302)
        panel.text("settings", "Settings", fg=ACCENT)
        panel.tap(120, 162)
        panel.menu("security", "Set device PIN")
        panel.tap(120, 188)
        panel.elapsed(300_000_000)
        panel.tap(120, 80)
        panel.caption("device-choose", "Choose a PIN")
        panel.pin("device-cancel", pin[:3])
        panel.tap(28, 23)
        panel.menu("device-cancelled", "Set device PIN")
        panel.tap(120, 80)
        panel.caption("device-choose-again", "Choose a PIN")
        layout = panel.pin("device-new", pin)
        panel.caption("device-confirm", "Re-enter to confirm")
        panel.pin("device-mismatch", "91726395")
        panel.caption("device-mismatch-refused", "PINs don't match", rejected=True)
        panel.pin("device-new-retry", pin)
        panel.caption("device-confirm-retry", "Re-enter to confirm")
        panel.pin("device-confirm-good", pin)
        panel.menu("device-set", "Change device PIN")
        assert layout != {str(n): (49 + 71 * ((n - 1) % 3), 108 + 55 * ((n - 1) // 3))
                          for n in range(1, 10)} | {"0": (120, 273)}, "PIN scrambling was not enabled"
        return layout

    layout = dev.measured("device-pin-provision", provision, report)

    def refuse_unlock():
        panel.tap(26, 40)
        panel.text("settings-return", "Settings", fg=ACCENT)
        panel.tap(30, 302)
        panel.elapsed(300_000_000)
        panel.wake_button()
        panel.elapsed(300_000_000)
        assert a.fields(dev.inspect("panel"))["backlight"] == "0", "wake button did not blank panel"
        panel.wake_button()
        panel.text("device-locked", "Locked")
        panel.tap(120, 200)
        panel.pin("device-unlock-wrong", "91726395")
        panel.caption("device-wrong-refused", "Wrong PIN, 7 left", rejected=True)
        panel.tap(28, 23)
        panel.text("device-unlock-cancelled", "Locked")

    dev.measured("device-pin-refuse-unlock", refuse_unlock, report)
    dev.power_cycle()

    def unlock():
        panel.text("device-locked-after-reboot", "Locked")
        panel.tap(120, 200)
        panel.caption("device-retries-persisted", "7 tries remaining")
        panel.pin("device-unlock-correct", pin)
        panel.elapsed(500_000_000)
        panel.tap(210, 302)
        panel.text("device-unlocked-settings", "Settings", fg=ACCENT)

    dev.measured("device-pin-unlock-after-reboot", unlock, report)
    report["device_pin"] = {"scrambled_layout": layout, "wrong_retry_persisted": 7,
                            "residue": residue(dev, pin.encode())}
    print("PASS device PIN mismatch/cancel/wrong/reboot/correct", flush=True)


def scramble(panel):
    panel.text("onboarding", "Set a PIN?")
    panel.tap(120, 272)
    panel.elapsed(300_000_000)
    panel.tap(210, 302)
    panel.text("settings", "Settings", fg=ACCENT)
    panel.tap(120, 162)
    panel.menu("security", "Set device PIN")
    panel.tap(120, 188)
    panel.elapsed(300_000_000)
    panel.tap(26, 40)
    panel.text("settings-return", "Settings", fg=ACCENT)
    panel.tap(30, 302)
    panel.elapsed(300_000_000)


def fido_pin(dev, panel, report):
    pin = b"82639517"
    ka = dev.ctap(6, {1: 2, 2: 2})[1]
    proto = Protocol2(ka[-2], ka[-3])
    encrypted = proto.encrypt(pin.ljust(64, b"\0"))
    dev.ctap(6, {1: 2, 2: 3, 3: proto.cose(), 4: proto.authenticate(encrypted), 5: encrypted})
    scramble(panel)
    progress = HidProgress(dev.hid)
    dev.hid = progress
    with worker() as pool:
        for kind, expected, retries in [("wrong", 0x3F, 7), ("decline", 0x27, 7),
                                        ("cancel", 0x2D, 7), ("correct", 0, 8)]:
            ka = dev.ctap(6, {1: 2, 2: 2})[1]
            proto = Protocol2(ka[-2], ka[-3])
            progress.upneeded.clear()
            label = f"fido-pin-{kind}"
            future = pool.submit(dev.measured, label,
                lambda: dev.ctap(6, {1: 2, 2: 6, 3: proto.cose(), 9: 3, 10: a.RP}, expected), report)
            assert progress.upneeded.wait(HOST_WATCHDOG), "no built-in UV keepalive"
            panel.wait(f"{label}-consent", confirm, future)
            panel.tap(170, 272, 1200)
            panel.wait(f"{label}-pad", keypad, future)
            if kind == "decline":
                panel.tap(28, 23)
            elif kind == "cancel":
                panel.armed(future)
                cancel(dev)
            else:
                panel.pin(label, (b"92639517" if kind == "wrong" else pin).decode(), future)
            result = future.result(timeout=HOST_WATCHDOG)
            assert dev.ctap(6, {1: 2, 2: 7})[5] == retries, f"{label}: wrong retry count"
            report[f"{label}-retries"] = retries
            print(f"PASS {label}", flush=True)
        token = proto.decrypt(result[2])
        assert len(token) == 32, "wrong built-in UV token length"
        auth = hmac.new(token, a.CDH, hashlib.sha256).digest()
        future = pool.submit(dev.measured, "fido-pin-token-used", lambda: dev.ctap(1,
            {1: a.CDH, 2: {"id": a.RP}, 3: {"id": b"uv-user", "name": "image-uv"},
             4: [{"alg": -7, "type": "public-key"}], 7: {"rk": True}, 8: auth, 9: 2}), report)
        panel.wait("fido-token-makecredential", confirm, future)
        panel.tap(170, 272, 1200)
        answer = future.result(timeout=HOST_WATCHDOG)
        assert answer[2][32] & 5 == 5, "built-in UV token did not set UP+UV"
    report["fido_keepalives"] = progress.keepalives
    report["fido_pin_residue"] = residue(dev, pin)
    print("PASS built-in UV token used by makeCredential", flush=True)


def secure(dev, p2, report):
    payload = bytes.fromhex("000082000000000200000000000000") + bytes([0, 0x20, 0, p2])
    dev.card.seq = (dev.card.seq + 1) & 255
    seq = dev.card.seq
    header = bytes([0x69]) + len(payload).to_bytes(4, "little") + bytes([0, seq, 0, 0, 0])
    dev.inspect("transport-begin")
    dev.card.sock.sendall(bytes([a.emu.OP_CCID]) + (len(header) + len(payload)).to_bytes(4, "big") + header + payload)
    report["request"] = (header + payload).hex()
    report["extensions"] = []
    while True:
        reply = a.emu._recv_frame(dev.card.sock)
        assert len(reply) >= 10 and reply[0] == 0x80 and reply[6] == seq, "invalid secure CCID reply"
        length = int.from_bytes(reply[1:5], "little")
        assert len(reply) == 10 + length, "CCID length mismatch"
        if reply[7] & 0xC0 == 0x80:
            report["extensions"].append(reply.hex())
            continue
        report["reply"] = reply.hex()
        report["transport"] = {key: int(value) for key, value in a.fields(dev.inspect("transport-end")).items()}
        assert report["transport"]["max_gap_ns"] <= a.USB_MAX_GAP_NS, "CCID starved USB on the image clock"
        assert report["extensions"], "CCID PIN entry sent no time extensions"
        return reply[7] & 0xC0, reply[8], reply[10:]


def ccid_pin(dev, panel, report):
    def retries(applet):
        if applet == "openpgp":
            return dev.apdu(bytes.fromhex("00ca00c400"))[-3]
        return dev.apdu(bytes.fromhex("00f7008000"))[-1]
    scramble(panel)
    with worker() as pool:
        for applet, aid, p2 in [("openpgp", a.OPENPGP, 0x81),
                               ("piv", bytes.fromhex("a000000308000010000100"), 0x80)]:
            dev.select(aid)
            for kind in ("wrong", "decline", "correct"):
                label = f"{applet}-pin-{kind}"
                row = report.setdefault(label, {})
                row["retry_before"] = retries(applet)
                future = pool.submit(dev.measured, label + "-stack", lambda: secure(dev, p2, row), report)
                panel.wait(f"{label}-consent", confirm, future)
                panel.tap(170, 272, 1200)
                panel.wait(f"{label}-pad", keypad, future)
                if kind == "decline":
                    panel.tap(28, 23)
                else:
                    panel.pin(label, "923456" if kind == "wrong" else "123456", future)
                status, error, body = future.result(timeout=HOST_WATCHDOG)
                if kind == "decline":
                    assert (status, error, body) == (0x40, 0xEF, b""), "CCID PIN decline was not final"
                else:
                    assert (status, error) == (0, 0), "CCID secure transport failed"
                    expected = (b"\x69\x82" if applet == "openpgp" else b"\x63\xc2") if kind == "wrong" else b"\x90\0"
                    assert body == expected, f"CCID PIN verdict {body.hex()}, expected {expected.hex()}"
                row["retry_after"] = retries(applet)
                assert row["retry_after"] == (row["retry_before"] - 1 if kind == "wrong" else
                                              row["retry_before"] if kind == "decline" else 3), "CCID retry count mismatch"
                print(f"PASS {label}", flush=True)
    report["ccid_pin_residue"] = residue(dev, b"123456")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emulator", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--only", choices=["ceremonies", "stale", "physical", "tabs", "timeout", "theme",
                                           "pin", "fido-pin", "ccid-pin"], default="ceremonies")
    parser.add_argument("--case", choices=["deny", "cancel", "short-hold", "approve"])
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=False)
    artifacts = args.work / "artifacts"
    artifacts.mkdir()
    binary, image = artifacts / "cfbk-emu", artifacts / "display.elf"
    shutil.copy2(args.emulator, binary)
    shutil.copy2(args.image, image)
    report = {"inputs": {str(path.name): hashlib.sha256(path.read_bytes()).hexdigest()
                         for path in (binary, image, Path(__file__), Path(a.__file__),
                                      a.ROOT / "third_party/ibm-plex/font_data.rs")}}
    for source in (Path(__file__), Path(a.__file__), Path(a.image_operations.__file__),
                   a.ROOT / "tests/ctaphid.py", a.ROOT / "tests/emu.py"):
        shutil.copy2(source, artifacts / source.name)
    taps_port = None if args.only == "physical" else a.port()
    try:
        with a.device(binary, image, args.work / "flash", args.work, "image",
                      display=True, taps_port=taps_port) as dev:
            panel = Panel(dev, args.work, taps_port)
            report["frames"] = panel.frames
            try:
                report["launch"] = dev.process.args
                if args.only == "ceremonies":
                    ceremonies(dev, panel, report, [args.case] if args.case else None)
                else:
                    {"stale": stale_touch, "physical": physical, "tabs": tabs, "timeout": timeout, "theme": theme, "pin": device_pin,
                     "fido-pin": fido_pin, "ccid-pin": ccid_pin}[args.only](dev, panel, report)
            finally:
                panel.close()
        report["passed"] = True
    finally:
        (args.work / "report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
