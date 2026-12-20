# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Independent button edges never act as pending-request replies."""

from pathlib import Path
import sys
import threading
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import control
import device
import lab
from state import Fault


def make_control(tmp_path):
    args = lab.parse(["--free-button", "exec", "--", "true"])
    key = device.Device({"emu": "emu"}, "native", args, tmp_path, tmp_path)
    output = []

    def write(line):
        output.append(line)
        key.button.applied(line == b"button down\n")

    key.child = SimpleNamespace(poll=lambda: None, stdin=SimpleNamespace(write=write, flush=lambda: None))
    key.live.connection(True, "virtual")
    return control.Control(key, args), output


def test_separate_edges_need_lease_and_cancel_on_expiry(tmp_path):
    ctl, output = make_control(tmp_path)
    with pytest.raises(Fault, match="claim"):
        ctl.action("button", dict(gesture="down"))
    lease = ctl.action("claim", {})["lease"]
    for _ in range(2):
        ctl.action("button", dict(gesture="down", lease=lease))
    assert ctl.status()["button"] is True
    ctl.lease_until = 0
    ctl.expire()
    ctl.action("claim", {})
    with pytest.raises(Fault):
        ctl.action("button", dict(gesture="up", lease=lease))
    assert output == [b"button down\n", b"button cancel\n"]


def test_validate_entire_gesture_before_any_input(tmp_path):
    ctl, output = make_control(tmp_path)
    for count in (True, -1, 0, 100, 1.1):
        with pytest.raises(Fault):
            ctl.action("button", dict(gesture="click", count=count))
    with pytest.raises(Fault):
        ctl.action("button", dict(gesture="click", attachment=0))
    assert not output
    ctl.action("button", dict(gesture="click", count=2, duration=20, interval=20))
    assert output == [b"button down\n", b"button up\n"] * 2


def test_cancellation_stops_a_series(tmp_path):
    ctl, output = make_control(tmp_path)
    started = threading.Event()
    ctl.button.pause = lambda ms: interrupt(ms, ctl, started)

    def interrupt(ms, ctl, started):
        if ms:
            started.set()
            assert ctl.button.interrupted.wait(2)
            raise Fault("stale", "interrupted")

    def click():
        with pytest.raises(Fault, match="interrupted"):
            ctl.action("button", dict(gesture="click", count=3))

    worker = threading.Thread(target=click)
    worker.start()
    assert started.wait(1)
    ctl.action("cancel", {})
    worker.join(1)
    assert not worker.is_alive()
    assert output == [b"button down\n", b"button cancel\n"]


def test_desktop_cannot_type_otp():
    with pytest.raises(SystemExit):
        lab.parse(["--free-button", "--type-otp", "--otp-hid", "with-key", "--", "true"])
