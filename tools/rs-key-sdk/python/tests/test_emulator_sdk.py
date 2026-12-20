# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

import sys

import pytest

from rs_key import Device, Emulator, Lab, LabError, async_api


def test_device_is_shared_across_the_sdk(tmp_path):
    with Lab().session() as session:
        assert type(session.device) is Device
    assert type(async_api.Device(tmp_path / "key").impl) is Device


def test_windows_sdk_runs_packaged_entrypoint_from_separate_project(tmp_path, monkeypatch):
    package = tmp_path / "RS-Key Emulator"
    package.mkdir()
    (package / "rsk-emu.cmd").touch()
    (package / "emulator.py").write_text("import json, sys; print(json.dumps(sys.argv[1:]))")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(LabError, match="rsk-emu.cmd"):
        Emulator().build()
    monkeypatch.setenv("PATH", str(package))
    args = Emulator(profile="A & B.toml").build()
    assert args[0] == "build" and args[args.index("--profile") + 1] == "A & B.toml"


def test_sdk_observation_never_takes_ownership(tmp_path, monkeypatch):
    calls = []

    def request(self, action, **args):
        calls.append((action, args))
        if action == "claim":
            return {"lease": "owned"}
        if action == "status":
            return dict(session="same", attachment=4, backend="native", transport="usbip",
                        actions=["button"], seq=1, request=None, process=True, listening=True,
                        usb=True, hid="test", reader=None)

    monkeypatch.setattr(Device, "request", request)
    with Emulator.attach(tmp_path / "key") as key:
        key.button.down()
    assert calls[-1] == ("yield", dict(lease="owned", session="same", attachment=4))
    with Lab().environment() as env:
        borrowed = env.attach_key("key", tmp_path / "key")
        assert type(borrowed) is type(key) is Device
        assert env.key("key") is borrowed
        borrowed.button.hold(500)
    assert all(action != "stop" for action, _ in calls)
