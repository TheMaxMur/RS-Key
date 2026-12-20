# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""The installable emulator has no guest, container or test runner."""

from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import configuration
import emulator
from device import storage, snapshot


def test_minimal_source_set(tmp_path):
    for name in tomllib.loads((ROOT / "emulator.toml").read_text())["modules"]:
        shutil.copy(ROOT / name, tmp_path)
    subprocess.run([sys.executable, "-B", "-S", "-c",
                    "import runtime, emulator; assert emulator.parse(['start']).backend == 'native'"],
                   cwd=tmp_path, check=True)


def test_store_cannot_silently_change_device(tmp_path):
    import preparation
    from profiles import Profile
    args = emulator.parse(["start", "--store", str(tmp_path)])
    args.builds = {"native": {"sha256": "one"}}
    profile = Profile("default", (), {})
    key = tmp_path / "native.store"
    preparation.bind_store(tmp_path, profile, args)
    key.write_bytes(b"state")
    args.backend = "picoem"
    with pytest.raises(ValueError, match="picoem"):
        preparation.bind_store(tmp_path, profile, args)
    args.backend = "native"
    args.builds["native"].clear()
    with pytest.raises(ValueError, match="missing build"):
        preparation.bind_store(tmp_path, profile, args)
    args.builds["native"]["sha256"] = "two"
    with pytest.raises(ValueError, match="different build"):
        preparation.bind_store(tmp_path, profile, args)
    assert key.read_bytes() == b"state"


def test_select_instance(tmp_path, monkeypatch):
    monkeypatch.setattr(emulator, "directory", lambda: tmp_path)
    (tmp_path / "a.sock").touch()
    assert emulator.parse(["status"]).control.name == "a.sock"
    (tmp_path / "b.sock").touch()
    with pytest.raises(ValueError, match="multiple keys"):
        emulator.parse(["stop"])
    assert emulator.parse(["stop", "--name", "b"]).control.name == "b.sock"
    with pytest.raises(ValueError):
        emulator.parse(["start", "--name", "../test"])


@pytest.mark.parametrize("backend", ["native", "picoem"])
def test_profile_defaults_and_explicit_auto(tmp_path, backend):
    exe = tmp_path / "artifact"
    exe.write_bytes(b"test")
    resources = dict(emu=str(exe), image=str(exe))
    for options in ([], ["--auto"]):
        args = emulator.parse(["start", "--backend", backend, *options])
        profile, _, _ = configuration.select(args, resources, [backend])
        assert profile.board == "default" and not profile.features
        assert args.manual == (not options) and not args.display
        assert args.builds[backend]["enabled"] == []


def test_exclusive_store_and_copy(tmp_path):
    source, copy = tmp_path / "source", tmp_path / "copy"
    with storage(source):
        (source / "native.store").write_bytes(b"seed")
        with pytest.raises(OSError):
            snapshot(source, copy)
    snapshot(source, copy)
    (copy / "native.store").write_bytes(b"modified")
    assert (source / "native.store").read_bytes() == b"seed"


def test_windows_usb_only_matches_children_of_the_selected_parent():
    from winusb import interfaces
    root = r"USB\VID_1209&PID_F1D2\RS-KEY-EMU"
    tree = {root: dict(ready=True, parent="controller")}
    for owner in (root, "other"):
        for i in range(3):
            name = rf"USB\VID_1209&PID_F1D2&MI_0{i}\{owner}"
            tree[name] = dict(ready=True, parent=owner)
            if i != 2:
                tree[name.replace("USB", "HID", 1)] = dict(ready=True, parent=name)
    fido, otp, ccid = interfaces(tree, root)
    assert "mi_01" in fido and "mi_00" in otp and "MI_02" in ccid
    tree[ccid]["ready"] = False
    assert interfaces(tree, root) is None


def test_windows_folder_contains_only_standalone_sources(tmp_path):
    import package_windows
    for name in ("rsk-emu.exe", "SDL2.dll", "firmware.elf", "display.elf", "bootrom-combined.bin"):
        (tmp_path / name).write_bytes(b"fixture")
    out = tmp_path / "package"
    package_windows.assemble(tmp_path, out)
    assert (out / "rsk-emu.cmd").exists()
    assert (out / "emulator.py").exists()
    assert not (out / "lab.py").exists()


def test_windows_sdk_runs_packaged_entrypoint_from_separate_project(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT.parent / "lab-sdk"))
    from rs_key import Emulator, LabError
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
    monkeypatch.syspath_prepend(str(ROOT.parent / "lab-sdk"))
    from rs_key import Device, Emulator, Lab, async_api
    import rs_key_emu
    import rs_key_lab
    assert Device is rs_key_emu.Device and Emulator is rs_key_emu.Emulator
    assert Lab is rs_key_lab.Lab
    from rs_key_lab import Environment, Device as LabDevice
    from rs_key_lab.async_api import Device as AsyncLabDevice
    from rs_key_emu.async_api import Device as AsyncDevice
    assert async_api.Device is AsyncDevice

    calls = []

    def request(self, action, **args):
        calls.append((action, args))
        if action == "claim":
            return {"lease": "owned"}
        if action == "status":
            return dict(session="same", attachment=4, backend="native", transport="usbip",
                        actions=["button"], seq=1, request=None, process=True, listening=True,
                        usb=True, hid="test", reader=None)

    assert LabDevice is Device and AsyncDevice is AsyncLabDevice
    monkeypatch.setattr(Device, "request", request)
    with Emulator.attach(tmp_path / "key") as key:
        key.button.down()
    assert calls[-1] == ("yield", dict(lease="owned", session="same", attachment=4))
    with Environment() as env:
        borrowed = env.attach_key("key", tmp_path / "key")
        assert env.key("key") is borrowed
        borrowed.button.hold(500)
    assert all(action != "stop" for action, _ in calls)


def test_window_coalesces_space_repeat_and_cancels_on_blur(monkeypatch):
    from unittest.mock import MagicMock
    import window

    tk = MagicMock()
    monkeypatch.setattr(window, "available", lambda: tk)
    root = tk.Tk.return_value
    handlers, events = {}, []
    root.bind.side_effect = lambda name, fn: handlers.update({name: fn})
    api = MagicMock()
    api.status.return_value = dict(session="test", attachment=1, actions=["touch", "button"], backend="native",
                                   button=False, request=None, waiting=False, usb=True, transport="usbip")

    def send(action, **fields):
        events.append(fields.get("gesture", action))
        return {"lease": "input"}

    def exercise():
        handlers["<KeyPress-space>"](None)
        handlers["<KeyRelease-space>"](None)
        handlers["<KeyPress-space>"](None)
        handlers["<FocusOut>"](None)
        handlers["<KeyRelease-space>"](None)
        assert events == ["claim", "down", "yield"]

    root.mainloop.side_effect = exercise
    api.request.side_effect = send
    window.show(api)


def test_window_normal_space_release_still_lifts_the_button():
    from unittest.mock import MagicMock
    import window

    root = MagicMock()
    handlers, events = {}, []
    root.bind.side_effect = lambda name, fn: handlers.update({name: fn})
    window.bind_space(root, lambda event: events.append("down"), lambda: events.append("up"),
                      lambda: events.append("cancel"))
    handlers["<KeyPress-space>"](None)
    handlers["<KeyPress-space>"](None)
    handlers["<KeyRelease-space>"](None)
    root.after_idle.call_args.args[0]()
    assert events == ["down", "up"]
