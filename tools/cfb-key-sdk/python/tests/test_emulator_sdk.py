# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

import sys

import pytest

import cfb_key
from cfb_key import Device, Emulator, DeviceError, async_api


def test_attestation_build_is_visible_to_both_clients(tmp_path, monkeypatch):
    import asyncio
    import json
    from pathlib import Path

    examples = Path(__file__).parents[2] / "contracts/examples.json"
    status = json.loads(examples.read_text())["status"]
    monkeypatch.setattr(Device, "request", lambda self, action, **kwargs: status)
    key = Device(tmp_path / "key")
    for result in (key.status(), asyncio.run(async_api.Device(key).status())):
        assert result.build["enabled"] == ["advertise-pqc", "pqc-self-attestation"]
    status.pop("build")
    assert key.status().build is None


def test_device_is_shared_across_the_sdk(tmp_path):
    assert not set(("Lab", "Run", "Session", "Guest", "Environment")).intersection(vars(cfb_key))
    assert type(async_api.Device(tmp_path / "key").impl) is Device


def test_windows_sdk_runs_packaged_entrypoint_from_separate_project(tmp_path, monkeypatch):
    package = tmp_path / "cfb-Key Emulator"
    package.mkdir()
    (package / "cfbk-emu.exe").touch()
    import json
    from types import SimpleNamespace

    def execute(argv, **kwargs):
        assert argv[0] == package / "cfbk-emu.exe"
        assert not kwargs.get("shell")
        return SimpleNamespace(returncode=0, stdout=json.dumps(argv[1:]))

    monkeypatch.setattr("subprocess.run", execute)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(DeviceError, match="cfbk-emu.exe"):
        Emulator().build()
    monkeypatch.setenv("PATH", str(package))
    args = Emulator(profile="A & B.toml").build()
    assert args[0] == "build" and args[args.index("--profile") + 1] == "A & B.toml"


@pytest.mark.parametrize("code", [0, 1])
def test_windows_start_does_not_wait_for_owner_to_close_inherited_pipes(monkeypatch, code):
    import subprocess

    def launch(argv, **kwargs):
        assert argv[1] == "start" and not kwargs.get("capture_output")
        kwargs["stdout"].write(b'{"session":"test"}\n')
        kwargs["stderr"].write(b"startup failed")
        return subprocess.CompletedProcess(argv, code)

    monkeypatch.setattr(subprocess, "run", launch)
    monkeypatch.setattr(sys, "platform", "win32")
    owner = Emulator(launcher="test.exe")
    if code:
        with pytest.raises(DeviceError, match="startup failed"):
            owner._command("start")
    else:
        assert owner._command("start") == {"session": "test"}


@pytest.mark.parametrize("failure", ["busy", "open", "write"])
def test_pipe_retries_only_busy_opens(tmp_path, monkeypatch, failure):
    import importlib.util
    import time
    from unittest.mock import Mock

    win = Mock(GENERIC_READ=1, GENERIC_WRITE=2, ERROR_PIPE_BUSY=231)
    error = OSError("pipe")
    error.winerror = 5 if failure == "open" else win.ERROR_PIPE_BUSY
    win.CreateFile.side_effect = [error, 37]
    win.WriteFile.return_value = (2, 0)
    if failure == "write":
        win.WriteFile.side_effect = error
    win.PeekNamedPipe.return_value = (3, 0)
    win.ReadFile.return_value = (b"{}\n", 0)
    monkeypatch.setitem(sys.modules, "_winapi", win)
    spec = importlib.util.find_spec("cfb_key.pipe")
    pipe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pipe)
    path = tmp_path / "key"
    path.write_text(r"\\.\pipe\cfbk-emu-" + "0" * 32, encoding="ascii")
    sending = Mock()
    if failure == "busy":
        assert pipe.exchange(path, b"{}", time.monotonic() + 1, None, sending) == b"{}\n"
    else:
        with pytest.raises(OSError, match="pipe"):
            pipe.exchange(path, b"{}", time.monotonic() + 1, None, sending)
    if failure == "open":
        assert win.CreateFile.call_count == 1
        sending.assert_not_called()
        win.WriteFile.assert_not_called()
        win.CloseHandle.assert_not_called()
    else:
        assert win.CreateFile.call_count == 2
        sending.assert_called_once_with()
        win.WriteFile.assert_called_once_with(37, b"{}")
        win.CloseHandle.assert_called_once_with(37)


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
    with Emulator.attach(tmp_path / "key") as borrowed:
        assert type(borrowed) is type(key) is Device
        borrowed.button.hold(500)
    assert all(action != "stop" for action, _ in calls)


def test_pause_uses_same_session_and_refuses_ci(tmp_path, monkeypatch):
    from types import SimpleNamespace

    command = []

    def send(_, op, **fields):
        command.append((op, fields))
        return {"pause_id": fields["pause_id"]}

    monkeypatch.setattr(Device, "request", send)
    monkeypatch.setattr(Device, "status", lambda _: SimpleNamespace(
        session="owner", attachment=4, record=None, request=None, paused=False))
    monkeypatch.setattr(Device, "prompt", lambda _: None)
    with Emulator.attach(tmp_path / "key") as key:
        monkeypatch.setenv("CI", "true")
        with pytest.raises(DeviceError, match="disabled in CI"):
            key.pause()
        assert not command
        monkeypatch.delenv("CI")
        monkeypatch.setattr(sys, "platform", "linux")
        key.pause()
    assert 2**52 <= command[0][1].pop("pause_id") < 2**53
    assert command == [("pause", {"session": "owner", "attachment": 4, "request": None})]


def test_cancel_before_pause_acknowledgement(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from threading import Event

    monkeypatch.delenv("CI", raising=False)
    key = Device(tmp_path / "key")
    cancel = Event()
    calls = []

    def request(action, **fields):
        calls.append((action, fields))
        if action == "pause":
            cancel.set()
            raise DeviceError("cancelled", "lost reply")

    monkeypatch.setattr(key, "status", lambda: SimpleNamespace(session="one", attachment=4, request=None))
    monkeypatch.setattr(key, "request", request)
    with pytest.raises(DeviceError, match="lost reply"):
        key.pause(cancel=cancel)
    assert [action for action, _ in calls] == ["pause", "resume"]
    pause_id = calls[0][1]["pause_id"]
    assert 2**52 <= pause_id < 2**53
    assert calls[1][1] == {"session": "one", "attachment": 4, "pause_id": pause_id}


def test_async_recording_path_survives_detach(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace

    monkeypatch.setattr(Device, "status", lambda _: SimpleNamespace(session="owner", record=str(tmp_path)))

    async def observe():
        owner = async_api.Emulator.attach(tmp_path / "key")
        async with owner:
            assert owner.recording == tmp_path
        assert owner.recording == tmp_path

    asyncio.run(observe())

def test_version_and_preflight_are_explicit_in_both_apis(monkeypatch):
    import asyncio
    import json
    from types import SimpleNamespace

    def execute(argv, **kwargs):
        return SimpleNamespace(returncode=1, stdout=json.dumps(argv[1:]), stderr=b"not ready")

    monkeypatch.setattr("subprocess.run", execute)
    settings = dict(revision="release/old", build_id="a" * 64, offline=True)
    command = Emulator(**settings).doctor(build=True)
    assert command[:3] == ["doctor", "--json", "--build"]
    assert command[command.index("--revision") + 1] == "release/old"
    assert command[command.index("--build-id") + 1] == "a" * 64
    assert command == asyncio.run(async_api.Emulator(**settings).doctor(build=True))
    assert "--usb" not in command
    probe = Emulator(pcsc=True).doctor(usb=True)
    assert "--usb" in probe and "--wait-pcsc" in probe
    assert probe == asyncio.run(async_api.Emulator(pcsc=True).doctor(usb=True))


def test_card_only_key_is_ready_without_hid(monkeypatch, tmp_path):
    key = Device(tmp_path / "key")
    row = dict(session="one", seq=1, attachment=1, backend="native", transport="usbip",
               process=True, listening=True, ready=True, usb=True, hid=None, reader="card",
               request=None, interfaces=["reader"], actions=["status"])
    monkeypatch.setattr(key, "request", lambda action: row)
    assert key.wait("reader").reader == "card"
    cfb_key.expect(key, timeout=1).to_be_ready()
    for interface in ("hid", "otp_hid"):
        with pytest.raises(DeviceError, match=interface):
            key.wait(interface, timeout=1)
    row.update(interfaces=[], ready=False, reader=None)
    with pytest.raises(DeviceError, match="ready"):
        key.wait("ready", timeout=1)


@pytest.mark.parametrize("cancel", [True, False])
def test_control_exit_does_not_replace_failure_after_manual_takeover(tmp_path, monkeypatch, cancel):
    import asyncio

    key = async_api.Device(tmp_path / "key")
    calls = []

    def request(action, **fields):
        calls.append(action)
        if action == "claim":
            return {"lease": "first"}
        assert action == "yield" and fields == {"lease": "first"}
        raise DeviceError("stale", "controller changed")

    monkeypatch.setattr(key.impl, "request", request)

    async def scenario():
        async with key.control():
            if cancel:
                raise asyncio.CancelledError
            raise ValueError("first failure")

    with pytest.raises(asyncio.CancelledError if cancel else ValueError):
        asyncio.run(scenario())
    assert calls == ["claim", "yield"]


@pytest.mark.skipif(sys.platform == "win32", reason="Unix socket fault injection")
@pytest.mark.parametrize("asynchronous", [False, True])
def test_lost_input_reply_is_not_a_rejection(tmp_path, asynchronous):
    import asyncio
    import json
    import socket
    import threading

    endpoint = tmp_path / "key"
    received = []
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(endpoint))
        server.listen()
        server.settimeout(2)

        def controller():
            for _ in range(2):
                try:
                    stream, _ = server.accept()
                except TimeoutError:
                    return
                with stream:
                    row = json.loads(stream.recv(4096))
                    received.append(row["action"])
                    if row["action"] == "status":
                        stream.sendall(json.dumps({"id": row["id"], "v": 1, "result": {}}).encode() + b"\n")

        thread = threading.Thread(target=controller)
        thread.start()
        try:
            with pytest.raises(DeviceError) as caught:
                if asynchronous:
                    asyncio.run(async_api.Device(endpoint).request("touch", request="one"))
                else:
                    Device(endpoint).request("touch", request="one")
            assert caught.value.code == "uncertain"
        finally:
            thread.join(3)
    assert received == ["touch", "status"]


@pytest.mark.parametrize("asynchronous", [False, True])
def test_windows_temp_library_root_is_created_by_the_emulator(monkeypatch, asynchronous):
    import asyncio

    roots = []

    def provision(library):
        if not roots:
            assert not library.home.exists()
            library.home.mkdir()
            roots.append(library.home)
        return []

    monkeypatch.setattr(cfb_key.Library, "list", provision)
    monkeypatch.setattr(sys, "platform", "win32")

    async def open_async():
        async with async_api.Library.temporary() as library:
            assert roots == [library.home]

    if asynchronous:
        asyncio.run(open_async())
    else:
        with cfb_key.Library.temporary() as library:
            assert roots == [library.home]
    assert not roots[0].parent.exists()
