# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run against the installed package and binary, without importing host USB."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from cfb_key import DeviceError, Emulator, Library, async_api


@contextmanager
def rejected(kind, code=None):
    try:
        yield
    except kind as exc:
        if code:
            assert exc.code == code
    else:
        raise AssertionError(f"expected {kind} {code}")


def wire(path, action, **fields):
    message = json.dumps(dict(v=1, id=1, action=action, **fields)).encode() + b"\n"
    if os.name == "nt":
        name = path.read_text().strip()
        assert re.fullmatch(r"\\\\\.\\pipe\\cfbk-emu-[a-f0-9]{32}", name)
        with open(name, "r+b", buffering=0) as pipe:
            pipe.write(message)
            reply = json.loads(pipe.readline(65536))
    else:
        with socket.socket(socket.AF_UNIX) as channel:
            channel.settimeout(10)
            channel.connect(str(path))
            channel.sendall(message)
            with channel.makefile("rb") as stream:
                reply = json.loads(stream.readline(65536))
    assert reply["id"] == reply["v"] == 1
    return reply


def cli(key, action, *options):
    return json.loads(subprocess.check_output(
        ["cfbk-emu", action, "--control", str(key.socket), *options], timeout=30))


def controls(key, observer, deadline):
    initial = cli(key, "status")
    session = initial["session"]
    assert session == wire(key.socket, "status")["result"]["session"]
    with key.expect_event("step") as event:
        seq = cli(key, "step")["step"]
    assert event.value.step == seq
    assert wire(key.socket, "events", session=session, after=seq - 1)["result"][0]["step"] == seq
    lease = cli(key, "claim")["lease"]
    assert wire(key.socket, "claim")["error"]["code"] == "busy"
    cli(key, "yield", "--lease", lease)
    with rejected(TimeoutError):
        with key.expect_event("step", timeout=deadline):
            observer.step()
            time.sleep(deadline * 2)
    if os.getenv("CI"):
        with rejected(DeviceError, "unsupported"):
            key.pause()
        return
    with ThreadPoolExecutor(1) as pool:
        for cancel in (False, True):
            stop = threading.Event()
            with observer.expect_event("pause"):
                paused = pool.submit(key.pause, timeout=15, cancel=stop)
            if cancel:
                stop.set()
                with rejected(DeviceError, "cancelled"):
                    paused.result(10)
            else:
                cli(observer, "resume")
                paused.result(10)
            assert not observer.status().paused


async def async_controls(key, observer, deadline):
    async with key.expect_event("step") as event:
        seq = await observer.step()
    assert event.value.step == seq
    with rejected(TimeoutError):
        async with key.expect_event("step", timeout=deadline):
            await observer.step()
            await asyncio.sleep(deadline * 2)
    if os.getenv("CI"):
        with rejected(DeviceError, "unsupported"):
            await key.pause()
        return
    for cancel in (False, True):
        async with observer.expect_event("pause"):
            paused = asyncio.create_task(key.pause(timeout=15))
        if cancel:
            paused.cancel()
            with rejected(asyncio.CancelledError):
                await paused
        else:
            await observer.resume()
            await paused
        assert not (await observer.status()).paused


def check(contract, backend, board, panel):
    with Library.temporary() as lib:
        saved = lib.create("source", backend=backend, board=board)
        assert lib.get("source").id == saved.id
        snap = saved.snapshot("registered")
        snap.describe("prepared for test")
        assert lib.snapshot(snap.id).info["description"] == "prepared for test"
        saved.delete(confirm=True)
        assert not lib.list()
        saved = snap.create("persistent")
        with saved.start(export_only=True) as key:
            row = key.status()
            assert row.device_id == saved.id and not row.fault
            assert not row.interrupted and not row.touch_pending
            assert row.capabilities.backend == backend and row.panel == panel
            if panel:
                # The first prompt changes the request ID and invalidates a concurrent pause.
                assert key.wait_for_prompt("selection").purpose == "onboarding"
                assert len(key.frame()) == contract["frame_bytes"]
            with Emulator.attach(name="persistent", home=lib.home) as observer:
                assert observer.status().session == row.session
                controls(key, observer, contract["deadline_ms"] / 1000)
                with tempfile.TemporaryDirectory() as output:
                    folder = key.start_recording(output)
                    try:
                        observer.stop_recording()
                        raise AssertionError("an observer stopped someone else's recording")
                    except DeviceError as error:
                        assert error.code == contract["observer_stop_recording"]
                    assert key.stop_recording() == folder
                    assert (folder / "report.json").is_file()
                with key.control():
                    assert observer.status().controller == "python"
                    try:
                        with observer.control():
                            raise AssertionError("concurrent controller admitted")
                    except DeviceError as error:
                        assert error.code == contract["second_controller"]
                try:
                    with key.control():
                        observer.take_control()
                except DeviceError as error:
                    assert error.code == contract["revoked_controller"]
                else:
                    raise AssertionError("manual takeover went unnoticed")
                assert observer.status().controller is None
            assert key.status().session == row.session
        with rejected((FileNotFoundError, ConnectionRefusedError, DeviceError)):
            observer.status()
        with rejected(DeviceError):
            lib.create("wrong", snapshot="registered", features=["strict-up"])
        assert saved.restore("registered", confirm=True)["backup"]["name"]
        with tempfile.TemporaryDirectory() as output:
            file = Path(output) / "key.cfbk"
            snap.export(file)
            lib.import_state(file, "copy")
            snap.delete(confirm=True)
        with lib.snapshot("copy").fork(export_only=True) as device:
            assert device.status().session != row.session
        print("sync", backend, board, "ok", flush=True)


async def check_async(contract, backend, board, panel):
    async with async_api.Library.temporary() as lib:
        saved = await lib.create("source", backend=backend, board=board)
        assert (await lib.get("source")).id == saved.id
        snap = await saved.snapshot("registered")
        await snap.describe("prepared for test")
        assert (await lib.snapshot(snap.id)).info["description"] == "prepared for test"
        await saved.delete(confirm=True)
        assert not await lib.list()
        saved = await snap.create("persistent")
        async with saved.start(export_only=True) as key:
            row = await key.status()
            assert row.device_id == saved.id and not row.fault
            assert not row.interrupted and not row.touch_pending
            assert row.capabilities.backend == backend and row.panel == panel
            if panel:
                assert (await key.wait_for_prompt("selection")).purpose == "onboarding"
                assert len(await key.frame()) == contract["frame_bytes"]
            async with async_api.Emulator.attach(name="persistent", home=lib.home) as observer:
                assert (await observer.status()).session == row.session
                await async_controls(key, observer, contract["deadline_ms"] / 1000)
                folder = await key.start_recording(lib.home / "reports")
                try:
                    await observer.stop_recording()
                    raise AssertionError("an observer stopped someone else's recording")
                except DeviceError as error:
                    assert error.code == contract["observer_stop_recording"]
                assert await key.stop_recording() == folder
                assert (folder / "report.json").is_file()
                async with key.control():
                    assert (await observer.status()).controller == "python"
                    try:
                        async with observer.control():
                            raise AssertionError("concurrent controller admitted")
                    except DeviceError as error:
                        assert error.code == contract["second_controller"]
                try:
                    async with key.control():
                        await observer.take_control()
                except DeviceError as error:
                    assert error.code == contract["revoked_controller"]
                else:
                    raise AssertionError("manual takeover went unnoticed")
                assert (await observer.status()).controller is None
            assert (await key.status()).session == row.session
        with rejected((FileNotFoundError, ConnectionRefusedError, DeviceError)):
            await observer.status()
        with rejected(DeviceError):
            await lib.create("wrong", snapshot="registered", features=["strict-up"])
        assert (await saved.restore("registered", confirm=True))["backup"]["name"]
        file = lib.home / "key.cfbk"
        await snap.export(file)
        await lib.import_state(file, "copy")
        await snap.delete(confirm=True)
        async with (await lib.snapshot("copy")).fork(export_only=True) as device:
            assert (await device.status()).session != row.session
        print("async", backend, board, "ok", flush=True)


if __name__ == "__main__":
    path = Path(__file__).with_name("library.json")
    if not path.exists():
        path = path.resolve().parents[2] / "tools/cfb-key-sdk/contracts/library.json"
    contract = json.loads(path.read_text())
    variants = [v for v in contract["variants"] if not sys.argv[1:] or v["backend"] in sys.argv[1:]]
    assert variants
    for variant in variants:
        check(contract, **variant)
        asyncio.run(check_async(contract, **variant))
