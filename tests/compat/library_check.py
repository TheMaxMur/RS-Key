# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run against the installed package and binary, without importing host USB."""

import asyncio
import json
import sys
import tempfile
from pathlib import Path

from rs_key import DeviceError, Emulator, Library, async_api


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
                assert len(key.frame()) == contract["frame_bytes"]
            with Emulator.attach(name="persistent", home=lib.home) as observer:
                assert observer.status().session == row.session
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
        assert saved.restore("registered", confirm=True)["backup"]["name"]
        with tempfile.TemporaryDirectory() as output:
            file = Path(output) / "key.rsk"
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
                assert len(await key.frame()) == contract["frame_bytes"]
            async with async_api.Emulator.attach(name="persistent", home=lib.home) as observer:
                assert (await observer.status()).session == row.session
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
        assert (await saved.restore("registered", confirm=True))["backup"]["name"]
        file = lib.home / "key.rsk"
        await snap.export(file)
        await lib.import_state(file, "copy")
        await snap.delete(confirm=True)
        async with (await lib.snapshot("copy")).fork(export_only=True) as device:
            assert (await device.status()).session != row.session
        print("async", backend, board, "ok", flush=True)


if __name__ == "__main__":
    path = Path(__file__).with_name("library.json")
    if not path.exists():
        path = path.resolve().parents[2] / "tools/rs-key-sdk/contracts/library.json"
    contract = json.loads(path.read_text())
    variants = [v for v in contract["variants"] if not sys.argv[1:] or v["backend"] in sys.argv[1:]]
    assert variants
    for variant in variants:
        check(contract, **variant)
        asyncio.run(check_async(contract, **variant))
