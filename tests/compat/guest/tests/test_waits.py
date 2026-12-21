# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise SDK consumers with the actual Control API socket."""

from contextlib import ExitStack
from io import BytesIO
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools/rs-key-sdk/python/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import control
import device
import lab
from legacy_sdk import Session, DeviceError, StaleRequest


@pytest.fixture
def owner():
    with tempfile.TemporaryDirectory(dir="/tmp") as work, ExitStack() as stack:
        root = Path(work)
        args = lab.parse(["--control", str(root / "ctl"), "--manual", "exec", "--", "true"])
        key = device.Device({"emu": "emu"}, "native", args, root, root)
        key.child = SimpleNamespace(poll=lambda: None, stdin=BytesIO())
        key.live.connection(True, "/dev/hidraw1")
        server = control.Control(key, args)
        control.start_server(server, stack)
        with Session.attach(args.control) as session:
            yield session.device, key, server


def test_prompt_event_fields(owner):
    api, key, _ = owner
    before = api.status()
    key.live.publish("prompt", kind="confirmation", purpose="save", request="A")
    key.live.publish("prompt", request="B")
    first, old = api.events(before.session, before.seq)
    assert (first.kind, first.purpose, first.session) == ("confirmation", "save", before.session)
    assert old.kind is None and old.purpose is None
    assert (first.request, old.request) == ("A", "B")


def test_wait_starts_before_action(owner):
    api, key, _ = owner
    with api.expect_event("disconnected", timeout=1) as event:
        key.live.connection(False)
        key.live.connection(True, "next")
    assert event.value.attachment == 1
    assert api.status().attachment == 2


def test_once_and_unsubscribe(owner):
    api, key, _ = owner
    seen = []
    first = api.once("waiting", seen.append)
    with api.expect_prompt("presence", purpose="button", timeout=1) as pending:
        key.live.presence(dict(waiting=True, request=2))
    first.wait(1)
    first.unsubscribe()
    assert seen == [pending.value]
    api.presence().touch(timeout=1)
    assert key.child.stdin.getvalue() == b"touch 2\n"
    key.live.presence(dict(waiting=True, request=3))
    with pytest.raises(StaleRequest):
        api.touch(pending.value.request)
    assert key.child.stdin.getvalue() == b"touch 2\n"


def test_action_cannot_change_target_or_steal_claim(owner):
    api, key, server = owner
    key.live.presence(dict(waiting=True, request=2))
    lease = api.request("claim")
    with pytest.raises(TimeoutError):
        api.presence().touch(timeout=0.15)
    assert not key.child.stdin.getvalue()
    assert server.lease == lease["lease"]
    api.request("yield", lease=lease["lease"])
    first = api.presence().wait(timeout=1)
    key.live.presence(dict(waiting=True, request=3))
    with pytest.raises(StaleRequest):
        api.presence().touch(request=first.request, timeout=1)
    assert not key.child.stdin.getvalue()


def test_gap_and_ended(owner):
    api, key, _ = owner
    with pytest.raises(DeviceError) as problem:
        with api.expect_event("waiting", timeout=1):
            with key.live.lock:
                for _ in range(130):
                    key.live.publish("ready")
    assert problem.value.code == "gap"


def test_cancel_async_wait_leaves_owner_running(owner):
    import asyncio
    from legacy_sdk import async_api
    api, key, server = owner

    async def scenario():
        async with await async_api.Session.attach(api.socket) as attached:
            remote = attached.device
            await async_api.expect(remote).to_be_ready()
            async with remote.expect_event("waiting", timeout=1) as first:
                key.live.presence(dict(waiting=True, request=2))
            assert first.value.request.endswith("/2")
            await remote.presence().touch(timeout=1)
            task = asyncio.create_task(remote.presence().wait(timeout=30))
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 1)
            assert not remote.impl._subscriptions
        assert api.status().usb and not server.stopped.is_set()

    asyncio.run(scenario())


def test_lease_expiry_after_input_never_retries(owner, monkeypatch):
    api, key, server = owner
    key.live.presence(dict(waiting=True, request=2))
    original = api.request

    def send(action, **fields):
        answer = original(action, **fields)
        if action == "touch":
            server.lease_until = 0
        return answer

    monkeypatch.setattr(api, "request", send)
    api.presence().touch(timeout=1)
    assert key.child.stdin.getvalue() == b"touch 2\n"
    assert not server.lease


def test_assertions_fail_on_unobservable_interfaces_and_infrastructure(owner):
    from legacy_sdk import Result, expect
    api, _, _ = owner
    expect(api).to_be_connected()
    expect(api).to_be_ready()
    with pytest.raises(DeviceError, match="reader"):
        expect(api).to_have_reader()
    with pytest.raises(DeviceError, match="display"):
        expect(api.pin("fido")).to_be_visible()
    for kind in ("lost", "client"):
        result = Result("native", "usbip", 1, kind, 125, 1, b"", b"redact-marker", "")
        if kind == "client":
            expect(result).to_have_exit_code(125)
        else:
            with pytest.raises(AssertionError, match="lost 125"):
                expect(result).to_have_exit_code(125)


def test_handoff_requires_matching_session(owner):
    import threading
    api, _, server = owner
    server.observer = threading.Event()
    with pytest.raises(DeviceError, match="session changed"):
        api.request("observe", session="previous")
    assert not server.observer.is_set()
    api.request("observe", session=api.status().session)
    assert server.observer.is_set()


def test_mask_before_baseline_and_diff(tmp_path):
    from rs_key.screens import compare
    raw = bytes(240 * 320 * 2)
    base = tmp_path / "baseline.ppm"
    masks = [(0, 0, 1, 1)]
    with pytest.raises(FileNotFoundError):
        compare(raw, base)
    compare(raw, base, update=True, masks=masks)
    compare(b"\xff\xff" + raw[2:], base, masks=masks)
    diff = tmp_path / "diff.ppm"
    with pytest.raises(AssertionError):
        compare(raw[:2] + b"\xff\xff" + raw[4:], base, masks=masks, diff=diff)
    assert diff.read_bytes() != base.read_bytes()


def test_matrix_overrides_and_strict_settings(tmp_path):
    from legacy_sdk.matrix import configuration, cases
    file = tmp_path / "pyproject.toml"
    file.write_text('[tool.rs-key-lab]\nbackends=["native","picoem"]\ntransports=["usbip","usbredir"]\n'
                    'profiles=["default.toml","client-pin.toml","display.toml"]\nworkers=2\n')
    matrix = configuration(file)
    assert len(cases(matrix)) == 12
    assert list(cases(matrix, "native", "usbip", [Path("one.toml")])) == ["native-usbip-one"]
    for invalid in ("workers=0", "workers=true", 'backends=["invalid"]', "profile=[]"):
        file.write_text("[tool.rs-key-lab]\n" + invalid)
        with pytest.raises(ValueError):
            configuration(file)


def test_late_scheduled_action_cannot_disconnect_replacement(owner):
    api, key, _ = owner
    before = api.status()
    key.live.connection(False)
    key.live.connection(True, "next")
    with pytest.raises(StaleRequest):
        api.request("disconnect", session=before.session, attachment=before.attachment)
    assert api.status().usb


def test_guest_batch_stops_at_first_failure(monkeypatch, tmp_path):
    import subprocess
    with Session() as session:
        monkeypatch.setattr(session, "exec", lambda argv, **opts: subprocess.run(argv, cwd=tmp_path))
        result = session.exec_many([[sys.executable, "-c", "open('ok', 'w').close()"],
                                    [sys.executable, "-c", "open('ok').close(); raise SystemExit(13)"],
                                    [sys.executable, "-c", "open('late','w').close()"]])
    assert result.returncode == 13 and not (tmp_path / "late").exists()


def test_environment_passes_required_actions_and_preserves_startup_error(monkeypatch):
    from legacy_sdk import Lab
    import subprocess
    calls = []

    def launch(args, **options):
        calls.append(args)
        return SimpleNamespace(poll=lambda: 17, returncode=17)

    monkeypatch.setattr(subprocess, "Popen", launch)
    with Lab().environment() as env:
        with pytest.raises(DeviceError, match="owner exited 17"):
            env.add_key("A", require=["prompt", "touch"], timeout=1)
    args, = calls
    assert [args[i+1] for i, v in enumerate(args) if v == "--require-action"] == ["prompt", "touch"]


def test_timeout_context_has_only_safe_recent_events(owner):
    from legacy_sdk import expect
    api, key, _ = owner
    key.live.publish("prompt", request="sensitive", purpose="sensitive")
    key.live.publish("sensitive")
    key.live.connection(False)
    with pytest.raises(AssertionError) as problem:
        expect(api, timeout=0.15).to_be_ready()
    text = str(problem.value)
    assert "native/usbip" in text and "attachment 1" in text
    assert "prompt" in text and "disconnected" in text
    assert "sensitive" not in text and key.live.session not in text


def test_owner_exiting_during_startup_reports_exit_instead_of_truncated_frame(monkeypatch):
    from legacy_sdk import Device, Lab, ProtocolError
    import subprocess

    def incomplete(self, *args, **kwargs):
        raise ProtocolError("frame", "truncated reply")

    owner = SimpleNamespace(wait=lambda timeout: 125, poll=lambda: 125, returncode=125)
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: owner)
    monkeypatch.setattr(Device, "wait", incomplete)
    with Lab().environment() as env:
        with pytest.raises(DeviceError, match="owner exited 125"):
            env.add_key("A", pcsc=True)


@pytest.mark.parametrize("early", [False, True])
def test_event_deadline_includes_body(owner, early):
    import time
    api, key, _ = owner
    with pytest.raises(TimeoutError):
        with api.expect_event("connected", timeout=0.05) as sub:
            if early:
                key.live.publish("connected")
                assert sub.done.wait(1)
            time.sleep(0.08)
            if not early:
                key.live.publish("connected")
                sub.done.wait(1)
    assert not sub.thread.is_alive()


def test_ready_must_finish_before_deadline(owner, monkeypatch):
    import time
    from legacy_sdk import expect
    api, _, _ = owner
    status = api.status()

    def slow():
        time.sleep(0.04)
        return status

    monkeypatch.setattr(api, "status", slow)
    with pytest.raises(AssertionError, match="expected ready"):
        expect(api, timeout=0.01).to_be_ready()
    with pytest.raises(TimeoutError):
        api.wait("hid", timeout=0.01)


def test_async_late_event_and_blocked_socket(owner, monkeypatch):
    import asyncio
    import time
    from legacy_sdk import async_api
    api, key, server = owner

    async def run():
        remote = async_api.Device(api)
        with pytest.raises(TimeoutError):
            async with remote.expect_event("connected", timeout=0.05):
                key.live.publish("connected")
                await asyncio.sleep(0.1)
        original = server.action

        def slow(*args):
            time.sleep(0.7)
            return original(*args)

        monkeypatch.setattr(server, "action", slow)
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            await remote.wait("hid", timeout=0.05)
        assert time.monotonic() - start < 0.45
        unhandled = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, context: unhandled.append(context["message"]))
        task = asyncio.create_task(remote.wait("hid"))
        await asyncio.sleep(0.03)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 0.4)
        assert not unhandled

    asyncio.run(run())


def test_async_environment_and_scheduled_action(owner, monkeypatch):
    import asyncio
    from legacy_sdk import async_api

    api, key, _ = owner
    sent = []
    original = api.request

    def request(action, **kw):
        if action == "disconnect":
            sent.append(kw)
            return
        return original(action, **kw)

    monkeypatch.setattr(api, "request", request)
    monkeypatch.setattr(api, "capabilities", lambda: SimpleNamespace(actions=["disconnect"]))

    async def exercise():
        lab = async_api.Lab()
        async with lab.environment() as env:
            assert env.impl.launcher == "rs-key-lab"
        async with lab.session() as session:
            assert session.device
        device = async_api.Device(api)
        async with async_api.after(device, "connected", "disconnect", timeout=1) as sub:
            key.live.publish("connected")
        assert sub.transition.action == "disconnect"
        assert sent == [dict(session=sub.value.session, attachment=sub.value.attachment)]
        with pytest.raises(TimeoutError):
            async with async_api.after(device, "connected", "disconnect", delay=2, timeout=0.15):
                key.live.publish("connected")
        assert len(sent) == 1

    asyncio.run(exercise())

def test_owner_assigns_step_numbers(owner):
    import json

    api, key, server = owner
    schema = json.loads((Path(__file__).parents[4] / "tools/rs-key-sdk/contracts/v1.schema.json").read_text())
    actions = schema["$defs"]["request"]["properties"]["action"]["enum"]
    assert set(server.actions(limited=False)) <= set(actions)
    before = api.status()
    assert "step" not in server.actions(limited=True)
    assert [api.step(), api.step()] == [1, 2]
    assert [row.step for row in api.events(before.session, before.seq)] == [1, 2]
