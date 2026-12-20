# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the socket with an independent JSON client."""

from contextlib import ExitStack, contextmanager
from io import BytesIO
import json
from pathlib import Path
import socket
import sys
import tempfile
import time
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control
import device
import lab
import owner
import results
from state import Fault, State


def exchange(path, **request):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(str(path))
        sock.sendall(json.dumps({"id": 19, "v": 1, **request}).encode() + b"\n")
        with sock.makefile("rb") as stream:
            reply = json.loads(stream.readline())
    assert reply["id"] == 19 and reply["v"] == 1
    return reply


def test_reconnect_and_restricted_control():
    with tempfile.TemporaryDirectory(dir="/tmp") as work, ExitStack() as stack:
        root = Path(work)
        path = root / "presence"
        args = lab.parse(["--manual", "--control", str(root / "main"), "exec", "--", "true"])
        key = device.Device({"emu": "emu"}, "native", args, root, root)
        key.child = SimpleNamespace(poll=lambda: None, stdin=BytesIO())
        ctl = control.Control(key, args)
        control.start_server(ctl, stack, path)
        assert exchange(path, v=2, action="status")["error"]["code"] == "version"
        assert exchange(path, action="stop")["error"]["code"] == "forbidden"
        start = exchange(path, action="capabilities")["result"]
        assert "disconnect" not in start["actions"]
        assert exchange(path, action="events", session=start["session"], after=0, timeout=0.01)["result"] == []
        key.live.connection(True, "/dev/hidraw7")
        key.live.presence(dict(waiting=True, request=1))
        old = exchange(path, action="status")["result"]["request"]
        key.live.connection(False)
        key.live.connection(True, "/dev/hidraw9")
        key.live.presence(dict(waiting=True, request=1))
        assert exchange(path, action="touch", request=old)["error"]["code"] == "stale"
        assert not key.child.stdin.getvalue()
        current = exchange(path, action="status")["result"]
        assert exchange(path, action="deny", request=current["request"])["result"]["request"] is None
        assert key.child.stdin.getvalue() == b"deny 1\n"
        events = exchange(path, action="events", session=start["session"], after=0)["result"]
        assert [e["event"] for e in events] == [
            "connected", "ready", "waiting", "cancelled", "disconnected", "connected", "ready", "waiting", "denied"]
        assert exchange(path, action="events", session="other", after=0)["error"]["code"] == "gap"
        assert exchange(path, action="status")["result"]["seq"] == events[-1]["seq"]


def test_event_buffer_expiry():
    state = State()
    state.connection(True)
    state.presence(dict(waiting=True, request=2))
    state.presence(dict(waiting=False, request=2, reason="timeout"))
    assert state.events(state.session, 2)[0]["event"] == "timeout"
    for _ in range(130):
        state.publish("ready")
    with pytest.raises(Fault, match="expired"):
        state.events(state.session, 0)


def test_owner_command_and_snapshot(tmp_path, monkeypatch):
    address = tmp_path / "service"
    service = owner.Owner(address)
    store = tmp_path / "key"
    with device.storage(store):
        (store / "native.store").write_bytes(b"test")
        with pytest.raises(BlockingIOError):
            service.action("snapshot", dict(source=store, destination=tmp_path / "snap"))
    service.action("restore", dict(source=store, destination=tmp_path / "next"))
    assert (tmp_path / "next/native.store").read_bytes() == b"test"
    fake = SimpleNamespace(poll=lambda: 125, wait=lambda timeout: 125)
    monkeypatch.setattr(owner.subprocess, "Popen", lambda *a, **k: fake)
    job = service.action("start", dict(argv=["--results", "results", "exec", "--", "false"]))
    assert service.action("wait", job)["status"] == 125
    with pytest.raises(Fault, match="current job"):
        service.action("cancel", dict(job="stale"))


def test_round_results_and_client_exit_125(tmp_path):
    args = lab.parse(["--results", str(tmp_path / "results"), "--repeat", "2", "run", "app"])
    output = tmp_path / "output"
    output.mkdir()
    for key in ("stdout", "stderr"):
        (output / key).write_bytes(b"abcde")
    for number, span, code in [(1, [0, 2], 125), (2, [2, 5], -15)]:
        (output / f"round-{number}").write_text(json.dumps(dict(code=code, stdout=span, stderr=span)))
    for backend in ("native", "picoem"):
        results.record(args, backend, tmp_path, time.monotonic(), "client", 125, "")
        root = args.results / backend
        clock = "host" if backend == "native" else "usb"
        assert json.loads((root / "session.json").read_text())["clock"] == clock
        assert (root / "1/stdout").read_bytes() == b"ab"
        assert (root / "2/stderr").read_bytes() == b"cde"
        assert json.loads((root / "1/result.json").read_text())["kind"] == "client"
        assert json.loads((root / "2/result.json").read_text())["kind"] == "signal"


def test_capture_precedes_guest_shutdown(tmp_path, monkeypatch):
    import machine

    out = tmp_path / "output"
    events = []

    @contextmanager
    def spawn(*args, **kwargs):
        (out / "ready").write_text('{"hid":"/dev/hidraw1"}')
        for stream in ("stdout", "stderr"):
            (out / stream).touch()

        def poll():
            if not (out / "go").exists():
                return None
            if not (out / "capture").exists():
                (out / "capture").touch()
                return None
            (out / "result.json").write_text('{"exit":0}')
            return 0

        yield SimpleNamespace(poll=poll, returncode=0)
        events.append("detach")

    monkeypatch.setattr(machine, "process", spawn)
    monkeypatch.setattr(machine, "launch", lambda *args: [])
    args = lab.parse(["--backend", "picoem", "--stack", "--out", str(tmp_path), "exec", "--", "true"])
    device = SimpleNamespace(usb=1, backend="picoem", work=tmp_path, stack=True,
                             measure=events.append, capture=lambda path: events.append("capture"))
    ctl = SimpleNamespace(enabled=False, check_process=lambda: None, guest_ready=lambda hid: None)
    machine.boot({"arch": "x86_64"}, device, args, None, tmp_path, ctl)
    assert events == ["begin", "capture", "detach"]
    assert (tmp_path / "input/captured").exists()


def test_raw_access_preserves_the_reader_group(monkeypatch):
    from interfaces import Interfaces
    nodes = Interfaces(dict(controlled=False))
    nodes.nodes = dict(RSK_LAB_HID="hid", RSK_LAB_USB="reader")
    ownership = []
    monkeypatch.setattr("interfaces.os.chown", lambda *args: ownership.append(args))
    nodes.grant(dict(uid=1000, gid=1010))
    assert ownership == [("hid", 1000, 1010), ("reader", 1000, -1)]


def test_new_round_resets_held_button_before_starting_a_fresh_key(tmp_path, monkeypatch):
    import machine
    from traces import Timeline

    args = lab.parse(["--repeat", "2", "--free-button", "--results", str(tmp_path / "logs"),
                      "--trace", "on", "run", "sample"])
    args.builds = {"native": {}}
    args.traces = [Timeline("native", "usbip")]
    key = device.Device({"emu": "emu"}, "native", args, tmp_path, tmp_path, trace=args.traces[0])
    ctl = control.Control(key, args)
    events = []
    output = tmp_path / "output"

    def write(line):
        events.append(line)
        key.button.applied(line == b"button down\n")

    key.child = SimpleNamespace(poll=lambda: None, stdin=SimpleNamespace(write=write, flush=lambda: None))

    def restart(timeout, *, clean):
        assert clean
        events.append("restart")
        key.live.connection(False)

    def poll():
        if not (output / "go").exists():
            return None
        if not (output / "reset-1").exists():
            assert ctl.status()["hid"] == "first"
            lease = ctl.action("claim", {})["lease"]
            ctl.action("button", dict(gesture="down", lease=lease))
            (output / "reset-1").touch()
            return None
        if ctl.status()["attachment"] == 2:
            return 0
        assert (output / "resume-1").exists() and not (output / "attached-1").exists()
        (output / "attached-1").write_text(json.dumps(dict(hid="second")))
        return None

    @contextmanager
    def spawn(*args, **kwargs):
        (output / "ready").write_text(json.dumps(dict(hid="first")))
        for stream in ("stdout", "stderr"):
            (output / stream).touch()
        (output / "result.json").write_text('{"exit":0}')
        yield SimpleNamespace(poll=poll, returncode=0)

    monkeypatch.setattr(key, "restart", restart)
    monkeypatch.setattr(machine, "process", spawn)
    monkeypatch.setattr(machine, "launch", lambda *args: [])
    assert machine.boot({"arch": "x86_64"}, key, args, None, None, ctl) == 0
    assert events == [b"button down\n", b"button cancel\n", "restart"]
    assert ctl.status()["hid"] == "second" and not ctl.status()["button"]
    assert len(args.traces) == 2
    for i, trace in enumerate(args.traces, 1):
        assert [e["attachment"] for e in trace.data["events"] if e["event"] == "ready"] == [i]
