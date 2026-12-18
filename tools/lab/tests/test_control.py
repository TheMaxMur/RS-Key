# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the socket with an independent JSON client."""

from contextlib import ExitStack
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
        assert (root / "1/stdout").read_bytes() == b"ab"
        assert (root / "2/stderr").read_bytes() == b"cde"
        assert json.loads((root / "1/result.json").read_text())["kind"] == "client"
        assert json.loads((root / "2/result.json").read_text())["kind"] == "signal"
