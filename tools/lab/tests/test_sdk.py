# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the installed interface independently of VM implementation details."""

from pathlib import Path
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from io import BytesIO
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lab-sdk"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import control
import device
import lab
from rs_key_lab import LabError, Session, StaleRequest


def test_attach_does_not_take_ownership():
    with tempfile.TemporaryDirectory(dir="/tmp") as work, ExitStack() as stack:
        root = Path(work)
        path = root / "limited"
        args = lab.parse(["--manual", "exec", "--", "true"])
        key = device.Device({"emu": "emu"}, "native", args, root, root)
        key.child = SimpleNamespace(poll=lambda: None, stdin=BytesIO())
        key.live.connection(True, "/dev/hidraw1")
        control.start_server(control.Control(key, args), stack, path)
        with Session.attach(path) as attached:
            status = attached.device.wait()
            assert status.capabilities.backend == "native"
            assert "disconnect" not in attached.device.capabilities().actions
            with pytest.raises(LabError, match="owned"):
                attached.exec(["true"])
            key.live.presence(dict(waiting=True, request=2))
            request = attached.device.wait_for_touch()
            key.live.cancel()
            with pytest.raises(StaleRequest):
                attached.device.touch(request)
            assert [e.event for e in attached.device.events(status.session, status.seq)] == ["waiting", "cancelled"]
        assert path.exists()
    assert not path.exists()


def test_session_terminates_only_its_command(tmp_path, monkeypatch):
    spawn = subprocess.Popen
    processes = []

    def start(args, **kwargs):
        assert "--results" in args and args[-3:] == ["run", "--oci", "app.tar"]
        child = spawn([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
        processes.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", start)
    with pytest.raises(ValueError, match="unwind"):
        with Session(artifacts=tmp_path) as lab_session:
            lab_session.run(Path("app.tar"))
            with pytest.raises(LabError, match="previous"):
                lab_session.exec(["true"])
            raise ValueError("unwind")
    assert processes[0].poll() is not None
    assert not lab_session.root.exists()
