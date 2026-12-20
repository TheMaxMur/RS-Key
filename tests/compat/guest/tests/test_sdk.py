# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the installed interface independently of VM implementation details."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from io import BytesIO
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools/rs-key-sdk/python/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import container
import control
import device
import lab
import results
from legacy_sdk import DeviceError, RunError, Session, StaleRequest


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
            with pytest.raises(DeviceError, match="owned"):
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
            with pytest.raises(DeviceError, match="previous"):
                lab_session.exec(["true"])
            raise ValueError("unwind")
    assert processes[0].poll() is not None
    assert not lab_session.root.exists()


@pytest.fixture
def launch(tmp_path, monkeypatch):
    def run(*, backend="native", repeat=1, exit_code=0):
        process = SimpleNamespace(wait=lambda timeout=None: exit_code, poll=lambda: exit_code,
                                  returncode=exit_code)
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: process)
        with Session(backend=backend, artifacts=tmp_path) as session:
            return session.run("client", repeat=repeat)
    return run


def report(job, backend="native", codes=(0,), kind="client", status=0):
    work = job.directory / backend
    out = work / "output"
    out.mkdir(parents=True)
    (out / "stdout").write_bytes(b"saved")
    (out / "stderr").write_bytes(b"")
    for i, code in enumerate(codes, 1):
        (out / f"round-{i}").write_text(json.dumps(dict(code=code, stdout=[0, 5], stderr=[0, 0])))
    args = SimpleNamespace(results=job.directory / "results", transport="usbip",
                           repeat=max(1, len(codes)), command="run", stack=False, panel=False)
    results.record(args, backend, work, time.monotonic(), kind, status, "late error" if kind != "client" else "")
    return args.results / backend


@pytest.mark.parametrize("kind", ["presence", "pin"])
def test_ended_client_stops_prompt_wait(monkeypatch, kind):
    child = SimpleNamespace(wait=lambda timeout=None: 13, poll=lambda: 13, returncode=13)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: child)
    with Session(manual=True) as session:
        job = session.run("client")
        report(job, codes=(13,), status=13)
        with pytest.raises(DeviceError, match="client 13"):
            if kind == "presence":
                session.device.wait_for_touch(timeout=0.1)
            else:
                session.device.wait_for_prompt(kind, timeout=0.1)


def test_explicit_empty_features_selects_standard_build():
    with Session(features=[]) as session:
        assert session.build_options == []


@pytest.mark.parametrize("kind", ["lost", "setup"])
def test_failure_after_exported_round(launch, kind):
    job = launch(exit_code=125)
    report(job, kind=kind, status=125)
    with pytest.raises(DeviceError, match="late error") as error:
        job.wait()
    assert error.value.code == kind
    assert error.value.results[0].stdout == b"saved"
    assert error.value.returncode == 125


def test_incomplete_reports(launch):
    job = launch(backend="both")
    report(job)
    with pytest.raises(DeviceError, match="picoem"):
        job.wait()
    job = launch(repeat=2)
    report(job)
    with pytest.raises(DeviceError, match="round 2"):
        job.wait()


def test_keep_other_rounds_when_export_is_incomplete(launch):
    job = launch(repeat=3)
    root = report(job, codes=(0, 0, 0))
    (root / "2" / "result.json").unlink()
    with pytest.raises(DeviceError, match="round 2") as error:
        job.wait()
    assert [r.round for r in error.value.results] == [1, 3]


def test_missing_summary_or_failed_launcher(launch):
    job = launch(exit_code=125)
    root = report(job)
    with pytest.raises(DeviceError, match="launcher") as error:
        job.wait()
    assert error.value.results[0].code == 0
    (root / "session.json").unlink()
    with pytest.raises(DeviceError, match="session.json"):
        job.wait()


def test_missing_guest_round_cannot_be_filled_from_a_zero_exit(launch):
    with pytest.raises(results.Lost, match="round 1"):
        report(launch(), codes=())


def test_disagreement_between_rows_and_summary(launch):
    job = launch(exit_code=23)
    report(job, status=23)
    with pytest.raises(DeviceError, match="disagrees"):
        job.wait()


def test_order_and_client_status(launch):
    job = launch(backend="both", repeat=2, exit_code=125)
    report(job, codes=(0, 125), status=125)
    report(job, "picoem", codes=(-15, 2), status=143)
    rows = job.wait()
    assert [(r.kind, r.code) for r in rows] == [
        ("client", 0), ("client", 125), ("signal", -15), ("client", 2)]
    with pytest.raises(DeviceError, match="client 125"):
        rows[1].check()
    job = launch(exit_code=130)
    report(job, codes=(), kind="cancelled", status=130)
    assert job.wait()[0].kind == "cancelled"


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_owned_control_socket_depends_on_launcher(platform, tmp_path, monkeypatch):
    commands = []
    archive = tmp_path / "client.tar"
    archive.touch()

    def start(args, **kwargs):
        if platform == "darwin":
            assert "--control" not in args
            with monkeypatch.context() as environment:
                environment.setenv("RSK_LAB_SDK_CONTROL", kwargs["env"]["RSK_LAB_SDK_CONTROL"])
                commands.append(container.launcher_args(args[1:]))
        else:
            commands.append(args[1:])
        return SimpleNamespace(poll=lambda: 0, wait=lambda: 0)

    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(subprocess, "Popen", start)
    with Session() as session:
        session.exec(["true"])
        session.run(archive)
        assert all(str(session.device.socket) in argv for argv in commands)
        if platform == "darwin":
            for argv in commands:
                docker = container.command(argv, "lab:test")
                assert "/lab-results" in docker and "/lab-store" in docker
                assert "/tmp/key/control" in docker and str(session.device.socket) not in docker


def test_windows_without_unix_sockets_uses_temp_and_result_only(monkeypatch, tmp_path):
    import socket
    from legacy_sdk import Environment

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.delattr(socket, "AF_UNIX", raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    commands = []

    def start(args, **kwargs):
        commands.append(args)
        return SimpleNamespace(poll=lambda: 0, wait=lambda: 0)

    monkeypatch.setattr(subprocess, "Popen", start)
    with Session() as session:
        assert session.root.parent == tmp_path
        session.exec(["true"])
        assert "--control" not in commands[0] and "--results" in commands[0]
        with pytest.raises(DeviceError, match="Unix sockets or Windows named pipes"):
            session.device.status()
    with Session(manual=True) as session, Environment() as host:
        with pytest.raises(DeviceError, match="Unix sockets or Windows named pipes"):
            session.exec(["true"])
        with pytest.raises(DeviceError, match="Unix sockets or Windows named pipes"):
            host.add_key("key")
    assert len(commands) == 1


def test_darwin_separates_host_control_and_guest_input():
    docker = container.command(["--ui", "--control", "/private/ctl", "exec", "--", "client"], "lab:test")
    assert "/private/ctl" not in docker and "RSK_LAB_HOST_WINDOW=1" in docker
    assert "--network=none" in docker and docker[-2:] == ["--", "client"]


def test_darwin_observer_has_control_before_parsing_the_guest_command(monkeypatch):
    commands = []

    def start(args, **kwargs):
        with monkeypatch.context() as environment:
            if kwargs["env"]:
                environment.setenv("RSK_LAB_SDK_CONTROL", kwargs["env"]["RSK_LAB_SDK_CONTROL"])
            flags = container.launcher_args(args[1:])
            commands.append(container.command(flags, "lab:test"))
        return SimpleNamespace(poll=lambda: 0, wait=lambda: 0)

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(subprocess, "Popen", start)
    with Session() as session:
        with session.device.on("ready", lambda event: None):
            session.exec(["true"])
    cmd, = commands
    assert "--await-observer" in cmd and "/tmp/key/control" in cmd


@pytest.mark.parametrize("bad", [None, "message", "code", "seconds", "stdout", "kind", "status"])
def test_extensible_v1_reports(launch, bad):
    examples = json.loads((Path(__file__).parents[4] / "tools/rs-key-sdk/contracts/examples.json").read_text())
    job = launch(exit_code=125)
    root = report(job, codes=(125,), status=125)
    row, summary = examples["round"], examples["session"]
    if bad == "message":
        del row[bad]
    elif bad == "status":
        summary[bad] = True
    elif bad:
        row[bad] = {"code": True, "seconds": -1, "stdout": "other", "kind": 4}[bad]
    (root / "1/result.json").write_text(json.dumps(row))
    (root / "session.json").write_text(json.dumps(summary))
    if bad:
        with pytest.raises(RunError):
            job.wait()
    else:
        result, = job.wait()
        assert result.kind == "client" and result.code == 125 and result.stdout == b"saved"
