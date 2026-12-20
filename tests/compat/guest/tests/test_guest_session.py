# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the file handoff without a physical key or a VM."""

from pathlib import Path
import sys
import threading
import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools/rs-key-sdk/python/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import container
import lab
from legacy_sdk import Session


def test_guest_requires_a_distinct_private_channel(tmp_path):
    channel = tmp_path / "commands"
    channel.mkdir(mode=0o700)
    args = ["--guest-channel", str(channel), "guest"]
    assert lab.required_capabilities(lab.parse(args)) == {"guest-session"}
    docker = container.command(args, "example")
    assert "/lab-guest_channel" in docker
    assert any("dst=/lab-guest_channel" in arg and "readonly" not in arg for arg in docker)
    for invalid in [["guest"], ["--backend", "both", *args], [*args[:-1], "exec", "--", "true"]]:
        with pytest.raises(SystemExit):
            lab.parse(invalid)
    (channel / "request-1").touch()
    with pytest.raises(SystemExit):
        lab.parse(args)


def test_same_guest_branches_on_result_and_rejects_concurrent_requests(tmp_path, monkeypatch):
    from handoff import Channel, serve
    from traces import Timeline

    trace = Timeline("native", "usbip")

    incoming, output = tmp_path / "in", tmp_path / "out"
    incoming.mkdir()
    output.mkdir()
    worker = threading.Thread(target=serve, args=(incoming, output), daemon=True)
    worker.start()
    channels = []
    stop = threading.Event()

    def poll():
        while not stop.wait(0.005):
            for channel in channels:
                channel.poll()

    broker = threading.Thread(target=poll, daemon=True)
    broker.start()
    with Session(timeout=5) as session:
        class Dummy:
            process = type("Process", (), {"poll": lambda self: None})()
            def wait(self, timeout=None):
                worker.join(timeout)
                assert not worker.is_alive()
                return []
            def cancel(self):
                stop.set()

        def start(command, timeout, options):
            root = Path(options[options.index("--guest-channel") + 1])
            channels.append(Channel(root, incoming, output, "native", "usbip", trace))
            return Dummy()

        monkeypatch.setattr(session, "_start", start)
        try:
            with session.guest() as guest:
                pending = guest.start([sys.executable, "-c", "print('next'); exit(125)"])
                with pytest.raises(RuntimeError, match="pending"):
                    guest.start(["true"])
                first = pending.wait()
                assert first.kind == "client" and first.code == 125
                second = guest.exec([sys.executable, "-c", "import sys; print(sys.argv[1])",
                                     first.stdout.decode().strip()])
                second.check()
                assert second.round == 2 and second.stdout == b"next\n"
            commands = [row for row in trace.data["events"] if row["event"].startswith("command-")]
            assert [row["event"] for row in commands] == ["command-start", "command-exit"] * 2
            assert [(row["command"], row["code"]) for row in commands[1::2]] == [(1, 125), (2, 0)]
            assert "next" not in str(trace.data)
        finally:
            stop.set()
            broker.join()


def test_broker_rejects_guest_links(tmp_path):
    from handoff import read
    path = tmp_path / "value"
    path.symlink_to(__file__)
    with pytest.raises(OSError):
        read(path, 1024)

@pytest.mark.parametrize("reason", ["timeout", "lost"])
def test_guest_cannot_succeed_after_owner_loss_or_timeout(reason):
    from types import SimpleNamespace
    from legacy_sdk import DeviceError

    with Session(timeout=1) as session:
        guest = session.guest()
        stopped = []
        guest.run = SimpleNamespace(process=SimpleNamespace(poll=lambda: 125 if reason == "lost" else None),
                                    wait=lambda: [], cancel=lambda: stopped.append(True))
        guest.end = time.monotonic() + 1
        with pytest.raises(DeviceError if reason == "lost" else TimeoutError):
            guest.exec(["true"], timeout=0.01)
        assert stopped and guest.closed
        with pytest.raises(DeviceError):
            guest.start(["true"])

def test_sdk_termination_reaches_docker_during_guest_startup(tmp_path):
    import os
    import subprocess

    docker = tmp_path / "docker"
    docker.write_text("""#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
import json, platform, signal, sys, time
from pathlib import Path
if sys.argv[1] == "image":
    print("sha256:example")
elif sys.argv[-1] == "version":
    arch = "aarch64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
    print(json.dumps(dict(arch=arch, api=1, version="3.0.0-rc.2", capabilities=["guest-session"])))
else:
    assert "--cidfile" in sys.argv
    def stop(*args):
        Path("stopped").touch()
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    Path("started").touch()
    time.sleep(5)
""")
    docker.chmod(0o700)
    env = dict(os.environ, PATH=str(tmp_path) + os.pathsep + os.environ["PATH"], RSK_LAB_IMAGE="local")
    channel = tmp_path / "channel"
    channel.mkdir(mode=0o700)
    cmd = [sys.executable, "-B", container.__file__, "--control", "key",
           "--guest-channel", str(channel), "guest"]
    with subprocess.Popen(cmd, cwd=tmp_path, env=env, stdout=subprocess.DEVNULL) as launcher:
        end = time.monotonic() + 5
        while not (tmp_path / "started").exists():
            assert time.monotonic() < end and launcher.poll() is None
            time.sleep(0.02)
        launcher.terminate()
        code = launcher.wait(5)
        assert (tmp_path / "stopped").exists()
        assert code == 130
