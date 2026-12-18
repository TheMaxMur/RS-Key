# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Own one authenticator and one disposable Linux host per run."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import json
import os
import resource
import shutil
import signal
import socket
import subprocess
import tempfile
import time

import picoem


def ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


@contextmanager
def process(args, log, *, terminal=False):
    with log.open("wb") as stream:
        child = subprocess.Popen(
            args, stdin=None if terminal else subprocess.DEVNULL,
            stdout=None if terminal else stream, stderr=subprocess.STDOUT,
            start_new_session=not terminal)
        try:
            yield child
        finally:
            if child.poll() is None:
                if terminal:
                    child.terminate()
                else:
                    os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if terminal:
                        child.kill()
                    else:
                        os.killpg(child.pid, signal.SIGKILL)
                    child.wait()


def command(resources, work, port, arch):
    guest = Path(resources["guest"])
    model = "virt,gic-version=max" if arch == "aarch64" else "q35"
    peer = f"guestfwd=tcp:10.0.2.100:3240-cmd:{resources['nc']} 127.0.0.1 {port}"
    return [
        resources["qemu"], "-machine", model, "-cpu", "max", "-accel", "tcg",
        "-m", "2048", "-smp", "2", "-nodefaults", "-no-reboot", "-display", "none",
        "-serial", "stdio", "-kernel", guest / "kernel", "-initrd", guest / "initrd",
        # A failed guest kernel must end the run even if a client is still waiting.
        "-append", (guest / "params").read_text().strip() + " oops=panic",
        "-drive", f"file={guest}/store.img,if=virtio,format=raw,readonly=on",
        "-virtfs", f"local,path={work}/input,mount_tag=input,security_model=none,readonly=on",
        "-virtfs", f"local,path={work}/output,mount_tag=output,security_model=none",
        "-device", "virtio-net-pci,netdev=lab",
        "-netdev", f"user,id=lab,restrict=on,{peer}",
    ]


def copy_source(source, destination):
    # Avoid exposing Git history, local build output or symlink targets.
    if source.resolve() in destination.resolve().parents:
        raise ValueError("the source tree contains the lab temporary directory")
    destination.mkdir()
    for path in source.iterdir():
        if path.name in (".git", "build", "target", ".env") or path.is_symlink():
            continue
        if path.is_dir():
            copy_source(path, destination / path.name)
        elif path.is_file():
            shutil.copy(path, destination / path.name)


def boot(resources, backend, request, *, image=None, state=None, timeout=1200, delay=None, inputs=None):
    """Only lab-owned directories cross the VM boundary. Flash stays outside."""
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="rs-key-lab-") as directory:
        work = Path(directory)
        (work / "output").mkdir()
        src = Path(__file__).parent
        incoming = work / "input"
        shutil.copytree(src / "scenarios", incoming / "scenarios")
        shutil.copyfile(src / "guest.py", incoming / "guest.py")
        if resources.get("tests"):
            shutil.copytree(resources["tests"], incoming / "tests")
        for name, path in (inputs or {}).items():
            if name in ("libfido2", "openssh"):
                copy_source(path, incoming / name)
            elif name in ("custom.py", "vectors.json"):
                shutil.copyfile(path, incoming / name)
            else:
                raise ValueError(f"unknown input: {name}")
        (incoming / "request.json").write_text(json.dumps(request))
        suite = request.get("suite")
        instrument = suite in ("display", "stack")
        usb, hid, control = ports(3)
        log = work / "device.log"
        console = work / "console.log"
        args = [resources["emu"], "--store", (state or work) / (backend + ".store"),
                "--usbip", f"127.0.0.1:{usb}", "--ccid-port", "0", "--fido-port", str(hid)]
        if delay is not None:
            args += ["--auto-touch-ms", str(delay)]
        if backend == "picoem":
            default = "displayImage" if suite == "display" else "image"
            args += ["--image", image or resources[default], "--rom", resources["rom"]]
            if instrument:
                args += ["--inspect-port", str(control)]
            if suite == "display":
                args += ["--display", "--headless"]
        terminal = request["command"] == "shell"
        with process(args, log) as device:
            while b"device ready" not in log.read_bytes():
                if device.poll() is not None or time.monotonic() - start > min(timeout, 180):
                    raise RuntimeError("emulator failed to start: " + log.read_text()[-600:])
                time.sleep(0.1)
            cmd = command(resources, work, usb, resources["arch"])
            with process(cmd, console, terminal=terminal) as vm:
                ready = work / "output/ready"
                while not ready.exists() and vm.poll() is None:
                    if time.monotonic() - start > timeout:
                        raise RuntimeError("guest startup timed out")
                    time.sleep(0.1)
                startup = round(time.monotonic() - start, 2)
                if instrument and ready.exists():
                    picoem.start(control, suite)
                    (work / "output/go").touch(exist_ok=False)
                status = vm.wait(timeout=None if terminal else max(1, timeout - startup))
            result = work / "output/result.json"
            if device.poll() is not None:
                raise RuntimeError(f"emulator exited with status {device.returncode}: "
                                   + log.read_text(errors="replace")[-400:])
            if status:
                raise RuntimeError(f"QEMU exited with status {status}")
            if result.is_symlink() or not result.is_file():
                raise RuntimeError("guest shut down without a test result")
            if result.stat().st_size > 4 * 1024 * 1024:
                raise RuntimeError("oversized guest reply")
            reply = json.loads(result.read_text())
            if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
                raise RuntimeError("guest returned a malformed result")
            if request["command"] != "shell" and reply["ok"] and not reply.get("tests"):
                raise RuntimeError("guest reported success without running tests")
            if instrument and reply["ok"]:
                reply["tests"][suite].update(picoem.finish(control, suite))
            reply.update(backend=backend, startup_seconds=startup,
                         max_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                         seconds=round(time.monotonic() - start, 2))
            return reply
