# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Own one authenticator and one disposable Linux host per run."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import json
import resource
import shutil
import socket
import subprocess
import tempfile
import time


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
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def command(resources, work, port, arch):
    guest = Path(resources["guest"])
    model = "virt,gic-version=max" if arch == "aarch64" else "q35"
    peer = f"guestfwd=tcp:10.0.2.100:3240-cmd:{resources['nc']} 127.0.0.1 {port}"
    return [
        resources["qemu"], "-machine", model, "-cpu", "max", "-accel", "tcg",
        "-m", "2048", "-smp", "2", "-nodefaults", "-no-reboot", "-display", "none",
        "-serial", "stdio", "-kernel", guest / "kernel", "-initrd", guest / "initrd",
        "-append", (guest / "params").read_text().strip(),
        "-drive", f"file={guest}/store.img,if=virtio,format=raw,readonly=on",
        "-virtfs", f"local,path={work}/input,mount_tag=input,security_model=none,readonly=on",
        "-virtfs", f"local,path={work}/output,mount_tag=output,security_model=none",
        "-device", "virtio-net-pci,netdev=lab",
        "-netdev", f"user,id=lab,restrict=on,{peer}",
    ]


def boot(resources, backend, request, *, image=None, state=None, timeout=1200, delay=None):
    """Only lab-owned directories cross the VM boundary. Flash stays outside."""
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="rs-key-lab-") as directory:
        work = Path(directory)
        (work / "output").mkdir()
        src = Path(__file__).parent
        incoming = work / "input"
        shutil.copytree(src / "scenarios", incoming / "scenarios")
        shutil.copyfile(src / "guest.py", incoming / "guest.py")
        (incoming / "request.json").write_text(json.dumps(request))
        usb, hid = ports(2)
        log = work / "device.log"
        console = work / "console.log"
        args = [resources["emu"], "--store", (state or work) / (backend + ".store"),
                "--usbip", f"127.0.0.1:{usb}", "--ccid-port", "0", "--fido-port", str(hid)]
        if delay is not None:
            args += ["--auto-touch-ms", str(delay)]
        if backend == "picoem":
            args += ["--image", image or resources["image"], "--rom", resources["rom"]]
        terminal = request["command"] == "shell"
        with process(args, log) as device:
            while b"device ready" not in log.read_bytes():
                if device.poll() is not None or time.monotonic() - start > 120:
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
                status = vm.wait(timeout=None if terminal else max(1, timeout - startup))
            result = work / "output/result.json"
            if status or result.is_symlink() or not result.is_file() or device.poll() is not None:
                raise RuntimeError(f"VM exit {status}, emulator exit {device.poll()}: "
                                   + console.read_text(errors="replace")[-900:])
            if result.stat().st_size > 4 * 1024 * 1024:
                raise RuntimeError("oversized guest reply")
            reply = json.loads(result.read_text())
            if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
                raise RuntimeError("guest returned a malformed result")
            reply.update(backend=backend, startup_seconds=startup,
                         max_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                         seconds=round(time.monotonic() - start, 2))
            return reply
