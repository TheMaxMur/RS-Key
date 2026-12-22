# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise an installed emulator through a real guest kernel and USB stack."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

from rs_key import Emulator, Library, StaleRequest

FIXTURE = Path(__file__).resolve().with_name("guest")
sys.path.insert(0, str(FIXTURE))
from link import GuestUSB, read_reply
from vm import launch


def reconnect(vm, key, work):
    bus = GuestUSB(SimpleNamespace(work=work, redir=True, finished=threading.Event()))
    old = key.wait_for_touch(timeout=120)
    bus.operation("disconnect")
    bus.operation("connect")
    try:
        key.touch(old)
    except StaleRequest:
        pass
    else:
        raise AssertionError("an old request survived reconnection")
    for _ in range(2):
        key.touch(key.wait_for_touch(timeout=120))
    assert vm.poll() is None or vm.returncode == 0


@contextmanager
def instrumented(resources, work, backend, transport, fixture):
    # Stack watermarks and firmware migration need raw access to the board.
    from device import Device, check_image, storage

    executable = shutil.which("rsk-emu")
    if not executable:
        raise RuntimeError("install rsk-emu on PATH")
    if fixture.image:
        check_image(fixture.image)
    options = SimpleNamespace(usbredir=None, transport=transport, manual=False, repeat=1,
                              stack=fixture.suite == "stack", panel=fixture.suite == "display",
                              image=fixture.image, emulator=fixture.emulator, touch_delay=None,
                              wait_pcsc=False)
    state = fixture.state or work / "state"
    with storage(state):
        board = Device(dict(resources, emu=executable), backend, options, work, state)
        with board.running(420):
            yield board


def wait_marker(vm, path, deadline):
    while not path.exists():
        if vm.poll() is not None:
            raise RuntimeError(f"VM exited before {path.name}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out waiting for {path.name}")
        time.sleep(0.05)


def run(image, backend, transport, argv=(), *, name=None, library=None, source=None,
        export=None, pcsc=False, otp=False, manual=False, cancel=False, docker=False,
        options=None, fixture=None):
    resources = json.loads(Path(os.environ["RSK_TEST_VM"]).read_text())
    redir = transport == "usbredir"
    with tempfile.TemporaryDirectory(prefix="rsk-vm-") as directory:
        work = Path(directory)
        incoming, output = work / "input", work / "output"
        incoming.mkdir()
        (output / "files").mkdir(parents=True)
        for file in ("guest.py", "oci.py", "reader.py", "interfaces.py"):
            shutil.copyfile(FIXTURE / file, incoming / file)
        if source:
            shutil.copytree(source, incoming / "source")
        shutil.copyfile(image, incoming / "image.tar")
        capture = fixture is not None and fixture.suite in ("stack", "display")
        request = dict(command="run", argv=list(argv), repeat=1, backend=backend,
                       redir=redir, export=bool(export), input=bool(source),
                       transport="docker-archive" if docker else "oci-archive",
                       wait_pcsc=pcsc, controlled=manual, otp_hid=otp, usb=False, capture=capture)
        (incoming / "request.json").write_text(json.dumps(request))
        if not capture:
            (output / "go").touch()
        start = time.monotonic()
        opts = dict(usbredir=work / "usb.sock" if redir else None, export_only=not redir,
                    auto=not manual)
        if fixture:
            owner = instrumented(resources, work, backend, transport, fixture)
        elif name:
            owner = library.get(name).start(**opts)
        else:
            owner = Emulator(backend, **opts, **(options or {}))
        with owner as key, (work / "console").open("wb") as console:
            port = None if redir else (key.usb if fixture else key.status().export_port)
            if not redir and not port:
                raise RuntimeError("no USB/IP export")
            cmd = launch(resources, work, port, resources["arch"], request)
            with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=console,
                                  stderr=subprocess.STDOUT) as vm:
                try:
                    if capture:
                        deadline = time.monotonic() + 420
                        wait_marker(vm, output / "ready", deadline)
                        if key.stack:
                            key.measure("begin")
                        (output / "go").touch()
                        wait_marker(vm, output / "capture", deadline)
                        key.capture(output / "files")
                        (incoming / "captured").touch()
                    if cancel:
                        key.wait_for_touch(timeout=120)
                        return None
                    if manual:
                        reconnect(vm, key, work)
                    if vm.wait(timeout=420):
                        raise RuntimeError(f"QEMU exited with {vm.returncode}")
                finally:
                    if vm.poll() is None:
                        vm.kill()
                        vm.wait()
        if not (output / "result.json").exists():
            raise RuntimeError((work / "console").read_bytes()[-2048:])
        result = read_reply(output / "result.json")
        status = result.get("exit")
        if type(status) is not int or not 0 <= status <= 255:
            raise RuntimeError("invalid guest exit status")
        if status and (not export or docker):
            err = output / "stderr"
            raise RuntimeError(result, err.read_bytes()[-2048:] if err.exists() else b"")
        if export:
            shutil.copytree(output / "files", export)
        print(backend, transport, Path(image).name, *argv, f"exit={status}", flush=True)
        return SimpleNamespace(backend=backend, transport=transport, round=1, code=status,
                               seconds=time.monotonic() - start, stdout=(output / "stdout").read_bytes())


def example(image):
    if image == "upgrade.tar":
        with Library.temporary() as lib, tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "registration"
            base = lib.create("source")
            run(image, "native", "usbip", ["enroll"], library=lib, name="source", export=folder, docker=True)
            snap = base.snapshot("registered")
            base.delete(confirm=True)
            snap.create("restored")
            run(image, "native", "usbip", ["verify"], library=lib, name="restored", source=folder, docker=True)
        return
    for backend in ("native", "picoem") if image == "python-fido.tar" else ("native",):
        files = Path("output") if image == "hello.tar" else None
        run(image, backend, "usbip", docker=True, export=files,
            pcsc=image == "pcsc.tar", otp=image == "otp.tar")
        if files:
            assert (files / "device").stat().st_size


if __name__ == "__main__":
    if sys.argv[1] == "--docker-archive":
        example(sys.argv[2])
    else:
        for selected in ("native", "picoem"):
            run(sys.argv[2], selected, sys.argv[1], ["smoke"], pcsc=True)
