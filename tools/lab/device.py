# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""One emulator process. No dependency on a guest, client or test suite."""

from contextlib import contextmanager, ExitStack
import fcntl
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
from pathlib import Path
import threading
import time


@contextmanager
def storage(path):
    if path is None:
        yield None
        return
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    marker = path / ".rs-key-lab"
    if path.is_symlink() or any(item.is_symlink() for item in path.iterdir()):
        raise ValueError("device storage cannot contain links")
    if marker.exists():
        if not marker.is_file():
            raise ValueError("invalid store marker")
    elif any(path.iterdir()):
        raise ValueError("use an empty directory or a lab store")
    with marker.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield path


def snapshot(source, target):
    if source.resolve() == target.resolve() or not (source / ".rs-key-lab").is_file():
        raise ValueError("snapshot requires an existing store and a new destination")
    with storage(source):
        files = list(source.glob("*.store*"))
        if not files:
            raise ValueError("empty store")
        target.mkdir(mode=0o700, exist_ok=True)
        if target.is_symlink() or any(target.iterdir()):
            raise ValueError("use an empty snapshot destination")
        for file in files:
            shutil.copyfile(file, target / file.name)
        (target / ".rs-key-lab").touch()


def ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


@contextmanager
def process(args, log, *, terminal=False, pipe=False):
    with log.open("wb") as stream:
        child = subprocess.Popen(
            args, stdin=None if terminal else subprocess.PIPE if pipe else subprocess.DEVNULL,
            stdout=None if terminal else subprocess.PIPE if pipe else stream,
            stderr=stream if pipe else subprocess.STDOUT,
            env=dict(os.environ, RSK_EMU_EVENTS="1") if pipe else None,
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
            if child.stdout:
                child.stdout.close()
            if child.stdin:
                child.stdin.close()


def wait_for_export(child, port, log, timeout):
    deadline = time.monotonic() + timeout
    while child.poll() is None:
        if time.monotonic() >= deadline:
            raise TimeoutError("USB/IP export did not become ready")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                # USB/IP DEVLIST leaves the device available for the eventual importer.
                sock.sendall(struct.pack("!HHI", 0x111, 0x8005, 0))
                with sock.makefile("rb") as stream:
                    reply = stream.read(12 + 312)
                    if (reply[:12] == struct.pack("!HHII", 0x111, 5, 0, 1)
                            and reply[268:276] == b"rsk-emu\0"):
                        stream.read(4 * reply[-1])
                        return
                    raise RuntimeError("unexpected USB/IP export")
        except ConnectionRefusedError:
            time.sleep(0.1)
    raise RuntimeError("emulator stopped: " + log.read_text(errors="replace")[-512:])


class Device:
    def __init__(self, resources, backend, args, work, state):
        self.backend = backend
        self.work = work
        self.usb, self.inspect = ports(2)
        self.manual = args.manual
        self.stack = args.stack
        self.panel = args.panel
        self.child = None
        self.pending = threading.Event()
        self.attached = threading.Event()
        executable = resources["classicEmu" if args.classic else "emu"]
        self.seed = state
        if args.repeat > 1:
            state = Path(tempfile.mkdtemp(dir=work))
            for file in self.seed.glob(backend + ".store*"):
                shutil.copyfile(file, state / file.name)
        self.command = [executable, "--store", state / (backend + ".store"),
                        "--usbip", f"127.0.0.1:{self.usb}", "--ccid-port", "0", "--fido-port", "0"]
        if args.manual:
            self.command.append("--touch")
        if args.touch_delay is not None:
            self.command.extend(["--auto-touch-ms", str(args.touch_delay)])
        if backend == "picoem":
            default = ("displayImage" if args.panel else "touchImage" if args.manual else
                       "classicImage" if args.classic else "image")
            self.command += ["--image", args.image or resources[default], "--rom", resources["rom"]]
            if args.stack or args.panel:
                self.command += ["--inspect-port", str(self.inspect)]
            if args.panel:
                self.command += ["--display", "--headless"]

    @contextmanager
    def running(self, timeout):
        with ExitStack() as stack:
            self.processes = stack
            self.start(timeout)
            yield self

    def start(self, timeout):
        self.pending.clear()
        self.attached.clear()
        log = self.work / "device.log"
        self.child = self.processes.enter_context(process(self.command, log, pipe=self.manual))
        wait_for_export(self.child, self.usb, log, min(180, timeout))
        if self.manual:
            listener = threading.Thread(target=self.events, args=(self.child.stdout,), daemon=True)
            listener.start()

    def restart(self, timeout, *, clean=False):
        self.processes.close()
        if clean:
            # Each round starts from the same stopped flash and OTP snapshot.
            directory = Path(tempfile.mkdtemp(dir=self.work))
            for file in self.seed.glob(self.backend + ".store*"):
                shutil.copyfile(file, directory / file.name)
            self.command[2] = directory / (self.backend + ".store")
        self.start(timeout)

    def events(self, stream):
        for line in stream:
            if json.loads(line)["waiting"]:
                self.pending.set()
            else:
                self.pending.clear()

    def touch(self):
        if not self.manual or not self.pending.is_set():
            raise RuntimeError("no pending user presence request")
        self.pending.clear()
        self.child.stdin.write(b"\n")
        self.child.stdin.flush()

    def measure(self, command):
        if command not in ("begin", "end", "panel-read"):
            raise ValueError("unknown measurement")
        with socket.create_connection(("127.0.0.1", self.inspect), timeout=30) as sock:
            sock.sendall(command.encode() + b"\n")
            with sock.makefile("rb") as stream:
                reply = stream.readline(512 * 1024).decode("ascii").strip()
        if not reply.startswith("ok "):
            raise RuntimeError(f"picoem {command}: {reply[:120]}")
        return reply[3:]

    def capture(self, directory):
        if self.stack:
            fields = dict(pair.split("=", 1) for pair in self.measure("end").split() if "=" in pair)
            (directory / "stack.json").write_text(json.dumps({k: int(v) for k, v in fields.items()}))
        if self.panel:
            (directory / "panel.rgb565").write_bytes(bytes.fromhex(self.measure("panel-read")))
