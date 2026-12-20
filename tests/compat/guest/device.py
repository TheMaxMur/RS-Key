# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""One emulator process. No dependency on a guest, client or test suite."""

from contextlib import contextmanager, ExitStack
import json
import os
import platform
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
from pathlib import Path
import threading
import time

from state import State


def clock_mode(backend, args):
    if backend == "native":
        return "host"
    return "cycles" if args.stack or args.panel or getattr(args, "display", False) else "usb"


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
    with marker.open("rb" if marker.exists() else "xb") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(1024)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield path


def prepared(path):
    marker = path / ".rs-key-lab"
    if (path / "manifest.json").is_file():
        return True
    if marker.is_file() and marker.stat().st_size:
        raise ValueError("prepared snapshot is missing manifest.json")
    return False


def snapshot(source, target):
    if source.resolve() == target.resolve() or not (source / ".rs-key-lab").is_file():
        raise ValueError("snapshot requires an existing store and a new destination")
    with storage(source):
        marked = prepared(source)
        files = list(source.glob("*.store*"))
        if not files:
            raise ValueError("empty store")
        target.mkdir(mode=0o700, exist_ok=True)
        if target.is_symlink() or any(target.iterdir()):
            raise ValueError("use an empty snapshot destination")
        metadata = [source / name for name in ("manifest.json", ".build.json") if (source / name).is_file()]
        created = []
        try:
            for file in [*files, *metadata]:
                destination = target / file.name
                with file.open("rb") as src, destination.open("xb") as dest:
                    created.append(destination)
                    shutil.copyfileobj(src, dest)
            marker = target / ".rs-key-lab"
            with marker.open("xb") as dest:
                created.append(marker)
                if marked:
                    dest.write(b"prepared-v1\n")
        except BaseException:
            for path in created:
                path.unlink(missing_ok=True)
            raise


def ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


@contextmanager
def process(args, log, *, terminal=False, pipe=False, button=False, typing=False):
    env = dict(os.environ, RSK_EMU_EVENTS="2", RSK_EMU_BUTTON="1" if button else "0",
               RSK_EMU_KEYBOARD="isolated" if typing else "off") if pipe else None
    with log.open("wb") as stream:
        child = subprocess.Popen(
            args, stdin=None if terminal else subprocess.PIPE if pipe else subprocess.DEVNULL,
            stdout=None if terminal else subprocess.PIPE if pipe else stream,
            stderr=stream if pipe else subprocess.STDOUT,
            env=env,
            start_new_session=not terminal)
        try:
            yield child
        finally:
            if child.poll() is None:
                if terminal or os.name == "nt":
                    child.terminate()
                else:
                    os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if terminal or os.name == "nt":
                        child.kill()
                    else:
                        os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
            if child.stdout:
                child.stdout.close()
            if child.stdin:
                child.stdin.close()


def wait_for_export(child, port, log, timeout, cancel=None):
    deadline = time.monotonic() + timeout
    while child.poll() is None:
        if cancel and cancel.is_set():
            raise InterruptedError("session cancelled")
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


def prepare_socket(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.parent.stat()
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("use a private directory for the USB socket")
    if os.path.lexists(path):
        raise ValueError("USB socket path is already in use")


def remove_socket(path, owned):
    try:
        if os.path.samestat(owned, path.lstat()):
            path.unlink()
    except FileNotFoundError:
        pass


def check_image(path):
    with path.open("rb") as stream:
        header = stream.read(52)
        if (len(header) != 52 or header[:7] != b"\x7fELF\x01\x01\x01" or
                struct.unpack_from("<HH", header, 16) != (2, 40)):
            raise ValueError("--image needs a little-endian ARM ELF32 executable")
        offset, = struct.unpack_from("<I", header, 28)
        size, count = struct.unpack_from("<HH", header, 42)
        length = os.fstat(stream.fileno()).st_size
        if size != 32 or not count or offset + size * count > length:
            raise ValueError("invalid firmware program headers")
        stream.seek(offset)
        boot = False
        for _ in range(count):
            kind, start, _, address, length_in_file = struct.unpack_from("<5I", stream.read(size))
            if kind == 1 and length_in_file:
                if start + length_in_file > length:
                    raise ValueError("truncated firmware segment")
                boot |= address == 0x10000000
        if not boot:
            raise ValueError("expected a combined image at the RP2350 flash base")


def native_binary(path, *, display=False):
    path = path.resolve(strict=True)
    arch = {"arm64": "aarch64", "ARM64": "aarch64", "AMD64": "x86_64"}.get(platform.machine(), platform.machine())
    machine = {"x86_64": 62, "aarch64": 183}.get(arch)
    with path.open("rb") as stream:
        header = stream.read(20)
    darwin = platform.system() == "Darwin"
    if os.name == "nt":
        valid = header[:2] == b"MZ"
    elif darwin:
        valid = (header[:4] == b"\xcf\xfa\xed\xfe" and int.from_bytes(header[4:8], "little")
                 == {"x86_64": 0x01000007, "aarch64": 0x0100000C}.get(arch))
    else:
        valid = header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == machine
    if not valid or not os.access(path, os.X_OK):
        raise ValueError(f"--emulator needs an executable {platform.system()} {arch} binary")
    caps = json.loads(subprocess.check_output([path, "raw", "--capabilities"], timeout=10))
    if (not isinstance(caps, dict) or caps.get("api") != 1 or caps.get("events") != 2 or
            caps.get("os") != ("macos" if darwin else "windows" if os.name == "nt" else "linux") or caps.get("arch") != arch):
        raise ValueError("incompatible rsk-emu capabilities")
    if display and caps.get("panel") != 1:
        raise ValueError("this emulator does not support a headless panel")
    return path


class Device:
    def __init__(self, resources, backend, args, work, state, *, trace=None):
        self.backend = backend
        self.work = work
        self.external = args.usbredir is not None
        self.redir = args.usbredir or (work / "usb.sock" if args.transport == "usbredir" else None)
        if self.redir:
            self.usb = None
            self.inspect = ports(1)[0] if args.stack or args.panel else None
        else:
            self.usb, self.inspect = ports(2)
        from button import Button
        self.manual = args.manual
        self.button = Button(self) if getattr(args, "free_button", False) else None
        self.typing = bool(self.button and getattr(args, "type_otp", False) and
                           args.command in ("guest", "exec", "run", "shell"))
        self.display = getattr(args, "display", False)
        self.auto = backend == "picoem" and not (self.manual or self.display or args.panel)
        self.stack = args.stack
        self.panel = args.panel
        self.pcsc = resources["pcsclite"] if args.wait_pcsc else None
        self.child = None
        self.live = State()
        self.live.trace = trace
        self.finished = threading.Event()
        self.restarting = threading.Lock()
        self.available = False
        executable = resources["emu"]
        if backend == "native" and args.emulator:
            executable = native_binary(args.emulator)
        self.seed = state
        self.state = self.fresh_store() if args.repeat > 1 else state
        if self.redir:
            self.command = [executable, "raw", "--usbredir", self.redir]
        else:
            self.command = [executable, "raw", "--usbip", f"127.0.0.1:{self.usb}", "--ccid-port", "0", "--fido-port", "0"]
        self.panel_stdio = self.display and os.name == "nt"
        if self.display:
            self.command += ["--display", "--headless"]
            self.command += ["--panel-stdio"] if self.panel_stdio else ["--panel-socket", work / "screen"]
        if args.manual or self.auto:
            self.command.append("--touch")
        if args.touch_delay is not None:
            self.command.extend(["--auto-touch-ms", str(args.touch_delay)])
        if backend == "picoem":
            default = "displayImage" if args.panel or self.display else "image"
            self.command += ["--image", args.image or resources[default], "--rom", resources["rom"]]
            self.command += ["--clock", clock_mode(backend, args)]
            if args.stack or args.panel:
                self.command += ["--inspect-port", str(self.inspect)]
            if args.panel:
                self.command += ["--display", "--headless"]

    def fresh_store(self):
        directory = Path(tempfile.mkdtemp(dir=self.work))
        for file in self.seed.glob(self.backend + ".store*"):
            shutil.copyfile(file, directory / file.name)
        return directory

    @contextmanager
    def running(self, timeout, *, defer=False):
        with ExitStack() as stack:
            self.processes = stack
            self.start(timeout, defer=defer)
            try:
                yield self
            finally:
                self.finished.set()
                self.live.connection(False)

    def start(self, timeout, *, defer=False):
        self.live.connection(False)
        self.available = False
        log = self.work / "device.log"
        cmd = [*self.command, "--store", self.state / (self.backend + ".store")]
        if self.display:
            self.processes.callback((self.work / "screen").unlink, missing_ok=True)
        if self.redir:
            prepare_socket(self.redir)
        self.child = self.processes.enter_context(process(
            cmd, log, pipe=self.manual or self.auto or self.panel_stdio or bool(self.redir),
            button=bool(self.button), typing=self.typing))
        if defer and self.panel_stdio:
            return
        if defer:
            deadline = time.monotonic() + min(timeout, 180)
            while not (self.work / "screen").is_socket():
                if self.child.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("no panel endpoint from emulator")
                time.sleep(0.05)
            return
        self.wait_export(timeout)

    def wait_export(self, timeout, cancel=None):
        log = self.work / "device.log"
        if self.redir:
            # Opening the socket to probe readiness would claim the only USB connection.
            if not select.select([self.child.stdout], [], [], min(180, timeout))[0]:
                raise TimeoutError("usbredir export did not become ready")
            line = self.child.stdout.readline()
            if not line or json.loads(line) != {"usbredir": "listening"} or not self.redir.is_socket():
                raise RuntimeError("usbredir startup failed: " + log.read_text(errors="replace")[-512:])
            self.processes.callback(remove_socket, self.redir, self.redir.lstat())
        else:
            wait_for_export(self.child, self.usb, log, min(180, timeout), cancel)
        self.available = True
        if self.child.stdout and not self.panel_stdio:
            listener = threading.Thread(target=self.events, args=(self.child.stdout,), daemon=True)
            listener.start()

    def restart(self, timeout, *, clean=False):
        self.processes.close()
        if clean:
            # Each round starts from the same stopped flash and OTP snapshot.
            self.state = self.fresh_store()
        self.start(timeout)

    def events(self, stream):
        for line in stream:
            if self.child and self.child.stdout is not stream:
                break
            event = json.loads(line)
            if "button" in event and self.button:
                self.button.applied(event["button"])
            elif "waiting" in event:
                if self.auto and event["waiting"]:
                    # The emulator rejects a reply after the operation has ended.
                    child = self.child
                    if child and child.stdout is stream:
                        try:
                            child.stdin.write(f"touch {event['request']}\n".encode())
                            child.stdin.flush()
                        except (BrokenPipeError, ValueError):
                            break
                elif self.manual:
                    self.live.presence(event)
            elif self.external and "usbredir" in event:
                self.live.connection(event["usbredir"] == "attached")
        if self.child and self.child.stdout is stream:
            self.available = False
            self.live.cancel()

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
