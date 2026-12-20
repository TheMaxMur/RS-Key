# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""USB/IP ownership and the opt-in local device control socket."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import getpass
import uuid
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from reader import discover, usb_parent, wait_removed
import rskey
from state import Fault, Lost


def peer_port(listing, port):
    # The controller port number is reusable. Check the exporting peer before detach.
    for block in re.split(r"(?m)(?=^Port [0-9]+:)", listing):
        match = re.match(r"Port (\d+):", block)
        if match and f"usbip://127.0.0.1:{port}/rsk-emu" in block.split():
            return int(match[1])
    return None


class LocalUSB:
    def __init__(self, device, sudo=False):
        self.device = device
        self.sudo = sudo
        self.reader = None
        self.hid = None
        self.node = None
        self.attached = False

    def usbip(self, *args):
        cmd = ["usbip", "--tcp-port=" + str(self.device.usb), *args]
        if self.sudo and args[0] in ("attach", "detach"):
            cmd = ["sudo", "-n", *cmd]
        try:
            return subprocess.check_output(cmd, text=True, timeout=30, stderr=subprocess.STDOUT)
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f"usbip {args[0]} failed: {error.output.strip()} (or use run --oci)") from error

    def connect(self):
        if self.attached:
            raise RuntimeError("key is already attached")
        if not shutil.which("usbip") or not Path("/sys/devices/platform/vhci_hcd.0").is_dir():
            raise RuntimeError("need Linux usbip and vhci_hcd, or use run --oci inside Lab")
        if not self.sudo and not os.access("/sys/devices/platform/vhci_hcd.0/attach", os.W_OK):
            raise RuntimeError("no USB/IP attach permission, use --sudo-usbip or run --oci")
        if self.device.pcsc:
            from reader import CDLL, readers
            if readers(CDLL(self.device.pcsc)):
                raise RuntimeError("another RS-Key PC/SC reader is already present")
        self.usbip("attach", "-r", "127.0.0.1", "-b", "rsk-emu")
        self.attached = True
        end = time.monotonic() + 45
        last_error = None
        while time.monotonic() < end:
            # vhci can accept attach before it can list the new port.
            # Only repeat the read, within the existing discovery deadline.
            try:
                listing = self.usbip("port")
            except RuntimeError as error:
                last_error = error
                time.sleep(0.25)
                continue
            last_error = None
            port = peer_port(listing, self.device.usb)
            devices = [hid for hid in discover("vhci_hcd")
                       if any(usb_parent(hid).name in row.split() and
                              f"usbip://127.0.0.1:{self.device.usb}/rsk-emu" in row.split()
                              for row in listing.splitlines())]
            if len(devices) > 1:
                raise RuntimeError("ambiguous virtual HID")
            if port is not None and devices:
                hid = next(iter(devices))
                if os.access(hid, os.R_OK | os.W_OK):
                    self.node = usb_parent(hid)
                    self.hid = hid
                    if self.device.pcsc:
                        from reader import wait_for_reader
                        self.reader = wait_for_reader(self.device.pcsc, node=self.node)
                    return
            time.sleep(0.25)
        if last_error:
            raise last_error
        raise TimeoutError("USB/IP attached but no accessible RS-Key FIDO interface")

    def disconnect(self):
        if self.attached:
            port = peer_port(self.usbip("port"), self.device.usb)
            if port is None:
                raise RuntimeError("cannot identify the owned USB/IP port")
            self.usbip("detach", "-p", str(port))
            self.attached = False
            deadline = time.monotonic() + 10
            while self.node and self.node.exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError("USB/IP detach timed out")
                time.sleep(0.1)
            if self.reader:
                wait_removed(self.device.pcsc, self.reader)
            self.hid = self.node = self.reader = None

    def reset(self):
        if not self.node or peer_port(self.usbip("port"), self.device.usb) is None:
            raise RuntimeError("no attached key")
        bus = int((self.node / "busnum").read_text())
        dev = int((self.node / "devnum").read_text())
        with open(f"/dev/bus/usb/{bus:03d}/{dev:03d}", "rb+") as usb:
            import fcntl
            fcntl.ioctl(usb, 0x5514)  # USBDEVFS_RESET in linux/usbdevice_fs.h

    def check(self, force=False):
        if self.attached and self.node and not self.node.exists():
            raise Lost("lost USB/IP device")


def host_usb(device, sudo):
    if sys.platform == "win32":
        from winusb import WindowsUSB
        return WindowsUSB(device)
    if sys.platform == "darwin":
        from macusb import MacUSB
        if sudo:
            raise ValueError("--sudo-usbip is only available on Linux")
        return MacUSB(device)
    return LocalUSB(device, sudo)


def doctor_host(resources):
    from device import native_binary
    native_binary(Path(resources["emu"]))
    if sys.platform == "win32":
        from winusb import usbip
        usbip("port")
        print("Windows usbip-win2 controller available")
    elif sys.platform == "darwin":
        import plistlib
        from macusb import executable, registry
        client = executable()
        usage = subprocess.check_output([client, "--usbip-cli", "help"], timeout=10,
                                        text=True, stderr=subprocess.STDOUT)
        if "attach " not in usage:
            raise RuntimeError("MacUSBIP lacks foreground attach")
        registry()
        info = Path(client).parent.parent / "Info.plist"
        version = plistlib.loads(info.read_bytes())["CFBundleShortVersionString"] if info.is_file() else "unknown"
        print(f"macOS MacUSBIP {version} via {client}, foreground attach, no host-reset")
        print("User-mode client. This check does not import a device or test USB permissions.")
    else:
        if not shutil.which("usbip") or not Path("/sys/devices/platform/vhci_hcd.0").is_dir():
            raise RuntimeError("need Linux usbip and vhci_hcd")
        version = subprocess.check_output(["usbip", "version"], text=True, timeout=5)
        print("Linux vhci_hcd", version.strip())
        if not os.access("/sys/devices/platform/vhci_hcd.0/attach", os.W_OK):
            print("USB/IP attach needs permission or --sudo-usbip")


INTERRUPTS = ("disconnect", "reset", "host-reset", "power-cycle", "stop", "cancel", "yield", "release", "wake")


class Control:
    LEASE_SECONDS = 2

    def __init__(self, device, args):
        self.device = device
        local = args.command == "with-key" or (args.command, args.subject) == ("device", "serve")
        self.host = host_usb(device, args.sudo_usbip) if local and not getattr(args, "export_only", False) else None
        self.address = (args.control or rskey.default_socket()).absolute()
        self.delegated = args.touch_control
        self.enabled = bool(args.control or args.command == "device" or args.manual or args.ui)
        self.window = self.lease = None
        self.lease_until = 0
        self.button = getattr(device, "button", None)
        self.screen = None
        if getattr(device, "display", False):
            from runtime import panel_for
            override = args.emulator if device.backend == "native" else args.image
            # The first picoem boot exports descriptors. Import starts a fresh device.
            managed = device.backend == "picoem" and not device.external
            self.screen = panel_for(device, known=not override, wait_for_host=managed)
        self.observer = threading.Event() if getattr(args, "await_observer", False) else None
        self.stopped = threading.Event()
        self.restarting = device.restarting
        self.results = args.results
        self.persistent = args.command == "device"
        self.standalone = getattr(args, "standalone", False)
        self.build = getattr(args, "builds", {}).get(device.backend)
        self.guest = None
        if args.command in ("run", "exec", "guest", "shell") and args.repeat == 1:
            from link import GuestUSB
            self.guest = GuestUSB(device)
        self.operations = threading.Lock()
        self.repeat = args.repeat
        self.step = 0

    def actions(self, limited):
        actions = ["status", "capabilities", "events"]
        if self.device.manual:
            actions.append("touch")
            if self.device.backend == "native":
                actions.append("deny")
        if not limited:
            if self.button:
                actions.append("button")
            if not self.standalone:
                actions.append("step")
            if self.observer:
                actions.append("observe")
            actions.append("stop" if self.persistent else "cancel")
            if self.device.manual or self.screen:
                actions.extend(["claim", "yield", "prompt"])
            if self.screen:
                actions.extend(["panel", "frame", "press", "release", "wake"])
                if self.screen.known:
                    actions.extend(["approve", "deny", "select", "enter-pin"])
            if self.host or self.guest:
                actions.extend(["connect", "disconnect", "power-cycle"])
                if not self.host or hasattr(self.host, "reset"):
                    actions.append("reset" if self.device.redir else "host-reset")
        return actions

    def status(self, limited=False):
        device, live = self.device, self.device.live
        with live.lock:
            return dict(session=live.session, seq=live.sequence, backend=device.backend,
                        transport="usbredir" if device.redir else "usbip",
                        attachment=live.attachment, ready=live.attached, waiting=bool(live.pending),
                        request=live.pending, actions=self.actions(limited),
                        build=self.build, button=self.button.down if self.button else None,
                        keyboard=getattr(device, "typing", False), otp_hid=getattr(self.host, "otp", None),
                        interfaces=[] if device.external or not (self.host or self.guest)
                        else ["hid"] + (["reader"] if device.pcsc else []),
                        process=device.child is not None and device.child.poll() is None,
                        listening=device.available, export_port=getattr(device, "usb", None),
                        usb=live.attached, hid=live.hid, reader=live.reader)

    def change(self, name):
        if self.button:
            self.button.cancel()
        device, live = self.device, self.device.live
        if self.screen:
            if name != "connect":
                self.screen.action("release", {})
            else:
                self.screen.invalidate()
            self.screen.frozen = self.screen.frame_id = None
        if name == "connect" and live.attached:
            raise Fault("state", "device already connected")
        if name != "connect" and not live.attached:
            raise Fault("state", "device not connected")
        if not live.attachment:
            raise Fault("state", "guest still starting")
        if name in ("disconnect", "power-cycle"):
            if self.host:
                self.host.disconnect()
            else:
                self.guest.operation("disconnect")
            live.connection(False)
        if name == "power-cycle":
            with self.restarting:
                device.restart(180)
            live.publish("power-cycle")
        if name != "disconnect":
            operation = "connect" if name == "power-cycle" else name
            if self.host:
                if operation == "connect":
                    self.host.connect()
                else:
                    self.host.reset()
                result = dict(hid=self.host.hid, reader=self.host.reader)
            else:
                result = self.guest.operation(operation)
            if operation != "connect":
                if operation == "reset":
                    live.cancel()
                live.publish(operation)
            live.connection(True, **result)

    def release(self):
        self.lease = None
        if self.button:
            self.button.cancel()
        if self.screen:
            self.screen.action("release", {})

    def abandon_input(self):
        try:
            self.release()
        except (Fault, OSError, RuntimeError, ValueError):
            self.device.live.publish("release-failed")

    def expire(self):
        # A detached window can disappear without ever sending ButtonRelease.
        if not self.lease or not self.operations.acquire(blocking=False):
            return
        try:
            if self.lease and (time.monotonic() >= self.lease_until or self.button and self.button.expired()):
                self.abandon_input()
        finally:
            self.operations.release()

    def action(self, name, request, limited=False):
        device = self.device
        if name not in self.actions(limited):
            raise Fault("forbidden" if limited else "unsupported", f"unsupported action: {name}")
        if name == "observe":
            if request.get("session") != device.live.session:
                raise Fault("gap", "session changed before observer was ready")
            self.observer.set()
            return dict(observed=True)
        if name == "events":
            return device.live.events(request.get("session"), request.get("after"), request.get("timeout", 0))
        if name in ("status", "capabilities"):
            return self.status(limited)
        def check_generation():
            if "attachment" in request and ((request.get("session"), request["attachment"]) !=
                                            (device.live.session, device.live.attachment)):
                raise Fault("stale", "attachment changed")

        check_generation()
        # A PIN entry holds operations across every tap. Signal it before
        # waiting for the lock, so the next digit cannot follow a disconnect.
        surface = self.screen or self.button
        interrupt = surface and name in INTERRUPTS and (
            name in ("stop", "cancel") or self.lease == request.get("lease"))
        if interrupt:
            surface.interrupted.set()
        with self.operations:
            if interrupt:
                surface.interrupted.clear()
            check_generation()
            if self.stopped.is_set():
                if name == "prompt":
                    return None
                raise Fault("stale", "session ended")
            if name == "step":
                self.step += 1
                device.live.publish("step", step=self.step)
                return dict(step=self.step)
            if self.lease and time.monotonic() >= self.lease_until:
                self.abandon_input()
            if name == "claim":
                if "lease" in request:
                    if not self.lease or self.lease != request["lease"]:
                        raise Fault("stale", "input lease expired")
                elif self.lease:
                    raise Fault("busy", "another controller owns input")
                else:
                    self.lease = uuid.uuid4().hex
                self.lease_until = time.monotonic() + self.LEASE_SECONDS
                return dict(lease=self.lease, seconds=self.LEASE_SECONDS)
            if name == "prompt" and not self.screen:
                with device.live.lock:
                    if not device.live.pending:
                        return None
                    actions = [item for item in self.actions(limited) if item in ("touch", "deny")]
                    return dict(kind="presence", purpose="button", request=device.live.pending,
                                actions=actions, session=device.live.session,
                                attachment=device.live.attachment)
            if name not in ("prompt", "panel", "frame", "cancel", "stop"):
                if self.lease != request.get("lease"):
                    raise Fault("busy", "input belongs to another controller")
            if name == "button":
                return self.button.perform(request, bool(self.lease))
            if name == "yield":
                self.release()
                return dict(delivered=True)
            if self.screen and name in ("prompt", "panel", "frame", "press", "release", "wake",
                                        "enter-pin", "approve", "deny", "select"):
                return self.screen.action(name, request)
            if name in ("touch", "deny"):
                if self.button and self.button.down:
                    raise Fault("busy", "release the button first")
                device.live.answer(request.get("request"), name, device.child.stdin)
                if device.live.trace:
                    device.live.trace.add("input", kind="presence", purpose="button", action=name)
            elif name in ("stop", "cancel"):
                device.live.cancel()
                self.stopped.set()
                self.abandon_input()
            else:
                self.change(name)
            return self.status(limited)

    def check_process(self):
        with self.restarting:
            if self.window and self.window.poll() is not None:
                raise InterruptedError("device window closed")
            if self.stopped.is_set():
                raise InterruptedError("session cancelled")
            if self.device.child.poll() is not None:
                raise Lost("lost emulator")
            if self.host:
                self.host.check()

    def detach_host(self, exc_type, exc, traceback):
        # A short client can exit while the panel still samples the last tap.
        self.stopped.set()
        if exc_type is not None and self.screen:
            self.screen.interrupted.set()
        with self.operations:
            self.host.disconnect()

    def execute(self, argv, timeout):
        env = dict(os.environ, RSK_LAB_HID=self.host.hid,
                   RSK_LAB_BACKEND=self.device.backend)
        for field in ("RSK_LAB_LIVE_HID", "RSK_LAB_READER", "RSK_LAB_OTP_HID", "RSK_LAB_USB", "RSK_LAB_CONTROL"):
            env.pop(field, None)
        if self.enabled:
            env["RSK_LAB_CONTROL"] = str(self.delegated or self.address)
        if self.host.reader:
            env["RSK_LAB_READER"] = self.host.reader
        output = self.device.work / "output"
        output.mkdir()
        with ExitStack() as stack:
            streams = {}
            if self.results:
                for key in ("stdout", "stderr"):
                    streams[key] = stack.enter_context((output / key).open("wb"))
            child = stack.enter_context(subprocess.Popen(argv, env=env, **streams))
            try:
                end = time.monotonic() + timeout
                while child.poll() is None:
                    if time.monotonic() > end:
                        raise TimeoutError("host command timed out")
                    self.check_process()
                    time.sleep(0.1)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
        if self.results:
            from machine import forward
            (output / "round-1").write_text(json.dumps(dict(code=child.returncode)))
            forward(output, "stdout", sys.stdout.buffer)
            forward(output, "stderr", sys.stderr.buffer)
        self.check_process()
        self.host.check(force=True)
        return child.returncode if child.returncode >= 0 else 128 - child.returncode

    def serve(self):
        while not self.stopped.wait(0.2):
            self.check_process()
        return 0


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        handle_frame(self.rfile, self.wfile, self.server.control, self.server.limited)


def pipe_frame(stream, control, limited):
    handle_frame(stream, stream, control, limited)


def handle_frame(reader, writer, control, limited):
    identity = None
    try:
        frame = reader.readline(rskey.LIMIT + 1)
        if len(frame) > rskey.LIMIT or not frame.endswith(b"\n"):
            raise Fault("invalid", "invalid frame size")
        request = json.loads(frame)
        if not isinstance(request, dict) or type(request.get("id")) is not int:
            raise Fault("invalid", "expected an integer id")
        identity = request["id"]
        if type(request.get("v")) is not int or request["v"] != 1:
            raise Fault("version", "expected control API v1")
        if not isinstance(request.get("action"), str):
            raise Fault("invalid", "missing action")
        result = control.action(request["action"], request, limited)
        reply = dict(result=result)
    except Fault as error:
        reply = dict(error=dict(code=error.code, message=str(error)))
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        reply = dict(error=dict(code="invalid", message=str(error)))
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        code = "timeout" if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)) else "runtime"
        reply = dict(error=dict(code=code, message=str(error)))
    data = json.dumps(dict(v=1, id=identity, **reply)).encode() + b"\n"
    if len(data) > rskey.LIMIT:
        data = json.dumps(dict(v=1, id=identity, error=dict(code="size", message="response too large"))).encode() + b"\n"
    try:
        writer.write(data)
    except (BrokenPipeError, ConnectionResetError):
        pass


def start_server(control, stack, delegated=None):
    path = delegated or control.address
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        from winpipe import serve
        return serve(path, control, stack, delegated is not None, pipe_frame)
    st = path.parent.stat()
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("the control socket needs a private directory (0700)")
    server = socketserver.ThreadingUnixStreamServer(str(path), Handler)
    stack.callback(path.unlink, missing_ok=True)
    stack.enter_context(server)
    server.control = control
    if isinstance(control, Control) and not delegated:
        server.service_actions = control.expire
    server.daemon_threads = True
    server.limited = delegated is not None
    threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
    stack.callback(server.shutdown)


@contextmanager
def controller(device, args):
    control = Control(device, args)
    missing = set(getattr(args, "require_action", ())).difference(control.actions(False))
    if missing:
        raise ValueError("unavailable control actions: " + ", ".join(sorted(missing)))
    with ExitStack() as stack:
        if control.enabled:
            start_server(control, stack)
        if control.observer:
            deadline = time.monotonic() + min(60, args.timeout)
            while not control.observer.wait(0.1):
                control.check_process()
                if time.monotonic() >= deadline:
                    raise TimeoutError("no Control API observer")
        if args.touch_control:
            start_server(control, stack, args.touch_control)
        if args.ui and not os.getenv("RSK_LAB_HOST_WINDOW"):
            control.window = subprocess.Popen([sys.executable, "-B", str(Path(__file__).with_name("window.py")),
                                               str(control.address)])
            stack.callback(control.window.wait, timeout=5)
            stack.callback(control.window.terminate)
        if getattr(device, "display", False) and not device.available:
            if control.screen and getattr(args, "panel_ready", None):
                args.panel_ready(control)
            device.wait_export(args.timeout, cancel=control.stopped)
            if control.stopped.is_set():
                raise InterruptedError("session cancelled")
        if control.host:
            stack.push(control.detach_host)
            control.host.connect()
            device.live.connection(True, control.host.hid, control.host.reader)
        yield control


def client(args):
    api = rskey.Device(args.control)
    if args.subject == "start":
        if Path(api.socket).exists():
            raise RuntimeError("control socket already in use")
        argv = list(sys.argv)
        argv[argv.index("start", argv.index("device") + 1)] = "serve"
        with tempfile.TemporaryFile() as log:
            child = subprocess.Popen([sys.executable, "-B", *argv], start_new_session=True,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log)
            end = time.monotonic() + 180
            try:
                while not Path(api.socket).exists():
                    if child.poll() is not None:
                        log.seek(0)
                        detail = log.read(4096).decode(errors="replace").strip()
                        raise RuntimeError(detail or "device stopped before startup")
                    if time.monotonic() > end:
                        raise TimeoutError("device startup timed out")
                    time.sleep(0.1)
                reply = api.status()
            except BaseException:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=45)
                raise
    else:
        options = {}
        if args.subject == "wait-for-prompt":
            end = time.monotonic() + args.timeout
            while time.monotonic() < end:
                prompt = api.request("prompt")
                if (prompt and (not args.kind or prompt["kind"] == args.kind)
                        and (not args.purpose or prompt["purpose"] == args.purpose)):
                    print(json.dumps(prompt))
                    return 0
                time.sleep(0.1)
            raise TimeoutError("no matching device prompt")
        if args.subject in ("touch", "deny", "enter-pin", "approve", "select"):
            options["request"] = args.request
            if not args.request and args.subject in ("touch", "deny"):
                options["request"] = api.status()["request"]
            if not options["request"]:
                raise ValueError("use --request with the current device prompt")
        if args.subject == "enter-pin":
            if args.pin_file:
                if not args.pin_file.is_file() or args.pin_file.stat().st_mode & 0o077:
                    raise ValueError("use a private test PIN file (0600)")
                options["pin"] = args.pin_file.read_text().rstrip("\r\n")
            elif sys.stdin.isatty():
                options["pin"] = getpass.getpass("Test PIN: ")
            else:
                raise ValueError("provide --pin-file or use a terminal")
        if args.subject == "select":
            options["choice"] = args.choice
        if args.subject == 'events':
            options.update(session=args.session, after=args.after, timeout=min(30, args.timeout))
        reply = api.request(args.subject, **options)
        if args.subject == "stop":
            deadline = time.monotonic() + 60
            while Path(api.socket).exists():
                if time.monotonic() > deadline:
                    raise TimeoutError("device shutdown timed out")
                time.sleep(0.05)
    print(json.dumps(reply))
    return 0
