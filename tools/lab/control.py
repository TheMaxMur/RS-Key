# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Linux USB/IP ownership and the opt-in local device control socket."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import fcntl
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

from guest import discover
import rskey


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
        previous = set(discover("vhci_hcd"))
        self.usbip("attach", "-r", "127.0.0.1", "-b", "rsk-emu")
        self.attached = True
        end = time.monotonic() + 45
        while time.monotonic() < end:
            listing = self.usbip("port")
            port = peer_port(listing, self.device.usb)
            devices = set(discover("vhci_hcd")) - previous
            if len(devices) > 1:
                raise RuntimeError("ambiguous virtual HID")
            if port is not None and devices:
                hid = next(iter(devices))
                if os.access(hid, os.R_OK | os.W_OK):
                    node = Path("/sys/class/hidraw", Path(hid).name).resolve()
                    parent = next(p for p in node.parents if (p / "idVendor").is_file())
                    if not any(parent.name in row.split() and
                               f"usbip://127.0.0.1:{self.device.usb}/rsk-emu" in row.split()
                               for row in listing.splitlines()):
                        raise RuntimeError("HID does not belong to this session")
                    self.node = parent
                    self.hid = hid
                    if self.device.pcsc:
                        from reader import wait_for_reader
                        self.reader = wait_for_reader(self.device.pcsc)
                    return
            time.sleep(0.25)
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
            self.hid = self.node = self.reader = None

    def reset(self):
        if not self.node or peer_port(self.usbip("port"), self.device.usb) is None:
            raise RuntimeError("no attached key")
        bus = int((self.node / "busnum").read_text())
        dev = int((self.node / "devnum").read_text())
        with open(f"/dev/bus/usb/{bus:03d}/{dev:03d}", "rb+") as usb:
            fcntl.ioctl(usb, 0x5514)  # USBDEVFS_RESET in linux/usbdevice_fs.h


class Control:
    def __init__(self, device, args):
        self.device = device
        local = args.command == "with-key" or (args.command, args.subject) == ("device", "serve")
        self.host = LocalUSB(device, args.sudo_usbip) if local else None
        self.address = (args.control or rskey.default_socket()).absolute()
        self.enabled = bool(args.control or args.command == "device" or args.manual)
        self.stopped = threading.Event()
        self.restarting = threading.Lock()
        self.persistent = args.command == "device"

    def action(self, name):
        if name == "touch":
            self.device.touch()
        elif name == "stop" and self.persistent:
            self.stopped.set()
        elif name == "disconnect" and self.host:
            self.host.disconnect()
        elif name == "connect" and self.host:
            self.host.connect()
        elif name == "reset" and self.host:
            self.host.reset()
        elif name == "power-cycle" and self.host:
            self.host.disconnect()
            with self.restarting:
                self.device.restart(180)
            self.host.connect()
        elif name != "status":
            raise ValueError(f"unsupported action: {name}")
        actions = ["status"]
        if self.device.manual:
            actions.append("touch")
        if self.persistent:
            actions.append("stop")
        if self.host:
            actions.extend(["connect", "disconnect", "reset", "power-cycle"])
        attached = self.host.attached if self.host else self.device.attached.is_set()
        return dict(backend=self.device.backend, ready=attached, waiting=self.device.pending.is_set(),
                    hid=self.host.hid if self.host else None,
                    reader=self.host.reader if self.host else None, actions=actions)

    def check_process(self):
        with self.restarting:
            if self.device.child.poll() is not None:
                raise RuntimeError("lost emulator")

    def execute(self, argv, timeout):
        env = dict(os.environ, RSK_LAB_HID=self.host.hid,
                   RSK_LAB_BACKEND=self.device.backend)
        if self.enabled:
            env["RSK_LAB_CONTROL"] = str(self.address)
        if self.host.reader:
            env["RSK_LAB_READER"] = self.host.reader
        with subprocess.Popen(argv, env=env) as child:
            try:
                end = time.monotonic() + timeout
                while child.poll() is None:
                    if time.monotonic() > end:
                        raise TimeoutError("host command timed out")
                    if self.host.attached and self.host.node and not self.host.node.exists():
                        raise RuntimeError("lost USB/IP device")
                    self.check_process()
                    time.sleep(0.1)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
        return child.returncode if child.returncode >= 0 else 128 - child.returncode

    def serve(self):
        while not self.stopped.wait(0.2):
            self.check_process()
        return 0


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        try:
            request = json.loads(self.rfile.readline(1024))
            reply = self.server.control.action(request["action"])
        except (ValueError, KeyError, TypeError, RuntimeError, OSError, subprocess.SubprocessError) as err:
            reply = {"error": str(err)}
        self.wfile.write(json.dumps(reply).encode() + b"\n")


def start_server(control, stack):
    path = control.address
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.parent.stat()
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("the control socket needs a private directory (0700)")
    server = socketserver.UnixStreamServer(str(path), Handler)
    stack.callback(path.unlink, missing_ok=True)
    stack.enter_context(server)
    server.control = control
    threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
    stack.callback(server.shutdown)


@contextmanager
def controller(device, args):
    control = Control(device, args)
    with ExitStack() as stack:
        if control.host:
            stack.callback(control.host.disconnect)
            control.host.connect()
        if control.enabled:
            start_server(control, stack)
        if args.transport == "usbredir" or args.usbredir:
            from redir import bridge
            stack.enter_context(bridge(args.usbredir or device.work / "usb.sock", device.usb,
                                       device.attached if args.usbredir else None))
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
        reply = api.request(args.subject)
        if args.subject == "stop":
            deadline = time.monotonic() + 60
            while Path(api.socket).exists():
                if time.monotonic() > deadline:
                    raise TimeoutError("device shutdown timed out")
                time.sleep(0.05)
    print(json.dumps(reply))
    return 0
