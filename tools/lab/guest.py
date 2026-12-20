# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Guest side of one Lab session. The caller owns the test and its verdict."""

from pathlib import Path
import fcntl
import json
import threading
from interfaces import Interfaces
import os
import subprocess
import time
import traceback

import oci
from reader import device_path, matches_bus, usb_parent, wait_for_reader, wait_removed


def discover(controller, *, keyboard=False):
    for node in Path("/sys/class/hidraw").glob("hidraw*"):
        try:
            parent = usb_parent(node)
            if not matches_bus(parent, controller):
                continue
            desc = (node / "device/report_descriptor").read_bytes()
            if (b"\x05\x01\x09\x06" if keyboard else b"\x06\xd0\xf1") in desc:
                yield "/dev/" + node.name
        except FileNotFoundError:
            continue


def prepare_link():
    # A busy TCG guest can reach the launcher before the address unit succeeds.
    end = time.monotonic() + 60
    while not Path("/sys/class/net/eth0").exists():
        if time.monotonic() >= end:
            raise TimeoutError("missing USB/IP network interface")
        time.sleep(0.25)
    if "eth0" not in Path("/proc/net/route").read_text():
        subprocess.run(["ip", "link", "set", "eth0", "up"], check=True)
        subprocess.run(["ip", "address", "replace", "10.0.2.15/24", "dev", "eth0"], check=True)


def attach(redir):
    if not redir:
        prepare_link()
        subprocess.run(["usbip", "attach", "-r", "10.0.2.100", "-b", "rsk-emu"],
                       timeout=45, check=True)
    end = time.monotonic() + 60
    while time.monotonic() < end:
        devices = list(discover("xhci_hcd" if redir else "vhci_hcd"))
        if len(devices) > 1:
            raise RuntimeError("multiple virtual keys")
        if devices and Path(devices[0]).exists():
            return devices[0]
        time.sleep(0.2)
    raise RuntimeError("no RS-Key FIDO interface on the virtual controller")


def wait_permissions(node):
    # Socket activation before udev grants the pcscd group access can lose
    # the only hotplug notification for a newly imported USB/IP reader.
    record = Path("/run/udev/data") / ("c" + (node / "dev").read_text().strip())
    end = time.monotonic() + 30
    while not record.exists():
        if time.monotonic() >= end:
            raise TimeoutError("udev did not initialize the virtual USB device")
        time.sleep(0.1)


def prepare_reader(required, hid=None, raw_usb=False):
    if not required and not raw_usb:
        return
    node = usb_parent(hid) if hid else None
    if node:
        wait_permissions(node)
    if required:
        options = {"node": node} if node else {}
        os.environ["RSK_LAB_READER"] = wait_for_reader(os.environ["RSK_LAB_PCSCLITE"], **options)


def detach():
    # This VM has one VHCI controller and no other imported devices.
    listing = subprocess.check_output(["usbip", "port"], text=True)
    port, = [int(line.split()[1].rstrip(":")) for line in listing.splitlines() if line.startswith("Port ")]
    subprocess.run(["usbip", "detach", "-p", str(port)], check=True)


def reattach(number, wait_pcsc, raw_usb):
    detach()
    end = time.monotonic() + 60
    while list(discover("vhci_hcd")):
        if time.monotonic() >= end:
            raise TimeoutError("USB/IP detach timed out")
        time.sleep(0.1)
    if wait_pcsc:
        wait_removed(os.environ["RSK_LAB_PCSCLITE"], os.environ.pop("RSK_LAB_READER"))
    Path(f"/out/reset-{number}").touch()
    while not Path(f"/out/resume-{number}").exists():
        time.sleep(0.1)
    hid = attach(False)
    prepare_reader(wait_pcsc, hid, raw_usb)
    path = Path(f"/out/attached-{number}")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(hid=hid, reader=os.environ.get("RSK_LAB_READER"))))
    tmp.replace(path)
    return hid


def watch(request, interfaces, hid, controller):
    serial = 0
    while True:
        serial += 1
        path = Path(f"/lab/op-{serial}")
        while not path.exists():
            time.sleep(0.1)
        try:
            action = path.read_text()
            if action == "disconnect":
                if not request["redir"]:
                    detach()
                interfaces.remove()
                end = time.monotonic() + 30
                while list(discover(controller)):
                    if time.monotonic() >= end:
                        raise TimeoutError("virtual USB detach timed out")
                    time.sleep(0.1)
                if request["wait_pcsc"]:
                    wait_removed(os.environ["RSK_LAB_PCSCLITE"], os.environ.pop("RSK_LAB_READER"))
                result = {}
            elif action == "connect":
                hid = attach(request["redir"])
                prepare_reader(request["wait_pcsc"], hid, request["usb"])
                result = interfaces.install(hid, discover(controller, keyboard=True))
            elif action in ("reset", "host-reset"):
                with open(device_path(usb_parent(hid)), "rb+") as usb:
                    fcntl.ioctl(usb, 0x5514)
                prepare_reader(request["wait_pcsc"], hid, request["usb"])
                interfaces.remove()
                result = interfaces.install(hid, discover(controller, keyboard=True))
            else:
                raise ValueError("unexpected guest operation")
        except Exception as error:
            result = {"error": str(error)}
        target = Path(f"/out/ack-{serial}")
        tmp = target.with_suffix(".tmp")
        tmp.write_text(json.dumps(result))
        tmp.replace(target)


def execute(request, hid, interfaces):
    os.environ["RSK_LAB_HID"] = hid
    os.environ["RSK_LAB_BACKEND"] = request["backend"]
    if request["command"] == "shell":
        print(f"Virtual key attached on {hid}", flush=True)
        return subprocess.run(["bash", "-i"]).returncode
    with open("/out/stdout", "wb") as out, open("/out/stderr", "wb") as err:
        streams = dict(stdout=out, stderr=err, stdin=subprocess.DEVNULL)
        if request["command"] == "guest":
            from handoff import serve
            return serve(Path("/lab"), Path("/out"))
        if request["command"] == "run":
            return oci.run(request, hid, streams, reattach, interfaces)
        return oci.invoke(request["argv"], streams, 1)


def main():
    try:
        request = json.loads(Path("/lab/request.json").read_text())
        hid = attach(request["redir"])
        prepare_reader(request["wait_pcsc"], hid, request["usb"])
        controller = "xhci_hcd" if request["redir"] else "vhci_hcd"
        interfaces = Interfaces(request)
        ready = interfaces.install(hid, discover(controller, keyboard=True))
        if request["controlled"]:
            threading.Thread(target=watch, args=(request, interfaces, hid, controller), daemon=True).start()
        path = Path("/out/ready")
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(ready))
        tmp.replace(path)
        while not Path("/out/go").exists():
            time.sleep(0.05)
        status = execute(request, hid, interfaces)
        if request["capture"]:
            # Shutting down the USB host ends picoem's current power-up.
            Path("/out/capture").touch()
            while not Path("/lab/captured").exists():
                time.sleep(0.05)
        result = {"exit": status if status >= 0 else 128 - status}
    except Exception as error:
        traceback.print_exc()
        result = {"error": str(error)}
    Path("/out/result.json").write_text(json.dumps(result))


if __name__ == "__main__":
    main()
