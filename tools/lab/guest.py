# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Entry point inside the disposable Linux VM."""

import json
from pathlib import Path
import subprocess
import time
import traceback

from scenarios import fido


def attach():
    for _ in range(60):
        if "eth0" in Path("/proc/net/route").read_text():
            break
        time.sleep(0.25)
    else:
        raise RuntimeError("no route to the USB/IP peer")
    subprocess.run(["usbip", "attach", "-r", "10.0.2.100", "-b", "rsk-emu"],
                   timeout=45, check=True)
    end = time.monotonic() + 45
    while time.monotonic() < end:
        for node in Path("/sys/class/hidraw").glob("hidraw*"):
            if "vhci_hcd" not in str(node.resolve()):
                continue
            if "RS-Key Security Key" not in (node / "device/uevent").read_text():
                continue
            dev = "/dev/" + node.name
            listing = subprocess.check_output(["fido2-token", "-L"], text=True, timeout=30)
            if any(line.startswith(dev + ":") for line in listing.splitlines()):
                subprocess.run(["fido2-token", "-I", dev], check=True, timeout=45)
                return dev
        time.sleep(0.25)
    raise RuntimeError("no RS-Key FIDO interface on the virtual USB controller")


def main():
    report = {}
    try:
        path = attach()
        request = json.loads(Path("/lab/request.json").read_text())
        if request["command"] == "shell":
            print(f"RS-Key attached on {path}. Run exit to shut down the lab.")
            subprocess.run(["bash", "-il"], check=True)
        else:
            report["fido2"] = fido.run(path)
        report["ok"] = True
    except Exception as exc:
        traceback.print_exc()
        report.update(ok=False, error=str(exc))
    Path("/out/result.json").write_text(json.dumps(report) + "\n")
    print("rs-key-lab:", report["ok"])


if __name__ == "__main__":
    main()
