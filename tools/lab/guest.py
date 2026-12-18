# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Entry point inside the disposable Linux VM."""

import json
import os
import sys
from pathlib import Path
import subprocess
import time
import traceback

from scenarios import build, cards, clients, fido


def attach():
    # A translated Docker image can take longer to configure the virtual link.
    end = time.monotonic() + 60
    while time.monotonic() < end:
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


def run_suite(path, request, report):
    all_suites = [*fido.SUITES, "webauthn", "libfido2", "openssh", *cards.SUITES, "browser"]
    wanted = request["suite"]
    rows = report["tests"] = {}
    report["versions"] = json.loads(Path("/etc/lab/versions.json").read_text())
    selected = {"all": all_suites, "cards": cards.SUITES, "vectors": list(fido.SUITES)}.get(wanted, [wanted])
    for name in selected:
        print("Testing", name, flush=True)
        try:
            if name in fido.SUITES:
                vectors = report.setdefault("vectors", []) if request.get("vectors") else None
                rows[name] = fido.run(path, name, vectors)
                if name == "composite":
                    examples = json.loads(Path("/lab/tests/rfc10073.json").read_text())
                    rows[name]["rfc10073"] = fido.signatures.known_answers(examples)
            elif name == "stack":
                rows[name] = fido.run(path, "composite")
            elif name == "display":
                rows[name] = {"attached": True}
            elif name == "upgrade":
                from scenarios import upgrade
                rows[name] = upgrade.run(path, request, report)
            elif name == "browser":
                from scenarios import browser
                rows[name] = browser.run()
            elif name == "webauthn":
                rows[name] = fido.webauthn(path)
            elif name in ("libfido2", "openssh"):
                profiles = request.get("clients", ["stable", "preview"])
                scenario = clients.libfido2 if name == "libfido2" else clients.openssh
                if name in request.get("projects", []):
                    profiles = [*profiles, "custom"]
                rows[name] = {profile: scenario(path, profile) for profile in profiles}
            elif name in cards.SUITES:
                rows[name] = cards.run(name)
            elif name == "replay":
                data = json.loads(Path("/lab/vectors.json").read_text())
                if data["schema"] != request["schema"] or not data["assertions"]:
                    raise ValueError("invalid vector set")
                rows[name] = {"assertions": [fido.signatures.replay(r) for r in data["assertions"]]}
            elif name == "custom":
                subprocess.run([sys.executable, "/lab/custom.py"], check=True)
                rows[name] = {"passed": True}
            else:
                raise ValueError(f"unknown suite: {name}")
        except Exception as exc:
            traceback.print_exc()
            rows[name] = {"error": f"{type(exc).__name__}: {exc}"}
    return bool(rows) and all("error" not in row for row in rows.values())


def main():
    report = {}
    try:
        path = attach()
        Path("/out/ready").touch()
        request = json.loads(Path("/lab/request.json").read_text())
        if request.get("suite") in ("stack", "display"):
            while not Path("/out/go").exists():
                time.sleep(0.1)
        os.environ["RSK_LAB_HID"] = path
        if projects := request.get("projects"):
            build.build(projects)
        if request["command"] == "shell":
            print(f"RS-Key attached on {path}. Run exit to shut down the lab.")
            subprocess.run(["bash", "-i"], check=True)
            report["ok"] = True
        else:
            report["ok"] = run_suite(path, request, report)
    except Exception as exc:
        traceback.print_exc()
        report.update(ok=False, error=f"{type(exc).__name__}: {exc}")
    Path("/out/result.json").write_text(json.dumps(report) + "\n")
    print("rs-key-lab:", report["ok"])


if __name__ == "__main__":
    main()
