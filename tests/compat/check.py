# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run cfb-Key compatibility suites using the installed emulator and SDK."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import time

import reports


def compare(runs):
    return bool(runs) and all(run["ok"] and run["tests"] == runs[0]["tests"] for run in runs)


def measured(directory, suite):
    if suite == "stack":
        fields = json.loads((directory / "stack.json").read_text())
        for bank in ("core0", "core1", "ns0"):
            if fields[bank + "_min"] < fields[bank + "_low"]:
                raise RuntimeError(f"{bank} stack crossed its lower bound")
        return {"stack_bytes": {bank: fields[bank + "_used"] for bank in ("core0", "core1", "ns0")}}
    frame = (directory / "panel.rgb565").read_bytes()
    if len(frame) != 240 * 320 * 2 or frame == frame[:2] * (240 * 320):
        raise RuntimeError("empty or incomplete ST7789 frame")
    return {"panel": "240x320", "rgb565_sha256": sha256(frame).hexdigest()}


def invoke(args, backend, path, *, state=None, phase=None, source=None):
    from usb_check import run as guest

    options = {}
    argv = [args.suite, "--clients", args.clients]
    fixture = None
    if phase or args.suite in ("display", "stack"):
        image, emulator = args.image, None
        if phase:
            argv.extend(["--phase", phase])
            build = args.old_build if phase == "classic" else args.new_build
            if backend == "picoem":
                image = build
            else:
                emulator = build
        fixture = argparse.Namespace(suite=args.suite, image=image, emulator=emulator, state=state)
    elif args.image and backend == "picoem":
        options["image"] = args.image
    elif args.suite in ("all", "composite", "pqc", "vectors", "libfido2", "openssh", "replay"):
        options["features"] = "advertise-pqc,composite-pqc"
    directory = path / backend
    result = guest(args.oci, backend, args.transport, argv, pcsc=args.suite == "smoke",
                   source=source, export=directory, options=options, fixture=fixture)
    status = result.code
    if not (directory / "report.json").is_file():
        raise RuntimeError(f"session exited {status} without a report")
    report = json.loads((directory / "report.json").read_text())
    run, = report["runs"]
    if run["backend"] != backend or report["schema"] != reports.SCHEMA:
        raise ValueError("unexpected report")
    if run["ok"] and status:
        raise RuntimeError(f"session exited {status} after tests")
    if not status and not run["ok"]:
        raise RuntimeError("successful session returned a failed report")
    if run["ok"] and args.suite in ("display", "stack"):
        run["tests"][args.suite].update(measured(directory, args.suite))
    return run


def upgrade(args, backend, path):
    phases = {}
    with tempfile.TemporaryDirectory() as work:
        for phase in ("create", "classic", "restore"):
            run = invoke(args, backend, path / phase, phase=phase, state=Path(work) / "store",
                         source=None if phase == "create" else path / "create" / backend)
            if not run["ok"]:
                run["phase"] = phase
                return run
            phases[phase] = run["tests"]["upgrade"]
    return dict(run, tests={"upgrade": phases})


def run(args):
    if args.suite == "report":
        return reports.summarize(args.out)
    reports.prepare(args.out)
    backends = ("native", "picoem") if args.backend == "both" else (args.backend,)
    runs = []
    for backend in backends:
        start = time.monotonic()
        path = args.out / (backend + "-sessions")
        try:
            if args.suite == "upgrade":
                result = upgrade(args, backend, path)
            else:
                result = invoke(args, backend, path, source=args.input)
        except (RuntimeError, ValueError, OSError, KeyError) as error:
            result = dict(backend=backend, ok=False, error=str(error))
        result["seconds"] = round(time.monotonic() - start, 2)
        runs.append(result)
    reports.save(args.out, reports.artifact(runs, runs[0].get("versions", {}), compare(runs)))
    return reports.summarize(args.out)


def parse(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", nargs="?", default="all")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--oci", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--image", type=Path)
    parser.add_argument("--old-build", type=Path)
    parser.add_argument("--new-build", type=Path)
    parser.add_argument("--clients", choices=["stable", "preview", "both"], default="both")
    parser.add_argument("--backend", choices=["native", "picoem", "both"], default="both")
    parser.add_argument("--transport", choices=["usbip", "usbredir"], default="usbip")
    args = parser.parse_args(argv)
    if args.suite != "report" and not args.oci:
        parser.error("supply the test archive with --oci")
    if args.suite == "upgrade" and (args.backend == "both" or args.image or
                                    not args.new_build or not args.old_build):
        parser.error("upgrade needs one backend, --old-build and --new-build")
    if args.suite in ("display", "stack") and args.backend != "picoem":
        parser.error("select --backend picoem")
    if args.suite == "stack" and not args.image:
        parser.error("stack requires --image with the matching instrumented firmware")
    return args


if __name__ == "__main__":
    sys.exit(run(parse(sys.argv[1:])))
