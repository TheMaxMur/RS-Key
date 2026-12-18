# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Controller for the Nix and container entry points."""

import argparse
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

from machine import boot
import reports

SUITES = ("all", "fido2", "pqc", "composite", "webauthn", "libfido2", "openssh", "custom",
          "browser", "upgrade", "stack", "display", "cards", "piv", "openpgp", "oath", "otp")


def parse(argv=None):
    parser = argparse.ArgumentParser(prog="rs-key-lab", allow_abbrev=False)
    parser.add_argument("--backend", choices=["native", "picoem", "both"], default="native")
    parser.add_argument("--image", type=Path, help="custom combined ELF for picoem")
    parser.add_argument("--store", type=Path, help="keep simulated device state in a lab directory")
    parser.add_argument("--touch-delay", type=int, help="native presence delay in milliseconds")
    parser.add_argument("--clients", choices=["stable", "preview", "both"], default="both")
    parser.add_argument("--libfido2", type=Path, help="trusted libfido2 source directory")
    parser.add_argument("--openssh", type=Path, help="trusted OpenSSH portable source directory")
    parser.add_argument("--script", type=Path, help="Python file for test custom")
    parser.add_argument("--out", type=Path, help="empty output directory or report directory")
    parser.add_argument("--replay", type=Path, help="verify an existing lab vector set")
    parser.add_argument("--timeout", type=int, default=5400, help="seconds per automated guest")
    parser.add_argument("command", nargs="?", choices=["shell", "test", "doctor", "demo", "version", "vectors", "report"],
                        default="shell")
    parser.add_argument("suite", nargs="?", choices=SUITES)
    args = parser.parse_args(argv)
    if args.command == "report" and not args.out:
        parser.error("report requires --out DIR")
    if args.command == "vectors" and not (args.out or args.replay):
        parser.error("vectors requires --out DIR or --replay FILE")
    if args.replay and (args.command != "vectors" or not args.replay.is_file()):
        parser.error("--replay requires vectors and a file")
    if bool(args.script) != (args.suite == "custom") or (args.script and not args.script.is_file()):
        parser.error("test custom requires --script FILE")
    if any(src and not src.is_dir() for src in (args.libfido2, args.openssh)):
        parser.error("client sources must be directories")
    if args.store and args.command == "test" and args.suite in (None, "all", "cards", "oath", "otp"):
        parser.error("OATH and OTP tests require disposable state")
    if args.suite == "upgrade" and (args.store or args.touch_delay or args.libfido2 or args.openssh):
        parser.error("upgrade uses disposable state and bundled clients")
    if args.suite in ("stack", "display") and args.backend != "picoem":
        parser.error("stack and display require --backend picoem")
    if args.out and args.store and args.out.resolve() == args.store.resolve():
        parser.error("--out and --store require separate directories")
    if args.image:
        if args.backend == "native" or not args.image.is_file():
            parser.error("--image requires an ELF file and --backend picoem or both")
        with args.image.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                parser.error("--image requires a combined ELF")
    if args.suite and args.command != "test":
        parser.error("only test accepts a suite")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.touch_delay is not None and (args.touch_delay <= 0 or args.backend != "native"):
        parser.error("--touch-delay requires native and a positive delay")
    if args.backend == "both" and args.command == "shell":
        parser.error("select one backend for the interactive shell")
    return args


@contextmanager
def storage(path):
    if path is None:
        yield None
        return
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    marker = path / ".rs-key-lab"
    if not any(path.iterdir()):
        marker.touch(mode=0o600, exist_ok=False)
    if not marker.is_file() or any(entry.is_symlink() for entry in path.iterdir()):
        raise ValueError("--store requires an empty directory or a lab store without symlinks")
    with marker.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield path


def doctor(resources):
    for key in ("emu", "nc", "qemu", "image", "rom", "guest", "classicEmu",
                "classicImage", "displayImage", "tests"):
        if not Path(resources[key]).exists():
            raise RuntimeError(f"missing {key}")
    for key, option in (("emu", "--help"), ("qemu", "--version")):
        subprocess.run([resources[key], option], check=True, timeout=15, stdout=subprocess.DEVNULL)
    for name in ("kernel", "initrd", "params", "store.img"):
        if not (Path(resources["guest"]) / name).is_file():
            raise RuntimeError(f"missing guest {name}")


def compare(runs):
    if not runs or not all(run["ok"] for run in runs):
        return False
    return all(run.get("tests") == runs[0].get("tests") for run in runs)


def run(args, resources):
    if args.command == "report":
        return reports.summarize(args.out)
    if args.command == "version":
        print(json.dumps(resources["manifest"], indent=2))
        return 0
    doctor(resources)
    if args.command == "doctor":
        print(f"rs-key-lab {resources['manifest']['version']} / {resources['arch']} / QEMU TCG")
        return 0
    backends = ("native", "picoem") if args.backend == "both" else (args.backend,)
    clients = ["stable", "preview"] if args.clients == "both" else [args.clients]
    suite = "fido2" if args.command == "demo" else args.suite or "all"
    request = {"command": args.command, "suite": suite, "clients": clients}
    inputs = {k: v for k, v in (("libfido2", args.libfido2), ("openssh", args.openssh)) if v}
    request["projects"] = list(inputs)
    if args.script:
        inputs["custom.py"] = args.script
    if args.replay:
        inputs["vectors.json"] = args.replay
        request.update(suite="replay", schema=reports.VECTORS)
    elif args.command == "vectors":
        request.update(suite="vectors", vectors=True)
    reports.prepare(args.out)
    runs, vectors = [], []
    with storage(args.store) as state:
        for backend in backends:
            print(f"Starting {backend}...", file=sys.stderr, flush=True)
            try:
                if suite == "upgrade":
                    from experiments import upgrade
                    result = upgrade(resources, backend, request, args.image, args.timeout)
                else:
                    result = boot(resources, backend, request, image=args.image, state=state,
                                  timeout=args.timeout, delay=args.touch_delay, inputs=inputs)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                result = {"backend": backend, "ok": False, "error": str(error)}
            vectors.extend(result.pop("vectors", []))
            runs.append(result)
    ok = compare(runs)
    manifest = dict(resources["manifest"])
    if "picoem" in backends:
        default = "displayImage" if suite == "display" else "image"
        elf = args.image or Path(resources[default])
        manifest["elf_sha256"] = sha256(elf.read_bytes()).hexdigest()
        if args.image:
            manifest.update(firmware="custom", features=None)
        elif suite == "display":
            manifest["features"] = ["display"]
    report = reports.artifact(runs, manifest, ok)
    if args.out:
        reports.save(args.out, report)
        if ok and request.get("vectors"):
            reports.export_vectors(args.out, vectors)
    print(json.dumps(report), flush=True)
    return 0 if ok else 1


def stop(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    try:
        args = parse()
        sys.exit(run(args, json.loads(Path(os.environ["RSK_LAB_RESOURCES"]).read_text())))
    except KeyboardInterrupt:
        sys.exit(130)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"rs-key-lab: {error}")
