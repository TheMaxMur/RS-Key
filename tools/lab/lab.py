# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Controller for the Nix and container entry points."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

from machine import boot

SUITES = ("all", "fido2", "pqc", "composite", "webauthn", "libfido2", "openssh")


def parse(argv=None):
    parser = argparse.ArgumentParser(prog="rs-key-lab")
    parser.add_argument("--backend", choices=["native", "picoem", "both"], default="native")
    parser.add_argument("--image", type=Path, help="custom combined ELF for picoem")
    parser.add_argument("--store", type=Path, help="keep simulated device state in a lab directory")
    parser.add_argument("--touch-delay", type=int, help="native presence delay in milliseconds")
    parser.add_argument("--clients", choices=["stable", "preview", "both"], default="both")
    parser.add_argument("--timeout", type=int, default=1200, help="seconds per automated guest")
    parser.add_argument("command", nargs="?", choices=["shell", "test", "doctor", "demo", "version"],
                        default="shell")
    parser.add_argument("suite", nargs="?", choices=SUITES)
    args = parser.parse_args(argv)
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
    for key in ("emu", "nc", "qemu", "image", "rom", "guest"):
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
    runs = []
    with storage(args.store) as state:
        for backend in backends:
            print(f"Starting {backend}...", file=sys.stderr, flush=True)
            result = boot(resources, backend, request, image=args.image, state=state,
                          timeout=args.timeout, delay=args.touch_delay)
            runs.append(result)
    ok = compare(runs)
    print(json.dumps({"ok": ok, "runs": runs}), flush=True)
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
