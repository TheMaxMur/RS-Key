# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Controller for the Nix and container entry points."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from machine import boot

VERSION = "0.0.1"


def main():
    parser = argparse.ArgumentParser(prog="rs-key-lab")
    parser.add_argument("--backend", choices=["native", "picoem", "both"], default="native")
    parser.add_argument("--image", type=Path)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("command", nargs="?", choices=["shell", "test", "doctor", "version"],
                        default="shell")
    parser.add_argument("suite", nargs="?", choices=["fido2"])
    args = parser.parse_args()
    if args.image and (args.backend == "native" or not args.image.is_file()):
        parser.error("--image requires an ELF file and --backend picoem or both")
    if args.suite and args.command != "test":
        parser.error("only test accepts a suite")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.command == "version":
        print(f"rs-key-lab {VERSION}")
        return
    resources = json.loads(Path(os.environ["RSK_LAB_RESOURCES"]).read_text())
    if args.command == "doctor":
        for key in ("emu", "nc", "qemu", "image", "rom", "guest"):
            if not Path(resources[key]).exists():
                raise RuntimeError(f"missing {key}")
        print(f"rs-key-lab {VERSION} / {resources['arch']} / QEMU TCG")
        return
    backends = ("native", "picoem") if args.backend == "both" else (args.backend,)
    for backend in backends:
        print(f"Starting {backend}...", file=sys.stderr, flush=True)
        result = boot(resources, backend, {"command": args.command, "suite": args.suite or "fido2"},
                      image=args.image, timeout=args.timeout)
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"rs-key-lab: {error}")
