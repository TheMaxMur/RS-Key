# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Darwin entry point. Only explicitly named inputs cross the Docker boundary."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from lab import parse


DEFAULT_IMAGE = "ghcr.io/themaxmur/rs-key-lab"


def command(argv, image=None, archive=None):
    args = parse(argv)
    if args.command in ("with-key", "device") or args.manual or args.control:
        raise ValueError("use the Linux launcher for host USB/IP or control sockets")
    pull = "--pull=never" if image else "--pull=missing"
    docker = ["docker", "run", pull, "--rm", "--cap-drop=ALL", "--network=none"]
    if args.command == "shell":
        docker += ["-it"]
    split = argv.index("--") if "--" in argv else len(argv)
    forwarded = list(argv[:split])
    if args.command == "run" and args.subject:
        if archive is None:
            raise ValueError("export the local image before running Docker")
        subprocess.run(["docker", "image", "save", "-o", archive, args.subject], check=True)
        args.docker_archive = archive
        forwarded[forwarded.index(args.subject, forwarded.index("run") + 1)] = "--docker-archive=" + str(archive)
    if args.command == "snapshot":
        args.destination = Path(args.subject)
        if args.destination.exists():
            raise ValueError("snapshot destination already exists")
        location = forwarded.index(args.subject, forwarded.index("snapshot") + 1)
        forwarded[location] = "/lab-destination"
    for name in ("oci", "docker_archive", "input", "image", "out", "store", "destination"):
        path = getattr(args, name, None)
        if path is None:
            continue
        writable = name in ("store", "out", "destination")
        if writable:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        source = path.resolve(strict=True)
        if "," in str(source):
            raise ValueError("Docker bind paths must not contain commas")
        dest = "/lab-" + name
        mode = "" if writable else ",readonly"
        docker.extend(["--mount", f"type=bind,src={source},dst={dest}{mode}"])
        flag = "--" + name.replace("_", "-")
        for index, value in enumerate(forwarded):
            if value == flag:
                forwarded[index + 1] = dest
            elif value.startswith(flag + "="):
                forwarded[index] = flag + "=" + dest
    return [*docker, image or DEFAULT_IMAGE, *forwarded, *argv[split:]]


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory() as work:
            argv = command(sys.argv[1:], os.environ.get("RSK_LAB_IMAGE"), Path(work) / "image.tar")
            sys.exit(subprocess.call(argv))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"rs-key-lab: {exc}")
