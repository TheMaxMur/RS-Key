# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Darwin entry point. Only explicitly named inputs cross the Docker boundary."""

import json
import os
import platform
import re
from pathlib import Path
import subprocess
import sys
import tempfile

from lab import parse


DEFAULT_IMAGE = "ghcr.io/themaxmur/rs-key-lab"


def reference(image, revision):
    if image:
        if "@" in image and not re.fullmatch(r"[^@]+@sha256:[0-9a-f]{64}", image):
            raise ValueError("invalid image digest")
        return image, "--pull=missing" if "@" in image else "--pull=never"
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("set RSK_LAB_IMAGE to a local image or a published image with digest")
    return f"{DEFAULT_IMAGE}:sha-{revision}", "--pull=missing"


def command(argv, image=None, archive=None):
    args = parse(argv)
    if args.command in ("with-key", "device", "service") or args.manual or args.control or args.touch_control:
        raise ValueError("use the Linux launcher for host USB/IP or control sockets")
    image, pull = reference(image, os.environ.get("RSK_LAB_REV", ""))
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
    if args.command in ("snapshot", "prepare"):
        args.destination = Path(args.subject)
        if args.destination.exists():
            raise ValueError("snapshot destination already exists")
        location = forwarded.index(args.subject, forwarded.index(args.command) + 1)
        forwarded[location] = "/lab-destination"
    for name in ("profile", "secrets", "cache", "oci", "docker_archive", "input", "image", "emulator", "out", "store", "destination", "restore", "results"):
        path = getattr(args, name, None)
        if path is None:
            continue
        writable = name in ("store", "out", "destination", "results", "cache")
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
    return [*docker, image, *forwarded, *argv[split:]]


def verified_image(image, revision):
    ref, pull = reference(image, revision)
    if pull == "--pull=missing":
        # Docker resolves a digest before starting the version probe.
        subprocess.run(["docker", "run", pull, "--rm", "--network=none", "--cap-drop=ALL",
                        ref, "version"], check=True, stdout=subprocess.DEVNULL)
    identity = subprocess.check_output(["docker", "image", "inspect", "-f", "{{.Id}}", ref],
                                       text=True).strip()
    info = json.loads(subprocess.check_output(
        ["docker", "run", "--pull=never", "--rm", "--network=none", "--cap-drop=ALL",
         identity, "version"]))
    arch = {"arm64": "aarch64", "x86_64": "x86_64"}.get(platform.machine())
    if (not isinstance(info, dict) or info.get("api") != 1 or info.get("arch") != arch
            or info.get("version") != "2.2.0"):
        raise ValueError(f"incompatible Lab image for {arch}, expected 2.2.0 with API 1")
    return identity


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory() as work:
            parse(sys.argv[1:])
            image = verified_image(os.environ.get("RSK_LAB_IMAGE"), os.environ.get("RSK_LAB_REV", ""))
            argv = command(sys.argv[1:], image, Path(work) / "image.tar")
            sys.exit(subprocess.call(argv))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"rs-key-lab: {exc}")
