# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Darwin entry point. Mount only the inputs the user supplied."""

import os
import sys

from lab import parse


DEFAULT_IMAGE = "ghcr.io/themaxmur/rs-key-lab"


def command(argv, image=None):
    args = parse(argv)
    # An explicit override names a preloaded image, including offline builds.
    pull = "--pull=never" if image else "--pull=missing"
    docker = ["docker", "run", pull, "--rm", "--cap-drop=ALL", "--network=none"]
    if args.command == "shell":
        docker += ["-it"]
    forwarded = list(argv)
    for name in ("script", "image", "libfido2", "openssh", "out", "store", "replay"):
        path = getattr(args, name)
        if path is None:
            continue
        writable = name == "store" or (name == "out" and args.command != "report")
        if writable:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        source = path.resolve(strict=True)
        if "," in str(source):
            raise ValueError("Docker bind paths must not contain commas")
        dest = "/lab-" + name
        mode = "" if writable else ",readonly"
        docker.extend(["--mount", f"type=bind,src={source},dst={dest}{mode}"])
        flag = "--" + name
        for index, value in enumerate(forwarded):
            if value == flag:
                forwarded[index + 1] = dest
            elif value.startswith(flag + "="):
                forwarded[index] = flag + "=" + dest
    return [*docker, image or DEFAULT_IMAGE, *forwarded]


if __name__ == "__main__":
    try:
        argv = command(sys.argv[1:], os.environ.get("RSK_LAB_IMAGE"))
        os.execvp(argv[0], argv)
    except (ValueError, OSError) as exc:
        sys.exit(f"rs-key-lab: {exc}")
