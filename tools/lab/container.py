# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Darwin entry point. Only explicitly named inputs cross the Docker boundary."""

import json
import os
import platform
import re
import signal
from pathlib import Path
import subprocess
import sys
import tempfile

from lab import parse, required_capabilities, stop


DEFAULT_IMAGE = "ghcr.io/themaxmur/rs-key-lab"


def local_command(args):
    return (args.command in ("with-key", "snapshot", "show-trace", "codegen", "inspect") or
            (args.command == "device" and args.subject in ("start", "serve")) or
            (args.command == "doctor" and args.subject == "host") or args.host)


def launcher_args(argv):
    endpoint = os.environ.get("RSK_LAB_SDK_CONTROL")
    if endpoint:
        args = parse(argv)
        if args.command in ("run", "exec", "guest") and not args.control:
            return ["--control", endpoint, *argv]
    return argv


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
    if args.command in ("with-key", "device", "service", "bridge") or args.touch_control:
        raise ValueError("use Linux for host USB/IP or delegated control")
    image, pull = reference(image, os.environ.get("RSK_LAB_REV", ""))
    docker = ["docker", "run", pull, "--rm", "--cap-drop=ALL", "--network=none"]
    if args.command == "shell":
        docker += ["-it"]
    split = argv.index("--") if "--" in argv else len(argv)
    forwarded = list(argv[:split])
    if args.ui or args.control or args.manual:
        import bridge
        if "--control" in forwarded:
            pos = forwarded.index("--control")
            del forwarded[pos:pos + 2]
        forwarded = [arg for arg in forwarded if not arg.startswith("--control=")]
        forwarded[:0] = ["--control", bridge.SOCKET]
        if args.ui:
            docker.extend(["--env", "RSK_LAB_HOST_WINDOW=1"])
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
    for name in ("profile", "secrets", "cache", "oci", "docker_archive", "input", "image", "emulator", "out", "store", "destination", "restore", "results", "guest_channel"):
        path = getattr(args, name, None)
        if path is None:
            continue
        writable = name in ("store", "out", "destination", "results", "cache", "guest_channel")
        if writable:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        source = path.resolve(strict=True)
        if "," in str(source):
            raise ValueError("Docker bind paths must not contain commas")
        dest = "/lab-" + name
        mode = "" if writable and name != "cache" else ",readonly"
        docker.extend(["--mount", f"type=bind,src={source},dst={dest}{mode}"])
        flag = "--" + name.replace("_", "-")
        for index, value in enumerate(forwarded):
            if value == flag:
                forwarded[index + 1] = dest
            elif value.startswith(flag + "="):
                forwarded[index] = flag + "=" + dest
    return [*docker, image, *forwarded, *argv[split:]]


def build_inputs(args, work, revision):
    from profiles import Profile, BOARDS

    if args.offline or args.command not in ("run", "exec", "guest", "shell", "prepare", "build", "version"):
        return None
    profile = Profile.load(args)
    if not profile.features and profile.board != BOARDS[-1]:
        return None
    if args.emulator or args.image:
        raise ValueError("use a prebuilt emulator or choose build settings")
    tag = os.environ.get("RSK_LAB_BUILDER_IMAGE")
    if not tag and (os.getenv("RSK_LAB_IMAGE") or not re.fullmatch(r"[a-f0-9]{40}", revision)):
        raise ValueError("set RSK_LAB_BUILDER_IMAGE to the matching local builder")
    image = tag or f"{DEFAULT_IMAGE}-builder:sha-{revision}"
    cache = args.cache or Path.home() / ".cache/rs-key-lab"
    cache.mkdir(parents=True, mode=0o700, exist_ok=True)
    spec = Path(work) / "build.toml"
    spec.write_text("version = 1\n[build]\nboard = " + json.dumps(profile.board) +
                    "\nfeatures = " + json.dumps(profile.features))
    if "," in str(cache.resolve()) or "," in str(spec.resolve()):
        raise ValueError("Docker bind paths must not contain commas")
    # The networked build sees only normalized board options and the artifact cache.
    cmd = ["docker", "run", "--rm", "--pull=never" if tag else "--pull=missing",
           "--mount", f"type=bind,src={cache.resolve()},dst=/cache",
           "--mount", f"type=bind,src={spec.resolve()},dst=/build.toml,readonly",
           image, "--backend", args.backend, "--profile", "/build.toml", "--cache", "/cache"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    return cache


def verified_image(image, revision, *, offline=False, required=()):
    ref, pull = reference(image, revision)
    if offline:
        pull = "--pull=never"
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
    if (not arch or not isinstance(info, dict) or type(info.get("api")) is not int
            or info["api"] != 1 or info.get("arch") != arch):
        raise ValueError(f"incompatible Lab image for {arch}, expected Control API v1")
    version = info.get("version")
    features = info.get("capabilities", [] if version == "2.2.0" else None)
    if (not isinstance(version, str) or not re.fullmatch(r"2\.2\.0|3\.\d+\.\d+(?:-rc\.\d+)?", version)
            or not isinstance(features, list) or not all(isinstance(item, str) for item in features)):
        raise ValueError("incompatible Lab image version or capability list")
    missing = set(required).difference(features)
    if missing:
        raise ValueError(f"Lab image {version} lacks {', '.join(sorted(missing))}. "
                         "Set RSK_LAB_IMAGE to a build matching your launcher.")
    return identity


if __name__ == "__main__":
    # SDK cancellation must unwind the foreground Docker owner, including
    # startup before the control socket is ready.
    signal.signal(signal.SIGTERM, stop)
    try:
        with tempfile.TemporaryDirectory() as work:
            flags = launcher_args(sys.argv[1:])
            args = parse(flags)
            if local_command(args):
                os.execv(sys.executable, [sys.executable, "-B", str(Path(__file__).with_name("lab.py")), *flags])
            if args.command == "ui":
                from window import show
                import rskey
                sys.exit(show(rskey.Device(args.control)))
            if args.command == "device" and args.subject not in ("start", "serve", "export"):
                from control import client
                sys.exit(client(args))
            image = verified_image(os.environ.get("RSK_LAB_IMAGE"), os.environ.get("RSK_LAB_REV", ""),
                                   offline=args.offline, required=required_capabilities(args))
            continuing = args.store and (args.store / ".build.json").is_file()
            if not args.cache and (args.offline or args.restore or continuing):
                flags = ["--cache", str(Path.home() / ".cache/rs-key-lab"), *flags]
            cache = build_inputs(args, work, os.environ.get("RSK_LAB_REV", ""))
            if cache:
                flags = ["--offline", *([] if args.cache else ["--cache", str(cache)]), *flags]
            argv = command(flags, image, Path(work) / "image.tar")
            if args.ui or args.control or args.manual:
                import bridge
                sys.exit(bridge.run(argv, args, work))
            sys.exit(subprocess.call(argv))
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"rs-key-lab: {exc}")
