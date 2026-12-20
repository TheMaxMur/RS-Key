# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Resolve the two targets up front. Build inputs never contain provisioning data."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from profiles import DISPLAY


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def compile_target(resources, spec, output):
    revision = resources.get("revision")
    source = os.environ.get("RSK_LAB_SOURCE") or (
        f"github:TheMaxMur/RS-Key/{revision}" if revision else None)
    if not source or not shutil.which("nix"):
        raise ValueError("missing build: run build with matching Nix sources (RSK_LAB_SOURCE) or mount --cache")
    expr = """
      let
        flake = builtins.getFlake (builtins.getEnv "RSK_LAB_SOURCE");
        lab = flake.lib.${builtins.currentSystem};
        input = builtins.fromJSON (builtins.getEnv "RSK_LAB_BUILD");
      in assert lab.labSource == input.source;
         lab.emulatorBuild { inherit (input) backend board features; }
    """
    with tempfile.TemporaryDirectory() as work:
        link = Path(work) / "build"
        subprocess.run(["nix", "--extra-experimental-features", "nix-command flakes",
                        "build", "--impure", "--expr", expr, "-o", link], check=True,
                       env=dict(os.environ, RSK_LAB_SOURCE=source, RSK_LAB_BUILD=json.dumps(spec)))
        path = link / ("bin/rsk-emu" if spec["backend"] == "native" else "lab-firmware.elf")
        shutil.copyfile(path, output)
        output.chmod(0o700 if spec["backend"] == "native" else 0o600)


def cached(args, resources, spec):
    if os.name == "nt":
        raise ValueError("prepare custom builds with Nix and pass --image or --emulator")
    import fcntl
    root = args.cache or Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "rs-key-lab"
    key = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()
    directory = root / key
    target = directory / "artifact"
    if not directory.exists() and args.offline:
        raise ValueError(f"{spec['backend']}: missing offline build, run build first")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    owner = root.stat().st_uid
    if (root.is_symlink() or (owner != os.getuid() and not (owner == 0 and args.offline))
            or root.stat().st_mode & 0o022):
        raise ValueError("build cache needs an owned directory without other writers")
    if directory.exists():
        return checked(directory), "cache"
    with (root / (key + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if directory.exists():
            return checked(directory), "cache"
        with tempfile.TemporaryDirectory(dir=root) as work:
            scratch = Path(work) / "entry"
            scratch.mkdir()
            output = scratch / target.name
            compile_target(resources, spec, output)
            (scratch / "sha256").write_text(digest(output))
            if os.environ.get("RSK_LAB_BUILDER") == "1":
                output.chmod(0o555 if spec["backend"] == "native" else 0o444)
                (scratch / "sha256").chmod(0o444)
                scratch.chmod(0o755)
            scratch.rename(directory)
    return target, "built"


def checked(directory):
    target = directory / "artifact"
    if directory.is_symlink() or target.is_symlink() or not target.is_file() or (
            digest(target) != (directory / "sha256").read_text()):
        raise ValueError("invalid cached build")
    return target


def resolve(args, resources, profile, backends):
    board, features = profile.board, profile.features
    missing = set(features) - set(resources.get("supported", ()))
    if missing:
        raise ValueError("unsupported Cargo features: " + ", ".join(sorted(missing)))
    if (args.image or args.emulator) and features:
        raise ValueError("cannot attest features of a supplied binary")
    args.display = board != "default" and not args.panel
    if getattr(args, "standalone", False):
        if args.display and (args.free_button or args.auto):
            raise ValueError("button options require a button board")
        args.manual = not (args.auto or args.display)
    if args.ui and not args.display:
        args.manual = True
    if args.display and args.stack:
        raise ValueError("use diagnostic --panel separately from interactive display")
    if args.display and args.command not in ("build", "version", "prepare"):
        if not (args.control or args.ui):
            raise ValueError("display input requires --control or --ui")
        if args.manual or args.touch_delay:
            raise ValueError("button options require a button board")
    selected = dict(resources)
    args.builds = {}
    for backend in backends:
        native = backend == "native"
        override = args.emulator if native else args.image
        name = "emu" if native else "displayImage" if board != "default" else "image"
        spec = dict(backend=backend, arch=resources.get("arch"), features=list(features),
                    board=board, source=resources.get("source"))
        if override:
            binary, origin = override, "custom"
        elif not features and (native or board in ("default", DISPLAY)):
            binary, origin = resources[name], "bundled"
        else:
            binary, origin = cached(args, resources, spec)
            selected[name] = str(binary)
        enabled = set(features)
        pending = list(features)
        while pending:
            for dep in resources.get("graph", {}).get(pending.pop(), ()):
                if dep in resources["supported"] and dep not in enabled:
                    enabled.add(dep)
                    pending.append(dep)
        if board != "default" and not native:
            enabled.add("display")
        if Path(binary).is_file():
            spec.update(sha256=digest(binary), origin=origin,
                        input="panel" if args.display else "manual" if args.manual else "auto",
                        enabled=None if override else sorted(enabled))
        args.builds[backend] = spec
    return selected
