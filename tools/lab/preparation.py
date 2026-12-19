# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Build the seed in isolation, then transfer only stopped device stores."""

from copy import copy
import json
from pathlib import Path
import tempfile

from builds import digest
from device import Device, snapshot, storage
from profiles import BOARDS, Profile, names


MANIFEST = "manifest.json"


def files(root, backend):
    required = [backend + ".store"]
    if backend == "picoem":
        required.append("picoem.store.otp")
    if not all((root / name).is_file() and (root / name).stat().st_size for name in required):
        raise ValueError(f"{backend}: incomplete device state")
    return {f.name: digest(f) for f in root.glob(backend + ".store*")}


def restored(root, backends):
    if not root or not (root / MANIFEST).exists():
        return None
    with storage(root):
        try:
            manifest = json.loads((root / MANIFEST).read_text())
            if manifest["version"] != 1 or manifest["board"] not in BOARDS:
                raise ValueError("incompatible snapshot")
            for backend in backends:
                if backend not in manifest["builds"] or files(root, backend) != manifest["state"][backend]:
                    raise ValueError(f"{backend}: missing or changed snapshot")
            return Profile(manifest["board"], names(manifest["features"]), {}), manifest["builds"]
        except (KeyError, TypeError, json.JSONDecodeError) as error:
            raise ValueError("invalid prepared snapshot") from error


def provision(resources, args, settings, backend, seed, session):
    options = copy(args)
    options.backend = backend
    options.command, options.subject = "exec", None
    options.input = options.control = options.touch_control = options.usbredir = None
    options.results = options.out = options.touch_delay = None
    options.usb = options.otp_hid = options.manual = options.panel = options.stack = options.ui = False
    options.wait_pcsc = bool(settings.keys() & {"piv", "openpgp", "oath"})
    options.repeat = 1
    options.setup = settings
    for phase in ("apply", "verify"):
        with tempfile.TemporaryDirectory(prefix="rsk-init-") as directory:
            work = Path(directory)
            options.argv = ["python3", "-B", "/lab/provision.py", phase]
            device = Device(resources, backend, options, work, seed)
            if session(device, options, None, None, resources):
                raise RuntimeError(f"{backend}: device preparation failed during {phase}")


def prepare(resources, args, profile, backends, target, session):
    if target.exists() and (target.is_symlink() or not target.is_dir() or any(target.iterdir())):
        raise ValueError("profile needs a new, empty store")
    settings = profile.resolve(args.secrets)
    if "device" in settings:
        raise ValueError("device.pin requires interactive panel setup")
    with tempfile.TemporaryDirectory(prefix="rsk-prepared-") as directory:
        seed = Path(directory)
        with storage(seed):
            for backend in backends:
                provision(resources, args, settings, backend, seed, session)
            state = {name: files(seed, name) for name in backends}
            manifest = dict(version=1, lab=resources["manifest"]["version"], provisioner=1,
                            board=profile.board, features=list(profile.features),
                            builds=args.builds, state=state)
            (seed / MANIFEST).write_text(json.dumps(manifest, indent=2))
        snapshot(seed, target)
