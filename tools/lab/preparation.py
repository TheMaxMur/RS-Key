# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Build the seed in isolation, then transfer only stopped device stores."""

from copy import copy
import json
from pathlib import Path
import tempfile

from builds import digest
from device import Device, prepared, snapshot, storage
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
    if not root or not prepared(root):
        return None
    if not (root / ".rs-key-lab").is_file():
        raise ValueError("unmarked prepared snapshot")
    with storage(root):
        try:
            manifest = json.loads((root / MANIFEST).read_text())
            if (any(type(manifest[k]) is not int or manifest[k] != 1 for k in ("version", "provisioner")) or
                    manifest["board"] not in BOARDS or manifest["format"] != "rs-key-lab-store-v1" or
                    not isinstance(manifest["builds"], dict) or not isinstance(manifest["state"], dict) or
                    not isinstance(manifest["lab"], str)):
                raise ValueError("incompatible snapshot")
            profile = Profile(manifest["board"], names(manifest["features"]), {})
            for backend in backends:
                build = manifest["builds"].get(backend)
                if (not isinstance(build, dict) or not build.get("sha256") or
                        files(root, backend) != manifest["state"][backend]):
                    raise ValueError(f"{backend}: missing or changed snapshot")
                # Native uses the same executable for button and display boards.
                if (build.get("backend") != backend or build.get("board") != profile.board or
                        build.get("features") != list(profile.features)):
                    raise ValueError(f"{backend}: incompatible snapshot build settings")
            return profile, manifest["builds"]
        except (KeyError, TypeError, json.JSONDecodeError) as error:
            raise ValueError("invalid prepared snapshot") from error


def provision(resources, args, settings, backend, seed, session):
    options = copy(args)
    options.backend = backend
    options.command, options.subject = "exec", None
    options.input = options.control = options.touch_control = options.usbredir = None
    options.results = options.out = options.touch_delay = None
    options.otp_hid = options.manual = options.panel = options.stack = options.ui = False
    options.wait_pcsc = options.await_observer = False
    options.require_action = []
    options.usb = bool(settings.keys() & {"piv", "openpgp", "oath"})
    options.free_button = options.type_otp = False
    options.panel_ready = None
    options.repeat = 1
    options.setup = {k: v for k, v in settings.items() if k != "device"}
    if "guest" not in resources and "pcsclite" in resources:
        if options.usb:
            raise ValueError("card profile preparation requires the Linux guest")
        options.command = "with-key"
        options.local_setup = True
        options.export_only = False
    for phase in ("apply", "verify"):
        with tempfile.TemporaryDirectory(prefix="rsk-init-") as directory:
            work = Path(directory)
            if "device" in settings:
                options.onboard = settings["device"]["pin"], phase == "verify"
            options.argv = ["python3", "-B", "/lab/provision.py", phase]
            device = Device(resources, backend, options, work, seed)
            if session(device, options, None, None, resources):
                raise RuntimeError(f"{backend}: device preparation failed during {phase}")


def prepare(resources, args, profile, backends, target, session):
    if target.exists() and (target.is_symlink() or not target.is_dir() or any(target.iterdir())):
        raise ValueError("profile needs a new, empty store")
    settings = profile.resolve(args.secrets)
    if "device" in settings and (args.emulator or args.image):
        raise ValueError("cannot recognize onboarding on custom builds")
    with tempfile.TemporaryDirectory(prefix="rsk-prepared-") as directory:
        seed = Path(directory)
        with storage(seed):
            for backend in backends:
                provision(resources, args, settings, backend, seed, session)
            state = {name: files(seed, name) for name in backends}
            manifest = dict(version=1, format="rs-key-lab-store-v1", lab=resources["manifest"]["version"], provisioner=1,
                            board=profile.board, features=list(profile.features),
                            builds=args.builds, state=state)
            (seed / MANIFEST).write_text(json.dumps(manifest, indent=2))
        snapshot(seed, target)


def build_profile(args, profile):
    root = args.restore or args.store
    if not root or not (root / ".build.json").exists():
        return profile
    with storage(root):
        try:
            data = json.loads((root / ".build.json").read_text())
            if data["board"] not in BOARDS:
                raise ValueError("invalid stored board")
            return Profile(data["board"], profile.features if args.features is not None
                           else names(data["features"]), {})
        except (KeyError, TypeError, json.JSONDecodeError) as error:
            raise ValueError("invalid store build settings") from error


def bind_store(root, profile, args):
    if not root:
        return
    path = root / ".build.json"
    files = list(root.glob("*.store"))
    if files and not (root / f"{args.backend}.store").is_file():
        raise ValueError(f"store does not contain a {args.backend} key")
    previous = json.loads(path.read_text()) if path.exists() else {}
    if files and (previous.get("board", profile.board) != profile.board or
                  previous.get("features", list(profile.features)) != list(profile.features)):
        raise ValueError("stored key has a different board or features")
    if files and args.board and (args.board == "display") != (profile.board != "default"):
        raise ValueError("requested board differs from the stored key")
    builds = previous.get("artifacts", {})
    digest = args.builds.get(args.backend, {}).get("sha256")
    if not digest:
        raise ValueError(f"{args.backend}: missing build for this store")
    if not isinstance(builds, dict):
        raise ValueError("invalid store build settings")
    if files and builds.get(args.backend, digest) != digest:
        raise ValueError("stored key has a different build")
    builds[args.backend] = digest
    path.write_text(json.dumps(dict(board=profile.board, features=list(profile.features), artifacts=builds)))


def activate(root, profile, args):
    if not root:
        return
    if args.restore or args.profile:
        (root / MANIFEST).unlink(missing_ok=True)
        (root / ".rs-key-lab").write_bytes(b"")
    if not getattr(args, "standalone", False) and (args.profile or args.restore or args.features is not None):
        (root / ".build.json").write_text(json.dumps(
            dict(board=profile.board, features=list(profile.features))))
