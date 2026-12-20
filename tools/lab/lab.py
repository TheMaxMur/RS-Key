# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run a caller's command with a disposable virtual USB key."""

import argparse
import hashlib
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from device import Device, check_image, snapshot, storage
import machine
import builds
import preparation
from profiles import Profile
from results import Lost, record


RUNTIME_CAPABILITIES = ("await-observer", "require-action", "trace-v1", "guest-session")


def required_capabilities(args):
    required = set()
    if args.command == "guest":
        required.add("guest-session")
    if args.await_observer:
        required.add("await-observer")
    if args.require_action:
        required.add("require-action")
    if args.trace != "off":
        required.add("trace-v1")
    return required


def parse(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    split = raw.index("--") if "--" in raw else len(raw)
    parser = argparse.ArgumentParser(prog="rs-key-lab", allow_abbrev=False,
                                     epilog="Pass the guest or host command after --")
    parser.add_argument("--backend", choices=["native", "picoem", "both"], default="native")
    parser.add_argument("--transport", choices=["usbip", "usbredir"], default="usbip")
    parser.add_argument("--emulator", type=Path, help="custom native rsk-emu executable for the runtime OS")
    parser.add_argument("--host", action="store_true", help="target local artifacts for build, prepare or version")
    parser.add_argument("--image", type=Path, help="combined TrustZone ELF for picoem")
    parser.add_argument("--features", help="comma-separated Cargo features")
    parser.add_argument("--profile", type=Path, help="device profile (TOML)")
    parser.add_argument("--secrets", type=Path, help="private test inputs for preparation only")
    parser.add_argument("--offline", action="store_true", help="require bundled or cached builds")
    parser.add_argument("--cache", type=Path, help="private directory for reusable builds")
    parser.add_argument("--store", type=Path, help="persistent state (disposable by default)")
    parser.add_argument("--wait-pcsc", action="store_true", help="wait for the PC/SC reader as well as HID")
    parser.add_argument("--sudo-usbip", action="store_true", help="use sudo -n only for local attach/detach")
    parser.add_argument("--ui", action="store_true", help="open a local device window")
    parser.add_argument("--manual", action="store_true", help="wait for a controlled touch")
    parser.add_argument("--touch-delay", type=int, help="native touch delay in milliseconds")
    parser.add_argument("--stack", action="store_true", help="record picoem stack measurements")
    parser.add_argument("--panel", action="store_true", help="capture the picoem display")
    parser.add_argument("--restore", type=Path, help="copy stopped state into a fresh store")
    parser.add_argument("--guest-channel", type=Path, help="empty private command directory for guest")
    parser.add_argument("--results", type=Path, help="write per-round results and output streams")
    parser.add_argument("--request", help="current device request identifier")
    parser.add_argument("--pin-file", type=Path, help="private test PIN for this one prompt")
    parser.add_argument("--require-action", action="append", default=[], help="fail before launching an unsupported client")
    parser.add_argument("--purpose", help="match this prompt purpose")
    parser.add_argument("--trace", choices=("off", "on", "retain-on-failure"), default="off")
    parser.add_argument("--language", choices=("python", "pytest", "cli", "typescript"))
    parser.add_argument("--kind", choices=("presence", "selection", "confirmation", "pin"))
    parser.add_argument("--choice", help="one choice from device prompt")
    parser.add_argument("--after", type=int, help="event cursor")
    parser.add_argument("--session", help="event session identifier")
    parser.add_argument("--touch-control", type=Path, help="restricted presence socket")
    parser.add_argument("--usb", action="store_true", help="expose the virtual raw USB node")
    parser.add_argument("--otp-hid", action="store_true", help="expose the virtual OTP keyboard")
    parser.add_argument("--await-observer", action="store_true", help="wait for a Control API observer before launch")
    parser.add_argument("--control", type=Path, help="local device control socket")
    parser.add_argument("--usbredir", type=Path, help="USB socket for an external VM")
    parser.add_argument("--input", type=Path, help="read-only project files for /input")
    parser.add_argument("--out", type=Path, help="empty directory for session artifacts")
    parser.add_argument("--repeat", type=int, default=1, help="independent OCI runs in one USB/IP guest")
    parser.add_argument("--timeout", type=int, default=5400, help="seconds per run")
    parser.add_argument("--oci", type=Path, help="local OCI image archive")
    parser.add_argument("--docker-archive", type=Path, help="archive from docker image save")
    parser.add_argument("command", nargs="?", default="shell", choices=[
        "inspect", "codegen", "show-trace", "shell", "doctor", "version", "device", "with-key", "run", "exec", "guest", "snapshot", "service", "build", "prepare", "ui", "bridge"])
    parser.add_argument("subject", nargs="?", help="image name, device action or snapshot destination")
    if "--classic" in raw[:split]:
        parser.error("--classic was removed, omit it for the standard build")
    args = parser.parse_args(raw[:split])
    args.argv = raw[split + 1:]
    args.archive_format = "oci-archive" if args.oci else "docker-archive"
    local = args.command == "with-key" or (args.command == "device" and args.subject in ("start", "serve"))
    if args.trace != "off" and not args.results:
        parser.error("--trace requires --results")
    if args.language and args.command != "codegen":
        parser.error("--language requires codegen")
    if args.command in ("codegen", "show-trace") and not args.subject:
        parser.error("provide a trace.zip")
    if args.command == "guest":
        path = args.guest_channel
        if (not path or path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o077
                or any(path.iterdir()) or args.backend == "both"):
            parser.error("guest requires one backend and an empty private --guest-channel directory (0700)")
        for other in (args.results, args.store, args.out, args.restore, args.cache):
            if other and (path.resolve().is_relative_to(other.resolve()) or
                          other.resolve().is_relative_to(path.resolve())):
                parser.error("keep the guest channel separate from other paths")
    elif args.guest_channel:
        parser.error("--guest-channel requires guest")
    if args.ui and (args.backend == "both" or args.panel or args.touch_delay or
                    args.command not in ("run", "exec", "guest", "shell", "with-key", "device")):
        parser.error("--ui needs one interactive key")
    if args.pin_file and (args.command, args.subject) != ("device", "enter-pin"):
        parser.error("--pin-file requires device enter-pin")
    if args.panel and (args.profile or args.restore):
        parser.error("keep diagnostic panel capture separate from private profiles")
    if args.await_observer and (not args.control or args.backend == "both" or
                                args.command not in ("run", "exec", "guest", "with-key")):
        parser.error("--await-observer needs --control and one backend for run, exec, guest or with-key")
    if args.touch_control and not args.manual:
        parser.error("--touch-control requires --manual")
    if (args.otp_hid or args.usb) and args.command not in ("run", "exec", "guest", "shell"):
        parser.error("additional interfaces need a guest")
    if args.results and any(path and (args.results.resolve().is_relative_to(path.resolve()) or
                                    path.resolve().is_relative_to(args.results.resolve()))
                            for path in (args.out, args.input, args.store, args.restore)):
        parser.error("keep results separate from inputs, state and artifacts")
    if (args.results and args.command not in ("run", "exec", "guest", "with-key")
            and not (args.command == "device" and args.subject == "serve" and args.trace != "off")):
        parser.error("--results requires a command")
    if args.sudo_usbip and not local:
        parser.error("--sudo-usbip requires a local USB/IP session")
    if args.wait_pcsc and not local and args.command not in ("run", "exec", "guest", "shell"):
        parser.error("--wait-pcsc requires a guest or local USB/IP session")
    if args.command == "run":
        if sum(bool(a) for a in (args.oci, args.docker_archive, args.subject)) != 1:
            parser.error("run needs one of IMAGE, --oci FILE or --docker-archive FILE")
        if args.subject and args.subject.startswith("-"):
            parser.error("invalid image name")
    elif args.oci or args.docker_archive:
        parser.error("image archives require run")
    if args.input and (args.command not in ("run", "guest") or not args.input.is_dir()):
        parser.error("--input requires a directory and run or guest")
    if args.command in ("with-key", "exec") and not args.argv:
        parser.error("provide a command after --")
    if args.argv and args.command not in ("with-key", "exec", "run"):
        parser.error("unexpected command after --")
    if args.command == "snapshot" and not (args.subject and args.store):
        parser.error("use --store DIR snapshot DEST")
    if args.host and args.command not in ("build", "prepare", "version"):
        parser.error("--host selects artifacts for build, prepare or version")
    if (args.command not in ("run", "device", "snapshot", "prepare", "codegen", "show-trace") and args.subject
            and (args.command, args.subject) != ("doctor", "host")):
        parser.error("unexpected argument")
    if args.command == "device" and not args.subject:
        parser.error("choose start, status, capabilities, events, step, prompt, wait-for-prompt, enter-pin, "
                     "select, approve, touch, deny, stop, connect, disconnect, reset, host-reset or power-cycle")
    if args.backend == "both" and args.command in ("shell", "device"):
        parser.error("a persistent session needs one backend")
    if args.repeat < 1 or (args.repeat > 1 and (args.command != "run" or args.transport != "usbip"
                                              or args.stack or args.panel)):
        parser.error("--repeat needs a positive count and an uninstrumented USB/IP run")
    if args.timeout <= 0 or (args.touch_delay is not None and
                             (args.touch_delay <= 0 or args.manual or args.backend != "native")):
        parser.error("invalid timeout or touch delay")
    if args.panel or args.stack:
        if args.backend != "picoem" or not args.out or args.command not in ("exec", "run"):
            parser.error("--panel and --stack require picoem, --out and a guest command")
    if args.emulator and (args.backend == "picoem" or not args.emulator.is_file()):
        parser.error("--emulator requires a Linux executable and the native backend")
    if args.image:
        if args.backend == "native" or not args.image.is_file():
            parser.error("--image requires an ELF and the picoem backend")
        with args.image.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                parser.error("--image requires a combined ELF")
    if args.panel and args.manual:
        parser.error("select either panel capture or manual presence")
    if args.command == "prepare" and not (args.subject and args.profile):
        parser.error("use --profile FILE prepare DIR")
    if args.command == "prepare" and (args.store or args.restore):
        parser.error("prepare needs a new destination")
    if args.secrets and not args.profile:
        parser.error("--secrets requires --profile")
    if args.profile and args.restore:
        parser.error("choose --profile or --restore")
    if args.command in ("snapshot", "service", "doctor") and (args.profile or args.features is not None):
        parser.error("profile and features require a device or build")
    if args.secrets and any(path and args.secrets.resolve().is_relative_to(path.resolve())
                            for path in (args.input, args.cache, args.store, args.out, args.results)):
        parser.error("keep secrets outside --input, cache, storage and results")
    if args.input and args.restore and args.restore.resolve().is_relative_to(args.input.resolve()):
        parser.error("keep snapshots outside --input")
    if args.cache and any(path and (path.resolve().is_relative_to(args.cache.resolve()) or
                                    args.cache.resolve().is_relative_to(path.resolve()))
                          for path in (args.input, args.store, args.restore, args.out, args.results)):
        parser.error("keep the cache separate from inputs, storage and reports")
    if args.input and args.store and args.store.resolve().is_relative_to(args.input.resolve()):
        parser.error("keep the store outside the input directory")
    if args.out and args.store and (args.out.resolve().is_relative_to(args.store.resolve()) or
                                    args.store.resolve().is_relative_to(args.out.resolve())):
        parser.error("keep output and state separate")
    if args.command == "device" and args.subject == "export" and not args.usbredir:
        parser.error("device export requires --usbredir PATH")
    if args.usbredir and (args.command, args.subject) != ("device", "export"):
        parser.error("--usbredir PATH requires device export")
    if args.transport == "usbredir" and args.command not in ("run", "exec", "guest", "shell", "prepare", "build"):
        parser.error("--transport selects a guest transport")
    return args


@contextmanager
def archive(args, work):
    image = args.oci or args.docker_archive
    if image and not image.is_file():
        raise ValueError(f"missing image archive: {image}")
    if args.command == "run" and args.subject:
        image = work / "docker.tar"
        subprocess.run(["docker", "image", "save", "-o", image, args.subject], check=True)
    yield image


def doctor(resources):
    for name in ("emu", "nc", "qemu", "image", "rom", "displayImage"):
        if not Path(resources[name]).is_file():
            raise RuntimeError(f"missing {name}")
    for name in ("kernel", "initrd", "params", "store.img"):
        if not (Path(resources["guest"]) / name).is_file():
            raise RuntimeError(f"missing guest {name}")
    subprocess.run([resources["qemu"], "--version"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([resources["emu"], "--help"], check=True, stdout=subprocess.DEVNULL)


def session(device, args, image, out, resources):
    from control import controller
    with device.running(args.timeout, defer=device.display):
        if getattr(args, "onboard", None):
            from panel import Panel
            pin, verify = args.onboard
            Panel(device.work / "screen", device.live).setup(pin, verify)
        with controller(device, args) as control:
            if getattr(args, "local_setup", False):
                import provision
                try:
                    provision.prepare(control.host.hid, args.setup, args.argv[-1] == "verify")
                except Exception as error:
                    raise RuntimeError(f"host preparation failed ({type(error).__name__})") from None
                return 0
            if args.command == "with-key":
                return control.execute(args.argv, args.timeout)
            if args.command == "device":
                return control.serve()
            return machine.boot(resources, device, args, image, out, control)


def run(args, resources):
    if args.command in ("codegen", "show-trace"):
        from traces import show
        return show(args.subject, (args.language or "python") if args.command == "codegen" else None)
    if args.command == "inspect":
        from window import show
        import rskey
        return show(rskey.Device(args.control), inspect=True)
    args.timeline = None
    if args.trace != "off":
        from traces import Timeline
        if args.results.exists() and any(args.results.iterdir()):
            raise ValueError("--results must be empty")
        args.timeline = Timeline("native" if args.backend == "both" else args.backend, args.transport)
        args.timeline.add("prepare")
    try:
        return execute(args, resources)
    except BaseException:
        if args.timeline and not (args.results / "setup").exists():
            args.timeline.finish(args.results / "setup", "setup", 125)
        raise


def execute(args, resources):
    if args.command == "bridge":
        import bridge
        return bridge.serve()
    if args.command == "ui":
        import rskey
        from window import show
        return show(rskey.Device(args.control))
    if args.ui and not os.getenv("RSK_LAB_HOST_WINDOW"):
        from window import available
        available()
    if args.command == "service":
        from owner import serve
        return serve(args.control)
    if args.command == "snapshot":
        snapshot(args.store, Path(args.subject))
        return 0
    backends = ("native", "picoem") if args.backend == "both" else (args.backend,)
    if args.command != "doctor" and (args.command != "device" or args.subject in ("serve", "export")):
        profile = Profile.load(args)
        if args.store and preparation.prepared(args.store):
            raise ValueError("prepared state is immutable, use --restore")
        if not args.profile:
            profile = preparation.build_profile(args, profile)
        restored = preparation.restored(args.restore, backends)
        if restored:
            if args.features is not None:
                raise ValueError("prepared snapshots select their own features")
            profile, original = restored
        if args.image:
            check_image(args.image)
        resources = builds.resolve(args, resources, profile, backends)
        if args.emulator:
            from device import native_binary
            native_binary(args.emulator, display=args.display)
        if restored:
            for name in backends:
                if original[name].get("sha256") != args.builds[name].get("sha256"):
                    raise ValueError(f"{name}: incompatible prepared build")
        if args.command == "prepare":
            preparation.prepare(resources, args, profile, backends, Path(args.subject), session)
            return 0
        if args.command == "build":
            print(json.dumps(args.builds, indent=2))
            return 0
    if args.command == "version":
        hashes = {}
        for name in ("emu", "image", "displayImage", "rom"):
            path = Path(resources[name])
            if name == "emu" and args.emulator:
                path = args.emulator
            if name == "image" and args.image:
                path = args.image
            with path.open("rb") as stream:
                hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        print(json.dumps(dict(resources["manifest"], capabilities=RUNTIME_CAPABILITIES,
                              sha256=hashes, builds=args.builds), indent=2))
        return 0
    if args.command == "doctor":
        if args.subject == "host":
            from control import doctor_host
            doctor_host(resources)
            return 0
        doctor(resources)
        print(f"rs-key-lab {resources['manifest']['version']} / {resources['arch']} / QEMU TCG")
        return 0
    if args.command == "device" and args.subject not in ("serve", "export"):
        from control import client
        return client(args)
    if args.results:
        args.results.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(args.results.iterdir()):
            raise ValueError("--results must be empty")
    if args.out:
        args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(args.out.iterdir()):
            raise ValueError("--out must be empty")
    code = 0
    with tempfile.TemporaryDirectory(prefix="rsk-") as directory:
        root = Path(directory)
        store = args.store
        if args.profile:
            store = store or root / "store"
            if store.exists() and any(store.iterdir()):
                raise ValueError("profile needs a new, empty store")
            if profile.settings:
                preparation.prepare(resources, args, profile, backends, store, session)
        if args.restore:
            store = store or root / "store"
            snapshot(args.restore, store)
            if restored and preparation.restored(store, backends) != restored:
                raise ValueError("prepared state changed during restore")
        with storage(store) as state, archive(args, root) as image:
            preparation.activate(state, profile, args)
            for backend in backends:
                work = root / backend
                work.mkdir(mode=0o700)
                out = args.out / backend if args.out else None
                if out:
                    out.mkdir()
                start = time.monotonic()
                kind, status, message = "client", 130, ""
                if args.trace != "off":
                    from traces import Timeline
                    timeline = args.timeline or Timeline(backend, args.transport)
                    args.timeline = None
                    timeline.build(args.builds.get(backend))
                    timeline.add("launch")
                    args.traces = [timeline]
                try:
                    device = Device(resources, backend, args, work, state or work)
                    if args.trace != "off":
                        device.live.trace = timeline
                    status = session(device, args, image, out, resources)
                except KeyboardInterrupt:
                    kind, message = "cancelled", "launcher interrupted"
                    raise
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    kind, status = "setup", 125
                    if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
                        kind, status = "timeout", 124
                    elif isinstance(error, Lost):
                        kind = "lost"
                    elif isinstance(error, InterruptedError):
                        kind, status = "cancelled", 130
                    message = str(error)
                    print(f"{backend}: {kind}: {message}", file=sys.stderr)
                finally:
                    try:
                        if args.command != "device":
                            record(args, backend, work, start, kind, status, message)
                    except BaseException:
                        kind, status = "error", 125
                        raise
                    finally:
                        if args.trace != "off":
                            for index, trace in enumerate(args.traces, 1):
                                dest = args.results / backend / str(index)
                                trace.finish(dest, kind, status, retain=args.trace == "retain-on-failure")
                print(f"{backend}: exit {status} ({time.monotonic() - start:.2f}s)", file=sys.stderr)
                code = code or status
    return code


def stop(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    try:
        sys.exit(run(parse(), json.loads(Path(os.environ["RSK_LAB_RESOURCES"]).read_text())))
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"rs-key-lab: {error}", file=sys.stderr)
        sys.exit(125)
