# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Standalone USB key launcher. Existing raw emulator flags go to the Rust executable."""

import argparse
import json
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time

import rskey

COMMANDS = ("start", "serve", "gui", "attach", "list", "doctor", "prepare", "build", "snapshot",
            "status", "capabilities", "touch", "deny", "connect", "disconnect", "restart", "stop",
            "claim", "yield", "prompt", "events", "button", "panel", "approve", "select", "enter-pin", "wake", "press")


def directory():
    if os.name == "nt":
        return Path(tempfile.gettempdir()) / "rsk-emu"
    return Path(os.getenv("XDG_RUNTIME_DIR", "/tmp")) / f"rsk-emu-{os.getuid()}"


def endpoint(name, creating=False):
    root = directory()
    if name is None and not creating:
        sockets = list(root.glob("*.sock"))
        if len(sockets) > 1:
            raise ValueError("multiple keys, choose --name or --control")
        if sockets:
            return sockets[0]
    name = "default" if name is None else name
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", name):
        raise ValueError("expected a short key name with letters, digits, '-' or '_'")
    return root / (name + ".sock")


def parse(argv):
    parser = argparse.ArgumentParser(prog="rsk-emu", allow_abbrev=False,
                                     epilog="Use raw --help for low-level flags. Times are in milliseconds.")
    parser.add_argument("operation", choices=COMMANDS)
    parser.add_argument("value", nargs="?")
    key = parser.add_mutually_exclusive_group()
    key.add_argument("--control", type=Path)
    key.add_argument("--name")
    parser.add_argument("--backend", choices=("native", "picoem"), default="native")
    for option in ("store", "restore", "profile", "secrets", "cache", "emulator", "image", "pin-file"):
        parser.add_argument("--" + option, type=Path)
    for option in ("offline", "sudo-usbip", "wait-pcsc", "auto", "free-button", "export-only"):
        parser.add_argument("--" + option, action="store_true")
    parser.add_argument("--usbredir", type=Path, help="export to an external VM on a private socket")
    parser.add_argument("--features")
    parser.add_argument("--board", choices=("default", "display"))
    parser.add_argument("--timeout", type=int, default=420, help="startup timeout in seconds")
    parser.add_argument("--after", type=int, default=0)
    parser.add_argument("--session")
    parser.add_argument("--request")
    parser.add_argument("--lease")
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--duration", type=int)
    parser.add_argument("--interval", type=int)
    parser.add_argument("--x", type=int)
    parser.add_argument("--y", type=int)
    args = parser.parse_args(argv)
    op = args.operation
    if (op in ("prepare", "snapshot", "select", "button")) != bool(args.value):
        parser.error("check the argument for " + op)
    if op == "gui" and args.auto:
        parser.error("the interactive window needs manual input")
    if args.timeout <= 0 or args.auto and args.free_button:
        parser.error("use a positive timeout and one input mode")
    if args.board and (args.profile or args.restore):
        parser.error("profile and snapshot already select a board")
    if args.profile and args.restore or args.secrets and not args.profile:
        parser.error("select either --profile [--secrets] or --restore")
    if args.image and args.backend != "picoem" or args.emulator and args.backend != "native":
        parser.error("use --image with picoem or --emulator with native")
    if op not in ("serve", "start", "prepare", "build", "gui") and any(
            (args.restore, args.profile, args.features, args.image, args.emulator, args.auto, args.free_button)):
        parser.error("device configuration is only valid when creating a key")
    if op == "snapshot" and not args.store:
        parser.error("snapshot DEST needs --store DIR")
    if op == "prepare" and (not args.profile or args.restore or args.store):
        parser.error("prepare DEST needs --profile without --store or --restore")
    if args.secrets and any(p and args.secrets.resolve().is_relative_to(p.resolve())
                            for p in (args.cache, args.store, Path(args.value) if op == "prepare" else None)):
        parser.error("keep secrets outside cache and device storage")
    args.control = args.control or endpoint(args.name, op in ("start", "serve", "gui", "list", "build",
                                                               "prepare", "snapshot", "doctor"))
    args.control = args.control.absolute()
    args.command = op if op in ("prepare", "build") else "device"
    args.destination = Path(args.value) if op == "prepare" else None
    args.subject = "serve"
    args.panel_ready = None
    args.standalone = True
    if args.usbredir:
        if os.name == "nt" or args.export_only or op not in ("start", "serve", "gui"):
            parser.error("--usbredir requires a Unix key owner and one USB destination")
        args.export_only = True
    args.transport = "usbredir" if args.usbredir else "usbip"
    args.repeat = 1
    args.touch_delay = args.results = args.touch_control = None
    args.stack = args.panel = args.ui = args.manual = False
    return args


def start(args, argv):
    if os.path.lexists(args.control):
        raise ValueError("control path already exists")
    # Wait for the owner's acknowledgement, not just socket creation or DEVLIST.
    command = [sys.executable, "-B", __file__, "serve", *argv[1:]]
    options = (dict(creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW)
               if os.name == "nt" else dict(start_new_session=True))
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=log, **options)
        reply = queue.Queue()
        threading.Thread(target=lambda: reply.put(proc.stdout.readline()), daemon=True).start()
        try:
            try:
                line = reply.get(timeout=args.timeout)
            except queue.Empty:
                raise TimeoutError("key startup timed out") from None
            if not line:
                log.seek(0)
                detail = log.read(4096).decode(errors="replace").strip().removeprefix("rsk-emu: ")
                raise RuntimeError(detail or "key exited during startup")
            return json.loads(line)
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=45)
            raise
        finally:
            proc.stdout.close()


def client(args):
    api = rskey.Device(args.control)
    action = args.operation
    if action == "attach":
        from window import show
        return show(api)
    if action == "restart":
        action = "power-cycle"
    options = {}
    if args.lease:
        options["lease"] = args.lease
    if action == "events":
        options.update(session=args.session or api.status()["session"], after=args.after, timeout=min(30, args.timeout))
    if action in ("touch", "deny", "select", "approve", "enter-pin"):
        options["request"] = args.request or (api.request("prompt") or {}).get("request")
        if not options["request"]:
            raise ValueError("no active prompt")
    if action == "select":
        options["choice"] = args.value
    if action == "enter-pin":
        if not args.pin_file or args.pin_file.is_symlink() or args.pin_file.stat().st_mode & 0o077:
            raise ValueError("use --pin-file with a private test PIN file")
        options["pin"] = args.pin_file.read_text().rstrip("\r\n")
    if action == "press":
        options.update(x=args.x, y=args.y, duration=args.duration or 140)
    if action == "button":
        status = api.status()
        options.update(gesture=args.value, count=args.count, session=status["session"], attachment=status["attachment"])
        for field in ("duration", "interval"):
            if getattr(args, field) is not None:
                options[field] = getattr(args, field)
    result = api.request(action, **options)
    if action == "stop":
        end = time.monotonic() + min(60, args.timeout)
        while args.control.exists():
            if time.monotonic() >= end:
                raise TimeoutError("key did not stop")
            time.sleep(0.05)
    return result


def launch(argv, resources):
    if argv and (argv[0] == "raw" or argv[0].startswith("-") and argv[0] not in ("-h", "--help")):
        os.execv(resources["emu"], [resources["emu"], *(argv[1:] if argv[0] == "raw" else argv)])
    args = parse(argv)
    op = args.operation
    if op == "list":
        return [{"name": p.stem, "control": str(p)} for p in sorted(directory().glob("*.sock"))]
    if op == "start":
        return start(args, argv)
    if op == "gui":
        from window import launcher
        return launcher(args, argv)
    if op == "doctor":
        from control import doctor_host
        return doctor_host(resources)
    if op == "snapshot":
        from device import snapshot
        return snapshot(args.store, Path(args.value))
    if op not in ("serve", "prepare", "build"):
        return client(args)
    from runtime import instance
    if op == "serve":
        args.panel_ready = lambda control: print(json.dumps(dict(control.status(), control=str(args.control))), flush=True)
    with instance(args, resources) as owner:
        if op != "serve":
            return owner
        if not owner.screen:
            args.panel_ready(owner)
        return owner.serve()


def interrupt(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    try:
        manifest = Path(os.getenv("RSK_LAB_RESOURCES", Path(__file__).with_name("resources.json")))
        resources = json.loads(manifest.read_text())
        if (manifest.parent / "font_data.rs").is_file():
            os.environ["RSK_LAB_FONT"] = str(manifest.parent / "font_data.rs")
        for field in ("emu", "image", "displayImage", "rom"):
            resources[field] = str(manifest.resolve().parent / resources[field])
        result = launch(sys.argv[1:], resources)
        if isinstance(result, int):
            sys.exit(result)
        if result is not None or sys.argv[1:2] in (["prompt"], ["snapshot"]):
            print(json.dumps(result))
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"rsk-emu: {error}", file=sys.stderr)
        sys.exit(125)
