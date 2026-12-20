# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Host clients can use an owned key or an already connected emulator."""

from contextlib import ExitStack
import json
import os
import subprocess
import sys
import time

import rskey
from state import Lost


def owned(owner, argv, timeout):
    def check(force=False):
        owner.check_process()
        if force:
            owner.host.check(force=True)

    address = owner.delegated or owner.address if owner.enabled else None
    return execute(argv, timeout, owner.device.work, owner.results, check, owner.device.backend,
                   owner.host.hid, owner.host.reader, address)


def identify(args):
    row = rskey.Device(args.attach).status()
    if not row.get("host") or not row["usb"] or not row["hid"]:
        raise ValueError("--attach needs a connected host key")
    missing = set(args.require_action).difference(row["actions"])
    if missing:
        raise ValueError("unavailable control actions: " + ", ".join(sorted(missing)))
    if args.wait_pcsc and not row["reader"]:
        raise ValueError("attached owner is not observing PC/SC")
    return row


def borrowed(args, work, start):
    def check(force=False):
        try:
            row = identify(args)
        except (ValueError, OSError, RuntimeError) as error:
            raise Lost("lost borrowed key") from error
        if any(row[k] != start[k] for k in ("session", "attachment", "hid")):
            raise Lost("borrowed attachment changed")

    check()
    return execute(args.argv, args.timeout, work, args.results, check, start["backend"],
                   start["hid"], start["reader"], args.attach)


def execute(argv, timeout, work, results, check, backend, hid, reader, control):
    env = dict(os.environ, RSK_LAB_HID=hid, RSK_LAB_BACKEND=backend)
    for field in ("RSK_LAB_LIVE_HID", "RSK_LAB_READER", "RSK_LAB_OTP_HID", "RSK_LAB_USB", "RSK_LAB_CONTROL"):
        env.pop(field, None)
    if control:
        env["RSK_LAB_CONTROL"] = str(control)
    if reader:
        env["RSK_LAB_READER"] = reader
    output = work / "output"
    output.mkdir()
    with ExitStack() as stack:
        streams = {}
        if results:
            for key in ("stdout", "stderr"):
                streams[key] = stack.enter_context((output / key).open("wb"))
        child = stack.enter_context(subprocess.Popen(argv, env=env, **streams))
        try:
            end = time.monotonic() + timeout
            while child.poll() is None:
                if time.monotonic() > end:
                    raise TimeoutError("host command timed out")
                check()
                time.sleep(0.1)
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
    if results:
        from machine import forward
        (output / "round-1").write_text(json.dumps(dict(code=child.returncode)))
        forward(output, "stdout", sys.stdout.buffer)
        forward(output, "stderr", sys.stderr.buffer)
    check()
    check(force=True)
    return child.returncode if child.returncode >= 0 else 128 - child.returncode
