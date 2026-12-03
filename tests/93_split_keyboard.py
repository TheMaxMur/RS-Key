#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Interactive Piantor FIDO built-in UV and keyboard-report isolation test.

Use a disposable, already-configured FIDO PIN. This does not set/reset a PIN
or create credentials; a wrong local entry spends the normal retry budget.
Run with nix develop -c python tests/93_split_keyboard.py. On macOS, Python
needs Input Monitoring permission to read the keyboard interface.
"""

import sys
import threading
import time

import hid
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.pin import ClientPin

from _device import find, find_fido2


def keyboard_for(target):
    devices = [
        item for item in hid.enumerate(target["vendor_id"], target["product_id"])
        if item.get("usage_page") == 1 and item.get("usage") == 6
        and item.get("serial_number") == target.get("serial_number")
    ]
    if not devices:
        sys.exit("cannot identify a matching keyboard interface")
    keyboards = []
    for device in devices:
        keyboard = hid.device()
        keyboard.open_path(device["path"])
        keyboards.append(keyboard)
    return keyboards


def keyboard_payload(report):
    if len(report) == 8:
        return report
    sizes = {1: 9, 2: 13, 3: 10}
    if report and len(report) == sizes.get(report[0]):
        return report[1:]
    raise ValueError(f"unexpected HID report shape ({len(report)} bytes)")


def prove_capture_works(keyboards):
    print("Press and release Q on Piantor. This proves HID input is observable.", flush=True)
    deadline = time.monotonic() + 30
    pressed = None
    while time.monotonic() < deadline:
        for keyboard in keyboards:
            report = keyboard.read(64, 10)
            if not report:
                continue
            payload = keyboard_payload(report)
            if len(payload) != 8:
                continue
            if payload[2:] == [20, 0, 0, 0, 0, 0]:
                pressed = keyboard
            elif pressed is keyboard and not any(payload):
                return
    sys.exit("HID positive control failed; PIN isolation was not tested")


def prove_host_cancel_works(ctap):
    cancel = threading.Event()
    timer = threading.Timer(0.25, cancel.set)
    timer.start()
    try:
        ClientPin(ctap).get_uv_token(
            permissions=ClientPin.PERMISSION.GET_ASSERTION,
            permissions_rpid="split-keyboard.test",
            event=cancel,
        )
    except CtapError as error:
        if error.code != CtapError.ERR.KEEPALIVE_CANCEL:
            raise
    else:
        sys.exit("cancelled built-in UV issued a token without fresh input")
    finally:
        timer.cancel()


def main():
    target = find()
    if target is None:
        sys.exit("no RS-Key FIDO interface")
    device = find_fido2()
    if device is None:
        sys.exit("no matching python-fido2 device")
    keyboards = keyboard_for(target)
    cancel = threading.Event()
    stopped = threading.Event()
    leaked = threading.Event()
    errors = []

    def monitor():
        try:
            while not stopped.is_set():
                for keyboard in keyboards:
                    report = keyboard.read(64, 10)
                    if report and any(keyboard_payload(report)):
                        leaked.set()
        except Exception as error:
            errors.append(error)
            cancel.set()

    timer = threading.Timer(120, cancel.set)
    reader = threading.Thread(target=monitor)
    try:
        ctap = Ctap2(device)
        if not ctap.info.options.get("uv") or not ctap.info.options.get("clientPin"):
            sys.exit("built-in UV and a configured FIDO PIN are required")
        prove_capture_works(keyboards)
        print("Use only Piantor now: hold the outer left thumbs, release, choose Q,", flush=True)
        print("enter the FIDO PIN on the protected keypad and submit with its Enter.", flush=True)
        reader.start()
        timer.start()
        token = ClientPin(ctap).get_uv_token(
            permissions=ClientPin.PERMISSION.GET_ASSERTION,
            permissions_rpid="split-keyboard.test",
            event=cancel,
        )
        if len(token) != 32:
            sys.exit("built-in UV returned an invalid token")
        print("Checking host cancellation; do not press any keys.", flush=True)
        prove_host_cancel_works(ctap)
    finally:
        stopped.set()
        timer.cancel()
        if reader.ident is not None:
            reader.join(timeout=2)
        for keyboard in keyboards:
            keyboard.close()
        device.close()
    if reader.is_alive() or errors:
        sys.exit("keyboard monitor failed; PIN isolation was not established")
    if leaked.is_set():
        sys.exit("FAIL: a nonzero keyboard report escaped during protected entry")
    print("PASS: built-in UV succeeded and protected entry emitted no key reports.")
    print("Hold the outer left thumbs again and release all keys to resume typing.")


if __name__ == "__main__":
    main()
