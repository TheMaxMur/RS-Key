# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the documented test PIN on a new temporary RS-Key."""

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess

from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import open_device


def run(*args):
    return subprocess.check_output(["rsk-emu", *args])


def check(device):
    ctap = Ctap2(device)
    info = ctap.info
    if not (info.options.get("clientPin") and info.options.get("alwaysUv")
            and info.min_pin_length == 6):
        raise RuntimeError("Expected the PIN policy from pin.toml")

    pin = ClientPin(ctap)

    def verify(value):
        pin.get_pin_token(value, ClientPin.PERMISSION.GET_ASSERTION, "localhost")

    before = pin.get_pin_retries()[0]
    if before < 3:
        raise RuntimeError("Too few attempts left")
    try:
        verify("04829072")
    except CtapError as error:
        if error.code != CtapError.ERR.PIN_INVALID:
            raise
    else:
        raise RuntimeError("Unexpected success with the wrong PIN")

    after = pin.get_pin_retries()[0]
    print(f"PIN_INVALID, retries {before} -> {after}")
    if after != before - 1:
        raise RuntimeError("Expected one fewer retry")

    verify("04829071")
    pin.change_pin("04829071", "57820164")
    verify("57820164")
    print("Original PIN accepted, PIN changed, new PIN accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"], nargs="?", default="native")
    args = parser.parse_args()
    name = "pin-" + secrets.token_hex(4)
    profile = Path(__file__).with_name("pin.toml")
    run("start", "--name", name, "--backend", args.backend, "--profile", profile, "--auto")
    try:
        status = json.loads(run("status", name))
        path = status["hid"]
        if not status["ready"] or not path:
            raise RuntimeError("No local FIDO interface for the temporary key")
        with open_device(path.encode() if os.name == "nt" else path) as device:
            check(device)
    finally:
        run("stop", name)


if __name__ == "__main__":
    main()
