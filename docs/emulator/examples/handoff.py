# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Hand a display prompt to another client without importing USB."""

import argparse

from rs_key import DeviceError, Emulator


def handoff(key, other):
    setup = key.selection("onboarding")
    first = setup.wait(timeout=30)
    with key.control():
        try:
            with other.control():
                raise RuntimeError("Two clients acquired input")
        except DeviceError as error:
            if error.code != "busy":
                raise
            print("Second client: busy")

    with key.expect_event("prompt-closed", timeout=15):
        other.selection("onboarding").choose("skip", request=first.request, timeout=10)
    print("Second client: skipped onboarding")

    # A decision made on the first screen must not reach the next screen.
    try:
        setup.choose("set", request=first.request, timeout=5)
    except DeviceError as error:
        if error.code != "stale":
            raise
        print("Old request: stale")
    else:
        raise RuntimeError("Accepted an expired request")

    with key.control():
        key.step()
    print("First client: control restored")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    backend = parser.parse_args().backend
    with Emulator(backend, board="display", export_only=True) as key:
        with Emulator.attach(control=key.socket) as other:
            handoff(key, other)
