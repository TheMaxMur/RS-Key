# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Public entry points shared by the standalone key and Lab."""

from contextlib import contextmanager
from pathlib import Path
import tempfile

import configuration
from control import controller
from device import Device
import preparation


def panel_for(device, **options):
    from panel import Panel
    path = (lambda: device.child) if getattr(device, "panel_stdio", False) else device.work / "screen"
    return Panel(path, device.live, **options)


@contextmanager
def connected(device, args):
    with device.running(args.timeout, defer=device.display):
        if getattr(args, "onboard", None):
            panel_for(device).setup(*args.onboard)
        with controller(device, args) as control:
            yield control


def provision_host(device, args, image, out, resources):
    import provision
    with connected(device, args) as control:
        try:
            provision.prepare(control.host.hid, args.setup, args.argv[-1] == "verify")
        except Exception as error:
            raise RuntimeError(f"host preparation failed ({type(error).__name__})") from None
    return 0


@contextmanager
def instance(args, resources):
    backends = (args.backend,)
    profile, selected, restored = configuration.select(args, resources, backends)
    if args.command == "build":
        yield args.builds
        return
    if args.command == "prepare":
        preparation.prepare(selected, args, profile, backends, args.destination, provision_host)
        yield args.builds
        return
    with tempfile.TemporaryDirectory(prefix="rsk-") as directory:
        root = Path(directory)
        with configuration.writable(args, selected, profile, backends, root, provision_host, restored) as state:
            key = Device(selected, args.backend, args, root, state or root)
            with connected(key, args) as control:
                yield control
