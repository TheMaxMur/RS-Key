# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Check stale input and cancellation over the guest's USB controller."""

import os
from pathlib import Path
import sys


def test_reconnect(request):
    sys.path.insert(0, str(Path(os.environ["GITHUB_WORKSPACE"]) / "tests/compat"))
    from usb_check import run
    selection = request.config.option.cfbkey_backend
    for backend in ("native", "picoem") if selection == "both" else (selection,):
        result = run("sdk.tar", backend, "usbredir", docker=True, manual=True)
        assert b"Verified assertion" in result.stdout
        assert run("sdk.tar", backend, "usbredir", docker=True, manual=True, cancel=True) is None
