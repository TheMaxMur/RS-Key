# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

import os
import sys
from pathlib import Path

import pytest
from rs_key import StaleRequest


def test_reconnect(request):
    # This fixture drives the repository's existing Linux guest client.
    sys.path.insert(0, str(Path(os.environ["GITHUB_WORKSPACE"]) / "tests/compat"))
    from legacy_sdk import Session
    selection = request.config.option.rskey_backend
    for backend in ("native", "picoem") if selection == "both" else (selection,):
        with Session(backend, transport="usbredir", manual=True) as session:
            reconnect(session, session.device)


def reconnect(rskey_session, rskey):
    image = Path(os.environ["CLIENT_OCI"]) if "CLIENT_OCI" in os.environ else "touch-test"
    job = rskey_session.run(image)
    old = rskey.wait_for_touch()
    rskey.disconnect()
    rskey.connect()
    with pytest.raises(StaleRequest):
        rskey.touch(old)
    for _ in range(2):
        rskey.touch(rskey.wait_for_touch())
    result, = job.wait()
    result.check()
    assert b"Verified assertion" in result.stdout
    pending = rskey_session.run(image)
    rskey.wait_for_touch()
    pending.cancel()
    assert pending.wait()[0].kind == "cancelled"
