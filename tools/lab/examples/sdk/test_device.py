# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

import os
from pathlib import Path

import pytest
from rs_key_lab import StaleRequest


def test_reconnect(rskey_session, rskey):
    assert rskey_session.manual, "pass --rskey-manual"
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
