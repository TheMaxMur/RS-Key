# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Place rskey.py next to this file and run rs-key-lab --manual with-key -- pytest."""

import pytest
import rskey


@pytest.fixture
def key():
    device = rskey.Device()
    if not device.status()["ready"]:
        pytest.fail("virtual key not ready")
    return device
