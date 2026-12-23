# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Select one test by node ID. Only test_login needs local USB."""

from pathlib import Path
import subprocess
import sys

import pytest


def test_marker(rskey):
    with rskey.expect_event("step", timeout=5) as event:
        marker = rskey.step()
    assert event.value.seq == marker
    assert rskey.status().listening


@pytest.fixture
def hid_path(rskey):
    return rskey.wait("hid", timeout=30).hid


def test_login(hid_path):
    client = Path(__file__).with_name("check_key.py")
    subprocess.run([sys.executable, client, hid_path], check=True, timeout=90)
