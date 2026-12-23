# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

import pytest


@pytest.fixture
def client(rskey, request):
    if request.param == "setup":
        pytest.fail("fixture setup")
    yield rskey, request.param
    if request.param == "teardown":
        pytest.fail("fixture teardown")


@pytest.mark.parametrize("client", ["setup", "call", "teardown", "pass"], indirect=True)
def test_phases(client):
    key, phase = client
    assert key.status().listening
    if phase == "call":
        pytest.fail("test body")
