# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run from the example directory with a prepared display key."""

import os
from pathlib import Path
import tomllib


def test_display(rskey_session, rskey):
    source = Path(__file__).with_name("check.py").read_text()
    run = rskey_session.exec(["python3", "-c", source, "uv"])

    def expect(kind, purpose, prompt=None):
        prompt = prompt or rskey.wait_for_prompt()
        assert (prompt.kind, prompt.purpose) == (kind, purpose)
        return prompt.request

    # The first client request can replace onboarding before USB/IP is ready.
    first = rskey.wait_for_prompt()
    if first.kind == "selection":
        rskey.select(expect("selection", "onboarding", first), "skip")
        first = None
    for action in ("save", "hold"):
        rskey.approve(expect("confirmation", "hold", first))
        first = None
        request = expect("pin", "fido")
        with Path(os.environ["LAB_TEST_INPUT"]).open("rb") as stream:
            rskey.enter_pin(request, tomllib.load(stream)["login"])
        rskey.approve(expect("confirmation", action))

    result, = run.wait()
    result.check()
    assert b"Verified on-device UV" in result.stdout
    assert b"Verified assertion" in result.stdout
