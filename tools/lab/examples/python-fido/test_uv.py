# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run from the example directory with a prepared display key."""

import os
from pathlib import Path
import tomllib

from rs_key_lab import StaleRequest, expect


def skip_onboarding(rskey):
    first = rskey.wait_for_prompt()
    if first.kind == "selection":
        try:
            rskey.selection("onboarding").choose("skip", request=first.request)
        except StaleRequest:
            # The client's access request can replace onboarding before the tap.
            current = rskey.wait_for_prompt()
            if (current.session, current.attachment, current.kind, current.purpose) != (
                    first.session, first.attachment, "confirmation", "hold"):
                raise


def test_display(rskey_session, rskey):
    source = Path(__file__).with_name("check.py").read_text()
    with Path(os.environ["LAB_TEST_INPUT"]).open("rb") as stream:
        test_pin = tomllib.load(stream)["login"]
    with rskey.expect_event("ready", timeout=rskey_session.timeout):
        run = rskey_session.exec(["python3", "-c", source, "uv"])

    skip_onboarding(rskey)
    for action in ("save", "hold"):
        rskey.confirmation("hold").hold()
        with rskey.expect_prompt("confirmation", purpose=action):
            rskey.pin("fido").enter(test_pin)
        rskey.confirmation(action).approve()

    result, = expect(run).to_succeed()
    assert b"Verified on-device UV" in result.stdout
    assert b"Verified assertion" in result.stdout
