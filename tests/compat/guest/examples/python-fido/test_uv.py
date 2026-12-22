# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run from the example directory with a prepared display key."""

import os
from pathlib import Path
import tomllib

from rs_key import StaleRequest
import subprocess
import sys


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


def test_display(rskey):
    source = Path(__file__).with_name("check.py").read_text()
    with Path(os.environ["RSK_TEST_INPUT"]).open("rb") as stream:
        test_pin = tomllib.load(stream)["login"]
    skip_onboarding(rskey)
    env = dict(os.environ, RSK_TEST_HID=rskey.wait().hid)
    env.pop("RSK_TEST_LIVE_HID", None)
    with subprocess.Popen([sys.executable, "-c", source, "uv"], env=env, stdout=subprocess.PIPE) as run:
        try:
            for action in ("save", "hold"):
                rskey.confirmation("hold").hold()
                with rskey.expect_prompt("confirmation", purpose=action):
                    rskey.pin("fido").enter(test_pin)
                rskey.confirmation(action).approve()
            output, _ = run.communicate(timeout=90)
        finally:
            if run.poll() is None:
                run.terminate()
        assert run.returncode == 0
        assert b"Verified on-device UV" in output
        assert b"Verified assertion" in output
