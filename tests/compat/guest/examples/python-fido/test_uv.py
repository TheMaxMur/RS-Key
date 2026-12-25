# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run from the example directory with a prepared display key."""

import os
from pathlib import Path
import tomllib

from cfb_key import StaleRequest
import subprocess
import sys


def skip_onboarding(cfbkey):
    first = cfbkey.wait_for_prompt()
    if first.kind == "selection":
        try:
            cfbkey.selection("onboarding").choose("skip", request=first.request)
        except StaleRequest:
            # The client's access request can replace onboarding before the tap.
            current = cfbkey.wait_for_prompt()
            if (current.session, current.attachment, current.kind, current.purpose) != (
                    first.session, first.attachment, "confirmation", "hold"):
                raise


def test_display(cfbkey):
    source = Path(__file__).with_name("check.py").read_text()
    with Path(os.environ["CFBK_TEST_INPUT"]).open("rb") as stream:
        test_pin = tomllib.load(stream)["login"]
    skip_onboarding(cfbkey)
    env = dict(os.environ, CFBK_TEST_HID=cfbkey.wait().hid)
    env.pop("CFBK_TEST_LIVE_HID", None)
    with subprocess.Popen([sys.executable, "-c", source, "uv"], env=env, stdout=subprocess.PIPE) as run:
        try:
            for action in ("save", "hold"):
                cfbkey.confirmation("hold").hold()
                with cfbkey.expect_prompt("confirmation", purpose=action):
                    cfbkey.pin("fido").enter(test_pin)
                cfbkey.confirmation(action).approve()
            output, _ = run.communicate(timeout=90)
        finally:
            if run.poll() is None:
                run.terminate()
        assert run.returncode == 0
        assert b"Verified on-device UV" in output
        assert b"Verified assertion" in output
