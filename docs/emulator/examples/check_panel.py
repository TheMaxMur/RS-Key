# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Capture or check the first-use screen on a disposable display key."""

import argparse
from pathlib import Path

from rs_key import Emulator, expect

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("backend", choices=["native", "picoem"])
parser.add_argument("baseline", type=Path)
parser.add_argument("--capture", action="store_true")
args = parser.parse_args()
if args.capture and args.baseline.exists():
    parser.error("Choose a new baseline file")

with Emulator(args.backend, board="display", export_only=True) as key:
    target = key.selection("onboarding")
    expect(target, timeout=30).to_be_visible()
    prompt = target.wait(timeout=5)
    if "skip" not in prompt.choices or "select" not in prompt.actions:
        raise RuntimeError("Missing setup choice")
    if len(key.frame(safe=True)) != 240 * 320 * 2:
        raise RuntimeError("Incomplete RGB565 frame")
    key.compare_screen(args.baseline, update=args.capture,
                       diff=Path(f"{args.baseline}.diff.ppm"))
    with key.expect_event("prompt-closed", timeout=15):
        target.choose("skip", request=prompt.request, timeout=10)
    print("Captured" if args.capture else "Matched", args.baseline)
