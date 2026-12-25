# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Compare stable onboarding frames. Masked pixels are removed before writing."""

from pathlib import Path
import struct

WIDTH, HEIGHT = 240, 320
HEADER = f"P6\n{WIDTH} {HEIGHT}\n255\n".encode()


def compare(raw: bytes, baseline: Path, *, update=False, masks=(), diff=None):
    if len(raw) != WIDTH * HEIGHT * 2:
        raise ValueError("invalid RGB565 image")
    image = bytearray(c for p, in struct.iter_unpack(">H", raw)
                      for c in ((p >> 11) * 255 // 31, ((p >> 5) & 63) * 255 // 63, (p & 31) * 255 // 31))
    for x, y, w, h in masks:
        if not (0 <= x < x + w <= WIDTH and 0 <= y < y + h <= HEIGHT):
            raise ValueError("mask outside screen")
        for line in range(y, y + h):
            start = (line * WIDTH + x) * 3
            image[start:start + w * 3] = bytes(w * 3)
    if update:
        baseline.write_bytes(HEADER + image)
        return
    expected = baseline.read_bytes()
    if not expected.startswith(HEADER) or len(expected) != len(HEADER) + len(image):
        raise ValueError("invalid screen baseline")
    expected = expected[len(HEADER):]
    if expected != image:
        if diff:
            delta = bytes(abs(a - b) for a, b in zip(expected, image))
            with diff.open("xb") as target:
                target.write(HEADER + delta)
        raise AssertionError("onboarding screen differs from the baseline")
