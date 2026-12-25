# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Pixel templates shared with the ELF display acceptance tests."""

from functools import lru_cache
import os
from pathlib import Path
import re

FONT = Path(os.environ["CFBK_TEST_FONT"]) if "CFBK_TEST_FONT" in os.environ else (
    Path(__file__).resolve().parents[3] / "third_party/ibm-plex/font_data.rs")

WIDTH, HEIGHT = 240, 320


def rgb565(r, g, b):
    return (r >> 3) << 11 | (g >> 2) << 5 | (b >> 3)


BG = rgb565(9, 9, 11)
FG = rgb565(250, 250, 250)
KEY_BG = rgb565(39, 39, 42)
MUTED = rgb565(212, 212, 216)
DANGER = rgb565(252, 165, 165)
SURFACE = rgb565(24, 24, 27)
ACCENT = rgb565(56, 189, 248)
ON_ACCENT = rgb565(8, 47, 73)
SUCCESS = rgb565(134, 239, 172)
SUCCESS_BG = rgb565(5, 46, 22)


def blend(fg, bg, alpha):
    def channel(shift, mask):
        return (((fg >> shift) & mask) * alpha + ((bg >> shift) & mask) * (15 - alpha) + 7) // 15
    return channel(11, 31) << 11 | channel(5, 63) << 5 | channel(0, 31)


class Font:
    """Read the public font asset, independently of the firmware's runtime state."""

    def __init__(self, role):
        source = FONT.read_text()
        data = re.search(rf"const {role}_DATA:.*?= &\[(.*?)\];", source, re.S)[1]
        self.data = bytes(int(x, 16) for x in re.findall(r"0x([0-9A-F]+)", data))
        glyphs = re.search(rf"const {role}_GLYPHS:.*?= &\[(.*?)\];", source, re.S)[1]
        self.glyphs = [dict((k, int(v)) for k, v in re.findall(r"(\w+): (-?\d+)", glyph))
                       for glyph in re.findall(r"Glyph \{(.*?)\}", glyphs, re.S)]
        metrics = re.search(rf"const {role}: Font = Font \{{(.*?)\}};", source, re.S)[1]
        self.ascent = int(re.search(r"ascent: (\d+)", metrics)[1])
        self.descent = int(re.search(r"descent: (\d+)", metrics)[1])

    @lru_cache(maxsize=128)
    def raster(self, text):
        pixels, pen, right = {}, 0, 0
        for char in text:
            glyph = self.glyphs[ord(char) - 32]
            for y in range(glyph["height"]):
                for x in range(glyph["width"]):
                    i = y * glyph["width"] + x
                    packed = self.data[glyph["offset"] + i // 2]
                    alpha = (packed >> 4) if i % 2 == 0 else packed & 15
                    point = pen + glyph["left"] + x, glyph["top"] + y
                    pixels[point] = max(pixels.get(point, 0), alpha)
            right = max(right, pen + glyph["left"] + glyph["width"])
            pen += glyph["advance"]
        return max(pen, right), pixels

    def at(self, frame, text, center, fg=FG, bg=BG):
        width, pixels = self.raster(text)
        x0 = center[0] - width // 2
        baseline = center[1] + (self.ascent - self.descent) // 2
        return all(frame[(baseline + y) * WIDTH + x0 + x] == blend(fg, bg, alpha)
                   for (x, y), alpha in pixels.items())

    def find(self, frame, text, region=(0, 0, WIDTH, HEIGHT), fg=FG, bg=BG):
        width, pixels = self.raster(text)
        active = [(x, y, blend(fg, bg, alpha)) for (x, y), alpha in pixels.items() if alpha]
        if not active:
            raise ValueError("empty text template")
        anchor = max(active, key=lambda pixel: pixel[2])
        first_y, last_y = min(y for _, y in pixels), max(y for _, y in pixels)
        for baseline in range(region[1] - first_y, region[3] - last_y):
            for left in range(region[0], region[2] - width + 1):
                ax, ay, color = anchor
                if frame[(baseline + ay) * WIDTH + left + ax] != color:
                    continue
                if all(frame[(baseline + y) * WIDTH + left + x] == color for x, y, color in active):
                    return left, baseline
        return None


STRONG = Font("STRONG")
HEADING = Font("HEADING")
BODY = Font("BODY")
BODY_STRONG = Font("BODY_STRONG")


def keypad(frame):
    result = {}
    for row, col in [(r, c) for r in range(3) for c in range(3)] + [(3, 1)]:
        center = (49 + 71 * col, 108 + 55 * row)
        digits = [str(n) for n in range(10) if STRONG.at(frame, str(n), center, bg=KEY_BG)]
        if len(digits) != 1 or digits[0] in result:
            return None
        result[digits[0]] = center
    return result if len(result) == 10 else None


def confirm(frame):
    return (STRONG.find(frame, "Save", (90, 245, 230, 305), fg=ON_ACCENT, bg=ACCENT)
            or BODY.find(frame, "Hold to approve", (90, 245, 230, 305), fg=ON_ACCENT, bg=ACCENT))
