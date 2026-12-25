# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Compile the vendored Base16 palettes into native trusted-display colours."""

import argparse
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "third_party/base16"
OUTPUT = ROOT / "crates/cfbk-ui/src/theme_data.rs"

# IDs are persisted independently of picker order.
THEMES = (
    (8, "CofobDark", "cofob Dark", "dark"),
    (9, "CofobLight", "cofob Light", "light"),
    (2, "Nord", "Nord", "nord"),
    (0, "Original", "cfb-Key Original", None),
    (1, "CatppuccinMocha", "Catppuccin Mocha", "catppuccin-mocha"),
    (3, "GruvboxDark", "Gruvbox Dark", "gruvbox-dark-hard"),
    (4, "TokyoNightDark", "Tokyo Night Dark", "tokyo-night-dark"),
    (5, "RosePine", "Rose Pine", "rose-pine"),
    (6, "SolarizedDark", "Solarized Dark", "solarized-dark"),
    (7, "TomorrowNight", "Tomorrow Night", "tomorrow-night"),
)
WHITE = (255, 255, 255)
BLACK = (0, 0, 0)


def read_scheme(path):
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict) or data.get("system") != "base16":
        raise ValueError(f"{path}: expected Base16")
    palette = data.get("palette")
    colors = []
    for i in range(16):
        key = f"base{i:02X}"
        value = palette.get(key) if isinstance(palette, dict) else None
        if not isinstance(value, str) or not re.fullmatch("#[0-9a-fA-F]{6}", value):
            raise ValueError(f"{path}: invalid {key}")
        colors.append(tuple(bytes.fromhex(value[1:])))
    return colors


def mix(a, b, percent):
    return tuple((x * (100 - percent) + y * percent + 50) // 100 for x, y in zip(a, b))


def luminance(color):
    def linear(channel):
        if channel <= 0.04045:
            return channel / 12.92
        return ((channel + 0.055) / 1.055) ** 2.4

    r, g, b = color
    return 0.2126 * linear((r >> 3) / 31) + 0.7152 * linear((g >> 2) / 63) + 0.0722 * linear((b >> 3) / 31)


def contrast(a, b):
    low, high = sorted((luminance(a), luminance(b)))
    return (high + 0.05) / (low + 0.05)


def readable(color, backgrounds, minimum=4.5):
    for amount in range(101):
        candidate = mix(color, WHITE, amount)
        if all(contrast(candidate, bg) >= minimum for bg in backgrounds):
            return candidate
    raise ValueError(f"unreadable colour {color} on {backgrounds}")


def derive(b):
    bg, surface, key = b[:3]
    # Terminal selection backgrounds can be too bright for key labels.
    if contrast(b[5], key) < 4.5:
        key = mix(surface, key, 25)
    danger, warn, success, accent = b[8], b[10], b[11], b[13]
    dark = mix(bg, key, 40)
    shades = [mix(bg, c, 12) for c in (danger, warn, success, accent)]
    badge = mix(bg, accent, 18)
    surfaces = [bg, surface, key, dark, badge, *shades]

    def ink(color):
        return readable(color, surfaces)

    primary, destructive = ink(accent), ink(danger)
    fills = [primary, destructive, mix(primary, WHITE, 32), mix(destructive, WHITE, 32)]
    label = max((BLACK, WHITE), key=lambda c: min(contrast(c, f) for f in fills))
    if any(contrast(label, f) < 4.5 for f in fills) or primary == destructive:
        raise ValueError("invalid action colours")
    return dict(
        bg=bg, surface=surface, key_bg=key, key_dark=dark, chip=key,
        text=ink(b[5]), text_2=ink(b[6]), muted=ink(b[4]), grey=ink(b[4]),
        faint=ink(b[3]), caption=ink(b[3]), accent=primary, accent_fill=primary,
        accent_text=ink(b[14]), danger=destructive, danger_fill=destructive,
        warn=ink(warn), success=ink(success), ok=ink(success),
        border_card=b[3], divider=b[3], border_key=readable(b[3], [bg, key], 3),
        tint_blue=shades[3], badge_blue=badge, border_field=primary,
        border_update=ink(b[14]), danger_bg=shades[0], danger_border=destructive,
        warn_bg=shades[1], warn_border=ink(warn), success_bg=shades[2],
        hold_on_blue=fills[2], hold_on_red=fills[3], on_fill=label, on_danger=label,
        breathe=[ink(mix(b[4], WHITE, p)) for p in (40, 30, 20, 10, 0)],
    )


# https://design.cofob.dev/llms/foundations.md (0.6.0), light then dark.
COFOB = {
    "bg": ("ffffff", "09090b"),  # canvas
    "surface": ("fafafa", "18181b"),  # surface
    "key_bg": ("ffffff", "27272a"),  # surface-raised
    "key_dark": ("f4f4f5", "27272a"),  # surface-muted
    "chip": ("e0f2fe", "082f49"),  # accent-soft
    "text": ("18181b", "fafafa"),  # text-strong
    "text_2": ("27272a", "e4e4e7"),  # text
    "muted": ("52525b", "d4d4d8"),  # text-muted
    "grey": ("52525b", "d4d4d8"),  # text-muted
    "faint": ("71717a", "a1a1aa"),  # text-subtle
    "caption": ("71717a", "a1a1aa"),  # text-subtle
    "accent": ("0369a1", "38bdf8"),  # accent
    "accent_fill": ("0369a1", "38bdf8"),  # accent
    "accent_text": ("0369a1", "7dd3fc"),  # info
    "danger": ("b91c1c", "fca5a5"),  # danger
    "danger_fill": ("b91c1c", "b91c1c"),  # danger-solid
    "warn": ("854d0e", "fde047"),  # warning
    "success": ("166534", "86efac"),  # success
    "ok": ("166534", "86efac"),  # success
    "border_card": ("e4e4e7", "3f3f46"),  # border
    "divider": ("e4e4e7", "3f3f46"),  # border
    "border_key": ("a1a1aa", "71717a"),  # border-strong
    "tint_blue": ("e0f2fe", "082f49"),  # accent-soft
    "badge_blue": ("bae6fd", "0c4a6e"),  # accent-soft-hover
    "border_field": ("0284c7", "38bdf8"),  # focus
    "border_update": ("7dd3fc", "0284c7"),  # info-border
    "danger_bg": ("fef2f2", "450a0a"),  # danger-surface
    "danger_border": ("fca5a5", "b91c1c"),  # danger-border
    "warn_bg": ("fefce8", "422006"),  # warning-surface
    "warn_border": ("fde047", "a16207"),  # warning-border
    "success_bg": ("f0fdf4", "052e16"),  # success-surface
    "hold_on_blue": ("082f49", "bae6fd"),  # accent-active
    "hold_on_red": ("991b1b", "991b1b"),  # danger-solid-hover
    "on_fill": ("ffffff", "082f49"),  # accent-contrast
    "on_danger": ("ffffff", "ffffff"),  # danger-contrast
}


def palette(source):
    if source not in ("light", "dark"):
        return derive(read_scheme(ASSETS / f"{source}.yml"))
    colors = {k: tuple(bytes.fromhex(pair[source == "dark"])) for k, pair in COFOB.items()}
    colors["breathe"] = [mix(colors["text"], colors["caption"], p) for p in (0, 25, 50, 75, 100)]
    return colors


def rust_rgb(color):
    return "rgb(%d, %d, %d)" % color


def generate(themes=THEMES):
    ids = [row[0] for row in themes]
    if len(set(ids)) != len(ids) or any(not 0 <= i <= 255 for i in ids):
        raise ValueError("invalid or duplicate theme ID")
    lines = [
        "// SPDX-License-Identifier: AGPL-3.0-only",
        "// Copyright (C) 2026 cfb-Key contributors",
        "",
        "// Generated by scripts/generators/generate_ui_themes.py from cofob and Base16.",
        "use super::*;",
        "",
        "#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]",
        "#[repr(u8)]",
        "pub enum ThemeId {",
    ]
    for i, variant, _, _ in themes:
        if variant == "CofobDark":
            lines.append("    #[default]")
        lines.append(f"    {variant} = {i},")
    lines.extend(["}", "", "impl ThemeId {", "    pub const ALL: &[Self] = &["])
    for _, variant, _, _ in themes:
        lines.append(f"        Self::{variant},")
    lines.extend(["    ];", "", "    pub fn from_byte(id: u8) -> Self {", "        match id {"])
    for i, variant, _, _ in themes:
        if variant != "CofobDark":
            lines.append(f"            {i} => Self::{variant},")
    lines.extend(["            _ => Self::default(),", "        }", "    }", ""])
    lines.extend(["    pub fn palette(self) -> &'static Palette {", "        match self {"])
    for _, variant, _, _ in themes:
        lines.append(f"            Self::{variant} => &{variant.upper()},")
    lines.extend(["        }", "    }", "}"])
    for _, variant, name, source in themes:
        if source is None:
            continue
        lines.extend(["", f"static {variant.upper()}: Palette = Palette {{", f"    id: ThemeId::{variant},", f'    name: "{name}",'])
        for field, value in palette(source).items():
            if field == "breathe":
                lines.append("    breathe: [")
                lines.extend(f"        {rust_rgb(c)}," for c in value)
                lines.append("    ],")
            else:
                lines.append(f"    {field}: {rust_rgb(value)},")
        lines.append("};")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    generated = generate()
    if args.write:
        OUTPUT.write_text(generated)
    elif not OUTPUT.exists() or OUTPUT.read_text() != generated:
        raise SystemExit("Stale theme data. Run python scripts/generators/generate_ui_themes.py --write")


if __name__ == "__main__":
    main()
