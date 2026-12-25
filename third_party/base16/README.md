<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Adding a display theme

The YAML palettes come from [Tinted Theming at 6f92e2d](https://github.com/tinted-theming/schemes/tree/6f92e2d42f1ecff784a7a7b2e1dc9da00a97b8b6/base16).
Keep the MIT licence and author fields with the data.

1. Copy a dark Base16 scheme here as `<slug>.yml`. Preserve the source
   attribution, add the MIT SPDX header and record the revision if it differs.
2. Add a row to `THEMES` in `scripts/generators/generate_ui_themes.py`. Use a new byte ID,
   a Rust variant, a short ASCII panel name and the filename stem. The panel font
   uses ASCII, so Rosé Pine appears as Rose Pine.
3. Run `nix develop -c python scripts/generators/generate_ui_themes.py --write`.
   Review the generated palette and include it with the source in the change.
4. Check the picker, PIN pad, approval and destructive prompts in the emulator.
   Check the display row for clipping. Run the normal project gates.

The generator converts the [cofob design tokens](https://design.cofob.dev/llms/foundations.md)
and Base16 palettes to panel colours and checks contrast after
RGB565 quantization. It can lighten text and darken key surfaces. The original
palette remains hand-authored to preserve its pixels.

Picker order follows the manifest. Never reuse an ID. The fifth byte of
`EF_DISPLAY` stores the ID after brightness, big-endian sleep seconds and flags.
Three-byte records omit flags and theme. Four-byte records omit only theme.
IDs 0–7 keep their original assignments. IDs 8 and 9 select cofob Dark and
cofob Light. Missing and unknown IDs select cofob Dark at boot. An older build can read its
known prefix and may discard the theme when saving settings.
