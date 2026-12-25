# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

import subprocess
import sys

import pytest
import yaml

import gate_lines
import generate_ui_themes as themes


def test_palette_check_rejects_stale_data(tmp_path):
    script = themes.ROOT / "scripts/generators/generate_ui_themes.py"
    command = [sys.executable, str(script), "--check"]
    subprocess.run(command, check=True)
    source = tmp_path / "scripts/generators"
    source.mkdir(parents=True)
    (source / script.name).write_text(script.read_text())
    (tmp_path / "third_party").mkdir()
    (tmp_path / "third_party/base16").symlink_to(themes.ASSETS)
    output = tmp_path / themes.OUTPUT.relative_to(themes.ROOT)
    output.parent.mkdir(parents=True)
    output.write_text(themes.OUTPUT.read_text().replace("Nord", "Stale"))
    command[1] = str(source / script.name)
    result = subprocess.run(command, text=True, capture_output=True)
    assert result.returncode == 1
    assert "Stale theme data" in result.stderr
    subprocess.run([*command[:2], "--write"], check=True)
    assert output.read_bytes() == themes.OUTPUT.read_bytes()


@pytest.mark.parametrize("value", [None, "red", "#12gg00", "#12345678"])
def test_missing_or_invalid_base16_token(tmp_path, value):
    data = yaml.safe_load((themes.ASSETS / "nord.yml").read_text())
    if value is None:
        del data["palette"]["base0D"]
    else:
        data["palette"]["base0D"] = value
    path = tmp_path / "test.yml"
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValueError, match="base0D"):
        themes.read_scheme(path)


def test_invalid_yaml_and_duplicate_ids(tmp_path):
    path = tmp_path / "bad.yml"
    path.write_text("[")
    with pytest.raises(yaml.YAMLError):
        themes.read_scheme(path)
    with pytest.raises(ValueError, match="duplicate theme ID"):
        themes.generate((*themes.THEMES, themes.THEMES[1]))


def test_panel_contrast():
    assert themes.contrast(themes.WHITE, themes.BLACK) == 21
    assert themes.contrast((7, 3, 7), themes.BLACK) == 1
    backgrounds = set()
    for _, _, _, source in themes.THEMES:
        if source is None or source in ("light", "dark"):
            continue
        p = themes.palette(source)
        backgrounds.add(themes.rust_rgb(p["bg"]))
        for surface in ("bg", "surface", "key_bg", "chip", "badge_blue"):
            for ink in ("text", "muted", "caption", "accent", "danger", "success", "warn"):
                assert themes.contrast(p[ink], p[surface]) >= 4.5
        for fill in ("accent_fill", "danger_fill", "hold_on_blue", "hold_on_red"):
            assert themes.contrast(p["on_fill"], p[fill]) >= 4.5
        assert themes.contrast(p["key_bg"], p["border_key"]) >= 3
    assert len(backgrounds) == len(themes.THEMES) - 3


@pytest.mark.parametrize("source", ["light", "dark"])
def test_cofob_panel_contrast(source):
    p = themes.palette(source)
    for surface in ("bg", "surface", "key_bg"):
        for ink in ("text", "muted", "accent", "danger", "success", "warn"):
            assert themes.contrast(p[ink], p[surface]) >= 4.5
    for ink, base, progress in (("on_fill", "accent_fill", "hold_on_blue"),
                                ("on_danger", "danger_fill", "hold_on_red")):
        assert themes.contrast(p[ink], p[base]) >= 4.5
        assert themes.contrast(p[ink], p[progress]) >= 4.5
        assert p[base] != p[progress]


def test_check_sh_runs_the_row():
    text = (themes.ROOT / "scripts/check.sh").read_text()
    assert gate_lines.runs(text, "scripts/generators/generate_ui_themes.py --check")
