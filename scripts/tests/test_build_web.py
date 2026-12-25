# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Drive the web build with disposable tool outputs and a local boot ROM."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def build(tmp_path):
    script = tmp_path / "scripts/build-web.sh"
    script.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/build-web.sh", script)
    for name in ("tools/emu/web/static/index.html", "tools/emu/packaging/rsk-emu.svg", "LICENSE"):
        dest = tmp_path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, dest)
    roms = tmp_path / "roms/rp2350"
    roms.mkdir(parents=True)
    (roms / "bootrom-combined.bin").write_bytes(b"ROM")
    (roms / "bootrom-combined.bin.sha256").write_text(hashlib.sha256(b"ROM").hexdigest())
    (roms / "LICENSE.TXT").write_text("ROM license")
    manifest = tmp_path / "crates/board/Cargo.toml"
    (tmp_path / "metadata.json").write_text(json.dumps({
        "packages": [{"name": "rp2350-emu", "manifest_path": str(manifest)}],
    }))
    tools = tmp_path / "bin"
    tools.mkdir()
    for name, body in {
        "cargo": """
echo "$@" >> cargo.log
if [[ $1 == metadata ]]; then cat metadata.json; fi
""",
        "wasm-bindgen": """
while [[ $1 != --out-dir ]]; do shift; done
echo js > "$2/rsk_emu.js"
echo wasm > "$2/rsk_emu_bg.wasm"
""",
        "wasm-opt": """
if [[ $FAIL_OPT == yes ]]; then exit 13; fi
echo optimized > "$4"
""",
    }.items():
        tool = tools / name
        tool.write_text("#!/usr/bin/env bash\nset -eu\n" + body)
        tool.chmod(0o755)
    out = tmp_path / "output"
    out.mkdir()

    def run(fail_opt=False):
        env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}",
                   FAIL_OPT="yes" if fail_opt else "no")
        return subprocess.run(["bash", script, out], cwd=tmp_path, env=env, text=True,
                              capture_output=True, check=False)

    return out, run


def test_publishes_the_optimized_module_with_the_rom_and_licenses(build):
    out, run = build
    result = run()
    assert result.returncode == 0, result.stderr
    assert (out / "rsk_emu_bg.wasm").read_text().strip() == "optimized"
    assert (out / "rsk_emu.js").read_text().strip() == "js"
    assert (out / "bootrom.bin").read_bytes() == b"ROM"
    assert (out / "bootrom-LICENSE.txt").read_text() == "ROM license"
    assert (out / "LICENSE.txt").read_bytes() == (ROOT / "LICENSE").read_bytes()
    assert (out / "index.html").read_bytes() == (ROOT / "tools/emu/web/static/index.html").read_bytes()


def test_build_and_rom_lookup_use_the_same_locked_target(build):
    out, run = build
    result = run()
    assert result.returncode == 0, result.stderr
    compiled, metadata = (out.parent / "cargo.log").read_text().splitlines()
    for args, flag in ((compiled, "--target"), (metadata, "--filter-platform")):
        assert "--locked" in args.split()
        assert flag + " wasm32-unknown-unknown" in args
        assert "--manifest-path " + str(out.parent / "tools/emu/web/Cargo.toml") in args
    assert "--release" in compiled.split()


def test_a_changed_rom_fails_before_publication(build):
    out, run = build
    (out.parent / "roms/rp2350/bootrom-combined.bin").write_bytes(b"other")
    result = run()
    assert result.returncode != 0
    assert "bootrom-combined.bin: FAILED" in result.stdout + result.stderr
    assert not list(out.iterdir())


def test_unrelated_directory_is_untouched(build):
    out, run = build
    (out / "mine").write_text("keep")
    result = run()
    assert result.returncode != 0
    assert "holds something other than a web build" in result.stderr
    assert (out / "mine").read_text() == "keep"
    assert not (out / "rsk_emu_bg.wasm").exists()


def test_a_failed_optimizer_preserves_the_previous_build(build):
    out, run = build
    (out / "rsk_emu_bg.wasm").write_text("old")
    assert run(fail_opt=True).returncode == 13
    assert (out / "rsk_emu_bg.wasm").read_text() == "old"


def test_rebuild_discards_stale_assets(build):
    out, run = build
    (out / "rsk_emu_bg.wasm").write_text("old")
    (out / "obsolete.js").touch()
    result = run()
    assert result.returncode == 0, result.stderr
    assert not (out / "obsolete.js").exists()
    assert (out / "rsk_emu_bg.wasm").read_text().strip() == "optimized"
