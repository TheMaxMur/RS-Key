# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the scanner's build row, including real boot-metadata link failures."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/build-split-peripheral.sh"
TARGET = "thumbv8m.main-none-eabihf"


@pytest.fixture
def build(tmp_path):
    script = tmp_path / "scripts/build-split-peripheral.sh"
    script.parent.mkdir()
    shutil.copyfile(SCRIPT, script)
    tools = tmp_path / "bin"
    tools.mkdir()
    tool = tools / "cargo"
    tool.write_text('''#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
import json, os, pathlib, sys
args = sys.argv[1:]
pathlib.Path(os.environ["BUILD_LOG"]).write_text(json.dumps(args))
if os.environ.get("FAIL_CARGO"):
    sys.exit(42)
out = pathlib.Path(args[args.index("--target-dir") + 1])
image = out / "thumbv8m.main-none-eabihf/release/firmware-split"
image.parent.mkdir(parents=True, exist_ok=True)
image.write_bytes(b"fresh scanner ELF")
''')
    tool.chmod(0o755)
    tool = tools / "picotool"
    tool.write_text('''#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
import os, pathlib, sys
pathlib.Path(os.environ["CONVERT_LOG"]).write_text("called")
if os.environ.get("FAIL_CONVERT"):
    sys.exit(43)
assert sys.argv[1:5] == ["uf2", "convert", "-t", "elf"]
pathlib.Path(sys.argv[-1]).write_bytes(b"UF2:" + pathlib.Path(sys.argv[-2]).read_bytes())
''')
    tool.chmod(0o755)
    out = tmp_path / "images with spaces"
    log = tmp_path / "cargo.json"
    converted = tmp_path / "convert.log"

    def run(**knobs):
        env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
               "RSK_SPLIT_OUT": str(out), "BUILD_LOG": str(log),
               "CONVERT_LOG": str(converted), **knobs}
        result = subprocess.run(["bash", str(script)], env=env, text=True,
                                capture_output=True, check=False)
        return result, out, json.loads(log.read_text()), converted

    return run


def test_target_profile_and_fresh_artifacts_are_explicit(build):
    result, out, args, converted = build()
    assert result.returncode == 0, result.stderr
    assert args[:3] == ["build", "--locked", "--release"]
    assert args[args.index("--target") + 1] == TARGET
    assert args[args.index("-p") + 1] == "firmware-split"
    assert (out / "peripheral.elf").read_bytes() == b"fresh scanner ELF"
    assert (out / "peripheral.uf2").read_bytes() == b"UF2:fresh scanner ELF"
    assert converted.exists()


def test_a_failed_compile_does_not_run_the_converter(build):
    result, out, _args, converted = build(FAIL_CARGO="1")
    assert result.returncode == 42
    assert not converted.exists()
    assert not (out / "peripheral.uf2").exists()


def test_a_failed_conversion_cannot_report_success(build):
    result, out, _args, converted = build(FAIL_CONVERT="1")
    assert result.returncode == 43
    assert converted.exists()
    assert not (out / "peripheral.uf2").exists()


def actual_failure(tmp_path, extra_flags, message):
    env = {key: value for key, value in os.environ.items()
           if key not in ("CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS")}
    env.update(RSK_SPLIT_OUT=str(tmp_path / "images"), CARGO_BUILD_JOBS="2",
               RUSTFLAGS="-C link-arg=--nmagic -C link-arg=-Tlink.x "
                         "-C target-cpu=cortex-m33 " + extra_flags)
    result = subprocess.run(["bash", str(SCRIPT)], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=180, check=False)
    assert result.returncode != 0, "an unbootable scanner image built successfully"
    assert message in result.stdout + result.stderr, result.stdout + result.stderr
    assert not (tmp_path / "images/peripheral.uf2").exists()


def test_the_actual_build_row_refuses_a_missing_image_def(tmp_path):
    actual_failure(tmp_path, '--cfg feature="imagedef-none"',
                   "Piantor peripheral is missing its RP2350 IMAGE_DEF")


def test_the_actual_build_row_refuses_a_block_outside_the_boot_window(tmp_path):
    actual_failure(tmp_path, "-C link-arg=--section-start=.start_block=0x10002000",
                   "Piantor IMAGE_DEF is outside the bootrom search window")
