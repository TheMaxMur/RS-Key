# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Check the commands developers copy from the Lab guides."""

from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/lab"))
import lab


def test_documented_commands(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in ("tests.tar", "combined.elf", "rsk-emu", "old", "new"):
        (tmp_path / name).write_bytes(b"\x7fELF")
    for directory in ("fixtures", "exported/native", "clients"):
        (tmp_path / directory).mkdir(parents=True)
    guides = [*(ROOT / "docs/lab").glob("*.md"), *(ROOT / "tools/lab/examples").rglob("README.md")]
    count = 0
    for guide in guides:
        for block in re.findall(r"```sh\n(.*?)```", guide.read_text(), re.DOTALL):
            for line in block.replace("\\\n", " ").splitlines():
                if line.startswith("rs-key-lab "):
                    lab.parse(shlex.split(line)[1:])
                    count += 1
    assert count >= 20


def test_standalone_examples_parse():
    for path in (ROOT / "tools/lab/examples").rglob("*"):
        if path.suffix == ".py":
            compile(path.read_text(), str(path), "exec")
        elif path.suffix == ".sh":
            subprocess.run(["bash", "-n", path], check=True)
