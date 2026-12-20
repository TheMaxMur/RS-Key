# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""The installable emulator has no guest, container or test runner."""

from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import configuration
import emulator
from device import storage, snapshot


def test_minimal_source_set(tmp_path):
    for line in (ROOT / "emulator.files").read_text().splitlines():
        if line.endswith(".py"):
            shutil.copy(ROOT / line, tmp_path)
    subprocess.run([sys.executable, "-B", "-S", "-c",
                    "import runtime, emulator; assert emulator.parse(['start']).backend == 'native'"],
                   cwd=tmp_path, check=True)


def test_select_instance(tmp_path, monkeypatch):
    monkeypatch.setattr(emulator, "directory", lambda: tmp_path)
    (tmp_path / "a.sock").touch()
    assert emulator.parse(["status"]).control.name == "a.sock"
    (tmp_path / "b.sock").touch()
    with pytest.raises(ValueError, match="multiple keys"):
        emulator.parse(["stop"])
    assert emulator.parse(["stop", "--name", "b"]).control.name == "b.sock"
    with pytest.raises(ValueError):
        emulator.parse(["start", "--name", "../test"])


@pytest.mark.parametrize("backend", ["native", "picoem"])
def test_profile_defaults_and_explicit_auto(tmp_path, backend):
    exe = tmp_path / "artifact"
    exe.write_bytes(b"test")
    resources = dict(emu=str(exe), image=str(exe))
    for options in ([], ["--auto"]):
        args = emulator.parse(["start", "--backend", backend, *options])
        profile, _, _ = configuration.select(args, resources, [backend])
        assert profile.board == "default" and not profile.features
        assert args.manual == (not options) and not args.display
        assert args.builds[backend]["enabled"] == []


def test_exclusive_store_and_copy(tmp_path):
    source, copy = tmp_path / "source", tmp_path / "copy"
    with storage(source):
        (source / "native.store").write_bytes(b"seed")
        with pytest.raises(OSError):
            snapshot(source, copy)
    snapshot(source, copy)
    (copy / "native.store").write_bytes(b"modified")
    assert (source / "native.store").read_bytes() == b"seed"
