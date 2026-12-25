# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run the real hook and CI classifier against a disposable Git index."""

import os
from pathlib import Path
import subprocess


SCRIPTS = Path(__file__).resolve().parents[1]


def test_pre_commit_uses_only_staged_paths(tmp_path, monkeypatch):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)

    def hook(status=0):
        result = subprocess.run([SCRIPTS / "hooks/pre-commit"], cwd=tmp_path,
                                capture_output=True, text=True)
        assert result.returncode == status, result.stderr
        return result.stdout.splitlines()

    git("init", "-q")
    source = tmp_path / "main.rs"
    source.write_text("fn main() {}\n")
    git("add", "main.rs")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", "base")

    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/ci").symlink_to(SCRIPTS / "ci")
    (tmp_path / "scripts/build.sh").write_text("echo build\n")
    monkeypatch.setenv("CFBK_TZ_OUT", str(tmp_path))
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    for name, body in (("betterleaks", 'echo "$*"; exit "${SCAN_STATUS:-0}"'),
                       ("cargo", 'echo "$1"'), ("python3", "echo impact")):
        tool = tmp_path / name
        tool.write_text(f"#!/bin/sh\n{body}\n")
        tool.chmod(0o755)

    scan = ["git --pre-commit --staged --config .betterleaks.toml --redact --no-banner"]
    full = scan + ["fmt", "clippy", "build", "clippy", "clippy", "impact"]
    assert hook() == full  # No staged paths.
    source.write_text("fn changed() {}\n")
    (tmp_path / "README.md").write_text("Docs\n")
    git("add", "README.md")
    assert hook() == scan  # The Rust edit is still unstaged.
    monkeypatch.setenv("SCAN_STATUS", "1")
    assert hook(status=1) == scan
    monkeypatch.delenv("SCAN_STATUS")
    git("add", "main.rs")
    assert hook() == full
    git("restore", "--source=HEAD", "--staged", "--worktree", "main.rs")
    git("mv", "main.rs", "example.md")
    assert hook() == full  # The source of a rename counts too.
