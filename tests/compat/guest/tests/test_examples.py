# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Check CLI argument compatibility and standalone examples."""

import os
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/compat/guest"))
import lab


def test_cli_arguments(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in ("tests.tar", "combined.elf", "rsk-emu", "old", "new"):
        (tmp_path / name).write_bytes(b"\x7fELF")
    (tmp_path / "channel").mkdir(mode=0o700)
    for directory in ("fixtures", "exported/native", "clients"):
        (tmp_path / directory).mkdir(parents=True)
    fixture = Path(__file__).with_name("fixtures") / "cli-arguments.txt"
    count = 0
    for line in fixture.read_text().splitlines():
        if line and not line.startswith("#"):
            lab.parse(shlex.split(line))
            count += 1
    assert count >= 20


def test_standalone_examples_parse():
    for path in (ROOT / "tests/compat/guest/examples").rglob("*"):
        if path.suffix == ".py":
            compile(path.read_text(), str(path), "exec")
        elif path.suffix == ".sh":
            subprocess.run(["bash", "-n", path], check=True)


@pytest.mark.parametrize("failure", ["", "pcsc.tar", "pytest"])
def test_image_build_requires_installed_examples(tmp_path, failure):
    workflow = (ROOT / ".github/workflows/lab-image.yml").read_text()
    program = ROOT / "tests/compat/lab-examples.sh"
    before_push, push, _ = workflow.partition("docker push")
    assert push and str(program.relative_to(ROOT)) in before_push
    assert "rs-key-sdk^dist" in before_push and "[pytest]" in before_push
    assert "git archive HEAD:tests/compat/guest/examples" in before_push
    assert "docker build " in before_push and "*/Dockerfile" in before_push
    script = """
rs-key-lab() {
    echo "$@"
    [[ -z "$FAILED" || "$*" != *"$FAILED"* ]] || return 91
    if [[ "$*" == *"hello.tar"* ]]; then
        mkdir -p output/native runs/native/1
        echo device > output/native/device
        echo '{}' > runs/native/1/result.json
    fi
}
python() {
    echo "$@"
    [[ "$FAILED" != pytest ]] || return 92
}
source "$1"
"""
    result = subprocess.run(["bash", "-c", script, "--", program], cwd=tmp_path,
                            env=dict(os.environ, FAILED=failure), text=True, capture_output=True)
    assert result.returncode == {"": 0, "pcsc.tar": 91, "pytest": 92}[failure], result.stderr
    if failure == "pcsc.tar":
        assert "pytest" not in result.stdout
        return
    assert "-I -m pytest -v sdk --rskey-backend=both" in result.stdout
    for path in (ROOT / "tests/compat/guest/examples").glob("*/Dockerfile"):
        if path.parent.name != "sdk":
            assert f"--docker-archive {path.parent.name}.tar" in result.stdout


@pytest.mark.parametrize("session, attachment, purpose, valid", [
    ("same", 1, "hold", True),
    ("same", 2, "hold", False),
    ("other", 1, "hold", False),
    ("same", 1, "save", False),
])
def test_onboarding_replaced_by_client(monkeypatch, session, attachment, purpose, valid):
    import runpy
    from types import SimpleNamespace
    from unittest.mock import Mock

    monkeypatch.syspath_prepend(str(ROOT / "tools/rs-key-sdk/python/src"))
    from rs_key import StaleRequest

    example = runpy.run_path(str(ROOT / "tests/compat/guest/examples/python-fido/test_uv.py"))
    key = Mock()
    key.wait_for_prompt.side_effect = [
        SimpleNamespace(session="same", attachment=1, kind="selection", request="old"),
        SimpleNamespace(session=session, attachment=attachment, kind="confirmation", purpose=purpose),
    ]
    choice = key.selection.return_value.choose
    choice.side_effect = StaleRequest("stale", "prompt changed before input")
    if valid:
        example["skip_onboarding"](key)
    else:
        with pytest.raises(StaleRequest):
            example["skip_onboarding"](key)
    choice.assert_called_once_with("skip", request="old")
