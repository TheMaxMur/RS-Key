# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Check standalone examples."""

import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[4]


def test_standalone_examples_parse():
    for path in (ROOT / "tests/compat/guest/examples").rglob("*"):
        if path.suffix == ".py":
            compile(path.read_text(), str(path), "exec")
        elif path.suffix == ".sh":
            subprocess.run(["bash", "-n", path], check=True)


@pytest.mark.parametrize("failure", ["", "pcsc.tar", "pytest"])
def test_linux_ci_runs_standalone_examples_with_installed_sdk(tmp_path, failure):
    workflow = (ROOT / ".github/workflows/emulator-clients.yml").read_text()
    linux = workflow.partition("\n  linux:\n")[2]
    program = ROOT / "tests/compat/guest-examples.sh"
    assert "runner: [ubuntu-24.04, ubuntu-24.04-arm]" in linux
    launcher = "$RUNNER_TEMP/launcher"
    assert f'nix build .#rsk-emu -o "{launcher}"' in linux and "rs-key-sdk^dist" in linux
    assert f'{launcher}/bin:' in linux.partition('cd "$work"')[2]
    assert "git archive HEAD:tests/compat/guest/examples" in linux
    assert "tests/compat/library_check.py" in linux and "tests/compat/smoke.sh" in linux
    assert "docker build " in linux and "*/Dockerfile" in linux
    examples = str(program.relative_to(ROOT))
    assert linux.index("[pytest]") < linux.index("docker save") < linux.index(examples)
    script = """
python() {
    echo "$@"
    [[ "$FAILED" != pytest || "$*" != *pytest* ]] || return 92
    [[ "$FAILED" != pcsc.tar || "$*" != *pcsc.tar* ]] || return 91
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
