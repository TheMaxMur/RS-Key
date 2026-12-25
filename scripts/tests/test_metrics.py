# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Exercise the coverage command's missing-evidence exits through its shell entry."""

import json
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

import gate_lines

ROOT = Path(__file__).resolve().parents[2]
CARGO = r'''
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
mode = os.environ["METRICS_FIXTURE"]
if args[0] == "metadata":
    features = ["always-uv"] if "firmware/always-uv" in args else []
    print(json.dumps({"packages": [{"id": "fido", "name": "cfbk-fido"}],
                      "resolve": {"nodes": [{"id": "fido", "features": features}]}}))
    print("metadata diagnostics belong on stderr", file=sys.stderr)
elif args[:2] == ["llvm-cov", "report"]:
    if "--lcov" in args:
        Path(args[args.index("--output-path") + 1]).write_text("TN:\nend_of_record\n")
    else:
        Path(args[args.index("--output-dir") + 1]).mkdir()
elif args[0] == "llvm-cov":
    if mode == "command-failure":
        print("fixture test execution failed")
        sys.exit(101)
    print(f"test result: ok. {0 if mode == 'no-tests' else 1} passed; 0 failed;")
    count = 0 if mode == "empty-report" else 1
    report = {"data": [{"files": [] if count == 0 else [{"filename": "fixture.rs"}],
                        "totals": {"lines": {"count": count, "covered": count}}}]}
    Path(args[args.index("--output-path") + 1]).write_text(json.dumps(report))
    if mode == "source-change":
        with Path("crates/cfbk-sdk/src/lib.rs").open("a") as source:
            source.write("\n// changed while the report was being measured\n")
else:
    raise SystemExit(f"unexpected cargo command: {args}")
'''


def run(tmp_path, mode, profile="always-uv", repository=ROOT):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    cargo = bin_dir / "cargo"
    cargo.write_text(f"#!{sys.executable}\n" + CARGO)
    cargo.chmod(0o755)
    out = tmp_path / "report"
    env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
               COVERAGE_PROFILE=profile, COVERAGE_OUT=str(out), METRICS_FIXTURE=mode)
    result = subprocess.run(["bash", str(repository / "scripts/metrics/metrics.sh"), "--coverage"],
                            cwd=repository, env=env, capture_output=True, text=True)
    return result, out


def test_profile_features_and_diagnostics_survive_the_actual_command(tmp_path):
    result, out = run(tmp_path, "present")
    assert result.returncode == 0, result.stderr
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["status"] == "complete"
    assert manifest["host_feature_args"] == ["cfbk-fido/always-uv"]
    args = manifest["commands"][2]["argv"]
    assert [args[i + 1] for i, arg in enumerate(args) if arg == "--exclude"] == [
        "firmware", "firmware-ns", "cfbk-wipe"]
    assert manifest["commands"][2]["argv"].count("cfbk-fido/always-uv") == 1
    assert "stderr" in (out / "firmware.metadata.json.stderr").read_text()


@pytest.mark.parametrize("mode,message,status", [
    ("no-tests", "no executed tests", "incomplete"),
    ("empty-report", "missing coverage evidence", "incomplete"),
    ("command-failure", "coverage command failed (101)", "failed"),
])
def test_missing_evidence_is_not_a_completed_measurement(tmp_path, mode, message, status):
    result, out = run(tmp_path, mode)
    assert result.returncode != 0
    assert message in result.stderr
    assert json.loads((out / "manifest.json").read_text())["status"] == status
    assert not (out / "coverage.lcov").exists()


def test_unknown_shipping_feature_cannot_measure_default_silently(tmp_path):
    result, out = run(tmp_path, "present", "unknown-profile")
    assert result.returncode != 0
    assert "unknown firmware feature" in result.stderr
    assert not out.exists()


def checkout(tmp_path):
    repository = tmp_path / "repo"
    subprocess.run(["git", "clone", "--shared", "--no-hardlinks", str(ROOT), str(repository)],
                   check=True, capture_output=True)
    script = Path("scripts/metrics/metrics.sh")
    (repository / script.parent).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / script, repository / script)
    return repository


@pytest.mark.parametrize("staged", [False, True])
def test_staged_and_untracked_build_inputs_survive_the_actual_command(tmp_path, staged):
    repository = checkout(tmp_path)
    tracked = repository / "crates/cfbk-sdk/src/lib.rs"
    if staged:
        with tracked.open("a") as source:
            source.write("\n// staged coverage provenance fixture\n")
        subprocess.run(["git", "add", str(tracked)], cwd=repository, check=True)
    name = "crates/cfbk-sdk/src/coverage_fixture.rs"
    untracked = repository / name
    untracked.write_text("// SPDX-License-Identifier: AGPL-3.0-only\n// Copyright (C) 2026 cfb-Key contributors\nconst FIXTURE: u8 = 7;\n")
    result, out = run(tmp_path, "present", repository=repository)
    assert result.returncode == 0, result.stderr
    if staged:
        assert "staged coverage provenance fixture" in (out / "source.patch").read_text()
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["source_sha256"][name] == hashlib.sha256(untracked.read_bytes()).hexdigest()
    assert (out / "untracked" / name).is_file(), "untracked build input was not retained"
    assert (out / "untracked" / name).read_bytes() == untracked.read_bytes()
    assert manifest["rustflags"].endswith("-Zcoverage-options=condition")


def test_source_change_during_the_command_cannot_complete_a_measurement(tmp_path):
    repository = checkout(tmp_path)
    result, out = run(tmp_path, "source-change", repository=repository)
    assert result.returncode != 0
    assert "coverage source changed during measurement" in result.stderr
    assert json.loads((out / "manifest.json").read_text())["status"] == "incomplete"


def test_coverage_cache_keys_accept_every_shipping_profile(tmp_path):
    workflow = (ROOT / ".github/workflows/deep-checks.yml").read_text()
    coverage = workflow.split("\n  coverage:\n", 1)[1].split("\n  mcdc:\n", 1)[0]
    profiles = json.loads(re.findall(r"'(\[.*?\])'", coverage)[-1])
    commands = [body.removeprefix("run: ") for body, executed in gate_lines.yaml_runs(coverage)
                if executed and "GITHUB_OUTPUT" in body]
    outputs = tmp_path / "outputs"
    keys = []
    for profile in profiles:
        outputs.write_text("")
        subprocess.run(["bash", "-ec", "\n".join(commands)], check=True,
                       env=dict(os.environ, PROFILE=profile, GITHUB_OUTPUT=str(outputs)))
        key = dict(line.split("=", 1) for line in outputs.read_text().splitlines())["profile"]
        assert key and "," not in key, f"invalid cache key for {profile}"
        keys.append(key)
    assert len(keys) == len(set(keys)), "shipping profiles must have separate caches"
    for line in coverage.splitlines():
        if line.strip().startswith(("key: coverage-", "restore-keys: coverage-")):
            assert "${{ steps.cache-profile.outputs.profile }}" in line
