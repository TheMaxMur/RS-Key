# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

from types import SimpleNamespace

import pytest

from rs_key.integrations.pytest import _finish_attempt


@pytest.mark.parametrize("setup,call,teardown,keep", [
    ("passed", "passed", "passed", False),
    ("passed", "skipped", "passed", False),
    ("passed", "failed", "passed", True),
    ("passed", "passed", "failed", True),
    ("failed", None, "passed", True),
    ("passed", "rerun", "passed", True),
])
def test_retention_uses_the_entire_attempt(tmp_path, setup, call, teardown, keep):
    path = tmp_path / "session"
    path.mkdir()
    for name in ("index.html", "trace.zip", "report.json"):
        (path / name).touch()
    item = SimpleNamespace(_rskey_record=("retain-on-failure", tmp_path, path.name, path))
    for when, outcome in (("setup", setup), ("call", call), ("teardown", teardown)):
        if outcome is None:
            continue
        assert path.exists()
        report = SimpleNamespace(when=when, outcome=outcome, user_properties=[], sections=[])
        _finish_attempt(item, report)
    assert path.exists() == keep
    assert not hasattr(item, "_rskey_record")
    assert [name for name, _ in report.user_properties] == (["rs-key-report", "rs-key-trace"] if keep else [])


def test_missing_recording_leaves_the_test_verdict_alone(tmp_path):
    item = SimpleNamespace(_rskey_record=("on", tmp_path, "session", tmp_path / "session"), _rskey_failed=True)
    report = SimpleNamespace(when="teardown", outcome="failed", user_properties=[], sections=[])
    _finish_attempt(item, report)
    assert report.outcome == "failed"
    assert report.user_properties[0][0] == "rs-key-export-error"
