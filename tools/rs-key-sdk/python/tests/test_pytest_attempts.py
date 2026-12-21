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


def test_skip_after_attaching_finishes_the_interval(tmp_path, monkeypatch):
    from contextlib import nullcontext

    from rs_key.integrations import pytest as plugin

    opts = SimpleNamespace(rskey_socket=tmp_path, rskey_trace="off", rskey_require=[])
    for field in ("store restore profile image auto secrets features export_only revision build_id cache offline").split():
        setattr(opts, "rskey_" + field, None)
    status = SimpleNamespace(session="session", seq=42, capabilities=SimpleNamespace(backend="native", actions=[]))
    owner = nullcontext(SimpleNamespace(status=lambda: status))
    monkeypatch.setattr(plugin.Emulator, "attach", lambda _: owner)
    marker = SimpleNamespace(args=("frame", "no panel"))
    node = SimpleNamespace(user_properties=[], nodeid="test.py::test[private-value]", iter_markers=lambda _: [marker])
    req = SimpleNamespace(config=SimpleNamespace(option=opts), node=node, param="native")
    with pytest.raises(pytest.skip.Exception):
        next(plugin.rskey.__wrapped__(req, tmp_path))
    props = dict(node.user_properties)
    assert props["rs-key"] == props["rs-key-start"] + "-42"
    assert props["rs-key-test"] and "private-value" not in repr(props)
