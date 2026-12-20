# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Only structured, public observations cross the trace boundary."""

from pathlib import Path
import json
import sys
from zipfile import ZipFile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import lab
import traces
from recording import generate


@pytest.mark.parametrize("exit_code", [0, 125])
def test_allowlist_and_codegen(tmp_path, exit_code, capsys):
    marker = "PRIVATE-SENTINEL"
    timeline = traces.Timeline("native", "usbip", dict(sha256=marker))
    timeline.add("ready", hid=marker, reader=marker)
    timeline.add("input", kind="pin", purpose="fido", action="enter-pin", pin=marker, request=marker)
    timeline.add("press", x=1, y=2, purpose=marker)
    timeline.add("input", kind="confirmation", purpose="hold", action="approve", frame=marker)
    timeline.add("input", kind="selection", purpose="onboarding", action="select", choice="skip")
    timeline.finish(tmp_path, "client", exit_code)
    path = tmp_path / "trace.zip"
    with ZipFile(path) as archive:
        assert set(archive.namelist()) == {"trace.json", "index.html"}
        for name in archive.namelist():
            assert marker.encode() not in archive.read(name)
    assert marker.encode() not in (tmp_path / "trace.html").read_bytes()
    rows = traces.load(path)["events"]
    assert rows[-1]["event"] == ("failed" if exit_code else "complete")
    assert not any(row["event"] == "press" for row in rows)
    for language in ("python", "pytest", "cli", "typescript"):
        text = generate(rows, language)
        assert marker not in text
        if language in ("python", "pytest"):
            compile(text, "replay", "exec")
            assert "raise NotImplementedError" in text and "test_pin" in text
        if language == "cli":
            assert "exit 1" in text and "--pin-file" in text
        if language == "typescript":
            assert "throw new Error" in text and "testPin" in text
    assert lab.run(lab.parse(["show-trace", str(path)]), {}) == 0
    assert "enter-pin" in capsys.readouterr().out


def test_trace_disabled_and_incomplete(tmp_path):
    timeline = traces.Timeline("picoem", "usbredir")
    timeline.finish(tmp_path, "client", 0, retain=True)
    assert not list(tmp_path.iterdir())
    for version in (1, 2):
        with ZipFile(tmp_path / "test.zip", "w") as archive:
            archive.writestr("trace.json", json.dumps(dict(timeline.data, version=version, events=[])))
            archive.writestr("index.html", "ignored")
        with pytest.raises(ValueError):
            traces.load(tmp_path / "test.zip")
    with pytest.raises(ValueError):
        generate([dict(event="input", kind="pin")], "cli")


def test_inspector_refuses_ci(monkeypatch):
    monkeypatch.setenv("CI", "true")
    with pytest.raises(ValueError, match="CI"):
        lab.run(lab.parse(["inspect"]), {})

@pytest.mark.parametrize("code", [0, 125])
def test_truncated_trace_retains_outcome(tmp_path, code, capsys):
    timeline = traces.Timeline("native", "usbip")
    for step in range(traces.LIMIT + 10):
        timeline.add("ready", step=step, hid="/private")
    timeline.finish(tmp_path, "client", code)
    path = tmp_path / "trace.zip"
    rows = traces.load(path)["events"]
    assert len(rows) == traces.LIMIT
    assert rows[-2]["event"] == "overflow"
    assert rows[-1]["code"] == code
    assert rows[-1]["event"] == ("failed" if code else "complete")
    assert traces.show(path) == 0
    assert "truncated" in capsys.readouterr().out
    with pytest.raises(ValueError, match="truncated"):
        traces.show(path, "python")
    report = (tmp_path / "trace.html").read_text()
    assert "truncated" in report and "/private" not in report and 'href="#s2"' in report


def test_archived_incomplete_trace_is_diagnostic_only(tmp_path, capsys):
    path = tmp_path / "old.zip"
    timeline = traces.Timeline("native", "usbip")
    timeline.add("overflow")
    with ZipFile(path, "x") as archive:
        archive.writestr("trace.json", json.dumps(timeline.data))
        archive.writestr("index.html", "ignored")
    with pytest.raises(ValueError, match="incomplete"):
        traces.load(path)
    assert traces.show(path) == 0
    assert "incomplete" in capsys.readouterr().out
    with pytest.raises(ValueError):
        traces.show(path, "python")

def test_failed_archive_does_not_leave_private_or_partial_files(tmp_path, monkeypatch):
    marker = "CLIENT-PRIVATE-SENTINEL"
    timeline = traces.Timeline("native", "usbip")
    timeline.add("input", pin=marker, choice=marker, action="enter-pin", frame=marker)
    original = ZipFile.writestr

    def interrupt(archive, name, data):
        assert marker not in data and marker not in name
        original(archive, name, data)
        if name == "index.html":
            raise OSError("no space")

    monkeypatch.setattr(ZipFile, "writestr", interrupt)
    with pytest.raises(OSError, match="no space"):
        timeline.finish(tmp_path, "lost", 125)
    assert not list(tmp_path.iterdir())
