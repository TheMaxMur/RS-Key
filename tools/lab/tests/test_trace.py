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
