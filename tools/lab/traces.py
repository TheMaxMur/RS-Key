# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""A portable, allowlisted timeline. No output streams or raw panel frames."""

import html
import json
from pathlib import Path
import re
import threading
import time
from zipfile import BadZipFile, ZipFile


LIMIT = 4096
MAX_BYTES = 2 * 1024 * 1024
EVENTS = {
    "start", "prepare", "launch", "connected", "ready", "waiting", "disconnected", "power-cycle",
    "reset", "host-reset", "prompt", "prompt-closed", "cancelled", "denied", "confirmed",
    "input", "unsupported-input", "complete", "failed", "overflow",
}
ALLOWED = {
    "kind": {"presence", "selection", "confirmation", "pin"},
    "purpose": {"button", "device", "unlock", "fido", "openpgp", "piv", "save", "hold", "onboarding"},
    "action": {"touch", "approve", "deny", "enter-pin", "select"},
    "choice": {"set", "skip"},
    "outcome": {"setup", "client", "lost", "cancelled", "signal", "timeout", "error"},
}
NUMBERS = {"attachment", "code", "step", "ms"}
FLAGS = {"hid", "reader"}


def clean(event, values):
    if event not in EVENTS:
        return None
    row = {"event": event}
    for key, allowed in ALLOWED.items():
        value = values.get(key)
        if isinstance(value, str) and value in allowed:
            row[key] = value
    for key in NUMBERS:
        value = values.get(key)
        if type(value) is int and -255 <= value <= 2**53:
            row[key] = value
    for key in FLAGS:
        if key in values:
            row[key] = bool(values[key])
    return row


class Timeline:
    def __init__(self, backend, transport, build=None):
        self.start = time.monotonic_ns()
        self.lock = threading.Lock()
        self.data = dict(version=1, clock="monotonic-ms", backend=backend, transport=transport, events=[])
        self.build(build)
        self.add("start")

    def build(self, build):
        digest = (build or {}).get("sha256")
        if isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest):
            self.data["build"] = digest

    def add(self, event, **fields):
        row = clean(event, fields)
        if not row:
            return
        with self.lock:
            rows = self.data["events"]
            if len(rows) >= LIMIT:
                return
            if len(rows) == LIMIT - 1:
                row = dict(event="overflow")
            row["ms"] = (time.monotonic_ns() - self.start) // 1_000_000
            rows.append(row)

    def finish(self, root, kind, status, *, retain=False):
        if retain and not status and kind == "client":
            return
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.add("complete" if not status and kind == "client" else "failed", outcome=kind, code=status)
        report = render(self.data)
        with ZipFile(root / "trace.zip", "x") as archive:
            archive.writestr("trace.json", json.dumps(self.data))
            archive.writestr("index.html", report)
        with (root / "trace.html").open("x") as stream:
            stream.write(report)


def load(path):
    try:
        with ZipFile(path) as archive:
            if len(archive.infolist()) != 2 or set(archive.namelist()) != {"trace.json", "index.html"}:
                raise ValueError("unexpected archive members")
            with archive.open("trace.json") as source:
                raw = source.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("trace exceeds limit")
            data = json.loads(raw)
        if (data["version"] != 1 or data["backend"] not in ("native", "picoem")
                or data["transport"] not in ("usbip", "usbredir") or data["clock"] != "monotonic-ms"):
            raise ValueError("unsupported trace version or source")
        rows = data["events"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= LIMIT:
            raise ValueError("empty or oversized trace")
        last = 0
        for row in rows:
            if clean(row["event"], row) != row or row["ms"] < last:
                raise ValueError("unknown or unordered event")
            last = row["ms"]
        if rows[-1]["event"] not in ("complete", "failed"):
            raise ValueError("incomplete trace")
        return data
    except (BadZipFile, EOFError, KeyError, TypeError, RecursionError, AttributeError) as error:
        raise ValueError("invalid or incomplete Lab trace") from error


def lines(data):
    previous = 0
    for row in data["events"]:
        info = " ".join(f"{k}={v}" for k, v in row.items() if k not in ("event", "ms"))
        yield f"{row['ms']:8} ms  +{row['ms'] - previous:6}  {row['event']:<20} {info}"
        previous = row["ms"]


def render(data):
    title = f"RS-Key Lab · {data['backend']} / {data['transport']}"
    return ('<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'"><title>Lab trace</title><h1>' + html.escape(title) +
            '</h1><p>Elapsed and delta in milliseconds on the launcher clock.</p><pre>' +
            html.escape("\n".join(lines(data))) + '</pre>')


def show(path, language=None):
    data = load(Path(path))
    if language:
        from recording import generate
        print(generate(data["events"], language))
    else:
        print(data["backend"], data["transport"], "· monotonic milliseconds")
        print(*lines(data), sep="\n")
    return 0
