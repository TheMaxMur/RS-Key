# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""A portable, allowlisted timeline. No output streams or raw panel frames."""

import html
import json
from pathlib import Path
import re
import tempfile
import threading
import time
from zipfile import BadZipFile, ZipFile


LIMIT = 4096
MAX_BYTES = 2 * 1024 * 1024
EVENTS = {
    "start", "step", "command-start", "command-exit", "prepare", "launch", "connected", "ready", "waiting", "disconnected", "power-cycle",
    "reset", "host-reset", "prompt", "prompt-closed", "cancelled", "denied", "confirmed",
    "button", "input", "unsupported-input", "complete", "failed", "overflow",
}
ALLOWED = {
    "kind": {"presence", "selection", "confirmation", "pin"},
    "purpose": {"button", "device", "unlock", "fido", "openpgp", "piv", "save", "hold", "onboarding"},
    "action": {"touch", "approve", "deny", "enter-pin", "select"},
    "choice": {"set", "skip"},
    "outcome": {"setup", "client", "lost", "cancelled", "signal", "timeout", "error"},
}
NUMBERS = {"attachment", "code", "step", "command", "ms"}
FLAGS = {"hid", "reader", "down"}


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


FINAL = {"complete", "failed"}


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
            if rows and rows[-1]["event"] in FINAL:
                return
            if event not in FINAL and len(rows) >= LIMIT - 2:
                if rows[-1]["event"] == "overflow":
                    return
                row = dict(event="overflow")
            row["ms"] = (time.monotonic_ns() - self.start) // 1_000_000
            rows.append(row)

    def finish(self, root, kind, status, *, retain=False):
        if retain and not status and kind == "client":
            return
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.add("complete" if not status and kind == "client" else "failed", outcome=kind, code=status)
        report = render(self.data)
        with tempfile.TemporaryDirectory(dir=root) as work:
            folder = Path(work)
            with ZipFile(folder / "trace.zip", "x") as archive:
                archive.writestr("trace.json", json.dumps(self.data))
                archive.writestr("index.html", report)
            (folder / "trace.html").write_text(report, encoding="utf-8")
            for name in ("trace.zip", "trace.html"):
                (root / name).hardlink_to(folder / name)


def load(path, *, diagnostic=False):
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
        if any(row["event"] in FINAL for row in rows[:-1]):
            raise ValueError("events after final status")
        if not diagnostic and rows[-1]["event"] not in FINAL:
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


def warning(rows):
    if rows[-1]["event"] not in FINAL:
        return "incomplete history · outcome unknown"
    if any(row["event"] == "overflow" for row in rows):
        return "truncated history · intermediate events missing"
    return ""


def render(data):
    rows = data["events"]
    title = f"RS-Key Lab · {data['backend']} / {data['transport']}"
    document = [
        '<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" '
        'content="default-src \'none\'; style-src \'unsafe-inline\'"><title>Lab trace</title>',
        '<style>body{font:16px system-ui;max-width:70rem;margin:auto;padding:1em;color-scheme:light dark}'
        'details{padding:.6em;border-left:3px solid #888}details:target{border-color:#168abb;background:#168abb23}'
        'summary{font:14px monospace;white-space:pre-wrap;cursor:pointer}a{color:inherit;margin-right:1em}'
        'header{position:sticky;top:0;background:Canvas;padding:.4em}details{scroll-margin:10em}</style>',
        '<header id="top"><b>' + html.escape(title) + '</b> · ' + html.escape(warning(rows)),
        '<p>Launcher clock · elapsed and delta in ms · open a row for observed state</p>',
        f'<a href="#s1">Start</a><a href="#s{len(rows)}">Outcome</a></header>',
    ]
    state = {}
    for i, (row, line) in enumerate(zip(rows, lines(data)), 1):
        before = describe(state)
        event = row["event"]
        if event == "overflow":
            state.clear()
        if event in ("connected", "disconnected"):
            state.clear()
            state["USB"] = event
        for key in ("attachment", "hid", "reader", "step"):
            if key in row:
                state[key] = row[key]
        if event == "command-start":
            state["command"] = row.get("command", "?")
        elif event == "command-exit":
            state.pop("command", None)
        if event in ("prompt", "waiting"):
            state["prompt"] = row.get("kind", "presence") + " " + row.get("purpose", "")
        if event in ("prompt-closed", "cancelled", "denied", "confirmed"):
            state.pop("prompt", None)
        document.extend([
            f'<details id="s{i}"><summary>{i} · {html.escape(line)}</summary>',
            f'<p>Before · {before}<br>After · {describe(state)}</p>',
            f'<a href="#s{i - 1}">Previous</a>' if i > 1 else "",
            f'<a href="#s{i + 1}">Next</a>' if i < len(rows) else "",
            '</details>',
        ])
    return "\n".join(document)


def describe(state):
    return html.escape(" · ".join(f"{key}={value}" for key, value in state.items()) or "unknown")


def show(path, language=None):
    data = load(Path(path), diagnostic=not language)
    note = warning(data["events"])
    if language:
        from recording import generate
        if note:
            raise ValueError(note)
        print(generate(data["events"], language))
    else:
        print(data["backend"], data["transport"], "· monotonic milliseconds")
        if note:
            print(note)
        print(*lines(data), sep="\n")
    return 0
