# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Collect the complete run, including client rounds and launcher failures."""

from __future__ import annotations

from dataclasses import dataclass, fields
import json
import math
from pathlib import Path
import subprocess
import time
from typing import Sequence

from rs_key.device import DeviceError


@dataclass(frozen=True)
class Result:
    backend: str
    transport: str
    round: int
    kind: str
    code: int
    seconds: float
    stdout: bytes
    stderr: bytes
    message: str

    def check(self) -> None:
        if self.kind != "client" or self.code:
            raise DeviceError(self.kind, f"{self.backend}/{self.transport} round {self.round}, "
                           f"{self.kind} {self.code}")


class RunError(DeviceError):
    """The launcher did not deliver a complete run. Keep any readable rounds."""

    def __init__(self, kind: str, message: str, returncode: int, results: list[Result]):
        super().__init__(kind, message)
        self.returncode = returncode
        self.results = results


def _metadata(data):
    seconds = data.get("seconds") if isinstance(data, dict) else None
    if (type(seconds) not in (int, float) or seconds < 0 or (type(seconds) is float and not math.isfinite(seconds))
            or not isinstance(data.get("kind"), str) or not isinstance(data.get("message"), str)):
        raise ValueError("invalid report metadata")


def _round(path: Path, backend: str, index: int, transport: str) -> Result:
    data = json.loads(path.read_text(encoding="utf-8"))
    _metadata(data)
    for key in ("stdout", "stderr"):
        if data.get(key) != key:
            raise ValueError(f"invalid {key} reference")
        data[key] = (path.parent / key).read_bytes()
    row = Result(**{field.name: data[field.name] for field in fields(Result)})
    if (row.backend != backend or row.round != index or row.transport != transport
            or type(row.round) is not int or type(row.code) is not int):
        raise ValueError(f"invalid round {index} for {backend}/{transport}")
    return row


class Run:
    def __init__(self, process: subprocess.Popen[bytes], directory: Path, backends: Sequence[str],
                 repeat: int = 1, transport: str = "usbip"):
        self.process = process
        self.directory = directory
        self.backends = backends
        self.repeat = repeat
        self.transport = transport

    def cancel(self) -> None:
        if self.process.poll() is not None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)

    def wait(self, timeout: float | None = None) -> list[Result]:
        end = None if timeout is None else time.monotonic() + timeout
        code = self.process.wait(timeout)
        results: list[Result] = []
        errors: list[tuple[str, str]] = []
        expected = 0
        for backend in self.backends:
            root = self.directory / "results" / backend
            rows = []
            for index in range(1, self.repeat + 1):
                try:
                    path = root / str(index) / "result.json"
                    if not path.is_file():
                        raise ValueError(f"missing round {index}")
                    rows.append(_round(path, backend, index, self.transport))
                except (OSError, ValueError, TypeError, KeyError) as error:
                    errors.append(("launcher", f"{backend} round {index}: {error}"))
            try:
                summary = json.loads((root / "session.json").read_text(encoding="utf-8"))
                _metadata(summary)
                kind, status = summary["kind"], summary["status"]
                if type(status) is not int or not isinstance(kind, str):
                    raise ValueError("invalid session.json")
                expected = expected or status
                if kind != "client":
                    if not rows or (rows[-1].kind, rows[-1].code) != (kind, status):
                        errors.append((kind, f"{backend} {kind} {status}: {summary['message']}"))
                else:
                    first = next((r.code for r in rows if r.code), 0)
                    if status != (128 - first if first < 0 else first):
                        raise ValueError("session.json disagrees with client exit")
            except (OSError, ValueError, TypeError, KeyError) as error:
                errors.append(("launcher", f"{backend}: {error}"))
            results.extend(rows)
        if end is not None and time.monotonic() >= end:
            raise TimeoutError("reading session results")
        if errors or code != expected or not results:
            kind, detail = errors[0] if errors else ("launcher", f"launcher exited {code}, expected {expected}")
            log = self.directory / "launcher.log"
            if not results and log.is_file():
                detail += f" (see {log})"
            raise RunError(kind, detail, code, results)
        return results
