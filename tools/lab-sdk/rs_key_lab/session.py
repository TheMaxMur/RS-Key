# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run public launcher commands. The launcher owns the emulator, USB and VM."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import TracebackType
from typing import Sequence

from .device import Device, LabError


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
            detail = self.message or self.stderr.decode(errors="replace")[-512:]
            raise LabError(self.kind, f"{self.backend}/{self.transport} round {self.round}, "
                           f"{self.kind} {self.code}: {detail}")


class RunError(LabError):
    """The launcher did not deliver a complete run. Keep any readable rounds."""

    def __init__(self, kind: str, message: str, returncode: int, results: list[Result]):
        super().__init__(kind, message)
        self.returncode = returncode
        self.results = results


def _round(path: Path, backend: str, index: int, transport: str) -> Result:
    data = json.loads(path.read_text())
    for key in ("stdout", "stderr"):
        data[key] = (path.parent / key).read_bytes()
    row = Result(**data)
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
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait()

    def wait(self, timeout: float | None = None) -> list[Result]:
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
                summary = json.loads((root / "session.json").read_text())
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
        if errors or code != expected or not results:
            kind, detail = errors[0] if errors else ("launcher", f"launcher exited {code}, expected {expected}")
            log = self.directory / "launcher.log"
            if not results and log.is_file():
                detail += " " + log.read_text(errors="replace")[-1024:]
            raise RunError(kind, detail, code, results)
        return results


_CONTROL_ERROR = "interactive device control requires the Linux launcher"


class Session:
    def __init__(self, backend: str = "native", transport: str = "usbip", *,
                 manual: bool = False, pcsc: bool = False, store: Path | None = None,
                 restore: Path | None = None, artifacts: Path | None = None,
                 launcher: str = "rs-key-lab", socket: Path | None = None):
        control = socket is not None or sys.platform != "darwin"
        if manual and not control:
            raise LabError("unsupported", _CONTROL_ERROR)
        self.backend, self.transport = backend, transport
        self.manual, self.pcsc, self.launcher = manual, pcsc, launcher
        self._tmp = tempfile.TemporaryDirectory(prefix="rsk-", dir="/tmp")
        self.root = Path(self._tmp.name)
        self.store = store or self.root / "key"
        self.artifacts = artifacts or self.root / "runs"
        self._owned = socket is None
        self._device = Device(socket or self.root / "ctl") if control else None
        self._run: Run | None = None
        self._closed = False
        if restore:
            try:
                self.restore(restore)
            except BaseException:
                self.close()
                raise

    @property
    def device(self) -> Device:
        if self._device is None:
            raise LabError("unsupported", _CONTROL_ERROR)
        return self._device

    @classmethod
    def attach(cls, socket: Path) -> Session:
        status = Device(socket).status()
        return cls(status.capabilities.backend, status.capabilities.transport, socket=socket)

    def __enter__(self) -> Session:
        return self

    def __exit__(self, exc: type[BaseException] | None, value: BaseException | None,
                 traceback: TracebackType | None) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            if self._run:
                self._run.cancel()
            self._tmp.cleanup()
            self._closed = True

    def _idle(self) -> None:
        if self._closed or not self._owned:
            raise LabError("forbidden", "requires an open, owned session")
        if self._run and self._run.process.poll() is None:
            raise LabError("busy", "wait for the previous command")

    def snapshot(self, destination: Path) -> None:
        self._idle()
        subprocess.run([self.launcher, "--store", self.store, "snapshot", destination], check=True)

    def restore(self, source: Path) -> None:
        self._idle()
        subprocess.run([self.launcher, "--store", source, "snapshot", self.store], check=True)

    def exec(self, argv: Sequence[str], *, timeout: int = 5400, options: Sequence[str] = ()) -> Run:
        return self._start(["exec", "--", *argv], timeout, options)

    def run(self, image: str | Path, argv: Sequence[str] = (), *, repeat: int = 1,
            timeout: int = 5400, options: Sequence[str] = ()) -> Run:
        subject = ["--oci", str(image)] if isinstance(image, Path) else [image]
        command = ["--repeat", str(repeat), "run", *subject]
        if argv:
            command.extend(["--", *argv])
        return self._start(command, timeout, options, repeat)

    def _start(self, command: list[str], timeout: int, options: Sequence[str], repeat: int = 1) -> Run:
        self._idle()
        self.artifacts.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(dir=self.artifacts, prefix="run-"))
        args = [self.launcher, "--backend", self.backend, "--transport", self.transport,
                "--store", os.fspath(self.store), "--timeout", str(timeout),
                "--results", str(directory / "results"), "--out", str(directory / "artifacts")]
        if self._device is not None:
            args.extend(["--control", os.fspath(self.device.socket)])
        if self.manual:
            args.append("--manual")
        if self.pcsc:
            args.append("--wait-pcsc")
        with (directory / "launcher.log").open("wb") as error:
            child = subprocess.Popen([*args, *options, *command], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=error)
        backends = ("native", "picoem") if self.backend == "both" else (self.backend,)
        self._run = Run(child, directory, backends, repeat, self.transport)
        return self._run
