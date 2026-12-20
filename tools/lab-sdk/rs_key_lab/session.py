# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run public launcher commands. The launcher owns the emulator, USB and VM."""

from __future__ import annotations

from dataclasses import dataclass, fields
import json
import math
import time
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import TracebackType
from typing import Sequence

from .device import Device, LabError, require_control, supports_control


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
            raise LabError(self.kind, f"{self.backend}/{self.transport} round {self.round}, "
                           f"{self.kind} {self.code}")


class RunError(LabError):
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


class Session:
    def __init__(self, backend: str = "native", transport: str = "usbip", *,
                 manual: bool = False, pcsc: bool = False, store: Path | None = None,
                 free_button: bool = False,
                 restore: Path | None = None, artifacts: Path | None = None,
                 profile: Path | None = None, secrets: Path | None = None,
                 features: Sequence[str] | None = None, cache: Path | None = None,
                 offline: bool = False, ui: bool = False, trace: str = "off",
                 require: Sequence[str] = (), timeout: int = 5400,
                 launcher: str = "rs-key-lab", socket: Path | None = None):
        if (profile and restore) or (secrets and not profile) or (restore and features is not None):
            raise ValueError("choose a profile, a snapshot or a fresh build")
        if socket and (free_button or profile or restore or store or secrets or features is not None or ui or cache or offline):
            raise ValueError("an attached session inherits the existing configuration")
        if trace not in ("off", "on", "retain-on-failure"):
            raise ValueError("invalid trace policy")
        if trace != "off" and (socket or not artifacts):
            raise ValueError("tracing requires an owned session and an artifacts directory")
        self.trace = trace
        self.timeout, self.require = timeout, tuple(require)
        self._runs: list[Run] = []
        self._failed = False
        self.profile, self.secrets = profile, secrets
        self.build_options: list[str] = []
        if cache:
            self.build_options.extend(["--cache", os.fspath(cache)])
        if offline:
            self.build_options.append("--offline")
        if features:
            self.build_options.extend(["--features", ",".join(features)])
        self.ui = ui
        self.backend, self.transport = backend, transport
        self.free_button = free_button
        self.manual, self.pcsc, self.launcher = manual or free_button, pcsc, launcher
        self._tmp = tempfile.TemporaryDirectory(prefix="rsk-", dir=None if sys.platform == "win32" else "/tmp")
        self.root = Path(self._tmp.name)
        self.store = store or self.root / "key"
        self.artifacts = artifacts or self.root / "runs"
        self._owned = socket is None
        self._device = Device(socket or self.root / "ctl")
        self._device._owned = self._owned
        self._device.launcher = launcher
        self._run: Run | None = None
        self._closed = False
        self._seed: Path | None = None
        if restore:
            try:
                self.restore(restore)
            except BaseException:
                self.close()
                raise

    @property
    def device(self) -> Device:
        return self._device

    @classmethod
    def attach(cls, socket: Path) -> Session:
        status = Device(socket).status()
        return cls(status.capabilities.backend, status.capabilities.transport, socket=socket)

    def __enter__(self) -> Session:
        return self

    def __exit__(self, exc: type[BaseException] | None, value: BaseException | None,
                 traceback: TracebackType | None) -> None:
        self._failed |= exc is not None
        self.close()

    @property
    def traces(self) -> list[Path]:
        return [path for run in self._runs for path in run.directory.glob("results/**/trace.zip")]

    def close(self) -> None:
        if not self._closed:
            self._device.close()
            if self._run:
                self._run.cancel()
            if self.trace == "retain-on-failure" and not self._failed:
                for run in self._runs:
                    try:
                        rows = run.wait()
                    except LabError:
                        break
                    if any(row.kind != "client" or row.code for row in rows):
                        break
                else:
                    for trace in self.traces:
                        trace.with_name("trace.html").unlink(missing_ok=True)
                        trace.unlink()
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
        if (source / "manifest.json").is_file():
            if self.profile or self.store.exists():
                raise LabError("state", "prepared snapshot needs a fresh store")
            self._seed = source
        else:
            subprocess.run([self.launcher, "--store", source, "snapshot", self.store], check=True)

    def _options(self) -> list[str]:
        flags = self.build_options.copy()
        if self.profile:
            flags.extend(["--profile", os.fspath(self.profile)])
            if self.secrets:
                flags.extend(["--secrets", os.fspath(self.secrets)])
        return flags

    def build(self, *, host: bool = False) -> dict:
        self._idle()
        return json.loads(subprocess.check_output([self.launcher, "--backend", self.backend,
                           *self._options(), *(["--host"] if host else []), "build"]))

    def prepare(self, destination: Path, *, host: bool = False) -> None:
        self._idle()
        subprocess.run([self.launcher, "--backend", self.backend, "--transport", self.transport,
                        *self._options(), *(["--host"] if host else []), "prepare", destination], check=True)

    def _check_running(self) -> None:
        if self._run and self._run.process.poll() is not None:
            for result in self._run.wait():
                result.check()
            raise LabError("ended", "client exited before the expected prompt")

    def with_key(self, argv: Sequence[str], *, timeout: int | None = None, options: Sequence[str] = ()) -> Run:
        if self.transport != "usbip":
            raise ValueError("host attachment requires USB/IP")
        if not self._owned:
            if self._closed or options:
                raise LabError("forbidden", "attached sessions inherit their device configuration")
            if self._run and self._run.process.poll() is None:
                raise LabError("busy", "wait for the previous command")
            self.artifacts.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory = Path(tempfile.mkdtemp(dir=self.artifacts, prefix="run-"))
            args = [self.launcher, "--attach", self.device.socket, "--timeout", str(timeout or self.timeout),
                    "--results", directory / "results", "with-key", "--", *argv]
            with (directory / "launcher.log").open("wb") as error:
                child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=error)
            self._run = Run(child, directory, (self.backend,), 1, self.transport)
            self._runs.append(self._run)
            return self._run
        return self._start(["with-key", "--", *argv], timeout, options)

    def guest(self, *, timeout: int | None = None, options: Sequence[str] = ()):
        from .guest import Guest
        self._idle()
        return Guest(self, timeout, options)

    def exec_many(self, commands: Sequence[Sequence[str]], *, timeout: int | None = None,
                  options: Sequence[str] = ()) -> Run:
        """Run separate processes in one guest, stopping at the first failure."""
        if not commands or any(not argv or isinstance(argv, str) for argv in commands):
            raise ValueError("provide one or more argument lists")
        program = (
            "import json,subprocess,sys\n"
            "for command in json.loads(sys.argv[1]):\n"
            "    code = subprocess.call(command)\n"
            "    if code: sys.exit(code if code > 0 else 128 - code)\n"
        )
        return self.exec(["python3", "-c", program, json.dumps(commands)], timeout=timeout, options=options)

    def exec(self, argv: Sequence[str], *, timeout: int | None = None, options: Sequence[str] = ()) -> Run:
        return self._start(["exec", "--", *argv], timeout, options)

    def run(self, image: str | Path, argv: Sequence[str] = (), *, repeat: int = 1,
            timeout: int | None = None, options: Sequence[str] = ()) -> Run:
        subject = ["--oci", str(image)] if isinstance(image, Path) else [image]
        command = ["--repeat", str(repeat), "run", *subject]
        if argv:
            command.extend(["--", *argv])
        return self._start(command, timeout, options, repeat)

    def _start(self, command: list[str], timeout: int | None, options: Sequence[str], repeat: int = 1) -> Run:
        self._idle()
        observing = bool(self.device._subscriptions)
        interactive = self.manual or self.ui or observing or command[0] == "with-key"
        if interactive:
            require_control()
        self.artifacts.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = Path(tempfile.mkdtemp(dir=self.artifacts, prefix="run-"))
        args = [self.launcher, "--backend", self.backend, "--transport", self.transport,
                "--store", os.fspath(self.store), "--timeout", str(self.timeout if timeout is None else timeout),
                "--results", str(directory / "results"), "--out", str(directory / "artifacts")]
        if self.profile and (self.store / ".rs-key-lab").is_file() and self._run:
            args.extend(self.build_options)
        else:
            args.extend(self._options())
        if self._seed and not (self.store / ".rs-key-lab").exists():
            args.extend(["--restore", os.fspath(self._seed)])
        for action in self.require:
            args.extend(["--require-action", action])
        if self.trace != "off":
            # A test assertion can still fail after the client exits.
            args.extend(["--trace", "on"])
        if observing:
            if self.backend == "both":
                raise ValueError("use one session per backend for live subscriptions")
            args.append("--await-observer")
        if self.ui:
            args.append("--ui")
        self._device._running = self._check_running
        env = None
        if sys.platform == "darwin" and not interactive:
            # A 2.1 Darwin launcher rejects --control even for plain run/exec.
            env = dict(os.environ, RSK_LAB_SDK_CONTROL=os.fspath(self.device.socket))
        elif supports_control():
            args.extend(["--control", os.fspath(self.device.socket)])
        if self.free_button:
            args.append("--free-button")
        elif self.manual:
            args.append("--manual")
        if self.pcsc:
            args.append("--wait-pcsc")
        with (directory / "launcher.log").open("wb") as error:
            child = subprocess.Popen([*args, *options, *command], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=error, env=env)
        backends = ("native", "picoem") if self.backend == "both" else (self.backend,)
        self._run = Run(child, directory, backends, repeat, self.transport)
        self._runs.append(self._run)
        return self._run
