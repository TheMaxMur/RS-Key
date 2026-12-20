# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run public launcher commands. The launcher owns the emulator, USB and VM."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import TracebackType
from typing import Sequence

from rs_key.device import Device, DeviceError, require_control, supports_control
from .results import Run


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
                    except DeviceError:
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
            raise DeviceError("forbidden", "requires an open, owned session")
        if self._run and self._run.process.poll() is None:
            raise DeviceError("busy", "wait for the previous command")

    def snapshot(self, destination: Path) -> None:
        self._idle()
        subprocess.run([self.launcher, "--store", self.store, "snapshot", destination], check=True)

    def restore(self, source: Path) -> None:
        self._idle()
        if (source / "manifest.json").is_file():
            if self.profile or self.store.exists():
                raise DeviceError("state", "prepared snapshot needs a fresh store")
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
            raise DeviceError("ended", "client exited before the expected prompt")

    def with_key(self, argv: Sequence[str], *, timeout: int | None = None, options: Sequence[str] = ()) -> Run:
        if self.transport != "usbip":
            raise ValueError("host attachment requires USB/IP")
        if not self._owned:
            if self._closed or options:
                raise DeviceError("forbidden", "attached sessions inherit their device configuration")
            if self._run and self._run.process.poll() is None:
                raise DeviceError("busy", "wait for the previous command")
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
