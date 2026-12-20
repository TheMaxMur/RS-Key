# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""One owner submits argument lists. The disposable VM returns bounded streams."""

import json
import math
import os
import stat
import subprocess
import time

MAX_REQUEST = 65536
MAX_STREAM = 16 * 1024 * 1024


def read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected a regular file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("guest command or stream exceeds limit")
        return data


def write(path, data):
    tmp = path.with_suffix(".tmp")
    with tmp.open("xb") as stream:
        stream.write(data)
    tmp.replace(path)


class Channel:
    def __init__(self, path, incoming, output, backend, transport, trace=None):
        self.path, self.incoming, self.output = path, incoming, output
        self.backend, self.transport = backend, transport
        self.trace = trace
        self.number = 1
        self.closed = self.waiting = False
        (path / "ready").touch(exist_ok=False)

    def poll(self):
        if self.closed:
            return
        n = self.number
        request = self.path / f"request-{n}"
        if not self.waiting:
            if not request.exists():
                return
            raw = read(request, MAX_REQUEST)
            argv = json.loads(raw)
            if argv is not None and (not isinstance(argv, list) or not argv or
                                     not all(isinstance(s, str) and "\0" not in s for s in argv)):
                raise ValueError("expected a non-empty guest argument list")
            if argv and self.trace:
                self.trace.add("command-start", command=n)
            write(self.incoming / request.name, raw)
            request.unlink()
            self.closed = argv is None
            self.waiting = not self.closed
            return
        path = self.output / f"step-{n}"
        if not path.exists():
            return
        report = json.loads(read(path, MAX_REQUEST))
        code, seconds = report["code"], report["seconds"]
        if (type(code) is not int or not -255 <= code <= 255 or
                type(seconds) not in (int, float) or not 0 <= seconds < math.inf):
            raise ValueError("invalid guest step outcome")
        folder = self.path / str(n)
        folder.mkdir(mode=0o700)
        for name in ("stdout", "stderr"):
            source = self.output / f"{name}-{n}"
            write(folder / name, read(source, MAX_STREAM))
            source.unlink()
        row = dict(backend=self.backend, transport=self.transport, round=n, code=code,
                   kind="client" if code >= 0 else "signal", seconds=seconds, message="",
                   stdout="stdout", stderr="stderr")
        if self.trace:
            self.trace.add("command-exit", command=n, outcome=row["kind"], code=code)
        write(folder / "result.json", json.dumps(row).encode())
        (self.incoming / request.name).unlink()
        path.unlink()
        self.number += 1
        self.waiting = False


def serve(incoming, output):
    number = 1
    while True:
        path = incoming / f"request-{number}"
        while not path.exists():
            time.sleep(0.05)
        argv = json.loads(read(path, MAX_REQUEST))
        if argv is None:
            return 0
        start = time.monotonic()
        with (output / f"stdout-{number}").open("xb") as out, (output / f"stderr-{number}").open("xb") as err:
            code = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err).returncode
        reply = dict(code=code, seconds=time.monotonic() - start)
        write(output / f"step-{number}", json.dumps(reply).encode())
        number += 1
