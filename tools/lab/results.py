# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Export each client's streams separately from launcher diagnostics."""

from pathlib import Path
import json
import shutil
import time

from device import clock_mode
from link import read_reply


class Lost(RuntimeError):
    pass


def copy_range(path, target, limits):
    with target.open("xb") as dest:
        if not path.exists():
            if limits is not None:
                raise RuntimeError("guest lost a client stream")
            return
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("invalid guest stream")
        with path.open("rb") as source:
            if limits is None:
                shutil.copyfileobj(source, dest)
                return
            start, end = limits
            if type(start) is not int or type(end) is not int or not 0 <= start <= end <= path.stat().st_size:
                raise RuntimeError("invalid guest stream range")
            source.seek(start)
            remaining = end - start
            while remaining:
                chunk = source.read(min(remaining, 65536))
                if not chunk:
                    raise RuntimeError("incomplete guest stream")
                dest.write(chunk)
                remaining -= len(chunk)


def record(args, backend, work, start, kind, status, message):
    if not args.results:
        return
    root = args.results / backend
    source = work / "output"
    seconds = time.monotonic() - start
    for index in range(1, args.repeat + 1):
        path = source / f"round-{index}"
        row = read_reply(path) if path.exists() else {}
        if not row and kind == "client" and args.command in ("run", "exec"):
            raise Lost(f"guest did not report round {index}")
        if row and type(row.get("code")) is not int:
            raise Lost(f"invalid exit code for round {index}")
        code = row.get("code", status)
        label = "client" if row else kind
        if code < 0:
            label = "signal"
        dest = root / str(index)
        dest.mkdir(parents=True)
        for key in ("stdout", "stderr"):
            copy_range(source / key, dest / key, row.get(key))
        report = dict(backend=backend, transport=args.transport, round=index, kind=label,
                      code=code, seconds=row.get("seconds", seconds), message=message if not row else "",
                      stdout="stdout", stderr="stderr")
        (dest / "result.json").write_text(json.dumps(report) + "\n")
        if not row:
            break
    (root / "session.json").write_text(json.dumps(dict(kind=kind, status=status,
                                                      clock=clock_mode(backend, args),
                                                      build=getattr(args, 'builds', {}).get(backend),
                                                      message=message, seconds=seconds)) + "\n")
