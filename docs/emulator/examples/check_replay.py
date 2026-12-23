# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Record a marker, repeat it on a fresh key and compare both finished traces."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess


def check(directory, backend):
    directory.mkdir(mode=0o700)
    env = dict(os.environ, RSK_EMU_HOME=str(directory / "library"))

    def run(*args):
        data = subprocess.check_output(["rsk-emu", *args], env=env)
        return json.loads(data)

    @contextmanager
    def recording(output, *command):
        # A background owner can inherit a captured pipe on Windows.
        subprocess.run(["rsk-emu", *command, "--name", "demo", "--export-only",
                        "--record", output], env=env, stdout=subprocess.DEVNULL, check=True)
        try:
            yield
        finally:
            run("stop", "demo")

    first, second = directory / "original", directory / "repeat"
    with recording(first, "start", "--backend", backend):
        run("step", "demo")
    source = run("show-report", first)
    if not source["complete"] or source["truncated"]:
        raise RuntimeError("Incomplete original recording")

    plan = run("reproduce", first, "--export-only", "--check-only")
    if plan["started"] or plan["steps"] != [{"event": "step"}]:
        raise RuntimeError("Expected a single marker")
    with recording(second, "reproduce", first):
        run("step", "demo")
        guide = run("follow", first, "--name", "demo", "--timeout", "5")
        if guide["matched"] != 1:
            raise RuntimeError("Missing marker")

    repeat = run("show-report", second)
    diff = run("compare", first, second)
    if repeat["source_session"] != source["session"] or repeat["session"] == source["session"]:
        raise RuntimeError("Wrong reproduction session")
    if not diff["full_history"] or diff["configuration_changes"] or diff["first_difference"] is not None:
        raise RuntimeError("Check both reports before using this repeat")
    print(f"{backend}: matched 1 marker, no event differences")
    print("Inspect both runs in", directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for both recordings")
    parser.add_argument("--backend", choices=["native", "picoem"], default="native")
    args = parser.parse_args()
    check(args.directory, args.backend)
