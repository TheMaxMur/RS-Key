# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Restore a stopped test key and undo the change in a throwaway library."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(home, backend):
    env = dict(os.environ, RSK_EMU_HOME=str(Path(home) / "library"))

    def run(*args):
        return json.loads(subprocess.check_output(["rsk-emu", *args], env=env))

    def snapshot(key, name):
        return run("snapshot", "create", key, name)["hashes"]

    profile = Path(__file__).with_name("pin.toml")
    run("create", "alice", "--backend", backend, "--profile", profile)
    baseline = snapshot("alice", "with-pin")
    run("delete", "alice", "--yes")

    target = run("create", "spare", "--backend", backend)
    original = snapshot("spare", "blank")
    if original == baseline:
        raise RuntimeError("Expected two distinct starting states")

    result = run("restore", "spare", "--snapshot", "with-pin", "--yes")
    backup = result["backup"]
    if result["device"]["id"] != target["id"] or snapshot("spare", "restored") != baseline:
        raise RuntimeError("The target ID or restored files differ")
    if backup["source_id"] != target["id"] or backup["hashes"] != original:
        raise RuntimeError("Backup does not match the previous target state")
    print("Restored the snapshot after deleting its source")

    undo = run("restore", "spare", "--snapshot", backup["name"], "--yes")
    if undo["device"]["id"] != target["id"] or snapshot("spare", "undone") != original:
        raise RuntimeError("Undo did not recover the original key")
    print("Restored the backup and verified the original files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"], nargs="?", default="native")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(directory, options.backend)
