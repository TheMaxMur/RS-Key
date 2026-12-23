# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Register once, then sign in twice on one fork and once on a fresh fork."""

import argparse
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from rs_key import Library

here = Path(__file__).resolve().parent


def run_client(key, registration, *args):
    status = key.wait("hid", timeout=30)
    cmd = [sys.executable, here / "fido_counter.py", status.hid, registration, *args]
    app = None
    try:
        with key.expect_prompt("presence", purpose="button", timeout=30) as seen:
            app = subprocess.Popen(cmd)
        if not seen.value.request:
            raise RuntimeError("Missing request token")
        key.presence().touch(request=seen.value.request, timeout=5)
        if app.wait(timeout=30):
            raise subprocess.CalledProcessError(app.returncode, cmd)
    finally:
        if app is not None and app.poll() is None:
            app.kill()
            app.wait()


def test_forks(backend):
    with TemporaryDirectory() as folder, Library.temporary() as library:
        registration = Path(folder) / "alice.bin"
        saved = library.create("alice", backend=backend, profile=here / "usb.toml")
        with saved.start() as key:
            run_client(key, registration, "--register")

        snapshot = saved.snapshot("enrolled")
        for label, counters in [("A", [1, 2]), ("B", [1])]:
            with snapshot.fork() as key:
                if key.status().capabilities.backend != backend:
                    raise RuntimeError("Unexpected backend")
                print("Fork", label, flush=True)
                for counter in counters:
                    run_client(key, registration, "--expect", str(counter))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    test_forks(parser.parse_args().backend)
