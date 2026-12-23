# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Drive a two-prompt FIDO client with the synchronous SDK."""

import argparse
from pathlib import Path
import subprocess
import sys

from rs_key import Emulator


def login(backend):
    client = Path(__file__).with_name("check_key.py")
    with Emulator(backend=backend, record="runs") as key:
        status = key.wait("hid", timeout=30)
        print(backend, "attachment", status.attachment, flush=True)
        key.step()
        with subprocess.Popen([sys.executable, client, status.hid]) as app:
            try:
                key.presence().touch(timeout=30)  # Registration
                key.presence().touch(timeout=30)  # Sign-in
                code = app.wait(timeout=30)
            finally:
                if app.poll() is None:
                    app.kill()
            if code:
                raise subprocess.CalledProcessError(code, app.args)
    print("Recording:", status.record)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    login(parser.parse_args().backend)
