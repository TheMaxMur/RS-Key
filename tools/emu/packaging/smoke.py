# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Exercise installed files with no USB driver, display or development tools."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def smoke(exe, version, revision):
    # Leave room for Unix socket names even with a long per-user TMPDIR.
    with tempfile.TemporaryDirectory(dir="/tmp" if os.name == "posix" else None) as tmp:
        env = dict(os.environ, CFBK_EMU_HOME=str(Path(tmp) / "library"), XDG_RUNTIME_DIR=tmp)
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "CFBK_EMU_ROM", "CFBK_EMU_ELF",
                     "CFBK_EMU_DISPLAY_ELF"):
            env.pop(name, None)

        def run(*args):
            # A Windows owner can keep an inherited pipe alive after start exits.
            with tempfile.TemporaryFile() as output:
                subprocess.run([exe, *args], cwd=tmp, env=env, stdout=output,
                               timeout=150, check=True)
                output.seek(0)
                return json.load(output)

        info = run("doctor", "--json", "--export-only")
        if not info["ok"] or info["version"] != version or info["bundled_revision"] != revision:
            raise ValueError("unexpected installed version, revision or missing resources")
        for backend in ("native", "picoem"):
            for board in ("default", "display"):
                name = f"probe-{backend}-{board}"
                row = run("start", "--name", name, "--backend", backend, "--board", board,
                          "--offline", "--export-only", "--timeout", "120")
                try:
                    deadline = time.monotonic() + 120
                    selected = False
                    while time.monotonic() < deadline:
                        status = run("status", "--name", name)
                        if (status["session"] != row["session"] or status["backend"] != backend
                                or status["panel"] != (board == "display")
                                or status["build"]["version"] != version
                                or status["build"]["emulator_revision"] != revision):
                            raise ValueError(f"{name} opened a different device")
                        if board == "display" and not selected:
                            prompt = run("prompt", "--name", name)
                            if prompt and prompt.get("purpose") == "onboarding" and "skip" in prompt["choices"]:
                                if not run("select", "skip", "--name", name)["delivered"]:
                                    raise ValueError("onboarding input was not delivered")
                                selected = True
                        elif status["listening"]:
                            break
                        time.sleep(0.25)
                    else:
                        raise TimeoutError(f"{name} did not finish onboarding and open a USB export")
                finally:
                    run("stop", "--name", name)
                print(version, revision, backend, board, "OK")
        if run("list"):
            raise ValueError("a temporary device was left behind")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    smoke(args.binary.resolve(), args.version, args.revision)
