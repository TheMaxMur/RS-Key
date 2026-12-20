# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Assemble a local Windows folder from a release binary and matching board images."""

import argparse
import json
from pathlib import Path
import shutil
import tomllib


def assemble(inputs, output):
    root = Path(__file__).resolve().parent
    output.mkdir(mode=0o700)
    for name in tomllib.loads((root / "emulator.toml").read_text())["modules"]:
        shutil.copyfile(root / name, output / name)
    shutil.copyfile(root.parents[1] / "third_party/ibm-plex/font_data.rs", output / "font_data.rs")
    for name in ("firmware.elf", "display.elf", "bootrom-combined.bin", "SDL2.dll"):
        shutil.copyfile(inputs / name, output / name)
    shutil.copyfile(inputs / "rsk-emu.exe", output / "rsk-emu-core.exe")
    resources = dict(manifest=dict(version="standalone"), host_only=True, arch="x86_64",
                     pcsclite="winscard", emu="rsk-emu-core.exe", image="firmware.elf",
                     displayImage="display.elf", rom="bootrom-combined.bin")
    (output / "resources.json").write_text(json.dumps(resources), encoding="utf-8")
    (output / "RS-Key Emulator.cmd").write_text(
        '@rem SPDX-License-Identifier: AGPL-3.0-only\n@rem Copyright (C) 2026 RS-Key contributors\n'
        '@call "%~dp0rsk-emu.cmd" gui\n', encoding="ascii", newline="\r\n")
    (output / "rsk-emu.cmd").write_text(
        '@rem SPDX-License-Identifier: AGPL-3.0-only\n@rem Copyright (C) 2026 RS-Key contributors\n'
        '@python -B "%~dp0emulator.py" %*\n', encoding="ascii", newline="\r\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    assemble(args.inputs, args.output)
