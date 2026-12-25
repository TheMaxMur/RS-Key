# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Assemble a local Windows folder from a release binary and matching board images."""

import argparse
from pathlib import Path
import shutil


def assemble(inputs, output):
    """The Rust build already contains both images and the silicon boot ROM."""
    output.mkdir(mode=0o700)
    shutil.copyfile(inputs / "cfbk-emu.exe", output / "cfbk-emu.exe")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    assemble(args.inputs, args.output)
