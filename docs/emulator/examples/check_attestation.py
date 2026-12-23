# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Inspect the two builds from self.toml, then run the repository's RP checks."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from fido2 import cbor
from rs_key import Emulator
from scenarios.emulated_hid import Key


def advertised(backend, build_id):
    with Emulator(backend=backend, build_id=build_id, offline=True,
                  export_only=True, auto=True) as device:
        with Key(device.status().export_port) as key:
            reply = key.exchange(0x90, b"\x04")
            if not reply or reply[0] != 0:
                raise RuntimeError("GetInfo failed")
            info = cbor.decode(reply[1:])
            return [entry["alg"] for entry in info[10]]


def check(backend, build_id):
    algorithms = advertised(backend, build_id)
    print(backend, "GetInfo", algorithms, flush=True)
    result = subprocess.check_output([
        sys.executable, "-m", "scenarios.attestation_run",
        "--backend", backend, "--build-id", build_id,
    ], text=True)
    print("credential   policy   signer   registered   authenticated")
    rows = [json.loads(line) for line in result.splitlines()]
    if not rows:
        raise RuntimeError("No registration results")
    for row in rows:
        credential, policy = row["credential"], row["policy"]
        signer = row["signer"] if row["signer"] is not None else "-"
        registered, authenticated = row["registered"], row["authenticated"]
        print(f"{credential:>10}   {policy:>6}   {signer:>6}   "
              f"{str(registered):>10}   {str(authenticated):>13}")
        if credential not in algorithms or not registered or not authenticated:
            raise RuntimeError(f"Check {backend} credential {credential}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", type=Path, help="JSON from rsk-emu build --backend both")
    args = parser.parse_args()
    builds = json.loads(args.builds.read_text(encoding="utf-8"))
    for name in ("native", "picoem"):
        check(name, builds[name]["build_id"])
