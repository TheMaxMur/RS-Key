# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Summarize one running key without printing paths, names or request data."""

import argparse
import json
import subprocess


def summary(status):
    def flag(field):
        value = status[field]
        if type(value) is not bool:
            raise ValueError(field)
        return "yes" if value else "no"

    backend = status["backend"]
    attachment = status["attachment"]
    if backend not in ("native", "picoem") or type(attachment) is not int:
        raise ValueError("unexpected status")
    configured = status["build"]["interfaces"]
    if not isinstance(configured, list):
        raise ValueError("missing interface list")
    interfaces = ", ".join(i for i in ("fido", "ccid", "otp") if i in configured)
    paths = " ".join(f"{key}={'yes' if status[key] else 'no'}" for key in ("hid", "reader", "otp_hid"))
    return "\n".join([
        f"{backend} attachment={attachment} configured={interfaces or 'unknown'}",
        " ".join(f"{key}={flag(key)}" for key in ("host", "listening", "usb", "ready")),
        paths,
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="running key name")
    args = parser.parse_args()
    try:
        data = subprocess.check_output(
            ["rsk-emu", "status", "--name", args.name], stderr=subprocess.PIPE, timeout=15
        )
        print(summary(json.loads(data)))
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        parser.exit(1, "Cannot read key status. Check rsk-emu list and status locally.\n")
