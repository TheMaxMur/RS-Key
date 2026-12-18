# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional lab experiments requiring multiple boots or RP2350 instrumentation."""

from pathlib import Path
import tempfile

from machine import boot


def upgrade(resources, backend, request, image, timeout):
    phases = {}
    seconds = 0
    with tempfile.TemporaryDirectory(prefix="lab-upgrade-") as directory:
        state = Path(directory)
        step = dict(request)
        for phase in ("create", "classic", "restore"):
            step["phase"] = phase
            current = resources
            selected = image
            if phase == "classic":
                current = dict(resources, emu=resources["classicEmu"])
                selected = resources["classicImage"]
            run = boot(current, backend, step, image=selected, state=state, timeout=timeout)
            seconds += run["seconds"]
            if phase == "create":
                step["handoff"] = run.pop("handoff", [])
            if not run["ok"]:
                run["phase"] = phase
                return run
            phases[phase] = run["tests"]["upgrade"]
    return {"ok": True, "backend": backend, "seconds": round(seconds, 2),
            "tests": {"upgrade": phases}}
