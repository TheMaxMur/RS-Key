# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run a disposable Client PIN test on each guest transport with the repository harness."""

import json
from pathlib import Path
import sys


def check(results, transport):
    seen = set()
    for result in results:
        backend = result.backend
        if result.transport != transport or backend in seen or result.round != 1:
            raise ValueError("unexpected UV result")
        seen.add(backend)
        report = json.loads(result.stdout.splitlines()[-1])
        row = report.get("tests", {}).get("client-pin", {})
        if (report.get("backend") != backend or report.get("ok") is not True
                or row.get("verified") is not True or row.get("method") != "client"
                or row.get("incorrect") != "PIN_INVALID" or row.get("changed") is not True
                or not all(type(row.get(field)) is int and row[field] & 5 == 5
                           for field in ("registration", "assertion"))):
            raise ValueError(f"{backend}/{transport} missing required Client PIN evidence")
        print(f"{backend}/{transport} Client PIN verified in {result.seconds:.1f}s", flush=True)
    if seen != {"native", "picoem"}:
        raise ValueError(f"incomplete {transport} UV matrix")


def main(image):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from usb_check import run

    for transport in ("usbip", "usbredir"):
        check([run(image, backend, transport, ["client-pin"])
               for backend in ("native", "picoem")], transport)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
