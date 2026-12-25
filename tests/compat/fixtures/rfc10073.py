# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Extract only public, empty-context examples from RFC 10073 Appendix E."""

import json
from pathlib import Path
import re
import sys


def public_cases(text):
    message = re.search(r'"m": "([a-zA-Z0-9+/=]+)"', text).group(1)
    result = {}
    for case in text.split('"tcId": "')[1:]:
        name = case.split('"', 1)[0].removeprefix("id-")
        if not re.fullmatch(r"MLDSA[0-9]+-(?:ECDSA-P[0-9]+|Ed25519)-SHA[0-9]+", name):
            continue
        result[name] = {"message": message}
        for field in ("pk", "s"):
            value = re.search(r'"' + field + r'": "([^"]+)"', case).group(1)
            result[name][field] = "".join(value.split())
    return result


if __name__ == "__main__":
    print(json.dumps(public_cases(Path(sys.argv[1]).read_text())))
