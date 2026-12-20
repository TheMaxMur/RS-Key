# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Read the consumer's pytest matrix without changing the device profile."""

from itertools import product
from pathlib import Path
import sys

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


BACKENDS = ("native", "picoem")
TRANSPORTS = ("usbip", "usbredir")


def configuration(path: Path):
    if not path.is_file():
        return {}
    with path.open("rb") as stream:
        table = tomllib.load(stream).get("tool", {}).get("rs-key-lab", {})
    if not isinstance(table, dict):
        raise ValueError("expected [tool.rs-key-lab]")
    unknown = table.keys() - {"backends", "transports", "profiles", "require", "timeout", "workers"}
    if unknown:
        raise ValueError("unknown Lab matrix keys: " + ", ".join(sorted(unknown)))
    for field in ("timeout", "workers"):
        value = table.get(field, 1)
        if type(value) is not int or value < 1:
            raise ValueError(f"{field} must be a positive integer")
    for field, allowed in (("backends", BACKENDS), ("transports", TRANSPORTS), ("profiles", ()), ("require", ())):
        if field in table:
            values = table[field]
            if (not isinstance(values, list) or not values or
                    any(not isinstance(v, str) or not v or allowed and v not in allowed for v in values) or
                    len(set(values)) != len(values)):
                raise ValueError(f"invalid {field} matrix")
    if "profiles" in table:
        table["profiles"] = [path.parent / name for name in table["profiles"]]
    return table


def cases(table, backend=None, transport=None, profiles=None):
    devices = BACKENDS if backend == "both" else ([backend] if backend else table.get("backends", ["native"]))
    links = [transport] if transport else table.get("transports", ["usbip"])
    configs = profiles or table.get("profiles", [None])
    result = {}
    for name, link, profile in product(devices, links, configs):
        identity = f"{name}-{link}" + (f"-{profile.stem}" if profile else "")
        if identity in result:
            raise ValueError(f"duplicate Lab case {identity}")
        result[identity] = (name, link, profile)
    return result
