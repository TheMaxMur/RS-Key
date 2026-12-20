# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Portable device configuration. No actions, shell commands or embedded credentials."""

from dataclasses import dataclass
import getpass
import re
import sys
import tomllib


DISPLAY = "waveshare-rp2350-touch-lcd-2.8"
BOARDS = ("default", DISPLAY, DISPLAY + "-v2")
FIELDS = {
    "device": {"pin"},
    "fido": {"pin", "always_uv", "min_pin_length"},
    "piv": {"pin", "puk"},
    "openpgp": {"user_pin", "admin_pin"},
    "oath": {"password"},
}


def read(path, label):
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except (UnicodeError, tomllib.TOMLDecodeError):
        raise ValueError(f"invalid TOML in {label}") from None


def names(items):
    if not isinstance(items, list) or not all(
            isinstance(f, str) and re.fullmatch(r"[a-z][a-z0-9-]*", f) for f in items):
        raise ValueError("features must be a list of Cargo feature names")
    return tuple(sorted(set(items)))


@dataclass(frozen=True)
class Profile:
    board: str
    features: tuple
    settings: dict

    @classmethod
    def load(cls, args):
        value = read(args.profile, "profile") if args.profile else {"version": 1}
        if type(value.get("version")) is not int or value.pop("version") != 1:
            raise ValueError("expected profile version = 1")
        build = value.pop("build", {})
        if not isinstance(build, dict) or build.keys() - {"board", "features"}:
            raise ValueError("invalid build section")
        board = build.get("board", DISPLAY if getattr(args, "board", None) == "display" else "default")
        if board not in BOARDS:
            raise ValueError(f"unknown build.board (choose from {', '.join(BOARDS)})")
        if args.features is not None and "features" in build:
            raise ValueError("choose build.features or --features")
        features = names(build.get("features", []) if args.features is None else args.features.split(","))
        if args.panel and "board" in build and board == "default":
            raise ValueError("--panel requires a display board")
        if args.panel and board == "default":
            board = DISPLAY
        for section, fields in value.items():
            if section not in FIELDS or not isinstance(fields, dict):
                raise ValueError(f"unknown profile section {section}")
            for name, item in fields.items():
                key = f"{section}.{name}"
                if name not in FIELDS[section]:
                    raise ValueError(f"unknown profile field {key}")
                if name == "always_uv":
                    if type(item) is not bool:
                        raise ValueError(f"{key} must be a boolean")
                elif name == "min_pin_length":
                    if type(item) is not int or not 4 <= item <= 63:
                        raise ValueError(f"{key} must be an integer in 4..63")
                elif (not isinstance(item, dict) or set(item) != {"secret"} or
                      not isinstance(item["secret"], str) or
                      not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", item["secret"])):
                    raise ValueError(f"{key} requires a named secret")
        if board == "default" and value.get("device"):
            raise ValueError("device.pin requires a display board")
        if (value.get("fido") and "pin" not in value["fido"]):
            raise ValueError("setting FIDO policy on a fresh key requires fido.pin")
        return cls(board, features, {k: v for k, v in value.items() if v})

    def resolve(self, path):
        if path and (path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077):
            raise ValueError("use a private test secrets file (0600)")
        supplied = read(path, "secrets file") if path else {}
        result = {}
        for section, settings in self.settings.items():
            result[section] = {}
            for field, value in settings.items():
                if isinstance(value, dict):
                    name = value["secret"]
                    if name not in supplied and path is None and sys.stdin.isatty():
                        supplied[name] = getpass.getpass(f"Test secret {name}: ")
                    value = supplied.get(name)
                    if not isinstance(value, str) or not value:
                        raise ValueError(f"missing test secret {name}")
                result[section][field] = value
        return result
