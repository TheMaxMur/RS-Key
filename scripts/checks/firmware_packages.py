# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Read the literal mkFirmware calls used by both assurance reports."""

import re

import gate_lines

# Count calls independently so an unfamiliar argument cannot hide a package.
CALL = re.compile(r"(?<![\w-])mkFirmware\s*[({]")
PACKAGE = re.compile(
    r"^[ \t]*([\w-]+)\s*=\s*mkFirmware\s*"
    r"(?:\(\s*displayBoard\s+(true|false)\s*//\s*)?\{", re.M
)
DISPLAY = re.compile(
    r"\bdisplayBoard\s*=\s*(\w+)\s*:\s*\{([^{}]*)\}\s*"
    r"//\s*lib\.optionalAttrs\s+\1\s*\{([^{}]*)\}\s*;"
)
SETTING = re.compile(r'\w+\s*=\s*"[^"{};]*"\s*;')


def display_settings(code, revision):
    definitions = DISPLAY.findall(code)
    if len(definitions) != 1:
        raise ValueError("mkFirmware needs a single literal displayBoard definition")
    _, common, extra = definitions[0]
    if any(SETTING.sub("", body).strip() for body in (common, extra)):
        raise ValueError("mkFirmware displayBoard settings must be literal strings")
    return common + (extra if revision == "true" else "")


def blocks(text):
    """Return (attribute, settings) in source order. Later // bindings win."""
    code = "\n".join(gate_lines.split_at_comment(line)[0] for line in text.splitlines())
    packages = []
    for found in PACKAGE.finditer(code):
        attr, revision = found.groups()
        depth = 1
        for index in range(found.end(), len(code)):
            depth += (code[index] == "{") - (code[index] == "}")
            if depth == 0:
                body = code[found.end():index]
                if revision is not None:
                    if not re.match(r"\s*\)\s*;", code[index + 1:]):
                        raise ValueError(f"{attr}: unsupported mkFirmware displayBoard expression")
                    body = display_settings(code, revision) + body
                packages.append((attr, body))
                break
    called = len(CALL.findall(code))
    if len(packages) != called:
        raise ValueError(
            f"nix/firmware.nix calls mkFirmware {called} time(s) and this gate reads {len(packages)}"
            " package(s) — a package written in a spelling the pattern cannot see is"
            " a column that never exists"
        )
    return packages
