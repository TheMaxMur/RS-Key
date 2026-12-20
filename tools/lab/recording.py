# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Translate recorded semantic actions only. The client owns every verdict."""

import json

METHODS = {"enter-pin": "enter", "select": "choose", "approve": "approve", "deny": "deny", "touch": "touch"}


def generate(rows, language):
    commands = []
    for row in rows:
        event = row["event"]
        if event == "unsupported-input":
            raise ValueError("unrecognized input, repeat with semantic actions")
        if event != "input":
            continue
        kind, purpose, action = row.get("kind"), row.get("purpose"), row.get("action")
        if not kind or not purpose or action not in METHODS:
            raise ValueError("incomplete input, select a request explicitly")
        selector = f"{kind}()" if kind == "presence" else f"{kind}({json.dumps(purpose)})"
        argument = ""
        if action == "enter-pin":
            argument = "testPin" if language == "typescript" else "test_pin"
        if action == "select":
            if "choice" not in row:
                raise ValueError("selection is ambiguous")
            argument = json.dumps(row["choice"])
        if language == "cli":
            commands.append(f"request=$(rs-key-lab --kind {kind} --purpose {purpose} device wait-for-prompt | "
                            "jq -er .request)")
            flags = ' --pin-file "$TEST_PIN_FILE"' if action == "enter-pin" else ""
            if action == "select":
                flags = " --choice " + row["choice"]
            commands.append(f'rs-key-lab --request "$request"{flags} device {action}')
        else:
            prefix = "await key" if language == "typescript" else "key"
            commands.append(f"{prefix}.{selector}.{METHODS[action]}({argument})")
    if language == "cli":
        return "\n".join(["set -eu", *commands, "echo 'TODO verify the application result' >&2", "exit 1"])
    if language == "typescript":
        return "\n".join(['import type { Device } from "@rs-key/sdk"',
                          "export async function replay(key: Device, testPin: string) {",
                          *["  " + item for item in commands],
                          '  throw new Error("TODO verify the application result")', "}"])
    fixture = any("test_pin" in item for item in commands)
    args = "rskey" if language == "pytest" else "key"
    if fixture:
        args += ", test_pin"
    fn = "test_replay" if language == "pytest" else "replay"
    start = ["    key = rskey"] if language == "pytest" else []
    return "\n".join([f"def {fn}({args}):", *start, *["    " + item for item in commands],
                      '    raise NotImplementedError("Verify the application result")'])
