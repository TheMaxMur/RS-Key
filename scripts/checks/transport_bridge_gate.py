#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Check model and Rust continuation counts for SEC-TRANS-001..003.

Kani poses the recorded mutant-sensitive floor. TLC can explore a wider
configuration. The shipped probe must fill the actual CTAPHID buffer.
Rust const assertions check the conversion from continuations to bytes.
"""

import pathlib
import re
import sys

from config_gen_gate import config_dir

ROOT = pathlib.Path(__file__).resolve().parents[2]

BRIDGE = pathlib.Path("crates/cfbk-usb/src/transport_assurance.rs")
REASSEMBLER = pathlib.Path("crates/cfbk-usb/src/ctaphid.rs")
CONFIG = pathlib.Path("formal/Transport.cfg")
SCOPES = pathlib.Path("formal/scopes.txt")

#: `PROBE_CHUNKS` under each arm. The `cfg` line is part of the pattern: without
#: it a single-arm definition would match twice and the two arms would collapse.
PROBE = re.compile(
    r"#\[cfg\((?P<cfg>not\(kani\)|kani)\)\]\s*\n"
    r"pub const PROBE_CHUNKS: usize = (?P<n>\d+);"
)
#: `Cap = 3` in the generated configuration.
CFG_CAP = re.compile(r"^\s*Cap\s*=\s*(\d+)\s*$", re.M)
#: The floor row: module, constant, value, witness.
SCOPE_CAP = re.compile(r"^CfbKeyTransport\s+Cap\s+(\d+)\s+\S+", re.M)
#: The shipped multiplier, `INIT_DATA + 128 * CONT_DATA`. Anchored on its `cfg`
#: for the reason PROBE is: the shrink writes the same line with 2, and an
#: unanchored pattern matched both and read the kani width as the shipped one.
SHIPPED = re.compile(
    r"#\[cfg\(not\(kani\)\)\]\s*\n"
    r"pub const CTAP_MAX_MESSAGE: usize = INIT_DATA \+ (\d+) \* CONT_DATA"
)


def one(pattern, text, where, what, problems):
    """The single match, or a problem — a regex that stopped matching finds none."""
    found = pattern.findall(text)
    if len(found) != 1:
        problems.append(f"{where}: {what} matched {len(found)} time(s), expected 1")
        return None
    return int(found[0])


def audit(root, *, publish=False):
    """Return findings and either the runner summary or the checked book text."""
    root = pathlib.Path(root)
    problems: list[str] = []
    texts = {}
    for rel in (BRIDGE, REASSEMBLER, CONFIG, SCOPES):
        path = config_dir(root / CONFIG.parent) / rel.name if rel == CONFIG else root / rel
        if not path.is_file():
            problems.append(f"{rel} is gone; the transport bridge is unchecked")
            return problems, ""
        texts[rel] = path.read_text()

    definitions = PROBE.findall(texts[BRIDGE])
    arms = {cfg: int(n) for cfg, n in definitions}
    if len(definitions) != 2 or set(arms) != {"kani", "not(kani)"}:
        problems.append(
            f"{BRIDGE}: PROBE_CHUNKS needs a kani arm and a not(kani) arm exactly once;"
            f" found {sorted(definitions) or 'none'}"
        )
        return problems, ""

    floor = one(SCOPE_CAP, texts[SCOPES], SCOPES, "the CfbKeyTransport Cap floor", problems)
    cap = one(CFG_CAP, texts[CONFIG], CONFIG, "Cap", problems)
    shipped = one(SHIPPED, texts[REASSEMBLER], REASSEMBLER, "the shipped multiplier", problems)
    if None in (floor, cap, shipped):
        return problems, ""

    if arms["kani"] != floor:
        problems.append(
            f"{BRIDGE}: PROBE_CHUNKS is {arms['kani']} under cfg(kani) but"
            f" {SCOPES} records {floor} as CfbKeyTransport's Cap floor — the"
            " harnesses do not pose the bound they say they pose"
        )
    if cap < floor:
        problems.append(
            f"{CONFIG}: Cap = {cap} is under {SCOPES}'s floor of {floor}; the"
            " mutants were measured at the floor and cannot fire below it"
        )
    if arms["not(kani)"] != shipped:
        problems.append(
            f"{BRIDGE}: PROBE_CHUNKS is {arms['not(kani)']} shipped but"
            f" {REASSEMBLER} builds CTAP_MAX_MESSAGE from {shipped} continuations"
        )
    if problems:
        return problems, ""
    if publish:
        return [], (
            f"`CfbKeyTransport` explores up to `Cap = {cap}` continuation frames in"
            f" `{CONFIG.name}`. The Kani harnesses use the model floor of {floor}"
            f" continuations. The firmware buffer holds an initial frame and {shipped}"
            " continuations. Rust checks both buffer sizes at compile time."
        )
    return [], (
        f"transport-bridge: ok — Cap {cap} in {CONFIG.name} at or above the"
        f" floor {floor}, posed by PROBE_CHUNKS {arms['kani']} under kani and"
        f" {arms['not(kani)']} shipped"
    )


def main():
    problems, summary = audit(ROOT)
    if problems:
        print("transport-bridge-gate:")
        for line in problems:
            print(f"  {line}")
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
