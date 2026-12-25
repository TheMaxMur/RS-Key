# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Insert checked assurance reports into the book without writing into docs/."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "checks"))

import assurance_gate
import bounds_gate
import bundle_gate
import claims_gate
import comutate
import crate_graph
import evidence_gate
import matrix_gate
import narrow_gate
import platform_gate
import run_count_gate
import transport_bridge_gate

REPORTS = {
    "architecture.md": ((crate_graph.LINK, crate_graph.report),),
    "assurance-vector.md": (
        ("<!-- assurance-vector -->", evidence_gate.audit),
        ("<!-- property-coverage -->", assurance_gate.report),
        ("<!-- code-mutations -->", comutate.audit),
    ),
    "platform-assumptions.md": (("<!-- platform-assumptions -->", platform_gate.audit),),
    "assurance-matrix.md": (("<!-- assurance-matrix -->", matrix_gate.audit),),
    "formal.md": (
        ("<!-- tlc-results -->", run_count_gate.audit),
        ("<!-- transport-bounds -->", transport_bridge_gate.audit),
    ),
    bounds_gate.ARTIFACT.name: (
        (bounds_gate.MARKER, bounds_gate.audit),
        ("<!-- model-limits -->", narrow_gate.audit),
    ),
}


def chapters(items):
    for item in items:
        if chapter := item.get("Chapter"):
            yield chapter
            yield from chapters(chapter["sub_items"])


def insert_report(book, root, path):
    pages = [page for page in chapters(book["items"]) if page["path"] == path]
    for marker, audit in REPORTS[path]:
        if len(pages) != 1 or pages[0]["content"].count(marker) != 1:
            raise ValueError(f"expected exactly one {marker} in docs/{path}")
        findings, report = audit(root, publish=True)
        if findings or not report.strip():
            raise ValueError("\n".join(findings) or f"empty report for {marker}")
        page = pages[0]
        page["content"] = page["content"].replace(marker, report)


def main():
    if sys.argv[1:2] == ["supports"]:
        return int(sys.argv[2:] != ["html"])
    context, book = json.load(sys.stdin)
    try:
        root = Path(context["root"])
        for path in REPORTS:
            insert_report(book, root, path)
        for check in (bundle_gate.audit, claims_gate.audit):
            findings, _ = check(root)
            if findings:
                raise ValueError("\n".join(findings))
    except (OSError, ValueError, RuntimeError) as error:
        print(f"assurance: {error}", file=sys.stderr)
        return 1
    json.dump(book, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
