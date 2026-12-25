#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Check each method's bounds and render the corresponding limits of its evidence."""

import pathlib
import re
import sys
import tomllib

import bundle_gate
import claims_gate

ROOT = pathlib.Path(__file__).resolve().parents[2]

ARTIFACT = pathlib.Path("docs/assurance-bounds.md")
SLICE = pathlib.Path("docs/authorization-slice.md")
LEDGER = pathlib.Path("assurance/configurations.toml")
MARKER = "<!-- assurance-bounds -->"
BOUND, STOPS = "bound_", "stops_"

SECTION = "## The bounds"
#: The tranche whose rows a bundle is written for. `matrix_gate.py` owns the
#: vocabulary; this names the one row set the page's denominator is about.
LAUNCH = "p0-launch"
TABLE_HEADER = "| Bound | Value | What stops being proved |"

BOUND_ROW = re.compile(r"^\| `bound_[a-z0-9_]+` \|", re.M)


def bundles(root, findings):
    """Every bundle, parsed, in roster order. Reuses `bundle_gate`'s roster.

    A bundle with no `property.id` is reported and skipped: every bound below is
    attributed to a property, and a nameless one would be rendered under a `?`
    that reads like a property rather than like a hole. Unparseable TOML is
    reported too rather than raised — `bundle_gate.py` is the row that owns a
    malformed bundle, and this one going down with a traceback beside it says
    less than one line naming the file.

    Read ONCE per audit and handed to both readers below. The first version
    called this from each of them, so a nameless bundle was reported twice in one
    run — a rule firing as many times as it has callers is a count nobody can
    read.
    """
    out = []
    for rel in bundle_gate.bundles(root):
        try:
            doc = tomllib.loads((root / rel).read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError) as error:
            findings.append(f"{rel}: cannot be read as a bundle: {error}")
            continue
        pid = str(doc.get("property", {}).get("id", "")).strip()
        if not pid:
            findings.append(
                f"{rel}: a bundle with no property id — every bound it carries"
                " would be attributed to nothing"
            )
            continue
        out.append((rel, pid, doc))
    return out


def rows(doc):
    """(index, the method row) for every `[[method]]`, one-based as the file reads."""
    return [
        (index, row)
        for index, row in enumerate(doc.get("method", []), 1)
        if isinstance(row, dict)
    ]


def bounds_of(row):
    """The bounds of one method row, in the order the bundle writes them.

    `bound_` alone is the prefix and not a name — `bundle_gate` refuses it there
    and this drops it here, so the two agree about what a bound IS rather than
    each deciding.
    """
    return [key for key in row if key.startswith(BOUND) and key != BOUND]


def table(parsed):
    """Keep the bundle and method identity next to every bound and its limitation."""
    out = []
    for rel, pid, doc in parsed:
        invariant = str(doc.get("property", {}).get("invariant", "")).strip()
        for index, row in rows(doc):
            found = bounds_of(row)
            for key in found:
                name = key[len(BOUND) :]
                out.append(
                    {
                        "bundle": str(rel),
                        "property": pid,
                        "invariant": invariant,
                        "index": index,
                        "obligation": str(row.get("obligation", "")).strip(),
                        "method": str(row.get("method", "")).strip(),
                        "artifact": str(row.get("artifact", "")).strip(),
                        "cfg": str(row.get("cfg", "")).strip(),
                        "features": str(row.get("features", "")).strip(),
                        "relation": str(row.get("shipped_relation", "")).strip(),
                        "bound": name,
                        "value": row[key],
                        "stops": row.get(f"{STOPS}{name}"),
                    }
                )
    return out


def launch_tranche(root):
    """The P0-launch ids, from the ledger that owns which rows those are.

    Read rather than listed, because a page saying "the three rows without a
    bundle are 006A, 006B and 006C" is a hand-written list of ids on a generated
    page, which is the defect one paragraph up. `matrix_gate.py` owns the tranche
    vocabulary; this asks the ledger for one name and derives the difference.
    """
    path = root / LEDGER
    if not path.is_file():
        return []
    doc = tomllib.loads(path.read_text(encoding="utf-8"))
    return sorted(doc.get("tranche", {}).get(LAUNCH, []))


def check_consequences(parsed, findings):
    for rel, _pid, doc in parsed:
        methods = rows(doc)
        if not methods or len(methods) != len(doc.get("method", [])):
            findings.append(f"{rel}: missing or malformed method rows")
        for index, row in methods:
            where = f"{rel} method #{index}"
            found = set(bounds_of(row))
            if not found:
                findings.append(f"{where}: no named bound")
            for key in sorted(found):
                stops = STOPS + key[len(BOUND):]
                if stops not in row:
                    findings.append(f"{where}: `{key}` has no `{stops}`")
                elif not bundle_gate.answers(row[stops]):
                    findings.append(f"{where}: `{stops}` is {row[stops]!r}, which answers nothing")
            for key in sorted(row):
                if key.startswith(STOPS):
                    bound = BOUND + key[len(STOPS):]
                    if bound not in found:
                        findings.append(f"{where}: `{key}` names no `{bound}` in its own row")


def check_navigation(root, findings):
    page = root / ARTIFACT
    if not page.is_file() or page.read_text().count(MARKER) != 1:
        findings.append(f"{ARTIFACT} must contain exactly one {MARKER}")
    section = (root / SLICE).read_text().partition(SECTION)[2] if (root / SLICE).is_file() else ""
    if not section:
        findings.append(f"{SLICE} has no `{SECTION}` section")
    elif ARTIFACT.name not in section.split("\n## ", 1)[0]:
        findings.append(f"{SLICE} `{SECTION}` does not name {ARTIFACT.name}")


def check_tranche(root, findings):
    """The ledger's own row set still resolves, or the page's denominator is 0.

    Floored the way every derivation here is floored — the SOURCE is there and
    this found none of it. Without it, renaming the tranche prints "0 of 0 rows
    carry no bundle", which reads as a complete tree and is a reader that
    stopped.
    """
    if (root / LEDGER).is_file() and not launch_tranche(root):
        findings.append(
            f"{LEDGER} resolves no `{LAUNCH}` row — the page's denominator then"
            " reads 0 and every bundle looks like the whole of it"
        )


def summary_rows(records):
    """(property, invariant, bundle, method rows, bounds, carried) per bundle."""
    out = []
    for pid in sorted({r["property"] for r in records}):
        mine = [r for r in records if r["property"] == pid]
        out.append(
            (
                pid,
                mine[0]["invariant"],
                mine[0]["bundle"],
                len({r["index"] for r in mine}),
                len(mine),
                len([r for r in mine if r["stops"] is not None]),
            )
        )
    return out


def cell(value):
    """A bound's value as one table cell, whatever TOML type it arrived as."""
    if isinstance(value, bool):
        return f"`{str(value).lower()}`"
    if isinstance(value, (int, float)):
        return f"`{value}`"
    if isinstance(value, list):
        return ", ".join(f"`{item}`" for item in value)
    return str(value).replace("|", "\\|")


def prose(value):
    """A bundle string as one table cell: pipes escaped, newlines flattened."""
    return " ".join(str(value).split()).replace("|", "\\|")


def render(root, records=None):
    """`docs/assurance-bounds.md` as the tree makes it."""
    records = table(bundles(root, [])) if records is None else records
    tranche, bundled = launch_tranche(root), sorted({r["property"] for r in records})
    unbundled = [pid for pid in tranche if pid not in bundled]
    missing = ", ".join(f"`{pid}`" for pid in unbundled) or "none"
    out = [
        "## What is rendered",
        "",
        f"These {len(bundled)} bundles contain {len(records)} bounds."
        f" {len(unbundled)} of {len(tranche)} `{LAUNCH}` properties have no bundle.",
        "",
    ]
    if unbundled:
        out.extend([f"Properties without a bundle include {missing}.", ""])
    out.extend([
        "| Property | Invariant | Bundle | Method rows | Bounds | With a per-bound consequence |",
        "|---|---|---|---:|---:|---:|",
    ])
    for pid, invariant, bundle, method_rows, count, has in summary_rows(records):
        out.append(
            f"| `{pid}` | `{invariant}` | `{bundle}` | {method_rows} |"
            f" {count} | {has} |"
        )
    out += [
        "",
        "## The bounds, by property",
        "",
    ]
    for pid in sorted({r["property"] for r in records}):
        mine = [r for r in records if r["property"] == pid]
        out += [f"### `{pid}` — `{mine[0]['invariant']}`", ""]
        for index in sorted({r["index"] for r in mine}):
            row = [r for r in mine if r["index"] == index]
            first = row[0]
            out += [
                f"#### Method {index} — {prose(first['obligation'])}",
                "",
                f"`{first['method']}` over {prose(first['artifact'])}."
                f" cfg: {prose(first['cfg'])}. features: {prose(first['features'])}.",
                "",
                TABLE_HEADER,
                "|---|---|---|",
            ]
            for record in row:
                stops = (
                    prose(record["stops"]) if record["stops"] is not None else "—"
                )
                out.append(
                    f"| `{BOUND}{record['bound']}` | {cell(record['value'])} |"
                    f" {stops} |"
                )
            out += [
                "",
                f"> **Row note (`shipped_relation`).** {prose(first['relation'])}",
                "",
            ]
    return "\n".join(out)


def audit(root, *, publish=False):
    root = pathlib.Path(root)
    findings = []
    parsed = bundles(root, findings)
    if not parsed:
        findings.append("no evidence bundles to render")
    check_consequences(parsed, findings)
    check_tranche(root, findings)
    check_navigation(root, findings)
    records = table(parsed)
    if not findings:
        page = render(root, records)
        printed = len(BOUND_ROW.findall(page))
        expected = sum(key.startswith(BOUND) and key != BOUND for _, _, doc in parsed
                       for _, row in rows(doc) for key in row)
        if printed != expected:
            findings.append(f"{ARTIFACT} prints {printed} bound row(s) against the {expected} the bundles carry")
        elif publish:
            return [], page
    if findings:
        return findings, "bounds-gate: nothing published"
    summary = (
        f"bounds-gate: ok — {len(records)} bounds over"
        f" {len({(r['bundle'], r['index']) for r in records})} method rows in"
        f" {len(parsed)} bundles, each paired with its limitation"
    )
    return findings, summary


def run(root, publish=False):
    findings, summary = audit(root, publish=True) if publish else audit(root)
    if findings:
        print("bounds-gate:", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        return 1
    if publish:
        print(f"**{claims_gate.DISCLAIMER}.**\n")
    print(summary)
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv != ["--report"]:
        print("usage: bounds_gate.py [--report]", file=sys.stderr)
        return 2
    return run(ROOT, publish=bool(argv))


if __name__ == "__main__":
    raise SystemExit(main())
