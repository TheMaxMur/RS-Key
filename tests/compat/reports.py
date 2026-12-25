# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""cfb-Key compatibility test artifacts. Only assertion vectors are suitable as test fixtures."""

from base64 import b64decode
import json
import xml.etree.ElementTree as ET

SCHEMA = "cfb-key-compat/report/1"
VECTORS = "cfb-key-compat/vectors/1"


def prepare(directory):
    if directory is not None:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(directory.iterdir()):
            raise ValueError("--out must be empty")


def write(directory, name, data):
    with (directory / name).open("x") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def artifact(runs, manifest, ok):
    return {"schema": SCHEMA, "manifest": manifest, "ok": ok, "runs": runs}


def cases(report):
    for run in report["runs"]:
        rows = run.get("tests") or {"guest": run}
        for name, row in rows.items():
            yield run["backend"], name, row.get("error")
    if all(run["ok"] for run in report["runs"]) and not report["ok"]:
        yield "both", "comparison", "backend results differ"


def save(directory, report):
    write(directory, "report.json", report)
    rows = list(cases(report))
    suite = ET.Element("testsuite", name="cfb-key-compat", tests=str(len(rows)),
                       failures=str(sum(error is not None for _, _, error in rows)))
    for backend, name, error in rows:
        case = ET.SubElement(suite, "testcase", classname=backend, name=name)
        if error is not None:
            ET.SubElement(case, "failure").text = "".join(c for c in error if c.isprintable())
    with (directory / "junit.xml").open("xb") as stream:
        ET.ElementTree(suite).write(stream, encoding="utf-8", xml_declaration=True)


def summarize(directory):
    data = json.loads((directory / "report.json").read_text())
    if (not isinstance(data, dict) or data.get("schema") not in (SCHEMA, "cfb-key-lab/report/1") or
            not isinstance(data.get("runs"), list) or not data["runs"] or
            type(data.get("ok")) is not bool):
        raise ValueError("invalid report or unsupported schema")
    for run in data["runs"]:
        if (not isinstance(run, dict) or run.get("backend") not in ("native", "picoem")
                or type(run.get("ok")) is not bool or not isinstance(run.get("tests", {}), dict)
                or not all(isinstance(row, dict) for row in run.get("tests", {}).values())):
            raise ValueError("invalid backend report")
    for backend, name, error in cases(data):
        print(f"{backend:8} {name:16} " + ("PASS" if error is None else f"FAIL {error}"))
    return 0 if data["ok"] else 1


def export_vectors(directory, vectors):
    for record in vectors:
        if set(record) != {"cose", "signed", "signature"}:
            raise ValueError("unexpected assertion fields")
        for value in record.values():
            if not b64decode(value, validate=True):
                raise ValueError("empty vector field")
    if not vectors:
        raise ValueError("no assertion vectors")
    write(directory, "vectors.json", {"schema": VECTORS, "assertions": vectors})
