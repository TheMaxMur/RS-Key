# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Read trusted local runner files in place. Never extract a ZIP."""

import argparse
from base64 import b64decode
import json
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile


def recording(path, session=None, first=None, last=None):
    with ZipFile(path) as archive:
        report = json.loads(archive.read("report.json"))
    if report["version"] != 2 or report["complete"] is not True:
        raise ValueError("Missing completion or unsupported recording")
    if report["truncated"] or report["omitted"] != 0:
        raise ValueError("Gaps in recording")
    if session is not None:
        if report["session"] != session:
            raise ValueError("Wrong session for this attempt")
        seq = {e["seq"] for e in report["events"] if "seq" in e}
        if last is None or first >= last or last not in seq:
            raise ValueError("Unconfirmed final event")
        if not any(e["event"] == "step" and first < e["seq"] <= last for e in report["events"]):
            raise ValueError("Missing fixture marker")
    return report


def suite_counts(suite):
    fields = ("tests", "failures", "errors", "skipped")
    return {field: int(suite.attrib[field]) for field in fields}


def verify_pair(suite):
    if suite_counts(suite) != dict(tests=2, failures=0, errors=0, skipped=0):
        raise ValueError("Expected two clean tests")
    backends = []
    for case in suite.findall("testcase"):
        props = {p.get("name"): p.attrib["value"] for p in case.findall("properties/property")}
        if "rs-key-export-error" in props:
            raise ValueError("Fixture export failed")
        worker, attempt, session, interval = props["rs-key"].split("/")
        first, last = map(int, interval.split("-"))
        trace = Path(props["rs-key-trace"])
        if trace.parts[-4:] != (worker, attempt, session, "trace.zip"):
            raise ValueError("Trace path disagrees with JUnit")
        report = recording(trace, session, first, last)
        backends.append(report["backend"])
    if sorted(backends) != ["native", "picoem"]:
        raise ValueError("Expected one recording from each backend")


def specs(suite):
    yield from suite.get("specs", [])
    for child in suite.get("suites", []):
        yield from specs(child)


def playwright(data):
    found = False
    for spec in specs(data):
        for test in spec["tests"]:
            for result in test["results"]:
                files = {a["name"]: a for a in result["attachments"]}
                usb, interval = (json.loads(b64decode(files[name]["body"]))
                                 for name in ("rs-key-usb", "rs-key-interval"))
                worker, attempt = result["workerIndex"], result["retry"] + 1
                for item in (usb, interval):
                    if (item["worker"], item["attempt"], item["testId"]) != (worker, attempt, spec["id"]):
                        raise ValueError("Attachment belongs to another test or attempt")
                first, last = interval["firstEvent"], interval["lastEvent"]
                if usb["firstEvent"] != first or usb["session"] != interval["session"]:
                    raise ValueError("Attach and detach disagree")
                report = recording(files["rs-key-trace"]["path"], usb["session"], first, last)
                if report["backend"] != usb["backend"]:
                    raise ValueError("Wrong backend")
                print(result["status"], f"worker={worker} attempt={attempt} events={first}-{last}")
                found = True
    if not found:
        raise ValueError("No test attempts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["counts", "pair", "playwright", "trace"])
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    if args.mode == "playwright":
        playwright(json.loads(args.file.read_bytes()))
    elif args.mode == "trace":
        report = recording(args.file)
        print(report["backend"], "last event", report["events"][-1]["event"])
        print(json.dumps(report["stats"]["counts"], sort_keys=True))
    else:
        suite, = ElementTree.parse(args.file).getroot().findall("testsuite")
        if args.mode == "pair":
            verify_pair(suite)
        print(json.dumps(suite_counts(suite)))
