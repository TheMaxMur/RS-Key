# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Entry point for the cfb-Key compatibility image."""

import json
import os
import sys
from pathlib import Path
import subprocess
import argparse
import traceback

import reports
from scenarios import build, cards, clients, fido


def run_suite(path, request, report):
    all_suites = [*fido.SUITES, "webauthn", "libfido2", "openssh", *cards.SUITES, "browser"]
    wanted = request["suite"]
    rows = report["tests"] = {}
    report["versions"] = json.loads(Path("/etc/cfb-key-tests/versions.json").read_text())
    selected = {"all": all_suites, "cards": cards.SUITES, "vectors": list(fido.SUITES)}.get(wanted, [wanted])
    for name in selected:
        print("Testing", name, flush=True)
        try:
            if name == "smoke":
                rows[name] = fido.run(path, "fido2")
                reader = cards.wait_reader()
                fido.require(str(reader) == os.environ["CFBK_TEST_READER"], "unexpected PC/SC reader")
                cards.select(reader, cards.PIV_AID)
                rows[name]["piv_selected"] = True
            elif name in fido.SUITES:
                vectors = report.setdefault("vectors", []) if request.get("vectors") else None
                rows[name] = fido.run(path, name, vectors)
                if name == "composite":
                    examples = json.loads(Path("/tests/rfc10073.json").read_text())
                    rows[name]["rfc10073"] = fido.signatures.known_answers(examples)
            elif name == "stack":
                rows[name] = fido.run(path, "composite")
            elif name == "display":
                rows[name] = {"attached": True}
            elif name == "upgrade":
                from scenarios import upgrade
                rows[name] = upgrade.run(path, request, report)
            elif name in ("usb-verify-piv", "usb-verify-openpgp", "usb-verify-button",
                          "usb-deny-piv", "usb-deny-openpgp"):
                from scenarios import ccid_direct
                _, operation, applet = name.split("-")
                rows[name] = ccid_direct.run(applet, deny=operation == "deny")
            elif name in ("policy-default", "policy-strong-pin", "policy-pinplus"):
                from scenarios import verification
                rows[name] = verification.main(name.removeprefix("policy-"))
            elif name in ("client-pin", "internal-uv", "deny-uv", "secure-piv", "secure-openpgp", "button-ccid"):
                from scenarios import verification
                rows[name] = verification.main({"client-pin": "client", "internal-uv": "internal", "deny-uv": "deny",
                                                "secure-piv": "piv", "secure-openpgp": "openpgp",
                                                "button-ccid": "button"}[name])
            elif name == "browser":
                from scenarios import browser
                rows[name] = browser.run(request.get("uv", "discouraged"))
            elif name in ("webauthn", "webauthn-pin"):
                rows[name] = fido.webauthn(path, request.get("uv", "discouraged"), set_pin=name == "webauthn-pin")
            elif name in ("libfido2", "openssh"):
                profiles = request.get("clients", ["stable", "preview"])
                scenario = clients.libfido2 if name == "libfido2" else clients.openssh
                if name in request.get("projects", []):
                    profiles = [*profiles, "custom"]
                rows[name] = {profile: scenario(path, profile) for profile in profiles}
            elif name in cards.SUITES:
                rows[name] = cards.run(name)
            elif name == "replay":
                data = json.loads(Path("/input/vectors.json").read_text())
                if data["schema"] != request["schema"] or not data["assertions"]:
                    raise ValueError("invalid vector set")
                rows[name] = {"assertions": [fido.signatures.replay(r) for r in data["assertions"]]}
            elif name == "custom":
                subprocess.run([sys.executable, "/input/custom.py"], check=True)
                rows[name] = {"passed": True}
            else:
                raise ValueError(f"unknown suite: {name}")
        except Exception as exc:
            traceback.print_exc()
            rows[name] = {"error": f"{type(exc).__name__}: {exc}"}
    return bool(rows) and all("error" not in row for row in rows.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", nargs="?", default="all")
    parser.add_argument("--uv", choices=["preferred", "required", "discouraged"], default="discouraged")
    parser.add_argument("--phase", choices=["create", "classic", "restore"])
    parser.add_argument("--clients", choices=["stable", "preview", "both"], default="both")
    args = parser.parse_args()
    request = {"uv": args.uv, "suite": args.suite, "vectors": args.suite == "vectors", "phase": args.phase,
               "schema": reports.VECTORS}
    if args.clients != "both":
        request["clients"] = [args.clients]
    if args.phase in ("restore", "classic"):
        request["handoff"] = json.loads(Path("/input/handoff.json").read_text())
    projects = [name for name in ("libfido2", "openssh") if (Path("/input") / name).is_dir()]
    if projects:
        build.build(projects)
    request["projects"] = projects
    result = {"backend": os.environ["CFBK_TEST_BACKEND"]}
    result["ok"] = run_suite(os.environ["CFBK_TEST_HID"], request, result)
    out = Path("/artifacts")
    if out.is_dir():
        if "handoff" in result:
            reports.write(out, "handoff.json", result.pop("handoff"))
        if result["ok"] and "vectors" in result:
            reports.export_vectors(out, result.pop("vectors"))
        reports.save(out, reports.artifact([result], result["versions"], result["ok"]))
    print(json.dumps(result), flush=True)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
