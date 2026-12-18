# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Host contracts that do not need a USB controller or an emulator."""

from base64 import b64encode
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "compat"))
import check
import reports
from fixtures.rfc10073 import public_cases
from scenarios import cards, signatures


def test_controller_compares_meaning_and_signals_failures(tmp_path, monkeypatch):
    a = {"ok": True, "backend": "native", "seconds": 1, "tests": {"fido2": {"verified": True}}}
    b = dict(a, backend="picoem", seconds=25)
    assert check.compare([a, b])
    assert not check.compare([a, dict(b, ok=False)])
    assert not check.compare([])
    b["tests"] = {"fido2": {"verified": False}}
    replies = iter((a, b))
    monkeypatch.setattr(check, "invoke", lambda *_a, **_kw: next(replies))
    args = check.parse(["--backend", "both", "--oci", "image.tar", "fido2", "--out", str(tmp_path)])
    assert check.run(args) == 1
    assert reports.summarize(tmp_path) == 1
    root = ET.parse(tmp_path / "junit.xml").getroot()
    assert root.get("failures") == "1"
    assert root[-1].get("name") == "comparison"
    assert root[-1].find("failure") is not None
    with pytest.raises(ValueError):
        reports.prepare(tmp_path)


def test_failed_boot_exports_machine_readable_error(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("guest <error>\x1b")

    monkeypatch.setattr(check, "invoke", fail)
    args = check.parse(["--out", str(tmp_path), "--oci", "image.tar", "--backend", "native"])
    assert check.run(args) == 1
    assert ET.parse(tmp_path / "junit.xml").find("testcase/failure").text == "guest <error>"
    data = json.loads((tmp_path / "report.json").read_text())
    assert not data["ok"] and data["schema"] == reports.SCHEMA


@pytest.mark.parametrize("suite", ["piv", "openpgp", "oath", "otp"])
def test_card_clients_wait_for_exactly_one_reader(monkeypatch, suite):
    elapsed = 0

    def advance(delay):
        nonlocal elapsed
        elapsed += delay

    monkeypatch.setattr(cards.time, "sleep", advance)
    monkeypatch.setattr(cards.time, "monotonic", lambda: elapsed)
    monkeypatch.setattr(cards, "readers", lambda: ["RS-Key"] * 2 if elapsed > 12 else [])
    monkeypatch.setattr(cards.subprocess, "run", lambda *_a, **_kw: pytest.fail("client ran"))
    with pytest.raises(RuntimeError, match="expected one RS-Key PC/SC reader"):
        cards.run(suite)
    assert 12 < elapsed < 13


def test_vector_roundtrip_and_negative_control(tmp_path):
    signer = ed25519.Ed25519PrivateKey.generate()
    key = {1: 1, 3: -8, -1: 6, -2: signer.public_key().public_bytes_raw()}
    record = signatures.vector(key, b"example", signer.sign(b"example"))
    reports.export_vectors(tmp_path, [record])
    data = json.loads((tmp_path / "vectors.json").read_text())
    assert data["schema"] == reports.VECTORS
    assert signatures.replay(data["assertions"][0])["tamper_checks"] == 1
    with pytest.raises(InvalidSignature):
        signatures.replay(dict(record, signed=b64encode(b"altered").decode()))
    with pytest.raises(ValueError):
        reports.export_vectors(tmp_path, [dict(record, extra="forbidden")])


def test_rfc_fixture_uses_only_public_fields():
    text = json.dumps({"m": "YQ==", "tcId": "id-MLDSA44-Ed25519-SHA512",
                       "pk": "Yg==", "s": "Yw==", "sk": "omitted"})
    assert public_cases(text) == {
        "MLDSA44-Ed25519-SHA512": {"message": "YQ==", "pk": "Yg==", "s": "Yw=="}}


def test_picoem_requires_a_real_frame_and_stack_bounds(tmp_path):
    (tmp_path / "panel.rgb565").write_bytes(bytes(240 * 320 * 2))
    with pytest.raises(RuntimeError, match="frame"):
        check.measured(tmp_path, "display")
    (tmp_path / "stack.json").write_text('{"core0_min":100,"core0_low":101}')
    with pytest.raises(RuntimeError, match="lower bound"):
        check.measured(tmp_path, "stack")
