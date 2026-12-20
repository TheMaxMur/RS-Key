# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Host contracts that do not need a USB controller or an emulator."""

from base64 import b64encode
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import xml.etree.ElementTree as ET

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check
import reports
import uv_check
from fixtures.rfc10073 import public_cases
from scenarios import cards, ccid_direct, signatures


def test_image_job_requires_verified_uv_from_each_backend():
    workflow = (Path(__file__).resolve().parents[3] / ".github/workflows/lab-image.yml").read_text()
    before_push, push, _ = workflow.partition("docker push")
    assert push and 'tests/compat/uv_check.py" "$GITHUB_WORKSPACE/tests.tar"' in before_push

    def row(backend, **change):
        test = dict(method="client", verified=True, registration=69, assertion=5,
                    changed=True, incorrect="PIN_INVALID")
        report = dict(backend=backend, ok=True, tests={"client-pin": dict(test, **change)})
        return SimpleNamespace(backend=backend, transport="usbip", check=lambda: None,
                               round=1, seconds=100, stdout=json.dumps(report).encode())

    a, b = row("native"), row("picoem")
    uv_check.check([a, b], "usbip")
    for bad in ([a], [b, b], [a, row("picoem", verified=False)], [b, row("native", assertion=1)],
                [a, row("picoem", registration=4)], [a, row("picoem", incorrect="TIMEOUT")]):
        with pytest.raises(ValueError):
            uv_check.check(bad, "usbip")


@pytest.mark.parametrize("support", [0, 1])
def test_usb_ccid_descriptor(support):
    device = bytes.fromhex("12010002000000400912d2f1000101020301")
    hid = bytes.fromhex("090400000203000000") + bytes([54, 0x21]) + bytes(52)
    interface = bytes.fromhex("09040300020b000000")
    ccid = bytes([54, 0x21]) + bytes(50) + bytes([support, 1])
    endpoints = bytes.fromhex("0705810240000007050202400000")
    data = device + hid + interface + ccid + endpoints
    assert ccid_direct.interface(data) == (3, support, {True: 0x81, False: 2})
    for broken in (bytes(len(data)), data[:-1], device + hid + interface + endpoints,
                   device + bytes(2) + data, device + interface + ccid):
        with pytest.raises(ValueError):
            ccid_direct.interface(broken)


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


@pytest.mark.parametrize("failure", ["hid", "select", "reader", None])
def test_image_smoke_requires_both_clients(monkeypatch, failure):
    import suite
    called = []
    monkeypatch.setenv("RSK_LAB_READER", "owned")
    monkeypatch.setattr(suite.Path, "read_text", lambda self: "{}")

    def sign(path, name, *args):
        assert path == "/dev/hidraw7" and name == "fido2"
        if failure == "hid":
            raise RuntimeError("HID failed")
        called.append("hid")
        return {"assertions": [True]}

    def select(reader, aid):
        assert reader == "owned" and aid == "a000000308000010000100"
        if failure == "select":
            raise RuntimeError("PIV failed")
        called.append("select")

    monkeypatch.setattr(suite.fido, "run", sign)
    monkeypatch.setattr(cards, "select", select)
    monkeypatch.setattr(cards, "wait_reader", lambda: "other" if failure == "reader" else "owned")
    report = {}
    ok = suite.run_suite("/dev/hidraw7", dict(suite="smoke"), report)
    assert ok == (failure is None)
    if failure:
        expected = {"hid": "HID failed", "select": "PIV failed", "reader": "unexpected PC/SC reader"}
        assert expected[failure] in report["tests"]["smoke"]["error"]
    else:
        assert called == ["hid", "select"] and report["tests"]["smoke"]["piv_selected"]


@pytest.mark.parametrize("failure", ["usbip", "usbredir", None])
def test_image_publish_step_stops_on_failure(failure, tmp_path):
    import os
    import subprocess
    archive = tmp_path / "app.tar"
    archive.touch()
    program = Path(__file__).resolve().parents[1] / "smoke.sh"
    env = dict(os.environ, FAILED=failure or "")
    script = """
docker() {
    echo "$@"
    [[ "$*" == *"--wait-pcsc --backend both run --oci /tests.tar -- smoke"* ]] || return 92
    [[ -z "$FAILED" || "$*" != *"--transport $FAILED "* ]] || return 91
}
source "$@"
"""
    result = subprocess.run(["bash", "-c", script, "--", program, "image", archive],
                            env=env, text=True, capture_output=True)
    assert result.returncode == (91 if failure else 0), result.stderr
    assert "--transport usbip" in result.stdout
    assert ("--transport usbredir" in result.stdout) == (failure != "usbip")


def test_mac_shared_hid_only_skips_observed_foreign_allocations():
    from standalone import SharedHid

    nonce = b"our test"
    ours, other = (i.to_bytes(4, "big") for i in (1, 2))
    allocated = SharedHid.INIT + nonce + ours + bytes(5)
    unknown = bytes.fromhex("00000003900001")
    response = ours + bytes.fromhex("900001")
    packets = iter([
        allocated, SharedHid.INIT + b"external" + other + bytes(5),
        other + bytes.fromhex("900001"), response, unknown,
    ])
    sent = []
    hid = SharedHid(SimpleNamespace(write_packet=sent.append, read_packet=packets.__next__))
    request = bytes.fromhex("ffffffff860008") + nonce
    hid.write_packet(request)
    assert hid.read_packet() == allocated
    assert hid.read_packet() == response
    assert hid.read_packet() == unknown
    assert sent == [request]
