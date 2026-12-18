# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Host contracts that do not need a USB controller or an emulator."""

from base64 import b64encode
from contextlib import contextmanager
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import container
import lab
import machine
import picoem
import reports
from fixtures.rfc10073 import public_cases
from scenarios import cards, signatures


@pytest.mark.parametrize("argv", [
    "--backend both", "--backend native test display", "--backend picoem --touch-delay 1 demo",
    "--timeout 0 test fido2", "demo piv", "vectors", "report", "test custom", "test random",
    "--store saved --out saved demo", "--store saved test cards", "--store saved test upgrade", "--backend both test stack",
])
def test_invalid_combinations(argv):
    with pytest.raises(SystemExit) as exc:
        lab.parse(argv.split())
    assert exc.value.code == 2


def test_defaults_and_custom_image(tmp_path):
    assert lab.parse([]).command == "shell"
    assert lab.parse(["test"]).backend == "native"
    image = tmp_path / "example.elf"
    image.write_bytes(b"UF2")
    argv = ["--backend", "picoem", "--image", str(image), "test", "fido2"]
    with pytest.raises(SystemExit):
        lab.parse(argv)
    image.write_bytes(b"\x7fELF")
    assert lab.parse(argv).image == image


def test_store_exclusive_and_owned(tmp_path):
    with lab.storage(tmp_path):
        with pytest.raises(BlockingIOError):
            with lab.storage(tmp_path):
                pytest.fail("store reused")
    with lab.storage(tmp_path) as state:
        assert state == tmp_path
    (tmp_path / "elsewhere").symlink_to(tmp_path / "native.store")
    with pytest.raises(ValueError):
        with lab.storage(tmp_path):
            pytest.fail("symlink accepted")
    foreign = tmp_path / "other"
    foreign.mkdir()
    (foreign / "data").touch()
    with pytest.raises(ValueError):
        with lab.storage(foreign):
            pytest.fail("unowned directory accepted")


def test_controller_compares_meaning_and_signals_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "doctor", lambda _: None)
    a = {"ok": True, "backend": "native", "seconds": 1, "tests": {"fido2": {"verified": True}}}
    b = dict(a, backend="picoem", seconds=25)
    assert lab.compare([a, b])
    assert not lab.compare([a, dict(b, ok=False)])
    assert not lab.compare([])
    b["tests"] = {"fido2": {"verified": False}}
    replies = iter((a, b))
    monkeypatch.setattr(lab, "boot", lambda *_a, **_kw: next(replies))
    args = lab.parse(["--backend", "both", "test", "fido2", "--out", str(tmp_path)])
    image = tmp_path.parent / (tmp_path.name + ".elf")
    image.write_bytes(b"fixture")
    assert lab.run(args, {"manifest": {}, "image": image}) == 1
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

    monkeypatch.setattr(lab, "doctor", lambda _: None)
    monkeypatch.setattr(lab, "boot", fail)
    args = lab.parse(["--out", str(tmp_path), "test"])
    assert lab.run(args, {"manifest": {}}) == 1
    assert ET.parse(tmp_path / "junit.xml").find("testcase/failure").text == "guest <error>"
    data = json.loads((tmp_path / "report.json").read_text())
    assert not data["ok"] and data["schema"] == reports.SCHEMA


def test_exit_stops_a_running_device(tmp_path):
    with machine.process([sys.executable, "-c", "import time; time.sleep(0.3)"],
                         tmp_path / "device.log") as child:
        assert child.poll() is None
    assert child.poll() is not None


def test_clean_qemu_exit_requires_a_guest_result(monkeypatch):
    class Stub:
        def poll(self):
            return None

        def wait(self, timeout):
            return 0

    @contextmanager
    def spawn(args, log, **kwargs):
        log.write_text("device ready")
        if log.name == "console.log":
            (log.parent / "output/ready").touch()
        yield Stub()

    monkeypatch.setattr(machine, "process", spawn)
    monkeypatch.setattr(machine, "command", lambda *args: [])
    monkeypatch.setattr(machine, "ports", lambda count: range(count))
    with pytest.raises(RuntimeError, match="without a test result"):
        machine.boot({"emu": "emu", "arch": "x86_64"}, "native", {"command": "test"})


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


def test_guest_paths_and_network(tmp_path):
    (tmp_path / "params").write_text("console=ttyS0")
    resources = {"guest": tmp_path, "nc": "/bin/nc", "qemu": "qemu-system-x86_64"}
    cmd = machine.command(resources, tmp_path, 5000, "x86_64")
    assert cmd[cmd.index("-append") + 1] == "console=ttyS0 oops=panic"
    assert cmd[cmd.index("-accel") + 1] == "tcg"
    assert "restrict=on" in cmd[-1] and "127.0.0.1 5000" in cmd[-1]
    assert "readonly=on" in cmd[cmd.index("-virtfs") + 1]
    assert not any("/dev/" in str(arg) for arg in cmd)


def test_darwin_wrapper_uses_the_public_image_by_default():
    argv = container.command(["demo"])
    assert argv[-2:] == ["ghcr.io/themaxmur/rs-key-lab", "demo"]
    assert {"--pull=missing", "--network=none", "--cap-drop=ALL"} <= set(argv)
    assert "-it" not in argv


def test_darwin_wrapper_only_mounts_explicit_paths(tmp_path):
    source = tmp_path / "client tree"
    source.mkdir()
    output = tmp_path / "results"
    args = [f"--libfido2={source}", "--out", str(output), "test", "libfido2"]
    argv = container.command(args, "test-image")
    assert {"--pull=never", "--network=none", "--cap-drop=ALL"} <= set(argv)
    assert f"type=bind,src={source.resolve()},dst=/lab-libfido2,readonly" in argv
    assert f"type=bind,src={output.resolve()},dst=/lab-out" in argv
    assert argv[-5:] == ["--libfido2=/lab-libfido2", "--out", "/lab-out", "test", "libfido2"]
    assert "-it" in container.command([])
    assert argv[-6] == "test-image"


def test_input_copy_skips_git_and_links(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "file").write_text("source")
    (source / ".git").mkdir()
    (source / ".env").touch()
    (source / "outside").symlink_to(tmp_path)
    dest = tmp_path / "copy"
    machine.copy_source(source, dest)
    assert [item.name for item in dest.iterdir()] == ["file"]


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


def test_picoem_requires_a_real_frame_and_stack_bounds(monkeypatch):
    monkeypatch.setattr(picoem, "inspect", lambda *_: "00" * (240 * 320 * 2))
    with pytest.raises(RuntimeError, match="frame"):
        picoem.finish(0, "display")
    monkeypatch.setattr(picoem, "inspect", lambda *_: "core0_min=100 core0_low=101")
    with pytest.raises(RuntimeError, match="lower bound"):
        picoem.finish(0, "stack")
