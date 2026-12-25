# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Host tests for the `cfbk status` JSON shape (no device).

Run from tools/:  python -m pytest cfbk/test_status.py

`gather()` is a documented machine-readable surface, so the two shapes a script
can rely on are pinned here: the serial is promoted to the top level from the
rescue SELECT, and it is `null` — never a KeyError — on the hosts where the CCID
interface is unavailable, which on Linux is the common case (docs/linux.md).
"""
import sys
import types

import pytest

sys.modules.setdefault("hid", types.ModuleType("hid"))

from cfbk import ccid, status

SERIAL = "a29974d3f40ac7cd"
SELECT_OK = bytes.fromhex("6f0a8408") + bytes.fromhex(SERIAL)


def test_secure_boot_status_separates_closed_pages_from_hardening(monkeypatch, capsys):
    def transmit(command):
        requests.append(bytes(command))
        return responses[bytes(command)], *ccid.SW_OK

    requests = []
    responses = {
        bytes.fromhex("00 a4 04 00 08 a0 58 3f c1 9b 7e 4f 21 00"): SELECT_OK,
        bytes.fromhex("80 1e 03 01 00"): bytes.fromhex("01 00 00 01 01 00"),
        bytes.fromhex("80 1e 06 00 00"): bytes([1, 4, 48]),
    }
    monkeypatch.setattr(ccid, "connect", lambda: types.SimpleNamespace(transmit=transmit))
    monkeypatch.setattr(status, "_fido", lambda: {"present": False})
    boot = status.gather()["secure_boot"]
    assert requests == list(responses)
    assert boot["enabled"] and not boot["locked"]
    assert boot["bootkey"] == 0 and boot["serial"] == SERIAL
    assert boot["rollback"] == {"required": True, "version": 4, "capacity": 48}
    assert boot["policy"] == {"page1_lock_complete": True, "page2_lock_complete": True,
                              "hardening_complete": False}
    status.run(types.SimpleNamespace(json=False))
    text = capsys.readouterr().out
    assert "ENABLED (policy unconfirmed)" in text
    assert "page 1: complete, page 2: complete" in text
    assert "hardening: incomplete" in text


@pytest.mark.parametrize("data", ["010000", "010100", "010000ff0001", "010100010101"])
def test_boot_policy_handles_legacy_and_unreadable_pages(data, capsys):
    conn = types.SimpleNamespace(transmit=lambda _: (bytes.fromhex(data), *ccid.SW_OK))
    boot = status.read_secure_boot(conn)
    status.print_secure_boot(boot)
    text = capsys.readouterr().out
    assert ("LOCKED" in text) == (data[2:4] == "01")
    if len(data) == 6:
        assert boot["policy"] is None and "details unavailable" in text
    elif data == "010000ff0001":
        assert boot["policy"]["page1_lock_complete"] is None
        assert "page 1: unknown, page 2: incomplete" in text


@pytest.mark.parametrize("data", ["0101", "000100", "020100", "01000001", "0100000101",
                                  "010100010100", "010100ff0101", "010000010201",
                                  "010000010102", "01010001010100"])
def test_malformed_boot_report_is_unavailable(data):
    conn = types.SimpleNamespace(transmit=lambda _: (bytes.fromhex(data), *ccid.SW_OK))
    assert status.read_secure_boot(conn) is None


def test_gather_promotes_the_serial(monkeypatch):
    monkeypatch.setattr(status, "_fido", lambda: {"present": False})
    monkeypatch.setattr(status, "_secure_boot", lambda: {"available": True, "serial": SERIAL})
    assert status.gather()["serial"] == SERIAL


def test_gather_reports_no_serial_without_ccid(monkeypatch):
    monkeypatch.setattr(status, "_fido", lambda: {"present": False})
    monkeypatch.setattr(status, "_secure_boot", lambda: None)
    assert status.gather()["serial"] is None


def _run(monkeypatch, capsys, fido):
    monkeypatch.setattr(status, "gather", lambda: {"fido": fido, "secure_boot": None, "serial": None})
    status.run(types.SimpleNamespace(json=False))
    return capsys.readouterr().out


FIDO = {"present": True, "fw": "5.7.4", "aaguid": "", "versions": [], "clientPin": False}


def test_a_refused_at_rest_re_arm_is_printed(monkeypatch, capsys):
    """The refusal's only channel. `authenticatorReset` re-arms the at-rest scrub
    best-effort and answers success whatever the flash said, so a stuck medium is
    invisible everywhere else — including in the reset's own status."""
    assert "REFUSED" in _run(monkeypatch, capsys, FIDO | {"rescrub_refused": True})


def test_a_healthy_device_prints_no_at_rest_line(monkeypatch, capsys):
    """The control, and the reason this is an exception report: the marker the flag
    is about is latched on every provisioned key, so a line on every run says
    nothing. Both the healthy device and firmware too old to send key 5 stay quiet."""
    assert "at-rest" not in _run(monkeypatch, capsys, FIDO | {"rescrub_refused": False})
    assert "at-rest" not in _run(monkeypatch, capsys, FIDO)


STATE = {1: False, 2: True, 3: False, 4: False, 5: True}


def test_backup_fields_reads_the_key_numbers_the_device_sends():
    """The wire is the key NUMBER, and nothing else pins it on this side: `_fido`
    opens a HID device, so the decode is unreachable from a test unless it is split
    out, and a map read one key over still fills every field the printer asks for."""
    assert status.backup_fields(STATE) == {
        "backup": {"sealed": False, "has_seed": True},
        "lock": {"locked": False, "unlocked": False},
        "rescrub_refused": True,
    }


def test_backup_fields_drops_what_an_older_firmware_omits():
    """Both keys are versioned additions (3/4 at 0x0742, 5 at 0x09C5), so absence is
    the older device and must not read as `False` — the printer keys off presence."""
    assert status.backup_fields({1: True, 2: True}) == {"backup": {"sealed": True, "has_seed": True}}
    assert "rescrub_refused" not in status.backup_fields({k: STATE[k] for k in (1, 2, 3, 4)})


def test_rescue_serial_reads_the_select_response():
    assert status.rescue_serial(SELECT_OK, *ccid.SW_OK) == SERIAL


def test_rescue_serial_refuses_a_short_or_failed_select():
    assert status.rescue_serial(SELECT_OK[:11], *ccid.SW_OK) is None
    assert status.rescue_serial(SELECT_OK, 0x6A, 0x82) is None
