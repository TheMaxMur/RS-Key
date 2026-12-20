# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Host USB adapters select a controller, not the first matching USB identity."""

from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import macusb
from lab import parse
from container import local_command


def controller(pid, entry):
    hid = dict(IOObjectClass="AppleUserHIDDevice", PrimaryUsagePage=0xF1D0, PrimaryUsage=1,
               IORegistryEntryID=entry)
    dev = {"IOObjectClass": "IOUSBHostDevice", "idVendor": 0x1209, "idProduct": 0xF1D2,
           "USB Serial Number": "rs-key-0001", "IORegistryEntryID": entry - 1,
           "IORegistryEntryChildren": [dict(hid, PrimaryUsagePage=1), hid]}
    return dict(IOUserClientCreator=f"pid {pid}, USBIPMac", IORegistryEntryChildren=[dev])


def test_mac_matches_owner_across_identical_keys():
    trees = [controller(110, 30), controller(11, 40)]
    assert macusb.identity(trees, 11) == (39, "40")
    assert macusb.identity(trees, 1) is None
    with pytest.raises(RuntimeError, match="ambiguous"):
        macusb.identity(trees + [controller(11, 51)], 11)
    trees[1]["IORegistryEntryChildren"][0]["idProduct"] = 1
    assert macusb.identity(trees, 11) is None


def test_mac_reader_belongs_to_the_same_controller():
    owned, other = controller(11, 40), controller(110, 30)
    ccid = dict(bInterfaceClass=11, IORegistryEntryChildren=[dict(IORegistryEntryName="usbsmartcardreaderd")])
    other["IORegistryEntryChildren"][0]["IORegistryEntryChildren"].append(ccid)
    assert macusb.identity([owned, other], 11, pcsc=True) is None
    owned["IORegistryEntryChildren"][0]["IORegistryEntryChildren"].append(ccid)
    assert macusb.identity([owned, other], 11, pcsc=True) == (39, "40")


def test_missing_mac_client(monkeypatch, tmp_path):
    monkeypatch.setenv("RSK_LAB_MACUSBIP", str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="RSK_LAB_MACUSBIP"):
        macusb.executable()


def test_mac_host_commands_skip_docker():
    for args in (["device", "start"], ["device", "serve"], ["with-key", "--", "true"],
                 ["doctor", "host"]):
        assert local_command(parse(args))
    for args in (["doctor"], ["shell"], ["exec", "--", "true"], ["run", "image"]):
        assert not local_command(parse(args))


def test_host_client_does_not_inherit_another_keys_paths(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from hostrun import owned

    fields = ("RSK_LAB_LIVE_HID", "RSK_LAB_READER", "RSK_LAB_OTP_HID", "RSK_LAB_USB", "RSK_LAB_CONTROL")
    for field in fields:
        monkeypatch.setenv(field, "foreign")
    checks = []
    owner = SimpleNamespace(status=lambda: dict(backend="native", hid="owned", reader=None),
                            enabled=False, results=None, check_process=lambda force=False: checks.append(force))
    program = ("import os; assert os.environ['RSK_LAB_HID']=='owned'; "
               f"assert not set({fields!r}).intersection(os.environ)")
    assert owned(owner, tmp_path, [sys.executable, "-c", program], 10) == 0
    assert checks[-1] is True


@pytest.mark.parametrize("failed", [False, True])
def test_host_waits_for_last_panel_action(tmp_path, monkeypatch, failed):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import nullcontext
    from types import SimpleNamespace
    import threading
    import control

    detached = threading.Event()
    entered = threading.Event()
    host = SimpleNamespace(connect=lambda: None, disconnect=detached.set, hid="virtual", reader=None)
    monkeypatch.setattr(control, "host_usb", lambda *_: host)
    args = parse(["with-key", "--", "true"])
    device = SimpleNamespace(work=tmp_path, backend="native", display=True, manual=False, redir=False,
                             live=SimpleNamespace(connection=lambda *args: None), available=True,
                             restarting=threading.Lock())

    def pending_input(owner):
        with owner.operations:
            entered.set()
            owner.stopped.wait(timeout=2)
            assert not detached.is_set(), "host detached during the last panel action"

    with ThreadPoolExecutor(1) as pool:
        outcome = pytest.raises(TimeoutError, match="client") if failed else nullcontext()
        with outcome, control.controller(device, args) as owner:
            pending = pool.submit(pending_input, owner)
            assert entered.wait(timeout=2)
            if failed:
                raise TimeoutError("client timed out")
        pending.result(timeout=3)
    assert owner.screen.interrupted.is_set() is failed
    assert detached.is_set()


def test_borrowing_does_not_create_or_stop_a_key(tmp_path, monkeypatch):
    import lab
    import rskey
    import json
    calls = []

    def request(self, action, **fields):
        calls.append(action)
        return dict(backend="native", host=True, usb=True, hid="test-hid", reader=None, session="first",
                    actions=["touch"], attachment=2)

    monkeypatch.setattr(rskey.Device, "request", request)
    args = parse(["--attach", str(tmp_path / "key"), "--results", str(tmp_path / "results"),
                  "with-key", "--", sys.executable, "-c",
                  "import os; assert os.environ['RSK_LAB_HID']=='test-hid'; raise SystemExit(7)"])
    assert lab.run(args, {}) == 7
    assert set(calls) == {"status"}
    report = json.loads((tmp_path / "results/native/1/result.json").read_text())
    assert report["kind"] == "client" and report["code"] == 7


def test_replacement_is_an_infrastructure_error(monkeypatch, tmp_path):
    import hostrun
    import rskey
    from state import Lost

    row = dict(host=True, usb=True, hid="test", reader=None, session="new", attachment=1, actions=[])
    monkeypatch.setattr(rskey.Device, "status", lambda self: row)
    args = parse(["--attach", "key", "with-key", "--", "true"])
    with pytest.raises(Lost):
        hostrun.borrowed(args, tmp_path, dict(row, session="old"))
    for option in (["--store", "other"], ["--manual"], ["--ui"], ["--control", "duplicate"]):
        with pytest.raises(SystemExit):
            parse(["--attach", "key", *option, "with-key", "--", "true"])
