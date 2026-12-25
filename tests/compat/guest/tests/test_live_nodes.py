# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""A device bind mount retains the disconnected inode even if its name is reused."""

import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import interfaces
import oci


@pytest.fixture
def dev(tmp_path, monkeypatch):
    for key in ("CFBK_TEST_HID", "CFBK_TEST_USB", "CFBK_TEST_OTP_HID"):
        monkeypatch.delenv(key, raising=False)
    root = tmp_path / "dev"
    root.mkdir()
    for name in ("null", "zero", "tty", "full", "random", "urandom", "hidraw0", "hidraw1", "hidraw2", "sda"):
        (root / name).touch()
    return root


@pytest.mark.parametrize("next_name", ["hidraw1", "hidraw4"])
def test_enumerated_paths_are_replaced_on_replug(dev, tmp_path, monkeypatch, next_name):
    monkeypatch.setattr(interfaces, "usb_parent", lambda _: tmp_path)
    live = interfaces.Interfaces(dict(controlled=True, command="run", otp_hid=False, usb=False))
    live.dev = dev
    hid = dev / "hidraw1"
    live.install(str(hid), [])
    config = {"root": {}, "mounts": [{"destination": "/dev", "type": "tmpfs"}],
              "process": {"user": {"uid": 1000, "gid": 1000}, "args": ["client"], "env": []}}
    oci.configure(config, str(hid), [], [], None, False, live)
    mount, = [m for m in config["mounts"] if m["destination"] == "/dev"]
    assert mount["type"] == "bind" and "ro" in mount["options"]
    view = Path(mount["source"])
    assert view != dev and (view / "null").samefile(dev / "null")
    assert not (view / "sda").exists() and not (view / "hidraw0").exists()
    assert not any(m.get("source") == str(hid) for m in config["mounts"])
    assert (view / hid.name).samefile(hid)
    with hid.open("rb") as stale:
        hid.unlink()
        live.remove()
        assert not (view / hid.name).exists()
        current = dev / next_name
        current.touch()
        live.install(str(current), [])
        assert (view / next_name).samefile(current)
        assert os.fstat(stale.fileno()).st_ino != (view / next_name).stat().st_ino
        assert (live.directory / "hid").samefile(current)
    live.remove()


def test_permissions_precede_publication_and_only_selected_nodes_follow_hotplug(dev, monkeypatch):
    usb = dev / "bus/usb/001/005"
    usb.parent.mkdir(parents=True)
    usb.touch()
    monkeypatch.setattr(interfaces, "usb_parent", lambda path: Path(path).name == "hidraw2")
    monkeypatch.setattr(interfaces, "device_path", lambda _: str(usb))
    live = interfaces.Interfaces(dict(controlled=True, command="run", otp_hid=True, usb=True))
    live.dev = dev
    live.user = dict(uid=1000, gid=1010)
    grants = []

    def grant(path, uid, gid):
        assert not (live.view / "hidraw1").exists()
        assert not (live.directory / "hid").exists()
        grants.append((path, uid, gid))

    monkeypatch.setattr(interfaces.os, "chown", grant)
    hid, otp = str(dev / "hidraw1"), str(dev / "hidraw0")
    live.install(hid, [otp, str(dev / "hidraw2")])
    assert grants == [(hid, 1000, 1010), (otp, 1000, 1010), (str(usb), 1000, -1)]
    assert not (live.view / "hidraw2").exists()
    for path in (hid, otp, usb):
        assert (live.view / Path(path).relative_to(dev)).samefile(path)
    live.remove()
    for path in (hid, otp, usb):
        assert not (live.view / Path(path).relative_to(dev)).exists()


def test_raw_access_preserves_the_reader_group(monkeypatch):
    from interfaces import Interfaces
    nodes = Interfaces(dict(controlled=False))
    nodes.nodes = dict(CFBK_TEST_HID="hid", CFBK_TEST_USB="reader")
    ownership = []
    monkeypatch.setattr("interfaces.os.chown", lambda *args: ownership.append(args))
    nodes.grant(dict(uid=1000, gid=1010))
    assert ownership == [("hid", 1000, 1010), ("reader", 1000, -1)]
