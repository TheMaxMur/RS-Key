# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Drive the installed-emulator harness at the guest process boundary."""

from contextlib import contextmanager, nullcontext
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parents[2] / "tools/cfb-key-sdk/python/src")]
import board
import oci
import usb_check
import vm


@pytest.fixture
def guest_vm(tmp_path, monkeypatch):
    manifest = tmp_path / "resources"
    manifest.write_text(json.dumps(dict(arch="aarch64")))
    monkeypatch.setenv("CFBK_TEST_VM", str(manifest))
    image = tmp_path / "client.tar"
    image.touch()
    key = Mock(stack=True)
    key.status.return_value.export_port = 3241
    emulator = Mock(return_value=nullcontext(key))
    monkeypatch.setattr(usb_check, "Emulator", emulator)
    state = SimpleNamespace(code=0, reply={"exit": 0}, key=key, emulator=emulator,
                            image=image, alive=True, killed=False, escaped=False)

    def launch(resources, work, port, arch, request):
        state.work, state.port = work, port
        state.request = json.loads((work / "input/request.json").read_text())
        assert state.request == request
        assert {file.name for file in (work / "input").glob("*.py")} == {
            "guest.py", "oci.py", "interfaces.py", "reader.py"}
        return ["qemu"]

    @contextmanager
    def popen(*args, **kwargs):
        out = state.work / "output"
        if state.escaped:
            (out / "files/link").symlink_to(tmp_path / "resources")
        if state.reply is not None:
            (out / "result.json").write_text(json.dumps(state.reply))
        (out / "stdout").write_text("ok")
        (out / "ready").touch()
        if state.request["capture"]:
            (out / "capture").touch()

        def wait(timeout=None):
            if timeout and state.code == "timeout":
                raise subprocess.TimeoutExpired("qemu", timeout)
            state.alive = False
            return state.code

        def kill():
            state.killed = True

        yield SimpleNamespace(returncode=state.code, wait=wait, kill=kill, poll=lambda: None if state.alive else state.code)
        assert not state.alive

    monkeypatch.setattr(usb_check, "launch", launch)
    monkeypatch.setattr(usb_check.subprocess, "Popen", popen)
    return state


@pytest.mark.parametrize("backend", ["native", "picoem"])
@pytest.mark.parametrize("transport", ["usbredir", "usbip"])
def test_guest_paths(guest_vm, backend, transport, tmp_path):
    g = guest_vm
    result = usb_check.run(g.image, backend, transport, ["smoke"], pcsc=True)
    redir = transport == "usbredir"
    assert g.port == (None if redir else 3241)
    g.emulator.assert_called_once_with(backend, export_only=not redir, auto=True,
                                        usbredir=g.work / "usb.sock" if redir else None)
    assert g.request["wait_pcsc"] and g.request["argv"] == ["smoke"]
    assert result.code == 0 and result.stdout == b"ok" and not g.work.exists()
    (tmp_path / "params").write_text("init=test")
    resources = dict(qemu="qemu", guest=tmp_path, nc="nc")
    argv = vm.launch(resources, tmp_path, g.port, "aarch64", g.request)
    line = " ".join(map(str, argv))
    assert "restrict=on" in line and "readonly=on" in line
    assert ("usb-redir" in line) == redir
    assert ("127.0.0.1 3241" in line) != redir


@pytest.mark.parametrize("code,reply", [
    (1, {"exit": 0}), (0, None), (0, {"exit": 7}), (0, {"exit": False}),
    (0, {"exit": -1}), (0, {"exit": 256}), (0, {"error": "failed"}), (0, {"exit": 0, "error": "failed"}),
])
def test_failed_or_lost_guest(guest_vm, code, reply):
    g = guest_vm
    g.code, g.reply = code, reply
    with pytest.raises(RuntimeError):
        usb_check.run(g.image, "native", "usbip")
    assert not g.work.exists()


def test_no_guest_link_is_exported(guest_vm, tmp_path):
    guest_vm.escaped = True
    with pytest.raises(RuntimeError, match="link"):
        usb_check.run(guest_vm.image, "picoem", "usbredir", export=tmp_path / "export")


@pytest.mark.parametrize("cancel", [True, False])
def test_cancel_or_timeout_reaps_only_our_vm(guest_vm, cancel):
    g = guest_vm
    g.code = "timeout"
    with nullcontext() if cancel else pytest.raises(subprocess.TimeoutExpired):
        usb_check.run(g.image, "native", "usbip", cancel=cancel)
    assert g.killed and not g.alive and not g.work.exists()


@pytest.mark.parametrize("cancel", [True, False])
def test_guest_boot_precedes_the_touch_deadline(guest_vm, monkeypatch, cancel):
    g = guest_vm
    ready = False

    def wait(vm, path, deadline):
        nonlocal ready
        assert path == g.work / "output/ready"
        assert not (path.parent / "go").exists()
        ready = True

    def touch(*args, **kwargs):
        assert ready and (g.work / "output/go").exists()

    monkeypatch.setattr(usb_check, "wait_marker", wait)
    reconnect = Mock(side_effect=touch)
    monkeypatch.setattr(usb_check, "reconnect", reconnect)
    g.key.wait_for_touch.side_effect = touch
    usb_check.run(g.image, "native", "usbredir", manual=True, cancel=cancel)
    assert ready and not g.alive
    if cancel:
        g.key.wait_for_touch.assert_called_once_with(timeout=120)
        reconnect.assert_not_called()
    else:
        reconnect.assert_called_once()


def test_capture_precedes_guest_shutdown(guest_vm, monkeypatch):
    g = guest_vm
    monkeypatch.setattr(usb_check, "instrumented", lambda *args: nullcontext(g.key))

    def capture(files):
        assert g.alive and (files.parent / "go").exists()
        assert not (g.work / "input/captured").exists()
        g.key.measure.assert_called_once_with("begin")

    g.key.capture.side_effect = capture
    usb_check.run(g.image, "picoem", "usbredir", fixture=SimpleNamespace(suite="stack"))
    g.key.capture.assert_called_once()


def test_malformed_guest_file(tmp_path):
    for path in (tmp_path / "large", tmp_path / "link"):
        if path.name == "large":
            path.write_bytes(b" " * 65536 + b"{}")
        else:
            path.symlink_to(tmp_path / "missing")
        with pytest.raises(RuntimeError):
            usb_check.read_reply(path)


def test_store_exclusive_and_owned(tmp_path):
    with board.storage(tmp_path):
        with pytest.raises(BlockingIOError):
            with board.storage(tmp_path):
                pytest.fail("store reused")
    with board.storage(tmp_path) as state:
        assert state == tmp_path
    (tmp_path / "elsewhere").symlink_to(tmp_path / "native.store")
    with pytest.raises(ValueError):
        with board.storage(tmp_path):
            pytest.fail("symlink accepted")
    foreign = tmp_path / "other"
    foreign.mkdir()
    (foreign / "data").touch()
    with pytest.raises(ValueError):
        with board.storage(foreign):
            pytest.fail("unowned directory accepted")


def test_exit_stops_a_running_device(tmp_path):
    with board.process([sys.executable, "-c", "import time; time.sleep(0.3)"],
                         tmp_path / "device.log") as child:
        assert child.poll() is None
    assert child.poll() is not None


def test_input_copy_skips_git_and_links(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "file").write_text("source")
    (source / ".git").mkdir()
    (source / ".env").touch()
    (source / "outside").symlink_to(tmp_path)
    dest = tmp_path / "copy"
    usb_check.copy_source(source, dest)
    assert [item.name for item in dest.iterdir()] == ["file"]


def test_only_selected_files_and_hid_are_bound():
    config = {"root": {}, "mounts": [], "process": {
        "user": {"uid": 1000, "gid": 1000}, "args": ["old"], "env": ["A=B", "CFBK_TEST_HID=no"]}}
    user = oci.configure(config, "/dev/hidraw7", ["entry"], ["--", "two words"], None, True)
    assert user["uid"] == 1000
    assert config["process"]["args"] == ["entry", "--", "two words"]
    assert config["process"]["env"] == ["A=B", "CFBK_TEST_HID=/dev/hidraw7"]
    assert "capabilities" not in config["process"]
    mounts = {m["destination"]: m for m in config["mounts"]}
    assert set(mounts) == {"/dev/hidraw7", "/run/udev/data", "/run/pcscd", "/input"}
    assert "ro" in mounts["/input"]["options"]


def test_socket_cleanup_preserves_foreign_files(tmp_path):
    path = tmp_path / "private" / "usb.sock"
    board.prepare_socket(path)
    path.touch()
    with pytest.raises(ValueError, match="already in use"):
        board.prepare_socket(path)
    owned = path.lstat()
    path.rename(path.with_suffix(".old"))
    path.write_text("replacement")
    board.remove_socket(path, owned)
    assert path.read_text() == "replacement"
    path.parent.chmod(0o755)
    with pytest.raises(ValueError, match="private"):
        board.prepare_socket(path)


def test_client_waits_for_pcsc_and_rejects_ambiguous_readers(monkeypatch):
    import reader
    replies = iter([set(), {b"cfb-Key"}, {b"cfb-Key (A)", b"cfb-Key (B)"}])
    monkeypatch.setattr(reader, "CDLL", lambda _: None)
    monkeypatch.setattr(reader, "readers", lambda _: next(replies))
    monkeypatch.setattr(reader, "card_status", lambda *_: (True, "ready"))
    assert reader.wait_for_reader("unused") == "cfb-Key"
    with pytest.raises(RuntimeError, match="multiple"):
        reader.wait_for_reader("unused")


def test_guest_provisions_its_link_if_systemd_has_not(monkeypatch):
    import guest
    cmds = []
    monkeypatch.setattr(guest.Path, "exists", lambda _: True)
    monkeypatch.setattr(guest.Path, "read_text", lambda _: "Iface Destination")
    monkeypatch.setattr(guest.subprocess, "run", lambda args, check: cmds.append(args))
    guest.prepare_link()
    assert cmds == [["ip", "link", "set", "eth0", "up"],
                    ["ip", "address", "replace", "10.0.2.15/24", "dev", "eth0"]]
    monkeypatch.setattr(guest.Path, "read_text", lambda _: "eth0")
    guest.prepare_link()
    assert len(cmds) == 2


def test_guest_waits_for_each_reader_and_passes_the_current_name(monkeypatch):
    import guest
    names = iter(["first", "second"])
    monkeypatch.setattr(guest, "wait_for_reader", lambda path: next(names))
    monkeypatch.setenv("CFBK_TEST_PCSCLITE", "libpcsclite.so")
    monkeypatch.delenv("CFBK_TEST_READER", raising=False)
    for expected in ("first", "second"):
        guest.prepare_reader(True)
        config = {"root": {}, "mounts": [], "process": {
            "user": {"uid": 1000}, "args": ["entry"], "env": ["CFBK_TEST_READER=stale"]}}
        oci.configure(config, "/dev/hidraw7", [], [], None, False)
        assert config["process"]["env"] == ["CFBK_TEST_HID=/dev/hidraw7", "CFBK_TEST_READER=" + expected]


def test_reader_must_disappear_even_if_its_name_will_be_reused(monkeypatch):
    import reader
    replies = iter([{b"cfb-Key (old)"}, set(), {b"cfb-Key (old)"}])
    monkeypatch.setattr(reader, "CDLL", lambda _: None)
    monkeypatch.setattr(reader, "readers", lambda _: next(replies))
    monkeypatch.setattr(reader, "card_status", lambda *_: (True, "ready"))
    reader.wait_removed("unused", "cfb-Key (old)")
    assert reader.wait_for_reader("unused") == "cfb-Key (old)"


def test_reader_matches_the_exact_serial_and_bus(tmp_path, monkeypatch):
    import reader
    bus = tmp_path / "pci"
    node = bus / "1-1"
    node.mkdir(parents=True)
    serial = node / "serial"
    serial.write_text("cfb-key-0001")
    assert not reader.matches_bus(node, "xhci_hcd")
    (bus / "driver").symlink_to(tmp_path / "xhci_hcd")
    assert reader.matches_bus(node, "xhci_hcd")
    with pytest.raises(RuntimeError, match="serial"):
        reader.reader_owned(node, "cfb-Key (cfb-key-emu)")
    monkeypatch.setattr(reader.Path, "glob", lambda *_: [serial])
    reader.reader_owned(node, "cfb-Key (cfb-key-0001)")
    monkeypatch.setattr(reader.Path, "glob", lambda *_: [serial, serial])
    with pytest.raises(RuntimeError, match="duplicate"):
        reader.reader_owned(node, "cfb-Key (cfb-key-0001)")


def test_native_binary_rejects_wrong_arch_before_launch(tmp_path):
    exe = tmp_path / "emu"
    exe.write_bytes(b"not an executable")
    with pytest.raises(ValueError, match="executable"):
        board.native_binary(exe)


def test_wait_pcsc_checks_card_status_after_identification(monkeypatch):
    import reader
    events = []
    states = iter([None, 0x0008, 0x0010, 0x0220, 0x0020])

    class PCSC:
        def SCardEstablishContext(self, *args):
            return 0

        def SCardGetStatusChange(self, context, timeout, state, count):
            assert state._obj.reader == b"cfb-Key (abc)" and timeout == 0 and count == 1
            events.append("status")
            event = next(states)
            if event is None:
                return 0x80100017
            state._obj.event = event
            return 0

        def SCardReleaseContext(self, context):
            events.append("release")

    monkeypatch.setattr(reader, "CDLL", lambda _: PCSC())
    monkeypatch.setattr(reader, "readers", lambda _: {b"cfb-Key (abc)"})
    monkeypatch.setattr(reader, "reader_owned", lambda *a: events.append("owner"))
    monkeypatch.setattr(reader.time, "sleep", lambda _: None)
    assert reader.wait_for_reader("unused", node="usb") == "cfb-Key (abc)"
    assert events == ["owner", "status", "release"] * 5


def test_guest_unpacks_while_udev_handles_the_new_reader(tmp_path, monkeypatch):
    import guest

    request = dict(redir=False, transport="oci-archive", wait_pcsc=True, usb=False,
                   controlled=False, capture=False, backend="picoem")
    (tmp_path / "request.json").write_text(json.dumps(request))
    (tmp_path / "go").touch()
    monkeypatch.setattr(guest, "Path", lambda path: tmp_path / Path(path).name)
    steps = []
    monkeypatch.setattr(guest, "attach", lambda redir: steps.append("attach") or "hid")
    monkeypatch.setattr(oci, "unpack", lambda archive, kind: steps.append("unpack") or ["client"])
    monkeypatch.setattr(guest, "prepare_reader", lambda *args: steps.append("reader"))
    monkeypatch.setattr(guest, "discover", lambda *args, **kwargs: [])
    monkeypatch.setattr(guest, "Interfaces", lambda request: Mock(install=lambda *args: {}))
    execute = Mock(side_effect=lambda *args: steps.append("execute") or 0)
    monkeypatch.setattr(guest, "execute", execute)
    guest.main()
    assert steps == ["attach", "unpack", "reader", "execute"]
    assert execute.call_args.args[-1] == ["client"]
    assert json.loads((tmp_path / "result.json").read_text()) == {"exit": 0}


def test_hid_only_does_not_wait_for_pcsc_permissions(monkeypatch):
    import guest
    monkeypatch.setattr(guest, "usb_parent", lambda hid: "usb")
    calls = []
    monkeypatch.setattr(guest, "wait_permissions", calls.append)
    guest.prepare_reader(False, "hid")
    assert not calls
    guest.prepare_reader(False, "hid", raw_usb=True)
    assert calls == ["usb"]
