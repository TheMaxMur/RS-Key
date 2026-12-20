# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Host contracts that do not need a USB controller or an emulator."""

from contextlib import contextmanager
from pathlib import Path
import json
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import container
import control
import device
import lab
import machine
import oci
import rskey

@pytest.mark.parametrize("argv", [
    "run", "run name --oci x", "exec", "with-key", "device export", "snapshot dest",
    "--timeout 0 doctor", "--store x --out x run name", "exec --oci a", "--panel shell",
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
    assert lab.parse(["doctor"]).backend == "native"
    image = tmp_path / "example.elf"
    image.write_bytes(b"UF2")
    argv = ["--backend", "picoem", "--image", str(image), "exec", "--", "true"]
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


def test_exit_stops_a_running_device(tmp_path):
    with machine.process([sys.executable, "-c", "import time; time.sleep(0.3)"],
                         tmp_path / "device.log") as child:
        assert child.poll() is None
    assert child.poll() is not None


@pytest.mark.parametrize("exit_code", [0, -9])
def test_qemu_exit_requires_a_guest_result(tmp_path, monkeypatch, exit_code):
    @contextmanager
    def spawn(args, log, **kwargs):
        log.write_text("device ready")
        yield SimpleNamespace(poll=lambda: exit_code, returncode=exit_code)

    monkeypatch.setattr(machine, "process", spawn)
    monkeypatch.setattr(machine, "command", lambda *args: [])
    key = SimpleNamespace(usb=1, backend="native", work=tmp_path)
    with pytest.raises(RuntimeError, match=f"without a valid result .*QEMU exit {exit_code}"):
        machine.boot({"arch": "x86_64"}, key, lab.parse(["exec", "--", "true"]), None, None)


def test_guest_paths_and_network(tmp_path):
    (tmp_path / "params").write_text("console=ttyS0")
    resources = {"guest": tmp_path, "nc": "/bin/nc", "qemu": "qemu-system-x86_64"}
    cmd = machine.command(resources, tmp_path, 5000, "x86_64")
    assert cmd[cmd.index("-append") + 1] == "console=ttyS0 oops=panic"
    assert cmd[cmd.index("-accel") + 1] == "tcg"
    assert "restrict=on" in cmd[-1] and "-N 127.0.0.1 5000" in cmd[-1]
    assert "readonly=on" in cmd[cmd.index("-virtfs") + 1]
    assert not any("/dev/" in str(arg) for arg in cmd)


@pytest.fixture(autouse=True)
def revision(monkeypatch):
    monkeypatch.setenv("RSK_LAB_REV", "a" * 40)


def test_darwin_wrapper_rejects_an_unpinned_cache(monkeypatch):
    monkeypatch.delenv("RSK_LAB_REV")
    with pytest.raises(ValueError, match="RSK_LAB_IMAGE"):
        container.command(["doctor"])
    digest = "example.invalid/lab@sha256:" + "1" * 64
    assert container.reference(digest, "") == (digest, "--pull=missing")
    with pytest.raises(ValueError, match="digest"):
        container.reference("name@sha256:123", "")


def test_darwin_wrapper_uses_the_public_image_by_default():
    argv = container.command(["doctor"])
    assert argv[-2:] == ["ghcr.io/themaxmur/rs-key-lab:sha-" + "a" * 40, "doctor"]
    assert {"--pull=missing", "--network=none", "--cap-drop=ALL"} <= set(argv)
    assert "-it" not in argv


def test_darwin_wrapper_only_mounts_explicit_paths(tmp_path):
    source = tmp_path / "client tree"
    source.mkdir()
    output = tmp_path / "results"
    archive = tmp_path / "test.tar"
    archive.touch()
    args = [f"--input={source}", "--out", str(output), "run", "--oci", str(archive), "--", "--out", "a"]
    argv = container.command(args, "test-image")
    assert {"--pull=never", "--network=none", "--cap-drop=ALL"} <= set(argv)
    assert f"type=bind,src={source.resolve()},dst=/lab-input,readonly" in argv
    assert f"type=bind,src={output.resolve()},dst=/lab-out" in argv
    assert argv[-6:] == ["run", "--oci", "/lab-oci", "--", "--out", "a"]
    assert "-it" in container.command([])
    assert argv[-10] == "test-image"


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


def test_snapshot_excludes_unrelated_files_and_requires_idle_store(tmp_path):
    store = tmp_path / "key"
    copy = tmp_path / "copy"
    with device.storage(store):
        (store / "picoem.store").write_bytes(b"flash")
        (store / "picoem.store.otp").write_bytes(b"otp")
        (store / "console").touch()
        with pytest.raises(BlockingIOError):
            device.snapshot(store, copy)
    device.snapshot(store, copy)
    with device.storage(copy):
        assert (copy / "picoem.store").read_bytes() == b"flash"
        assert (copy / "picoem.store.otp").read_bytes() == b"otp"
        assert not (copy / "console").exists()
    with pytest.raises(ValueError):
        device.snapshot(store, copy)


def test_device_owner_is_not_just_a_port_number():
    listing = ("Port 01: <Port in Use>\n   1-2 -> usbip://127.0.0.1:23456/rsk-emu\n"
               "Port 02: <Port in Use>\n   1-3 -> usbip://127.0.0.1:2345/rsk-emu\n")
    assert control.peer_port(listing, 2345) == 2
    assert control.peer_port(listing, 234) is None
    assert control.peer_port(listing.replace("rsk-emu", "foreign"), 2345) is None


@pytest.mark.parametrize("recovers", [True, False])
def test_local_usb_waits_for_a_readable_port_listing_after_attach(monkeypatch, tmp_path, recovers):
    key = control.LocalUSB(SimpleNamespace(usb=2345, pcsc=None))
    hid = tmp_path / "hidraw0"
    hid.touch()
    calls = []

    def usbip(cmd, **kwargs):
        calls.append(cmd[2])
        if cmd[2] == "attach":
            return ""
        if not recovers or calls.count("port") == 1:
            raise control.subprocess.CalledProcessError(1, cmd, output="vhci not ready")
        return "Port 02: <Port in Use>\n   1-3 -> usbip://127.0.0.1:2345/rsk-emu\n"

    monkeypatch.setattr(control.shutil, "which", lambda name: name)
    monkeypatch.setattr(control, "Path", lambda path: tmp_path)
    monkeypatch.setattr(control.os, "access", lambda *args: True)
    monkeypatch.setattr(control.subprocess, "check_output", usbip)
    monkeypatch.setattr(control, "discover", lambda driver, keyboard=False: ["otp"] if keyboard else [hid])
    monkeypatch.setattr(control, "usb_parent", lambda path: tmp_path / "1-3")
    clock = iter((0, 0, 1, 46))
    monkeypatch.setattr(control, "time", SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda _: None))
    if recovers:
        key.connect()
        assert key.hid == hid
        assert key.otp == "otp"
    else:
        with pytest.raises(RuntimeError, match="usbip port failed: vhci not ready"):
            key.connect()
        assert key.hid is None
    assert calls == ["attach", "port", "port"]


def test_only_selected_files_and_hid_are_bound():
    config = {"root": {}, "mounts": [], "process": {
        "user": {"uid": 1000, "gid": 1000}, "args": ["old"], "env": ["A=B", "RSK_LAB_HID=no"]}}
    user = oci.configure(config, "/dev/hidraw7", ["entry"], ["--", "two words"], None, True)
    assert user["uid"] == 1000
    assert config["process"]["args"] == ["entry", "--", "two words"]
    assert config["process"]["env"] == ["A=B", "RSK_LAB_HID=/dev/hidraw7"]
    assert "capabilities" not in config["process"]
    mounts = {m["destination"]: m for m in config["mounts"]}
    assert set(mounts) == {"/dev/hidraw7", "/run/udev/data", "/run/pcscd", "/input"}
    assert "ro" in mounts["/input"]["options"]


def test_docker_save_never_mounts_the_daemon(tmp_path, monkeypatch):
    archive = tmp_path / "image.tar"
    def save(argv, check):
        assert argv == ["docker", "image", "save", "-o", archive, "example:1"]
        assert check
        archive.touch()
    monkeypatch.setattr(container.subprocess, "run", save)
    argv = container.command(["run", "example:1", "--", "arg"], archive=archive)
    assert argv[-4:] == ["run", "--docker-archive=/lab-docker_archive", "--", "arg"]
    assert not any("docker.sock" in arg for arg in argv)


def test_no_guest_link_is_exported(tmp_path):
    files, out = tmp_path / "files", tmp_path / "out"
    files.mkdir()
    out.mkdir()
    (files / "outside").symlink_to(tmp_path / "private")
    with pytest.raises(RuntimeError, match="link"):
        machine.export(files, out)
    assert not list(out.iterdir())


@pytest.mark.parametrize("statuses", [(0, 0), (23, 0), (0, 17), (7, 9)])
def test_both_runs_even_if_one_fails(tmp_path, monkeypatch, statuses):
    results = []
    def run(key, args, image, out, resources):
        assert args.argv == ["--arg", "two words"]
        assert out == tmp_path / key.backend
        results.append(key.backend)
        return statuses[len(results) - 1]
    monkeypatch.setattr(lab, "session", run)
    args = lab.parse(["--backend", "both", "--out", str(tmp_path), "exec", "--", "--arg", "two words"])
    assert lab.run(args, {"emu": "emu", "image": "elf", "rom": "rom"}) == (statuses[0] or statuses[1])
    assert results == ["native", "picoem"]


def test_control_is_opt_in_and_touch_is_consumed(tmp_path):
    import io
    from contextlib import ExitStack
    import tempfile
    with tempfile.TemporaryDirectory(dir="/tmp") as work, ExitStack() as stack:
        address = Path(work) / "control"
        args = lab.parse(["--control", str(address), "--manual", "exec", "--", "true"])
        key = device.Device({"emu": "emu"}, "native", args, tmp_path, tmp_path)
        key.child = SimpleNamespace(stdin=io.BytesIO(), poll=lambda: None)
        control.start_server(control.Control(key, args), stack)
        api = rskey.Device(address)
        assert "touch" in api.status()["actions"]
        with pytest.raises(TimeoutError):
            api.wait_for_touch(0.01)
        key.live.connection(True)
        key.live.presence(dict(waiting=True, request=1))
        api.wait_for_touch()
        api.touch()
        with pytest.raises(RuntimeError, match="pending"):
            api.touch()
        assert key.child.stdin.getvalue() == b"touch 1\n"
    assert not address.exists()


@pytest.mark.parametrize("backend", ["native", "picoem"])
def test_redir_uses_only_the_emulator_socket(tmp_path, monkeypatch, backend):
    monkeypatch.setattr(device, "ports", lambda _: pytest.fail("unexpected TCP listener"))
    args = lab.parse(["--transport", "usbredir", "exec", "--", "true"])
    resources = dict(emu="emu", image="elf", rom="rom", guest=tmp_path, qemu="qemu")
    key = device.Device(resources, backend, args, tmp_path, tmp_path)
    assert key.command[:4] == ["emu", "raw", "--usbredir", tmp_path / "usb.sock"]
    assert "--usbip" not in key.command
    assert ("--clock" in key.command) == (backend == "picoem")
    if backend == "picoem":
        assert key.command[key.command.index("--clock") + 1] == "usb"
    (tmp_path / "params").write_text("")
    cmd = machine.launch(resources, tmp_path, key.usb, "x86_64", dict(redir=True, command="exec"))
    assert f"socket,id=key,path={key.redir}" in cmd
    assert not any("guestfwd" in str(arg) for arg in cmd)
    key.events([b'{"usbredir":"attached"}'])
    assert not key.live.attached  # The guest reports readiness after HID discovery.


def test_export_tracks_attachment_independently_of_touch(tmp_path):
    path = tmp_path / "usb.sock"
    args = lab.parse(["--usbredir", str(path), "--manual", "device", "export"])
    key = device.Device({"emu": "emu"}, "native", args, tmp_path, tmp_path)
    assert key.command == ["emu", "raw", "--usbredir", path, "--touch"]
    key.events([b'{"usbredir":"attached"}', b'{"waiting":true,"request":1}'])
    assert key.live.attached and key.live.pending
    key.events([b'{"waiting":false,"request":1}', b'{"usbredir":"detached"}'])
    assert not key.live.attached and not key.live.pending


def test_socket_cleanup_preserves_foreign_files(tmp_path):
    path = tmp_path / "private" / "usb.sock"
    device.prepare_socket(path)
    path.touch()
    with pytest.raises(ValueError, match="already in use"):
        device.prepare_socket(path)
    owned = path.lstat()
    path.rename(path.with_suffix(".old"))
    path.write_text("replacement")
    device.remove_socket(path, owned)
    assert path.read_text() == "replacement"
    path.parent.chmod(0o755)
    with pytest.raises(ValueError, match="private"):
        device.prepare_socket(path)


def test_client_waits_for_pcsc_and_rejects_ambiguous_readers(monkeypatch):
    import reader
    replies = iter([set(), {b"RS-Key"}, {b"RS-Key (A)", b"RS-Key (B)"}])
    monkeypatch.setattr(reader, "CDLL", lambda _: None)
    monkeypatch.setattr(reader, "readers", lambda _: next(replies))
    monkeypatch.setattr(reader, "card_status", lambda *_: (True, "ready"))
    assert reader.wait_for_reader("unused") == "RS-Key"
    with pytest.raises(RuntimeError, match="multiple"):
        reader.wait_for_reader("unused")


def test_repeated_key_restores_snapshot_without_changing_original(tmp_path):
    seed = tmp_path / "key"
    with device.storage(seed):
        (seed / "native.store").write_bytes(b"seed")
        args = lab.parse(["--repeat", "2", "run", "project"])
        key = device.Device({"emu": "emu"}, "native", args, tmp_path, seed)
        (key.state / "native.store").write_bytes(b"changed")
        assert (key.fresh_store() / "native.store").read_bytes() == b"seed"
        assert (seed / "native.store").read_bytes() == b"seed"


def test_private_state_is_never_an_input(tmp_path):
    with pytest.raises(SystemExit):
        lab.parse(["--input", str(tmp_path), "--store", str(tmp_path / "secret"), "run", "project"])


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


def test_detached_start_preserves_setup_diagnostic(tmp_path, monkeypatch):
    def fail(argv, **kwargs):
        assert argv[-2:] == ["device", "serve"]
        kwargs["stderr"].write(b"USB/IP unavailable")
        return SimpleNamespace(poll=lambda: 125)

    monkeypatch.setattr(control.subprocess, "Popen", fail)
    monkeypatch.setattr(sys, "argv", ["lab.py", "device", "start"])
    args = lab.parse(["--control", str(tmp_path / "socket"), "device", "start"])
    with pytest.raises(RuntimeError, match="USB/IP unavailable"):
        control.client(args)


@pytest.mark.parametrize("argv", ["shell", "exec -- true", "run name", "--repeat 2 run name"])
def test_guest_reader_wait_is_independent_of_host_permissions(argv):
    args = lab.parse(["--wait-pcsc", *argv.split()])
    assert args.wait_pcsc
    with pytest.raises(SystemExit):
        lab.parse(["--sudo-usbip", *argv.split()])


def test_guest_waits_for_each_reader_and_passes_the_current_name(monkeypatch):
    import guest
    names = iter(["first", "second"])
    monkeypatch.setattr(guest, "wait_for_reader", lambda path: next(names))
    monkeypatch.setenv("RSK_LAB_PCSCLITE", "libpcsclite.so")
    monkeypatch.delenv("RSK_LAB_READER", raising=False)
    for expected in ("first", "second"):
        guest.prepare_reader(True)
        config = {"root": {}, "mounts": [], "process": {
            "user": {"uid": 1000}, "args": ["entry"], "env": ["RSK_LAB_READER=stale"]}}
        oci.configure(config, "/dev/hidraw7", [], [], None, False)
        assert config["process"]["env"] == ["RSK_LAB_HID=/dev/hidraw7", "RSK_LAB_READER=" + expected]


def test_reader_must_disappear_even_if_its_name_will_be_reused(monkeypatch):
    import reader
    replies = iter([{b"RS-Key (old)"}, set(), {b"RS-Key (old)"}])
    monkeypatch.setattr(reader, "CDLL", lambda _: None)
    monkeypatch.setattr(reader, "readers", lambda _: next(replies))
    monkeypatch.setattr(reader, "card_status", lambda *_: (True, "ready"))
    reader.wait_removed("unused", "RS-Key (old)")
    assert reader.wait_for_reader("unused") == "RS-Key (old)"


def test_reader_matches_the_exact_serial_and_bus(tmp_path, monkeypatch):
    import reader
    bus = tmp_path / "pci"
    node = bus / "1-1"
    node.mkdir(parents=True)
    serial = node / "serial"
    serial.write_text("rs-key-0001")
    assert not reader.matches_bus(node, "xhci_hcd")
    (bus / "driver").symlink_to(tmp_path / "xhci_hcd")
    assert reader.matches_bus(node, "xhci_hcd")
    with pytest.raises(RuntimeError, match="serial"):
        reader.reader_owned(node, "RS-Key (rs-key-emu)")
    monkeypatch.setattr(reader.Path, "glob", lambda *_: [serial])
    reader.reader_owned(node, "RS-Key (rs-key-0001)")
    monkeypatch.setattr(reader.Path, "glob", lambda *_: [serial, serial])
    with pytest.raises(RuntimeError, match="duplicate"):
        reader.reader_owned(node, "RS-Key (rs-key-0001)")


def test_native_binary_rejects_wrong_arch_before_launch(tmp_path):
    exe = tmp_path / "emu"
    exe.write_bytes(b"not an executable")
    with pytest.raises(ValueError, match="executable"):
        device.native_binary(exe)



def test_incompatible_darwin_image(monkeypatch):
    monkeypatch.setattr(container.platform, "machine", lambda: "arm64")
    for result in ('{"api":0}', '{"api":1,"arch":"x86_64","version":"2.1.1"}'):
        responses = iter(["sha256:example", result])
        monkeypatch.setattr(container.subprocess, "check_output", lambda *a, **k: next(responses))
        with pytest.raises(ValueError, match="incompatible"):
            container.verified_image("my-test", "")


@pytest.mark.parametrize("option", [[], ["--panel"], ["--stack"]])
def test_image_clock(tmp_path, option):
    args = lab.parse(["--backend", "picoem", "--out", str(tmp_path), *option, "exec", "--", "true"])
    resources = dict(emu="emu", image="elf", displayImage="panel", rom="rom")
    key = device.Device(resources, "picoem", args, tmp_path, tmp_path)
    assert key.command[key.command.index("--clock") + 1] == ("cycles" if option else "usb")


def test_wait_pcsc_checks_card_status_after_identification(monkeypatch):
    import reader
    events = []
    states = iter([None, 0x0008, 0x0010, 0x0220, 0x0020])

    class PCSC:
        def SCardEstablishContext(self, *args):
            return 0

        def SCardGetStatusChange(self, context, timeout, state, count):
            assert state._obj.reader == b"RS-Key (abc)" and timeout == 0 and count == 1
            events.append("status")
            event = next(states)
            if event is None:
                return 0x80100017
            state._obj.event = event
            return 0

        def SCardReleaseContext(self, context):
            events.append("release")

    monkeypatch.setattr(reader, "CDLL", lambda _: PCSC())
    monkeypatch.setattr(reader, "readers", lambda _: {b"RS-Key (abc)"})
    monkeypatch.setattr(reader, "reader_owned", lambda *a: events.append("owner"))
    monkeypatch.setattr(reader.time, "sleep", lambda _: None)
    assert reader.wait_for_reader("unused", node="usb") == "RS-Key (abc)"
    assert events == ["owner", "status", "release"] * 5


def test_hid_only_does_not_wait_for_pcsc_permissions(monkeypatch):
    import guest
    monkeypatch.setattr(guest, "usb_parent", lambda hid: "usb")
    calls = []
    monkeypatch.setattr(guest, "wait_permissions", calls.append)
    guest.prepare_reader(False, "hid")
    assert not calls
    guest.prepare_reader(False, "hid", raw_usb=True)
    assert calls == ["usb"]


def test_image_capabilities_precede_client_start(monkeypatch):
    monkeypatch.setattr(container.platform, "machine", lambda: "arm64")
    info = dict(arch="aarch64", api=1, version="2.2.0")
    monkeypatch.setattr(container.subprocess, "check_output",
                        lambda cmd, **kw: "sha256:test" if "inspect" in cmd else json.dumps(info))
    assert container.verified_image("my-test", "") == "sha256:test"
    for capability in ("trace-v1", "await-observer", "require-action", "guest-session"):
        with pytest.raises(ValueError, match=capability):
            container.verified_image("my-test", "", required={capability})
        info.update(version="3.0.0-rc.2", capabilities=[capability])
        assert container.verified_image("my-test", "", required={capability}) == "sha256:test"
    info.update(api=True)
    with pytest.raises(ValueError, match="incompatible"):
        container.verified_image("my-test", "")


def test_runtime_flags_request_their_capabilities():
    flags = ["--control", "key", "--await-observer", "--require-action", "status",
             "--trace", "on", "--results", "reports"]
    request = lab.required_capabilities(lab.parse([*flags, "exec", "--", "true"]))
    assert request == {"await-observer", "trace-v1", "require-action"}
    assert request <= set(lab.RUNTIME_CAPABILITIES)
    assert not lab.required_capabilities(lab.parse(["exec", "--", "true", "--trace"]))
