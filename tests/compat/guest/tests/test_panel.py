# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Panel controller tests use the same socket as the SDK and CLI."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools/rs-key-sdk/python/src"))
import builds
import bridge
import container
import control
import device
import lab
import panel
import reader
import rskey
import window
from profiles import DISPLAY, Profile
from rs_key import Device, DeviceError, StaleRequest


@pytest.fixture
def screen(monkeypatch):
    with tempfile.TemporaryDirectory(dir="/tmp") as name, ExitStack() as stack:
        root = Path(name)
        args = lab.parse(["--control", str(root / "c"), "exec", "--", "true"])
        args.display = True
        key = device.Device({"emu": "emu"}, "native", args, root, root)
        key.child = SimpleNamespace(poll=lambda: None)
        ctl = control.Control(key, args)
        calls = []
        glass = ctl.screen
        glass.info = lambda: {"sleeping": "false"}
        glass.frame = lambda: [0] * 76800
        glass.armed = lambda: None
        glass.send = calls.append
        glass.digits = lambda value, scope: calls.append(scope)
        glass.tap = lambda *point: calls.append("tap")
        monkeypatch.setattr(panel, "describe", lambda frame: ("pin", "fido", {}))
        control.start_server(ctl, stack)
        control.start_server(ctl, stack, root / "limited")
        yield ctl, Device(root / "c"), calls


def test_one_answer_and_no_values_in_events(screen):
    ctl, api, calls = screen
    status = api.status()
    first = api.wait_for_prompt("pin")
    assert first == api.prompt()
    assert first.actions == ("enter-pin", "deny")
    assert (first.session, first.attachment) == (status.session, status.attachment)
    with ThreadPoolExecutor(2) as pool:
        sent = [pool.submit(api.enter_pin, first.request, "private-fixture") for _ in range(2)]
        errors = [future.exception() for future in sent]
    assert calls == ["fido"] and errors.count(None) == 1
    assert any(isinstance(error, StaleRequest) for error in errors)
    assert api.prompt() is None
    assert "private-fixture" not in json.dumps(api.request("events", session=status.session, after=0))
    ctl.device.live.connection(True)
    assert api.prompt().request != first.request
    assert api.prompt().attachment == first.attachment + 1


def test_sdk_can_wait_for_the_first_available_screen(screen):
    _, api, _ = screen
    assert api.wait_for_prompt(timeout=1) == api.prompt()
    with pytest.raises(TimeoutError):
        api.wait_for_prompt("selection", timeout=0.01)
    with pytest.raises(ValueError):
        api.wait_for_prompt("")


@pytest.mark.parametrize(("backend", "actions"), [("native", ("touch", "deny")), ("picoem", ("touch",))])
def test_button_reports_only_supported_replies(screen, backend, actions):
    ctl, api, _ = screen
    ctl.screen = None
    ctl.device.manual = True
    ctl.device.backend = backend
    ctl.device.live.connection(True)
    ctl.device.live.presence(dict(waiting=True, request=2))
    button = api.prompt()
    assert (button.session, button.attachment) == (api.status().session, 1)
    assert button.actions == actions
    assert button.kind == "presence" and button.request == api.status().request


def test_frames_are_consistent_and_limited_socket_gets_none(screen):
    ctl, api, _ = screen
    data = bytes(range(256)) * 600
    ctl.screen.read = lambda: data
    first = api.request("frame")
    assert len(json.dumps(first)) < rskey.LIMIT
    assert api.frame() == data
    with pytest.raises(StaleRequest):
        api.request("frame", offset=panel.CHUNK, frame=first["frame"])
    first = api.request("frame")
    ctl.device.live.connection(True)
    with pytest.raises(StaleRequest):
        api.request("frame", offset=panel.CHUNK, frame=first["frame"])
    restricted = Device(api.socket.with_name("limited"))
    for name in ("frame", "panel", "enter-pin", "press", "claim", "prompt", "stop"):
        with pytest.raises(DeviceError) as error:
            restricted.request(name)
        assert error.value.code == "forbidden"


def test_handoff_does_not_confirm_or_restart(screen):
    ctl, api, calls = screen
    lease = api.request("claim")["lease"]
    with pytest.raises(DeviceError, match="another controller"):
        api.request("claim")
    with pytest.raises(DeviceError, match="controller"):
        api.approve(api.prompt().request)
    api.request("yield", lease=lease)
    assert calls == ["panel-release"]
    assert not ctl.stopped.is_set()
    with pytest.raises(DeviceError, match="invalid contact"):
        api.request("press", x=1, y=320, duration=100)


def test_short_mouse_click_ends_on_first_sensor_report_or_deadline():
    first = dict(touch_reports="3", emulated_ns="300000000", sleeping="false")
    assert window.waiting_for_sample(first, first, 0.1)
    for changed in (dict(touch_reports="4"), dict(touch_reports="0"), dict(sleeping="true"),
                    dict(emulated_ns="100"), dict(emulated_ns="460000000")):
        assert not window.waiting_for_sample(first, first | changed, 0.1)
    assert not window.waiting_for_sample(first, first, 2.0)


def test_window_loss_releases_contact_without_reviving_old_owner(screen):
    ctl, api, calls = screen
    lease = api.request("claim")["lease"]
    api.request("press", x=239, y=319, duration=5000, lease=lease)
    assert api.request("claim", lease=lease)["lease"] == lease
    ctl.lease_until = time.monotonic() - 1
    deadline = time.monotonic() + 2
    while len(calls) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert calls == ["panel-touch 239 319 5000", "panel-release"]
    with pytest.raises(StaleRequest):
        api.request("claim", lease=lease)
    assert api.request("claim")["lease"] != lease


def test_return_to_same_keypad_is_a_new_request(screen):
    ctl, api, calls = screen
    first = api.prompt()
    api.enter_pin(first.request, "private-fixture")
    assert api.prompt() is None
    ctl.screen.info = lambda: {"sleeping": "true"}
    assert api.prompt() is None
    ctl.screen.info = lambda: {"sleeping": "false"}
    assert api.prompt().request != first.request
    with pytest.raises(StaleRequest):
        api.enter_pin(first.request, "private-fixture")
    assert calls == ["fido"]


def test_picoem_blank_backlight_invalidates_the_visible_request(screen):
    ctl, api, calls = screen
    del ctl.screen.info
    duty = 255
    ctl.screen.send = lambda line: f"sleeping=false pwm_enabled=true backlight={duty}"
    first = api.prompt()
    duty = 0
    assert api.request("panel")["sleeping"] == "true"
    assert api.prompt() is None
    duty = 1
    assert api.request("panel")["sleeping"] == "false"
    assert api.prompt().request != first.request
    with pytest.raises(StaleRequest):
        api.enter_pin(first.request, "private-fixture")
    assert not calls


def test_picoem_guest_input_belongs_to_the_host_boot(screen):
    ctl, api, calls = screen
    ctl.device.backend = "picoem"
    ctl.screen.wait_for_host = True
    state = dict(sleeping="false", usb_host="false", power_ups="1", touch_reports="0")
    ctl.screen.info = lambda: dict(state)
    assert api.prompt() is None
    with pytest.raises(StaleRequest):
        api.request("press", x=1, y=1, duration=100)
    state.update(usb_host="true", power_ups="2")
    assert api.prompt() is None
    state.update(touch_reports="2")
    prompt = api.prompt()
    assert prompt.attachment == 0
    state.update(power_ups="3")
    with pytest.raises(StaleRequest):
        api.enter_pin(prompt.request, "private-fixture")
    state.update(touch_reports="4")
    assert api.prompt().request != prompt.request
    assert not calls


def test_external_display_requires_pixels_and_sensor_activity(screen):
    ctl, api, calls = screen
    ctl.screen.known = False
    state = dict(sleeping="false", usb_host="true", writes="0", touch_reports="0")
    ctl.screen.info = lambda: state
    for field in ("writes", "touch_reports"):
        assert not api.request("panel")["input_ready"]
        with pytest.raises(StaleRequest):
            api.request("press", x=1, y=2, duration=100)
        state[field] = "1"
    assert api.request("panel")["input_ready"]
    assert api.prompt() is None
    api.request("press", x=1, y=2, duration=100)
    assert calls == ["panel-touch 1 2 100"]


def test_power_change_during_a_tap_is_not_a_stalled_clock(screen):
    ctl, _, _ = screen
    samples = iter([dict(emulated_ns="8000000", power_ups="2"), dict(emulated_ns="0", power_ups="3")])
    ctl.screen.info = lambda: next(samples)
    with pytest.raises(panel.Fault, match="restarted"):
        ctl.screen.elapsed(110)


@pytest.mark.parametrize("moving", [True, False])
def test_slow_panel_and_stalled_clock_are_distinct(screen, monkeypatch, moving):
    glass = screen[0].screen
    clock = iter([0, 10, 20, 31, 41])
    samples = iter([0, 300, 600, 900, 1210] if moving else [0] * 5)
    glass.info = lambda: dict(emulated_ns=str(next(samples) * 1_000_000))
    monkeypatch.setattr(panel, "time", SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda _: None))
    if moving:
        glass.elapsed(1210)
    else:
        with pytest.raises(TimeoutError, match="stalled"):
            glass.elapsed(1210)


def test_backwards_clock_revokes_input_even_without_boot_count(screen):
    glass = screen[0].screen
    states = iter(["11000000", "9000000"])
    glass.info = lambda: dict(emulated_ns=next(states))
    with pytest.raises(panel.Fault, match="restarted"):
        glass.elapsed(100)


def test_picoem_publishes_only_the_screen_that_survives_rendering(screen, monkeypatch):
    ctl, api, _ = screen
    state = dict(sleeping="false", usb_host="true", power_ups="2", touch_reports="23")
    ctl.screen.info = lambda: dict(state)
    assert api.prompt() is None
    state["touch_reports"] = "24"
    monkeypatch.setattr(panel, "describe", lambda frame: ("confirmation", "hold", None))
    assert api.prompt() is None
    state["touch_reports"] = "25"
    assert api.prompt() is None
    state["touch_reports"] = "26"
    prompt = api.prompt()
    assert prompt.purpose == "hold"
    assert api.prompt().request == prompt.request


def test_cancel_invalidates_panel_input_before_the_owner_exits(screen):
    ctl, api, calls = screen
    request = api.prompt().request
    api.request("cancel")
    assert ctl.stopped.is_set()
    with pytest.raises(StaleRequest):
        api.enter_pin(request, "private-fixture")
    assert calls == ["panel-release"]
    assert api.prompt() is None


@pytest.mark.parametrize("operation", ["cancel", "disconnect", "power-cycle", "host-reset"])
def test_interrupt_entry_before_the_next_digit(screen, monkeypatch, operation):
    ctl, api, calls = screen
    ctl.device.live.connection(True)
    ctl.guest.operation = lambda name: {}
    ctl.device.restart = lambda timeout: None
    glass = ctl.screen
    glass.digits = panel.Panel.digits.__get__(glass)
    glass.tap = panel.Panel.tap.__get__(glass)
    monkeypatch.setattr(panel, "describe", lambda frame: ("pin", "fido", {"1": (40, 80)}))
    first = threading.Event()

    def wait_for_interrupt(ms):
        first.set()
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            glass.sample({})
            time.sleep(0.01)

    glass.elapsed = wait_for_interrupt
    with ThreadPoolExecutor(1) as pool:
        entry = pool.submit(api.enter_pin, api.prompt().request, "11")
        assert first.wait(2)
        api.request(operation)
        with pytest.raises(StaleRequest):
            entry.result()
    assert calls == ["panel-touch 40 80 90", "panel-release"]


def test_replug_releases_an_active_contact(screen):
    ctl, api, calls = screen
    ctl.device.live.connection(True)
    ctl.guest.operation = lambda name: calls.append(name) or {}
    api.request("press", x=0, y=0, duration=5000)
    api.request("disconnect")
    assert calls == ["panel-touch 0 0 5000", "panel-release", "disconnect"]
    api.request("connect")
    assert api.status().attachment == 2


def test_docker_can_cancel_while_the_main_pipe_is_in_use(monkeypatch):
    child = SimpleNamespace(args=["docker", "exec", "-i", "test", "bridge"])
    proxy = bridge.Proxy("unused", child)
    request = dict(action="cancel", v=1, id=1)

    def once(args, *, input, **options):
        assert args == child.args and json.loads(input) == request
        return SimpleNamespace(stdout=b'{"id":1,"v":1,"result":{"ready":false}}\n')

    monkeypatch.setattr(bridge.subprocess, "run", once)
    with ThreadPoolExecutor(1) as pool, proxy.lock:
        result = pool.submit(proxy.action, "cancel", request)
        assert result.result(timeout=2) == {"ready": False}


@pytest.mark.parametrize("error", [TimeoutError, RuntimeError, InterruptedError])
def test_interrupted_entry_has_no_replay_or_pin_in_diagnostics(screen, error, capsys):
    ctl, api, calls = screen
    request = api.prompt().request

    def interrupt(value, scope):
        calls.append(scope)
        raise error("input interrupted")

    ctl.screen.digits = interrupt
    with pytest.raises(DeviceError, match="input interrupted") as failure:
        api.enter_pin(request, "private-fixture")
    with pytest.raises(StaleRequest):
        api.enter_pin(request, "private-fixture")
    captured = capsys.readouterr()
    events = api.request("events", session=api.status().session, after=0)
    assert "private-fixture" not in captured.out + captured.err + str(failure.value) + json.dumps(events)
    assert calls == ["fido"]


def test_wrong_prompt_and_unrecognized_screen(screen, monkeypatch):
    ctl, api, calls = screen
    p = api.prompt()
    with pytest.raises(DeviceError, match="match"):
        api.approve(p.request)
    monkeypatch.setattr(panel, "describe", lambda frame: None)
    assert api.prompt() is None
    with pytest.raises(StaleRequest):
        api.enter_pin(p.request, "private-fixture")
    assert not calls
    ctl.screen.known = False
    assert "frame" in api.capabilities().actions
    assert "enter-pin" not in api.capabilities().actions


def test_cli_prompt_and_one_pin_file(screen, tmp_path, capsys):
    _, api, calls = screen
    path = tmp_path / "input"
    path.write_text("test-only\n")
    path.chmod(0o600)
    prefix = ["--control", str(api.socket)]
    control.client(lab.parse([*prefix, "--kind", "pin", "device", "wait-for-prompt"]))
    prompt = json.loads(capsys.readouterr().out)
    args = lab.parse([*prefix, "--request", prompt["request"], "--pin-file", str(path),
                      "device", "enter-pin"])
    assert "test-only" not in repr(args)
    assert control.client(args) == 0
    assert calls == ["fido"] and "test-only" not in capsys.readouterr().out


@pytest.mark.parametrize("backend", ["native", "picoem"])
def test_profile_needs_an_input_owner(tmp_path, backend):
    res = dict(emu="emulator", displayImage="firmware", rom="rom")
    profile = Profile(DISPLAY, (), {})
    with pytest.raises(ValueError, match="input"):
        builds.resolve(lab.parse([]), res, profile, [backend])
    args = lab.parse(["--ui"])
    builds.resolve(args, res, profile, [backend])
    cmd = device.Device(res, backend, args, tmp_path, tmp_path).command
    assert "--panel-socket" in cmd and "--inspect-port" not in cmd and "--touch" not in cmd
    if backend == "picoem":
        assert "cycles" in cmd


def test_no_information_in_builder_except_build_options(tmp_path, monkeypatch):
    path = tmp_path / "key.toml"
    path.write_text('version=1\n[fido]\npin={secret="private-alias"}\n')
    args = lab.parse(["--features", "strict-up", "--profile", str(path),
                      "--cache", str(tmp_path / "cache"), "build"])
    commands = []
    monkeypatch.setattr(container.subprocess, "run", lambda cmd, **kw: commands.append(cmd))
    monkeypatch.setenv("RSK_LAB_BUILDER_IMAGE", "local-builder")
    container.build_inputs(args, tmp_path, "")
    assert "private-alias" not in (tmp_path / "build.toml").read_text()
    assert "strict-up" in (tmp_path / "build.toml").read_text()
    assert str(path) not in repr(commands) and "docker.sock" not in repr(commands)
    args.offline = True
    assert not container.build_inputs(args, tmp_path, "")
    assert len(commands) == 1


def test_usb_reenumeration_waits_for_one_proven_reader(monkeypatch):
    samples = iter([{b"RS-Key", b"RS-Key old"}, {b"RS-Key"}])
    verified = []
    monkeypatch.setattr(reader, "readers", lambda _: next(samples))
    monkeypatch.setattr(reader, "CDLL", lambda _: None)
    monkeypatch.setattr(reader, "reader_owned", lambda node, name: verified.append((node, name)))
    monkeypatch.setattr(reader, "card_status", lambda *_: (True, "ready"))
    assert reader.wait_for_reader("unused", node="parent") == "RS-Key"
    assert verified == [("parent", "RS-Key")]


def test_docker_controller_shutdown_preserves_owner_result(monkeypatch):
    closed = []

    def broken():
        raise BrokenPipeError("container already closed the input pipe")

    def process(*args, **kwargs):
        return SimpleNamespace(terminate=lambda: None, wait=lambda timeout: 0,
                               stdin=SimpleNamespace(close=broken),
                               stdout=SimpleNamespace(close=lambda: closed.append("stdout")))

    monkeypatch.setattr(bridge.subprocess, "Popen", process)
    with bridge.child(["docker", "exec"]) as proc:
        assert proc.wait(timeout=1) == 0
    assert closed == ["stdout"]


def test_only_recognized_stable_onboarding_is_saved(screen, tmp_path, monkeypatch):
    ctl, api, _ = screen
    path = tmp_path / "known.ppm"
    ctl.screen.read = lambda: bytes(153600)
    with pytest.raises(DeviceError, match="onboarding"):
        api.compare_screen(path, update=True)
    assert not path.exists()
    monkeypatch.setattr(panel, "describe", lambda frame: ("selection", "onboarding", None))
    api.compare_screen(path, update=True)
    api.compare_screen(path)
    ctl.screen.known = False
    with pytest.raises(DeviceError, match="onboarding"):
        api.compare_screen(path)
