# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional pytest fixture. Pytest owns parametrization, retries and verdicts."""

from pathlib import Path

import pytest

from ..emulator import Emulator


def pytest_addoption(parser):
    group = parser.getgroup("rs-key")
    group.addoption("--rskey-backend", choices=("native", "picoem", "both"), default="native")
    group.addoption("--rskey-trace", choices=("off", "on", "retain-on-failure"), default="off")
    group.addoption("--rskey-timeout", type=int, default=420)
    group.addoption("--rskey-require", action="append", default=[])
    group.addoption("--rskey-features")
    for option in ("auto", "free-button", "pcsc", "export-only"):
        group.addoption("--rskey-" + option, action="store_true")
    for option in ("profile", "store", "restore", "artifacts", "socket", "secrets", "image"):
        group.addoption("--rskey-" + option, type=Path)


def pytest_configure(config):
    config.addinivalue_line("markers", "rskey_optional(action, reason): skip a missing optional device action")


def pytest_generate_tests(metafunc):
    if "rskey" in metafunc.fixturenames:
        choice = metafunc.config.option.rskey_backend
        backends = ["native", "picoem"] if choice == "both" else [choice]
        metafunc.parametrize("rskey", backends, indirect=True)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    result = yield
    report = result.get_result()
    if report.when == "call":
        item.rskey_passed = report.passed


@pytest.fixture
def rskey(request, tmp_path):
    options = request.config.option
    trace = options.rskey_trace
    worker = getattr(request.config, "workerinput", {}).get("workerid", "main")
    attempt = getattr(request.node, "execution_count", 1)
    backend = request.param
    record = (options.rskey_artifacts or tmp_path) / worker / str(attempt) if trace != "off" else None
    if options.rskey_socket:
        if record or any(getattr(options, "rskey_" + name) for name in
                         ("store", "restore", "profile", "image", "auto", "secrets", "features", "export_only")):
            raise pytest.UsageError("an attached key keeps its owner's settings and recording")
        owner = Emulator.attach(options.rskey_socket)
    else:
        store = options.rskey_store / worker / backend if options.rskey_store else None
        owner = Emulator(backend, timeout=options.rskey_timeout, profile=options.rskey_profile,
                         features=options.rskey_features, secrets=options.rskey_secrets, image=options.rskey_image,
                         free_button=options.rskey_free_button, store=store, restore=options.rskey_restore,
                         auto=options.rskey_auto, pcsc=options.rskey_pcsc, export_only=options.rskey_export_only,
                         record=record)
    with owner as key:
        first = key.status()
        if first.capabilities.backend != backend:
            pytest.fail(f"expected {backend}, got {first.capabilities.backend}")
        missing = set(options.rskey_require).difference(first.capabilities.actions)
        if missing:
            pytest.fail(f"key missing required actions {sorted(missing)}")
        for marker in request.node.iter_markers("rskey_optional"):
            action, reason = marker.args
            if action not in first.capabilities.actions:
                pytest.skip(f"{action} unavailable: {reason}")
        if options.rskey_pcsc and not first.reader:
            pytest.fail("key has no PC/SC reader")
        if options.rskey_free_button and "button" not in first.capabilities.actions:
            pytest.fail("key has no free button")
        yield key
        last = key.status()
        request.node.user_properties.append(("rs-key", f"{worker}/{attempt}/{first.session}/{first.seq}-{last.seq}"))
    if record and owner.recording:
        if trace == "retain-on-failure" and getattr(request.node, "rskey_passed", False):
            if owner.recording.parent != record.absolute() or owner.recording.name != first.session:
                pytest.fail("unexpected recording path")
            for name in ("index.html", "trace.zip", "report.json"):
                (owner.recording / name).unlink()
            owner.recording.rmdir()
        else:
            report = str(owner.recording / "index.html")
            request.node.user_properties.append(("rs-key-report", report))
            request.node.add_report_section("teardown", "RS-Key report", report)
