# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Optional pytest fixture. Pytest owns parametrization, retries and verdicts."""

from hashlib import sha256
from pathlib import Path

import pytest

from ..emulator import Emulator


def pytest_addoption(parser):
    group = parser.getgroup("rs-key")
    group.addoption("--rskey-backend", choices=("native", "picoem", "both"), default="native")
    group.addoption("--rskey-trace", choices=("off", "on", "retain-on-failure", "on-first-retry"), default="off")
    group.addoption("--rskey-timeout", type=int, default=420)
    group.addoption("--rskey-require", action="append", default=[])
    group.addoption("--rskey-features")
    group.addoption("--rskey-snapshot")
    group.addoption("--rskey-revision")
    group.addoption("--rskey-build-id")
    group.addoption("--rskey-cache", type=Path)
    for option in ("auto", "free-button", "pcsc", "export-only", "offline"):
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
    _finish_attempt(item, result.get_result())


def _finish_attempt(item, report):
    if not hasattr(item, "_rskey_record"):
        return
    if report.when == "setup":
        item._rskey_failed = False
    item._rskey_failed |= report.outcome not in ("passed", "skipped")
    if report.when != "teardown":
        return
    trace, root, session, path = item._rskey_record
    del item._rskey_record
    # Teardown can fail after the fixture's own finalizer has run.
    try:
        if path.parent != root.absolute() or path.name != session or path.is_symlink():
            raise ValueError("unexpected recording path")
        if trace == "retain-on-failure" and not item._rskey_failed:
            for name in ("index.html", "trace.zip", "report.json"):
                (path / name).unlink()
            path.rmdir()
            return
        for name, file in (("rs-key-report", "index.html"), ("rs-key-trace", "trace.zip")):
            artifact = path / file
            if not artifact.is_file():
                raise FileNotFoundError(artifact)
            report.user_properties.append((name, str(artifact)))
            report.sections.append((name, str(artifact)))
    except (OSError, ValueError) as error:
        report.user_properties.append(("rs-key-export-error", str(error)))
        report.sections.append(("RS-Key export failed", str(error)))


@pytest.fixture
def rskey(request, tmp_path):
    options = request.config.option
    trace = options.rskey_trace
    worker = getattr(request.config, "workerinput", {}).get("workerid", "main")
    attempt = getattr(request.node, "execution_count", 1)
    if trace == "on-first-retry" and attempt != 2:
        trace = "off"
    backend = request.param
    record = (options.rskey_artifacts or tmp_path) / worker / str(attempt) if trace != "off" else None
    if options.rskey_socket:
        if record or any(getattr(options, "rskey_" + name, None) for name in
                         ("store", "restore", "snapshot", "profile", "image", "auto", "secrets", "features", "export_only",
                          "revision", "build_id", "cache", "offline")):
            raise pytest.UsageError("an attached key keeps its owner's settings and recording")
        owner = Emulator.attach(options.rskey_socket)
    else:
        store = options.rskey_store / worker / backend if options.rskey_store else None
        owner = Emulator(backend, timeout=options.rskey_timeout, profile=options.rskey_profile, snapshot=options.rskey_snapshot,
                         features=options.rskey_features, secrets=options.rskey_secrets, image=options.rskey_image,
                         free_button=options.rskey_free_button, store=store, restore=options.rskey_restore,
                         auto=options.rskey_auto, pcsc=options.rskey_pcsc, export_only=options.rskey_export_only,
                         revision=options.rskey_revision, build_id=options.rskey_build_id,
                         cache=options.rskey_cache, offline=options.rskey_offline, record=record)
    # Parameter IDs may contain the test's input values.
    test_id = sha256(request.node.nodeid.encode()).hexdigest()
    request.node.user_properties.append(("rs-key-test", test_id))
    with owner as key:
        first = key.status()
        if record and owner.recording:
            request.node._rskey_record = (trace, record, first.session, owner.recording)
            key.request("step", attempt=attempt)
        interval = f"{worker}/{attempt}/{first.session}"
        request.node.user_properties.append(("rs-key-start", f"{interval}/{first.seq}"))
        prepared = False
        try:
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
            prepared = True
            yield key
        finally:
            _end_interval(request.node, key, first, interval, prepared)


def _end_interval(node, key, first, interval, prepared):
    try:
        last = key.status()
        if last.session != first.session or last.seq < first.seq:
            raise RuntimeError("key changed during the test")
    except Exception:
        node.user_properties.append(("rs-key", f"{interval}/{first.seq}-unknown"))
        if prepared:
            raise
    else:
        node.user_properties.append(("rs-key", f"{interval}/{first.seq}-{last.seq}"))
