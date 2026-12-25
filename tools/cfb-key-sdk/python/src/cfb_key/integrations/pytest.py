# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Optional pytest fixture. Pytest owns parametrization, retries and verdicts."""

from hashlib import sha256
from pathlib import Path

import pytest

from ..emulator import Emulator


def pytest_addoption(parser):
    group = parser.getgroup("cfb-key")
    group.addoption("--cfbkey-backend", choices=("native", "picoem", "both"), default="native")
    group.addoption("--cfbkey-trace", choices=("off", "on", "retain-on-failure", "on-first-retry"), default="off")
    group.addoption("--cfbkey-timeout", type=int, default=420)
    group.addoption("--cfbkey-require", action="append", default=[])
    group.addoption("--cfbkey-features")
    group.addoption("--cfbkey-snapshot")
    group.addoption("--cfbkey-revision")
    group.addoption("--cfbkey-build-id")
    group.addoption("--cfbkey-cache", type=Path)
    for option in ("auto", "free-button", "pcsc", "export-only", "offline"):
        group.addoption("--cfbkey-" + option, action="store_true")
    for option in ("profile", "store", "restore", "artifacts", "socket", "secrets", "image"):
        group.addoption("--cfbkey-" + option, type=Path)


def pytest_configure(config):
    config.addinivalue_line("markers", "cfbkey_optional(action, reason): skip a missing optional device action")


def pytest_generate_tests(metafunc):
    if "cfbkey" in metafunc.fixturenames:
        choice = metafunc.config.option.cfbkey_backend
        backends = ["native", "picoem"] if choice == "both" else [choice]
        metafunc.parametrize("cfbkey", backends, indirect=True)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    result = yield
    _finish_attempt(item, result.get_result())


def _finish_attempt(item, report):
    if not hasattr(item, "_cfbkey_record"):
        return
    if report.when == "setup":
        item._cfbkey_failed = False
    item._cfbkey_failed |= report.outcome not in ("passed", "skipped")
    if report.when != "teardown":
        return
    trace, root, session, path = item._cfbkey_record
    del item._cfbkey_record
    # Teardown can fail after the fixture's own finalizer has run.
    try:
        if path.parent != root.absolute() or path.name != session or path.is_symlink():
            raise ValueError("unexpected recording path")
        if trace == "retain-on-failure" and not item._cfbkey_failed:
            for name in ("index.html", "trace.zip", "report.json"):
                (path / name).unlink()
            path.rmdir()
            return
        for name, file in (("cfb-key-report", "index.html"), ("cfb-key-trace", "trace.zip")):
            artifact = path / file
            if not artifact.is_file():
                raise FileNotFoundError(artifact)
            report.user_properties.append((name, str(artifact)))
            report.sections.append((name, str(artifact)))
    except (OSError, ValueError) as error:
        report.user_properties.append(("cfb-key-export-error", str(error)))
        report.sections.append(("cfb-Key export failed", str(error)))


@pytest.fixture
def cfbkey(request, tmp_path):
    options = request.config.option
    trace = options.cfbkey_trace
    worker = getattr(request.config, "workerinput", {}).get("workerid", "main")
    attempt = getattr(request.node, "execution_count", 1)
    if trace == "on-first-retry" and attempt != 2:
        trace = "off"
    backend = request.param
    record = (options.cfbkey_artifacts or tmp_path) / worker / str(attempt) if trace != "off" else None
    if options.cfbkey_socket:
        if record or any(getattr(options, "cfbkey_" + name, None) for name in
                         ("store", "restore", "snapshot", "profile", "image", "auto", "secrets", "features", "export_only",
                          "revision", "build_id", "cache", "offline")):
            raise pytest.UsageError("an attached key keeps its owner's settings and recording")
        owner = Emulator.attach(options.cfbkey_socket)
    else:
        store = options.cfbkey_store / worker / backend if options.cfbkey_store else None
        owner = Emulator(backend, timeout=options.cfbkey_timeout, profile=options.cfbkey_profile, snapshot=options.cfbkey_snapshot,
                         features=options.cfbkey_features, secrets=options.cfbkey_secrets, image=options.cfbkey_image,
                         free_button=options.cfbkey_free_button, store=store, restore=options.cfbkey_restore,
                         auto=options.cfbkey_auto, pcsc=options.cfbkey_pcsc, export_only=options.cfbkey_export_only,
                         revision=options.cfbkey_revision, build_id=options.cfbkey_build_id,
                         cache=options.cfbkey_cache, offline=options.cfbkey_offline, record=record)
    # Parameter IDs may contain the test's input values.
    test_id = sha256(request.node.nodeid.encode()).hexdigest()
    request.node.user_properties.append(("cfb-key-test", test_id))
    with owner as key:
        first = key.status()
        if record and owner.recording:
            request.node._cfbkey_record = (trace, record, first.session, owner.recording)
            key.request("step", attempt=attempt)
        interval = f"{worker}/{attempt}/{first.session}"
        request.node.user_properties.append(("cfb-key-start", f"{interval}/{first.seq}"))
        prepared = False
        try:
            if first.capabilities.backend != backend:
                pytest.fail(f"expected {backend}, got {first.capabilities.backend}")
            missing = set(options.cfbkey_require).difference(first.capabilities.actions)
            if missing:
                pytest.fail(f"key missing required actions {sorted(missing)}")
            for marker in request.node.iter_markers("cfbkey_optional"):
                action, reason = marker.args
                if action not in first.capabilities.actions:
                    pytest.skip(f"{action} unavailable: {reason}")
            if options.cfbkey_pcsc and not first.reader:
                pytest.fail("key has no PC/SC reader")
            if options.cfbkey_free_button and "button" not in first.capabilities.actions:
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
        node.user_properties.append(("cfb-key", f"{interval}/{first.seq}-unknown"))
        if prepared:
            raise
    else:
        node.user_properties.append(("cfb-key", f"{interval}/{first.seq}-{last.seq}"))
