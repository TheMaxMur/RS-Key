# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""pytest entry point. Only tests requesting a Lab fixture are parametrized."""

from pathlib import Path
import pytest

from ..session import Session
from ..matrix import cases, configuration


def pytest_addoption(parser):
    group = parser.getgroup("rs-key-lab")
    group.addoption("--rskey-backend", choices=("native", "picoem", "both"))
    group.addoption("--rskey-transport", choices=("usbip", "usbredir"))
    group.addoption("--rskey-trace", choices=("off", "on", "retain-on-failure"), default="off")
    group.addoption("--rskey-timeout", type=int)
    group.addoption("--rskey-require", action="append")
    group.addoption("--rskey-manual", action="store_true")
    group.addoption("--rskey-free-button", action="store_true")
    group.addoption("--rskey-pcsc", action="store_true")
    group.addoption("--rskey-profile", action="append", type=Path)
    group.addoption("--rskey-features")
    group.addoption("--rskey-offline", action="store_true")
    for option in ("store", "restore", "artifacts", "socket", "secrets", "cache"):
        group.addoption("--rskey-" + option, type=Path)


def pytest_configure(config):
    config.addinivalue_line("markers", "rskey_optional(action, reason): skip only a missing optional action")
    try:
        table = configuration(config.rootpath / "pyproject.toml")
    except ValueError as error:
        raise pytest.UsageError(str(error)) from error
    config.rskey_matrix = table
    limit = table.get("workers")
    workers = getattr(config.option, "numprocesses", None)
    if limit and workers and (not isinstance(workers, int) or workers > limit):
        raise pytest.UsageError(f"Lab matrix allows at most {limit} workers")


def requirements(config):
    return config.option.rskey_require or config.rskey_matrix.get("require", [])


def pytest_report_collectionfinish(config, items):
    if any("rskey_session" in getattr(item, "fixturenames", ()) for item in items):
        return "Lab actions required: " + (", ".join(requirements(config)) or "none")


def pytest_generate_tests(metafunc):
    if "rskey_session" in metafunc.fixturenames:
        config = metafunc.config
        options = config.option
        matrix = cases(config.rskey_matrix, options.rskey_backend, options.rskey_transport, options.rskey_profile)
        metafunc.parametrize("rskey_session", list(matrix.values()), indirect=True, ids=list(matrix))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    result = yield
    report = result.get_result()
    if report.when == "call":
        item.rskey_failed = report.failed


@pytest.fixture
def rskey_session(request, tmp_path):
    options = request.config.option
    backend, transport, profile = request.param
    require = requirements(request.config)
    timeout = options.rskey_timeout or request.config.rskey_matrix.get("timeout", 5400)
    worker = getattr(request.config, "workerinput", {}).get("workerid", "main")
    name = f"{backend}-{transport}"
    if profile:
        name += "-" + profile.stem
    request.node.user_properties.append(("rs-key-lab", name))
    if options.rskey_socket:
        if (options.rskey_store or options.rskey_restore or profile or options.rskey_features or
                options.rskey_cache or options.rskey_offline or options.rskey_secrets):
            raise pytest.UsageError("an attached session cannot own state")
        with Session.attach(options.rskey_socket) as session:
            if (session.backend, session.transport) != (backend, transport):
                pytest.fail(f"{name} requested, attached to {session.backend}-{session.transport}")
            status = session.device.status()
            missing = set(require).difference(status.capabilities.actions)
            if missing:
                pytest.fail(f"{name} missing required actions {sorted(missing)}")
            for marker in request.node.iter_markers("rskey_optional"):
                action, reason = marker.args
                if action not in status.capabilities.actions:
                    pytest.skip(f"{action} unavailable: {reason}")
            if options.rskey_free_button and "button" not in status.capabilities.actions:
                pytest.fail(f"{name} has no free button")
            if options.rskey_manual and "touch" not in status.capabilities.actions:
                pytest.fail(f"{name} does not support manual presence")
            if options.rskey_pcsc and not status.reader:
                pytest.fail(f"{name} has no PC/SC reader")
            yield session
        return
    if request.node.get_closest_marker("rskey_optional"):
        raise pytest.UsageError("optional actions require an attached owner with advertised capabilities")
    if options.rskey_store and options.rskey_restore:
        raise pytest.UsageError("choose a reused store or a fresh copy of a snapshot")
    store = options.rskey_store / worker / name if options.rskey_store else None
    artifacts = (options.rskey_artifacts or tmp_path) / worker / name
    if profile and store:
        raise pytest.UsageError("profiles start with fresh state, use --rskey-restore to reuse a snapshot")
    with Session(backend, transport, require=require, timeout=timeout, profile=profile, secrets=options.rskey_secrets,
                 features=options.rskey_features.split(",") if options.rskey_features else None,
                 offline=options.rskey_offline, cache=options.rskey_cache, manual=options.rskey_manual, pcsc=options.rskey_pcsc,
                 free_button=options.rskey_free_button, store=store, restore=options.rskey_restore, artifacts=artifacts, trace=options.rskey_trace) as session:
        try:
            yield session
        finally:
            session._failed = getattr(request.node, "rskey_failed", False)
    for path in session.traces:
        request.node.user_properties.append(("rs-key-lab-trace", str(path.with_name("trace.html"))))


@pytest.fixture
def rskey(rskey_session):
    return rskey_session.device
